"""p1_round8_analysis.py - round 8 of paper 1: per-cell statistics, the pre-registered rules R8-1..R8-7, Holm,
descriptive FlowSpec table, a post hoc TOST for R7-5, and LaTeX tables.

Spec: docs/plans/2026-12-02-p1-round8.md (sections 3-4). 262 cells x 30 seeds (1501-1530), labels
r8<g>_<scenario>_<design>[_<variant>]; runner tools/run_p1_round8.sh. Groups (label prefix): c victimcap (_c5/_c10/_c20),
d duration (_d8/_d30/_d60), j jitter, u users (10 clients), r replicates (pablip_rsK, 10 Mbps), o oog, f flowspec (_c10 = 10 Mbps),
t tcp.

Inputs
    <prefix>_<group>_summary.csv      run summaries (default prefix results/p1/lab7_round8)
    <prefix>_<group>_timeseries.csv   per-run time series; attack-window metrics are computed here with
                                      tools/attack_window_metrics.compute over (10, hi], hi = 40 for labels ending _d30,
                                      70 for _d60, 18 otherwise
    results/p1/lab7_round{6,7}_attackwindow.csv   (post hoc TOST of R7-5 only; seeds 1301-1330 and 1401-1430)

Outputs (in --out-dir)
    p1_round8_cells.csv       one row per cell (COLUMNS below)
    p1_round8_rules.txt       R8-1..R8-7 alone
    p1_round8_holm.txt        Holm adjustment over every distinct contrast used by R8-1..R8-7
    p1_round8_tost_r75.txt    post hoc TOST of R7-5
    tableS_r8_victimcap.tex, tableS_r8_robust.tex, tableS_r8_misc.tex
    stdout                    full report (redirect to p1_round8_analysis.txt)

Definitions (spec section 4)
    CDR_s = 1 - aw_legit_mbps(cell, s) / aw_legit_mbps(reference, s), paired by seed. Reference = the attacker-free cell with
      the same users in the same group: base (3 clients) for evade/dist/split15/oog*, flash (20 clients) for finplain/finevade/flash.
      victimcap -> r8c_<base|flash>_none_c<cap>; duration -> r8d_..._d<k>; jitter, oog, flowspec (non-_c10) -> the d8 references;
      users -> r8u_base_none; replicates and flowspec _c10 -> the c10 references; tcp -> r8t_<base|flash>_none. Recorded in cdr_ref.
    Contrast A - B = paired difference of CDR (same seed); mean +- t(0.975, n-1) * sd / sqrt(n); p = paired t-test.
      n = 1: half-width 0 and p set to 1.0 (so the pilot runs end to end; its verdicts are meaningless).
      Zero-variance differences: p = 0 if the mean is nonzero, 1 if it is zero.
    "wins" = CI upper bound < 0. "sign agrees" = both CIs entirely < 0 or both entirely > 0.
    attack ratio = mean over seeds of aw_attack(cell) / aw_attack(none of same group+scenario+variant).
    Loss location (whole run, from the summary): lost = legit_tx_pkts - legit_rx_pkts; queue = legit_drops_by_queue;
      mitigation = legit_drops_by_mitigation; downstream = lost - queue - mitigation.
    R8-1 L per (cap, scenario) uses cell means of the None cell and of the attacker-free same-cap reference.
    R8-3 uses only the three pablip contrasts (the jitter group has no pip cells) -> 15 pairs, not 20.

--allow-partial accepts n != 30 and a cell count != 262 (pilot); without it either is an error.

Usage (repository root, after the campaign):
    python3 tools/p1_round8_analysis.py > results/p1/p1_round8_analysis.txt
Pilot: python3 tools/p1_round8_analysis.py --prefix scratch/r8_pilot/p --out-dir scratch/r8_pilot --allow-partial
"""
import argparse
import csv
import glob
import math
import os
import re
import statistics as st
import sys
import warnings
from collections import defaultdict

import numpy as np
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402

R = "results/p1/"
N_CELLS = 262
GROUP_OF = {"r8c": "victimcap", "r8d": "duration", "r8j": "jitter", "r8u": "users", "r8r": "replicates",
            "r8o": "oog", "r8f": "flowspec", "r8t": "tcp"}
GROUP_ORDER = ["victimcap", "duration", "jitter", "users", "replicates", "oog", "flowspec", "tcp"]
SCEN_ORDER = ["base", "flash", "evade", "dist", "split15", "oog40", "finplain", "finevade", "oog40p", "oog50p"]
DESIGN_ORDER = ["none", "fq", "fqhost", "b2ip", "pablip", "pip", "fqhost_sfqhost", "hl1", "flowspec"] + \
    [f"pablip_rs{k}" for k in range(2, 12)]
FLASHY = {"flash", "finplain", "finevade"}
ATK5 = ["evade", "dist", "split15", "finplain", "finevade"]
CAPS = [5, 10, 20]
G1_SCEN = ["evade", "split15", "oog40", "finplain"]
K4 = [("pablip", "fqhost"), ("pablip", "fq"), ("pablip", "b2ip"), ("pip", "pablip")]
K3 = K4[:3]
DISPLAY_SCEN = {"evade": "Evasion", "dist": "Distributed", "split15": "Split 15$\\times$4", "oog40": "OOG 40",
                "finplain": "Crowd, plain", "finevade": "Crowd, evasion", "oog40p": "OOG 40 plain", "oog50p": "OOG 50 plain",
                "base": "Base", "flash": "Flash crowd"}
DISPLAY_DES = {"none": "None", "fq": "FQ-CoDel", "fqhost": "FQ-host", "b2ip": "Forest", "pablip": "Two-level",
               "pip": "Two-level+loop", "fqhost_sfqhost": "FQ-host (both)", "hl1": "Hashlimit", "flowspec": "FlowSpec"}

COLUMNS = ["label", "group", "scenario", "design", "variant", "n", "aw_legit_mean", "aw_attack_mean", "cdr_mean", "cdr_ci",
           "cdr_ref", "attack_ratio_mean", "legit_drops_mit_mean", "legit_lost_mean", "legit_queue_drops_mean",
           "legit_downstream_mean"]


# ---------------------------------------------------------------- labels
def parse(label):
    pfx, rest = label.split("_", 1)
    if pfx not in GROUP_OF:
        raise SystemExit(f"[r8] unknown label prefix in {label}")
    var = ""
    m = re.search(r"_([cd])(\d+)$", rest)
    if m:
        var = m.group(1) + m.group(2)
        rest = rest[:m.start()]
    scen, design = rest.split("_", 1)
    return GROUP_OF[pfx], scen, design, var


def ref_of(label):
    g, scen, _, var = parse(label)
    kind = "flash" if scen in FLASHY else "base"
    if g == "victimcap":
        return f"r8c_{kind}_none_{var}"
    if g == "duration":
        return f"r8d_{kind}_none_{var}"
    if g in ("jitter", "oog"):
        return f"r8d_{kind}_none_d8"
    if g == "flowspec":
        return f"r8c_{kind}_none_c10" if var == "c10" else f"r8d_{kind}_none_d8"
    if g == "replicates":
        return f"r8c_{kind}_none_c10"
    if g == "users":
        return f"r8u_{kind}_none"
    return f"r8t_{kind}_none"


def none_of(label):
    g, scen, _, var = parse(label)
    if g in ("replicates", "flowspec"):
        return None
    pfx = label.split("_", 1)[0]
    return f"{pfx}_{scen}_none" + (f"_{var}" if var else "")


def sort_key(label):
    g, scen, design, var = parse(label)
    return (GROUP_ORDER.index(g), int(var[1:]) if var else 0, SCEN_ORDER.index(scen), DESIGN_ORDER.index(design))


def hi_of(label):
    if label.endswith("_d30"):
        return 40.0
    if label.endswith("_d60"):
        return 70.0
    return 18.0


# ---------------------------------------------------------------- data
class Data:
    def __init__(self, prefix):
        files = sorted(f for f in glob.glob(prefix + "_*_summary.csv") if "scores" not in f)
        if not files:
            raise SystemExit(f"[r8] no summary files match {prefix}_*_summary.csv")
        self.rows = defaultdict(dict)    # label -> seed -> summary row
        self.aw = {}                     # (label, seed) -> aw row
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.rows[r["scenario"]][int(r["seed"])] = r
            ts = f.replace("_summary.csv", "_timeseries.csv")
            if not os.path.exists(ts):
                raise SystemExit(f"[r8] missing {ts}")
            with open(f, newline="", encoding="utf-8") as fh:
                file_labels = {r["scenario"] for r in csv.DictReader(fh)}
            for h in sorted({hi_of(l) for l in file_labels}):
                for r in AWM.compute([ts], hi=h):
                    if r["scenario"] in file_labels and hi_of(r["scenario"]) == h:
                        self.aw[(r["scenario"], r["seed"])] = r
        self._cdr = {}
        self._col = {}

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows[label].items():
                if name.startswith("aw_"):
                    v = self.aw[(label, seed)][name]
                elif name == "legit_lost":
                    v = float(r["legit_tx_pkts"]) - float(r["legit_rx_pkts"])
                elif name == "legit_downstream":
                    v = float(r["legit_tx_pkts"]) - float(r["legit_rx_pkts"]) - float(r["legit_drops_by_queue"]) \
                        - float(r["legit_drops_by_mitigation"])
                else:
                    v = r[name]
                if v not in ("", None):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def cdr(self, label, ref=None):
        ref = ref or ref_of(label)
        key = (label, ref)
        if key not in self._cdr:
            a, b = self.col(label, "aw_legit_mbps"), self.col(ref, "aw_legit_mbps")
            self._cdr[key] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[key]

    def attack_ratio(self, label, none):
        if none is None or none not in self.rows:
            return math.nan
        a, b = self.col(label, "aw_attack_mbps"), self.col(none, "aw_attack_mbps")
        v = [a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0]
        return st.mean(v) if v else math.nan


def mci(v):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def mean_or_nan(v):
    v = list(v)
    return st.mean(v) if v else math.nan


class Contrasts:
    """Paired CDR contrasts A - B with a registry of every contrast used by a rule (the Holm family)."""

    def __init__(self, d):
        self.d = d
        self.family = {}   # frozenset({A, B}) -> {"A","B","rec","rules"}

    def rec(self, a, b):
        ca, cb = self.d.cdr(a), self.d.cdr(b)
        diffs = [ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())]
        n = len(diffs)
        if n == 0:
            raise SystemExit(f"[r8] no paired seeds for {a} vs {b}")
        m, h = mci(diffs)
        if n < 2:
            p = 1.0
        else:
            sd = st.stdev(diffs)
            if sd == 0:
                p = 0.0 if m != 0 else 1.0
            else:
                p = float(stats.ttest_1samp(diffs, 0.0).pvalue)   # identical to a paired t-test
        return {"n": n, "m": m, "h": h, "lo": m - h, "hi": m + h, "p": p}

    def use(self, a, b, rule):
        r = self.rec(a, b)
        key = frozenset((a, b))
        if key not in self.family:
            self.family[key] = {"A": a, "B": b, "rec": r, "rules": set()}
        self.family[key]["rules"].add(rule)
        return r


def fmt(r):
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


def sig(r):
    return r["hi"] < 0 or r["lo"] > 0


def agree(a, b):
    return (a["hi"] < 0 and b["hi"] < 0) or (a["lo"] > 0 and b["lo"] > 0)


def sgn(r):
    return "<0" if r["hi"] < 0 else (">0" if r["lo"] > 0 else "ns")


class Out:
    def __init__(self):
        self.rules = []
        self.on = False

    def p(self, s=""):
        print(s)
        if self.on:
            self.rules.append(s)


# ---------------------------------------------------------------- cells
def cell_row(d, label):
    g, scen, design, var = parse(label)
    ref = ref_of(label)
    out = {"label": label, "group": g, "scenario": scen, "design": design, "variant": var, "n": len(d.rows[label]),
           "cdr_ref": ref}
    out["aw_legit_mean"] = mean_or_nan(d.col(label, "aw_legit_mbps").values())
    out["aw_attack_mean"] = mean_or_nan(d.col(label, "aw_attack_mbps").values())
    out["cdr_mean"], out["cdr_ci"] = mci(d.cdr(label).values()) if ref in d.rows else (math.nan, math.nan)
    out["attack_ratio_mean"] = d.attack_ratio(label, none_of(label))
    out["legit_drops_mit_mean"] = mean_or_nan(d.col(label, "legit_drops_by_mitigation").values())
    out["legit_lost_mean"] = mean_or_nan(d.col(label, "legit_lost").values())
    out["legit_queue_drops_mean"] = mean_or_nan(d.col(label, "legit_drops_by_queue").values())
    out["legit_downstream_mean"] = mean_or_nan(d.col(label, "legit_downstream").values())
    return out


def g6(x):
    return "" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.8g}"


def summaries(o, cells):
    o.p("== per-cell summary by group/scenario (cdr mean +- 95% CI half-width; reference in brackets)")
    for g in GROUP_ORDER:
        o.p(f"-- group {g}")
        last = None
        for c in cells:
            if c["group"] != g:
                continue
            head = (c["scenario"], c["variant"])
            if head != last:
                o.p(f"   {c['scenario']} {c['variant']}")
                last = head
            ar = "" if math.isnan(c["attack_ratio_mean"]) else f" atk_ratio {c['attack_ratio_mean']:.3f}"
            o.p(f"      {c['design']:15s} n={c['n']:2d} CDR {c['cdr_mean']:.3f}+-{c['cdr_ci']:.3f} legit {c['aw_legit_mean']:.3f} "
                f"attack {c['aw_attack_mean']:.3f}{ar} mit {c['legit_drops_mit_mean']:.1f} lost {c['legit_lost_mean']:.1f} "
                f"queue {c['legit_queue_drops_mean']:.1f} down {c['legit_downstream_mean']:.1f} [{c['cdr_ref']}]")


# ---------------------------------------------------------------- rules
def lab_c(s, des, cap):
    return f"r8c_{s}_{des}_c{cap}"


def lab_d(s, des, k):
    return f"r8d_{s}_{des}_d{k}"


def rule1(o, d, C):
    o.p("== R8-1 loss location (G1): L = attack-induced downstream share of attack-induced loss under None; "
        "G = CDR(fqhost_sfqhost) - CDR(pablip)")
    Ls, Gs, Gm = {}, {}, {}
    for s in G1_SCEN:
        kind = "flash" if s in FLASHY else "base"
        for cap in CAPS:
            none, ref = lab_c(s, "none", cap), f"r8c_{kind}_none_c{cap}"
            lost_a, lost_r = mean_or_nan(d.col(none, "legit_lost").values()), mean_or_nan(d.col(ref, "legit_lost").values())
            dn_a, dn_r = mean_or_nan(d.col(none, "legit_downstream").values()), mean_or_nan(d.col(ref, "legit_downstream").values())
            den = lost_a - lost_r
            L = (dn_a - dn_r) / den if den > 0 else math.nan
            g = C.use(lab_c(s, "fqhost_sfqhost", cap), lab_c(s, "pablip", cap), "R8-1")
            Ls[(cap, s)], Gs[(cap, s)], Gm[(cap, s)] = L, g["m"], g
            Ls_txt = "NA" if math.isnan(L) else f"{L:.4f}"
            o.p(f"   cap {cap:2d} {s:8s} L={Ls_txt} (down {dn_a:.1f} - {dn_r:.1f}, lost {lost_a:.1f} - {lost_r:.1f}, den {den:.1f}) "
                f"G {fmt(g)}")
    keys = [k for k in sorted(Ls) if not math.isnan(Ls[k])]
    if len(keys) >= 3:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            rho = float(stats.spearmanr([Ls[k] for k in keys], [Gs[k] for k in keys])[0])
    else:
        rho = math.nan
    o.p(f"   Spearman rho(L, G) over {len(keys)} non-NA (cap, scenario) cells: {rho:.4f} (need >= 0.6)")
    mono = 0
    for s in G1_SCEN:
        g5, g10, g20 = Gs[(5, s)], Gs[(10, s)], Gs[(20, s)]
        ok = g5 > g10 > g20
        mono += ok
        o.p(f"   {s:8s} G(5)={g5:+.4f} G(10)={g10:+.4f} G(20)={g20:+.4f} monotone: {'yes' if ok else 'no'}")
    o.p(f"   scenarios with G(5) > G(10) > G(20): {mono}/4 (need >= 3)")
    ok = (not math.isnan(rho)) and rho >= 0.6 and mono >= 3
    o.p(f"R8-1 verdict: {'PASS' if ok else 'FAIL'}")
    return Ls, Gs, Gm


def agreement(o, name, items, need=0.8):
    """items: list of (desc, ref_rec, [cmp_recs]); a pair counts as agreeing if every cmp agrees in sign with ref."""
    den = agr = 0
    for desc, ref, cmps in items:
        if not sig(ref):
            o.p(f"   {desc:34s} ref {fmt(ref)} [{sgn(ref)}] not significant in reference -> excluded")
            continue
        oks = [agree(ref, c) for c in cmps]
        den += 1
        agr += all(oks)
        o.p(f"   {desc:34s} ref {fmt(ref)} [{sgn(ref)}] | " + " | ".join(f"{fmt(c)} [{sgn(c)}]" for c in cmps)
            + f" -> agrees: {'yes' if all(oks) else 'no'}")
    if den == 0:
        o.p(f"   pairs significant in the reference condition: 0; agreeing: 0; fraction: n/a")
        o.p(f"{name} verdict: PASS (vacuous: no pair is significant in the reference condition)")
        return True
    frac = agr / den
    o.p(f"   pairs significant in the reference condition: {den}; agreeing: {agr}; fraction: {frac:.3f} (need >= {need})")
    ok = frac >= need
    o.p(f"{name} verdict: {'PASS' if ok else 'FAIL'}")
    return ok


def rule2(o, d, C):
    o.p("== R8-2 attack duration (G2): sign at 8 s vs 30 s and 60 s, K = 4 contrasts x 5 attack scenarios = 20 pairs")
    items = []
    for s in ATK5:
        for a, b in K4:
            r8 = C.use(lab_d(s, a, 8), lab_d(s, b, 8), "R8-2")
            r30 = C.use(lab_d(s, a, 30), lab_d(s, b, 30), "R8-2")
            r60 = C.use(lab_d(s, a, 60), lab_d(s, b, 60), "R8-2")
            items.append((f"{s} {a}-{b}", r8, [r30, r60]))
    agreement(o, "R8-2", items)


def rule3(o, d, C):
    o.p("== R8-3 attacker start jitter (G3 vs G2 8 s): K without pip (the jitter group has no pip cells) = 3 contrasts x 5 = 15 pairs")
    items = []
    for s in ATK5:
        for a, b in K3:
            r8 = C.use(lab_d(s, a, 8), lab_d(s, b, 8), "R8-3")
            rj = C.use(f"r8j_{s}_{a}", f"r8j_{s}_{b}", "R8-3")
            items.append((f"{s} {a}-{b}", r8, [rj]))
    agreement(o, "R8-3", items)


def rule4(o, d, C):
    o.p("== R8-4 10 users (G4 vs G2 8 s, 3 users): K' = 3 contrasts x {evade, dist, split15} = 9 pairs")
    items = []
    for s in ["evade", "dist", "split15"]:
        for a, b in K3:
            r8 = C.use(lab_d(s, a, 8), lab_d(s, b, 8), "R8-4")
            ru = C.use(f"r8u_{s}_{a}", f"r8u_{s}_{b}", "R8-4")
            items.append((f"{s} {a}-{b}", r8, [ru]))
    agreement(o, "R8-4", items)


def rule5(o, d, C):
    o.p("== R8-5 forest replicates at the 10 Mbps victim link (G5 vs G1 c10): wins = CI upper < 0 vs fqhost_sfqhost, same seeds")
    ok_all = True
    counted = 0
    reps = {}
    for s in ["evade", "split15", "finplain"]:
        ref_c = lab_c(s, "fqhost_sfqhost", 10)
        prim = C.use(lab_c(s, "pablip", 10), ref_c, "R8-5")
        wins, diffs = 0, []
        for k in range(2, 12):
            r = C.use(f"r8r_{s}_pablip_rs{k}", ref_c, "R8-5")
            wins += r["hi"] < 0
            diffs.append(r["m"])
        reps[s] = (prim, wins, diffs)
        o.p(f"   {s:8s} primary pablip - fqhost_sfqhost (G1 c10) {fmt(prim)}; replicates winning: {wins}/10 "
            f"(range of mean diffs {min(diffs):+.4f} .. {max(diffs):+.4f})")
        if prim["hi"] < 0:
            counted += 1
            ok_all &= wins >= 8
            o.p(f"      primary wins -> need >= 8/10: {'yes' if wins >= 8 else 'no'}")
        else:
            o.p("      primary does not win in G1 -> scenario not applicable")
    if counted == 0:
        o.p("   scenarios where primary wins in G1: 0")
        o.p("R8-5 verdict: PASS (vacuous: primary pablip wins in no scenario)")
    else:
        o.p(f"   applicable scenarios: {counted}")
        o.p(f"R8-5 verdict: {'PASS' if ok_all else 'FAIL'}")
    return reps


def rule6(o, d, C):
    o.p("== R8-6 many low-rate hosts out of grid (G5b): pablip - fqhost wins (CI upper < 0) in oog40p and oog50p")
    w = 0
    for s in ["oog40p", "oog50p"]:
        r = C.use(f"r8o_{s}_pablip", f"r8o_{s}_fqhost", "R8-6")
        w += r["hi"] < 0
        o.p(f"   {s} pablip-fqhost {fmt(r)} wins: {'yes' if r['hi'] < 0 else 'no'}")
    o.p(f"R8-6 verdict: {['CUT', 'RESTRICT', 'STANDS'][w]}")


def rule7(o, d, C):
    o.p("== R8-7 TCP users (G7 vs G2 8 s UDP): K' = 3 contrasts x {evade, dist, split15, finplain} = 12 pairs")
    items = []
    for s in ["evade", "dist", "split15", "finplain"]:
        for a, b in K3:
            r8 = C.use(lab_d(s, a, 8), lab_d(s, b, 8), "R8-7")
            rt = C.use(f"r8t_{s}_{a}", f"r8t_{s}_{b}", "R8-7")
            items.append((f"{s} {a}-{b}", r8, [rt]))
    agreement(o, "R8-7", items)


# ---------------------------------------------------------------- Holm
def holm(C, path, o):
    fam = sorted(C.family.values(), key=lambda f: (f["A"], f["B"]))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = running
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R8-1..R8-7; alpha 0.05",
             "# (pooled over rules; each unordered (cell A, cell B) pair once; n = 1 pilot contrasts carry p = 1)",
             "# id (rules) | estimate [95% CI] | raw p | Holm p | survives"]
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-8 family: {k} of {m} contrasts significant after adjustment at alpha 0.05 ({path})")


# ---------------------------------------------------------------- descriptive FlowSpec
def flowspec(o, d, cm):
    o.p("== descriptive FlowSpec (no rule): CDR, attack ratio vs None of the same scenario, legit drops by mitigation; "
        "pablip / fqhost from the same reference condition")
    rows = []
    for cond, flab, nonef, comp in (
            ("d8", lambda s: f"r8f_{s}_flowspec", lambda s: lab_d(s, "none", 8),
             [("pablip", lambda s: lab_d(s, "pablip", 8)), ("fqhost", lambda s: lab_d(s, "fqhost", 8))]),
            ("c10", lambda s: f"r8f_{s}_flowspec_c10", lambda s: lab_c(s, "none", 10),
             [("pablip", lambda s: lab_c(s, "pablip", 10)), ("fqhost_sfqhost", lambda s: lab_c(s, "fqhost_sfqhost", 10))])):
        scens = ["evade", "dist", "split15", "flash", "finplain", "finevade"] if cond == "d8" else ["evade", "split15", "finplain"]
        for s in scens:
            fl = flab(s)
            line = {"cond": cond, "scen": s, "cells": []}
            for name, lab in [("flowspec", fl)] + [(n, f(s)) for n, f in comp]:
                if lab not in cm:
                    continue
                c = cm[lab]
                ar = d.attack_ratio(lab, nonef(s)) if s != "flash" else math.nan
                line["cells"].append((name, c["cdr_mean"], ar, c["legit_drops_mit_mean"]))
            rows.append(line)
            o.p(f"   [{cond}] {s:9s} " + " | ".join(
                f"{n} CDR {c:.3f} atk {'n/a' if math.isnan(a) else f'{a:.3f}'} mit {m:.1f}" for n, c, a, m in line["cells"]))
    return rows


# ---------------------------------------------------------------- post hoc TOST of R7-5
R6_OF = {"none": "none", "fq": "fq", "aggrl": "aggrl", "b2ip": "mladv_ip_l1", "pablip": "twolevel_ip_l1",
         "pablport": "twolevel_l1"}
S6 = ["evade", "dist", "split15", "flash", "finplain", "finevade"]


def load_aw(path):
    out = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            out.setdefault(r["scenario"], {})[r["seed"]] = float(r["aw_legit_mbps"])
    return out


def block_cdr(aw, cell, ref):
    a, b = aw[cell], aw[ref]
    return [1 - a[s] / b[s] for s in sorted(a.keys() & b.keys()) if b[s] != 0]


def tost_r75(path, margin=0.02, alpha=0.05):
    f6, f7 = R + "lab7_round6_attackwindow.csv", R + "lab7_round7_attackwindow.csv"
    if not (os.path.exists(f6) and os.path.exists(f7)):
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("# post hoc TOST of R7-5: round-6/round-7 attack-window files not found; skipped\n")
        return
    a6, a7 = load_aw(f6), load_aw(f7)
    L = ["# POST HOC (not pre-registered): TOST equivalence of round 7 vs round 6 on the R7-5 comparisons",
         f"# R7-5 compared round-7 cells (seeds 1401-1430) with the same design on round 6 (seeds 1301-1330) using Welch tests "
         f"on two columns, across DIFFERENT seed blocks (unpaired); this TOST is therefore Welch-based too.",
         f"# Margin: +-{margin} on CDR (attack-window legit throughput relative to the attacker-free reference of the SAME block: "
         f"r7_base_none / r7_flash_none, r6_base / r6_flash_none). Two one-sided Welch t-tests, alpha {alpha};",
         "# equivalent iff both one-sided p < alpha (equivalently the 90% Welch CI of the CDR difference lies inside the margin).",
         "# Only the legit-throughput comparison is expressed in CDR; the aw_attack_mbps comparison of R7-5 has no CDR margin and is not tested.",
         "# Zero-variance pairs (attacker-free flash x none vs its own reference) are omitted as in R7-5.",
         "# cell7 vs cell6 | CDR7 (n) | CDR6 (n) | diff | 90% CI | p_lower | p_upper | p_TOST | equivalent"]
    tested = eq = omitted = 0
    for s in S6:
        kind = "flash" if s in FLASHY else "base"
        ref7 = f"r7_{kind}_none"
        ref6 = "r6_base" if kind == "base" else "r6_flash_none"
        for d7, d6 in R6_OF.items():
            c7, c6 = f"r7_{s}_{d7}", f"r6_{s}_{d6}"
            if c7 not in a7 or c6 not in a6:
                continue
            x, y = block_cdr(a7, c7, ref7), block_cdr(a6, c6, ref6)
            if len(x) < 2 or len(y) < 2 or (st.variance(x) == 0 and st.variance(y) == 0):
                omitted += 1
                continue
            v1, v2 = st.variance(x) / len(x), st.variance(y) / len(y)
            se = math.sqrt(v1 + v2)
            df = (v1 + v2) ** 2 / (v1 ** 2 / (len(x) - 1) + v2 ** 2 / (len(y) - 1))
            diff = st.mean(x) - st.mean(y)
            p_lo = float(stats.t.sf((diff + margin) / se, df))
            p_hi = float(stats.t.cdf((diff - margin) / se, df))
            p = max(p_lo, p_hi)
            tq = stats.t.ppf(1 - alpha, df)
            tested += 1
            eq += p < alpha
            L.append(f"{c7} vs {c6} | {st.mean(x):.4f} ({len(x)}) | {st.mean(y):.4f} ({len(y)}) | {diff:+.4f} | "
                     f"[{diff - tq * se:+.4f}, {diff + tq * se:+.4f}] | {p_lo:.3g} | {p_hi:.3g} | {p:.3g} | {'yes' if p < alpha else 'no'}")
    L.append(f"# tested {tested} (omitted {omitted} zero-variance); equivalent within +-{margin}: {eq}/{tested}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")
    print(f"== post hoc TOST of R7-5 (margin +-{margin} CDR): {eq}/{tested} comparisons equivalent ({path})")


# ---------------------------------------------------------------- LaTeX
def tn(v, nd=3, signed=False):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "--"
    s = f"{abs(v):.{nd}f}"
    if float(s) == 0.0:
        return ("+" if signed else "") + s
    if v < 0:
        return "$-$" + s
    return ("+" + s) if signed else s


def tpm(m, h, signed=False):
    return f"{tn(m, 3, signed)} $\\pm$ {tn(h, 3)}"


def write(path, lines):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def table_victimcap(path, d, cm, Ls, Gm):
    L = ["% Table S: round 8, victim-link capacity sweep; generated by tools/p1_round8_analysis.py",
         "\\begin{table}[t]", "\\centering", "\\footnotesize",
         "\\caption{Campaign 8, victim-link capacity sweep (G1, seeds 1501--1530). $L$: share of the attack-induced legitimate "
         "loss under None that occurs downstream of the core queue (NA if the attack adds no loss). Mean attack-window CDR "
         "against the attacker-free reference of the same capacity. $G$: paired CDR difference FQ-host on both links $-$ "
         "Two-level (mean $\\pm$ 95\\% CI half-width); positive means Two-level is better.}",
         "\\label{tab:s-r8-victimcap}", "\\begin{tabular}{rlrrrrrr}", "\\toprule",
         "Cap (Mb/s) & Scenario & $L$ & None & Two-level & FQ-host (both) & Forest & $G$ \\\\", "\\midrule"]
    for cap in CAPS:
        for s in G1_SCEN:
            c = [cm[lab_c(s, dd, cap)]["cdr_mean"] for dd in ("none", "pablip", "fqhost_sfqhost", "b2ip")]
            g = Gm[(cap, s)]
            L.append(f"{cap} & {DISPLAY_SCEN[s]} & {tn(Ls[(cap, s)])} & " + " & ".join(tn(x) for x in c)
                     + f" & {tpm(g['m'], g['h'], True)} \\\\")
        if cap != CAPS[-1]:
            L.append("\\midrule")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write(path, L)


def marker(r):
    return "$^{-}$" if r["hi"] < 0 else ("$^{+}$" if r["lo"] > 0 else "")


def table_robust(path, C):
    L = ["% Table S: round 8, robustness of the main contrasts; generated by tools/p1_round8_analysis.py",
         "\\begin{table}[t]", "\\centering", "\\footnotesize", "\\setlength{\\tabcolsep}{4pt}",
         "\\caption{Campaign 8 robustness: paired CDR difference A $-$ B (mean) per condition. $^{-}$: 95\\% CI entirely below 0 "
         "(A better); $^{+}$: entirely above 0; no marker: CI includes 0; -- : cell not run. d8/d30/d60: attack lasts 8/30/60 s; "
         "jitter: attackers start up to 2 s late; users: 10 users; tcp: TCP users. Two-level+loop was not run under jitter, "
         "10 users or TCP.}",
         "\\label{tab:s-r8-robust}", "\\begin{tabular}{llrrrrrr}", "\\toprule",
         "Contrast (A $-$ B) & Scenario & d8 & d30 & d60 & jitter & users & tcp \\\\", "\\midrule"]
    for ai, (a, b) in enumerate(K4):
        for s in ATK5:
            cells = []
            for kind, ca, cb in (("d8", lab_d(s, a, 8), lab_d(s, b, 8)), ("d30", lab_d(s, a, 30), lab_d(s, b, 30)),
                                 ("d60", lab_d(s, a, 60), lab_d(s, b, 60)), ("j", f"r8j_{s}_{a}", f"r8j_{s}_{b}"),
                                 ("u", f"r8u_{s}_{a}", f"r8u_{s}_{b}"), ("t", f"r8t_{s}_{a}", f"r8t_{s}_{b}")):
                if ca in C.d.rows and cb in C.d.rows:
                    r = C.rec(ca, cb)
                    cells.append(tn(r["m"], 3, True) + marker(r))
                else:
                    cells.append("--")
            nm = f"{DISPLAY_DES[a]} $-$ {DISPLAY_DES[b]}" if s == ATK5[0] else ""
            L.append(f"{nm} & {DISPLAY_SCEN[s]} & " + " & ".join(cells) + " \\\\")
        if ai < len(K4) - 1:
            L.append("\\midrule")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write(path, L)


def table_misc(path, d, C, cm, reps, fs_rows):
    L = ["% Table S: round 8, replicates, out-of-grid and FlowSpec; generated by tools/p1_round8_analysis.py",
         "\\begin{table}[t]", "\\centering", "\\footnotesize",
         "\\caption{Campaign 8, remaining cells. (a) Forest replicates at the 10~Mb/s victim link: replicates (of 10) whose "
         "paired CDR difference against FQ-host on both links has a 95\\% CI entirely below 0, the range of the ten mean "
         "differences, and the primary forest for comparison. (b) Out-of-grid many-host scenarios: paired CDR difference "
         "(mean $\\pm$ 95\\% CI half-width). (c) FlowSpec (descriptive): CDR, attack ratio against None of the same scenario "
         "(-- for the flash crowd, which has no attacker) and legitimate packets dropped by the mitigation, with Two-level "
         "from the same condition.}",
         "\\label{tab:s-r8-misc}", "\\begin{tabular}{lrrr}", "\\toprule",
         "\\multicolumn{4}{l}{(a) Replicates vs FQ-host (both), 10~Mb/s} \\\\",
         "Scenario & Winning & Range of differences & Primary \\\\", "\\midrule"]
    for s in ["evade", "split15", "finplain"]:
        prim, wins, diffs = reps[s]
        L.append(f"{DISPLAY_SCEN[s]} & {wins}/10 & [{tn(min(diffs), 3, True)}, {tn(max(diffs), 3, True)}] & {tn(prim['m'], 3, True)} \\\\")
    L += ["\\bottomrule", "\\end{tabular}", "", "\\medskip", "\\begin{tabular}{llr}", "\\toprule",
          "\\multicolumn{3}{l}{(b) Out-of-grid contrasts (A $-$ B)} \\\\", "Scenario & Contrast & Difference \\\\", "\\midrule"]
    for s in ["oog40p", "oog50p"]:
        for a, b in (("pablip", "fqhost"), ("pablip", "b2ip"), ("pablip", "hl1"), ("fqhost", "none")):
            r = C.rec(f"r8o_{s}_{a}", f"r8o_{s}_{b}")
            L.append(f"{DISPLAY_SCEN[s]} & {DISPLAY_DES[a]} $-$ {DISPLAY_DES[b]} & {tpm(r['m'], r['h'], True)} \\\\")
    L += ["\\bottomrule", "\\end{tabular}", "", "\\medskip", "\\begin{tabular}{llrrrr}", "\\toprule",
          "\\multicolumn{6}{l}{(c) FlowSpec, descriptive} \\\\",
          "Cond. & Scenario & CDR & Attack ratio & Mit. drops & Two-level CDR \\\\", "\\midrule"]
    for row in fs_rows:
        f = row["cells"][0]
        pab = next((c for c in row["cells"] if c[0] == "pablip"), None)
        cond = "d8" if row["cond"] == "d8" else "10~Mb/s"
        L.append(f"{cond} & {DISPLAY_SCEN[row['scen']]} & {tn(f[1])} & {tn(f[2])} & {f[3]:.1f} & {tn(pab[1]) if pab else '--'} \\\\")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write(path, L)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", default=R + "lab7_round8")
    ap.add_argument("--out-dir", default=R)
    ap.add_argument("--allow-partial", action="store_true", help="accept n != 30 and cell count != 262 (pilot testing)")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    d = Data(a.prefix)
    labels = sorted(d.rows, key=sort_key)
    bad = [(c, len(d.rows[c])) for c in labels if len(d.rows[c]) != 30]
    if bad and not a.allow_partial:
        raise SystemExit("[r8] cells with n != 30: " + ", ".join(f"{c} (n={n})" for c, n in bad[:10]))
    if len(labels) != N_CELLS:
        msg = f"[r8] expected {N_CELLS} cells, found {len(labels)}"
        if not a.allow_partial:
            raise SystemExit(msg)
        print(msg, file=sys.stderr)
    for c in labels:
        for seed in d.rows[c]:
            if (c, seed) not in d.aw:
                raise SystemExit(f"[r8] attack-window row missing for {c} seed {seed}")
        if ref_of(c) not in d.rows:
            raise SystemExit(f"[r8] reference cell {ref_of(c)} missing (needed by {c})")

    cells = [cell_row(d, c) for c in labels]
    cm = {c["label"]: c for c in cells}
    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, "p1_round8_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(COLUMNS)
        for c in cells:
            w.writerow([c[k] if k in ("label", "group", "scenario", "design", "variant", "n", "cdr_ref") else g6(c[k])
                        for k in COLUMNS])

    o = Out()
    o.p(f"== p1_round8_analysis: {len(labels)} cells, prefix {a.prefix}, n per cell {sorted(set(len(d.rows[c]) for c in labels))}"
        f"{' (PARTIAL)' if a.allow_partial else ''}")
    summaries(o, cells)
    o.p()
    C = Contrasts(d)
    o.on = True
    o.p("=" * 78)
    o.p("DECISION RULES (spec section 4, fixed before the campaign)")
    Ls, Gs, Gm = rule1(o, d, C)
    o.p()
    rule2(o, d, C)
    o.p()
    rule3(o, d, C)
    o.p()
    rule4(o, d, C)
    o.p()
    reps = rule5(o, d, C)
    o.p()
    rule6(o, d, C)
    o.p()
    rule7(o, d, C)
    o.on = False
    with open(os.path.join(a.out_dir, "p1_round8_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.rules) + "\n")
    o.p()
    holm(C, os.path.join(a.out_dir, "p1_round8_holm.txt"), o)
    o.p()
    fs_rows = flowspec(o, d, cm)
    o.p()
    tost_r75(os.path.join(a.out_dir, "p1_round8_tost_r75.txt"))
    table_victimcap(os.path.join(a.out_dir, "tableS_r8_victimcap.tex"), d, cm, Ls, Gm)
    table_robust(os.path.join(a.out_dir, "tableS_r8_robust.tex"), C)
    table_misc(os.path.join(a.out_dir, "tableS_r8_misc.tex"), d, C, cm, reps, fs_rows)


if __name__ == "__main__":
    main()
