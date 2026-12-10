"""p1_round14_analysis.py - round 14 of paper 1: per-cell statistics, rules R14-1..R14-8, Holm, post-hoc W_s^0.02.

Spec: docs/plans/2026-12-04-p1-round14.md (sections 3-6). 290 cells x 30 seeds (2101-2130); runner tools/run_p1_round14.sh;
labels r14t_<pop><scen>[_L30]_<design> (groups T), r14s_w<scen>_<design> (S), r14l_u<scen>_L30_<design>_dN (L);
pop u = 80 users TCP 80/443 + UDP 8080, v = 80 users all UDP, w = v with mixed sizes; _L30 = 30 s attack.

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round14_attackwindow.csv). Attack window (10, 18] for 8 s cells, (10, 40]
        for _L30 cells (bins with time_s in (start, end], as attack_window_metrics.py). Time series carry the new last
        column legit_goodput_mbps; when it is absent goodput metrics are reported as unavailable.
    --r12-cells: campaign-12 cell means (R14-8, descriptive). --r12-aw / --r13-aw: committed campaign-12 / 13 attack-window
        files for the POST HOC W_s^0.02 section.
Outputs (--out-dir): p1_round14_cells.csv, p1_round14_rules.txt, p1_round14_holm.txt, p1_round14_posthoc.txt and
    lab7_round14_attackwindow.csv (when computed from time series); stdout = full report.

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins whose
legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed, base cell of the same population and duration).
CDR_s = 1 - x(cell, s) / x(ref, s) for x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset, steady.
W_s^0.02 = {best} + {D : upper 95% paired-t CI bound of (D - best) <= +0.02}, best = lowest mean CDR over D11 minus none;
"beats" = 95% CI of the difference below -0.02. The old W_s (not 'loses': CI lower bound <= 0) is printed alongside.
With --allow-partial, contrasts whose cells (or references) lack any of the 30 seeds are skipped and listed.
"""
import argparse
import csv
import glob
import math
import os
import re
import statistics as st
import sys
from collections import defaultdict

from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402

SEEDS = list(range(2101, 2131))
SEEDS12 = list(range(1901, 1931))
SEEDS13 = list(range(2001, 2031))
HI = 18.0
HI_LONG = 40.0
MARGIN = 0.02
D11 = ["none", "fqhost", "hl1", "hl05", "aggsig", "fsany", "fsanyfq", "b2ip", "pablip", "thrpps", "fq"]
WD = [x for x in D11 if x != "none"]             # designs that enter W_s
FL4 = ["distz", "dist", "oog40", "split15"]
S6 = ["dist", "oog40", "ood7", "dists", "oog40s", "ood7s"]
S_1024 = ["dist", "oog40", "ood7"]
S_COPY = ["dists", "oog40s", "ood7s"]
L_S = ["dist", "oog40", "split15"]
L_D = ["fsany", "fsanyfq", "pablip", "aggsig"]
L_N = [0, 5, 10]
NOSRC = ["fq", "fqhost", "hl1", "hl05", "aggsig", "fsany", "fsanyfq"]   # R14-1: designs without a per-source detector
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps"}
LABEL_RE = re.compile(r"^(r14[tsl])_([uvw])([a-z0-9]+)(?:_(L30))?_([a-z0-9_]+)$")

# post hoc design sets (campaign 12: D10 minus none; campaign 13: D11 minus none; its 30 s group: four designs)
PH_SETS = {
    "r12": [["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip", "thrpps"]],
    "r13": [["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip", "thrpps", "fsanyfq"],
            ["fqhost", "fsany", "pablip", "thrpps"]],
}


def lab(pfx, scen, dur, d):
    return f"{pfx}_{scen}{dur}_{d}"


def parse(label):
    m = LABEL_RE.match(label)
    if not m:
        return None
    pfx, pop, scen, dur, design = m.groups()
    return {"pfx": pfx, "pop": pop, "scen": scen, "dur": "_L30" if dur else "", "design": design}


def ref_of(label):
    p = parse(label)
    return f"{p['pfx']}_{p['pop']}base{p['dur']}_none"


def win_hi(label):
    """Attack window upper edge (s): 40 for the 30 s attacks (_L30), else 18."""
    return HI_LONG if "_L30_" in label else HI


def expected_cells():
    cells = []
    for pop in "uv":
        for dur in ("", "_L30"):
            cells.append(lab("r14t", pop + "base", dur, "none"))
            cells += [lab("r14t", pop + s, dur, d) for s in FL4 for d in D11]
    cells.append(lab("r14s", "wbase", "", "none"))
    cells += [lab("r14s", "w" + s, "", d) for s in S6 for d in D11]
    cells.append(lab("r14l", "ubase", "_L30", "none"))
    for s in L_S:
        cells += [lab("r14l", "u" + s, "_L30", f"{d}_d{n}") for d in L_D for n in L_N]
        cells += [lab("r14l", "u" + s, "_L30", d) for d in ("fqhost", "none")]
    return cells


def fmean(v):
    v = list(v)
    return st.fmean(v) if v else None


def compute_aw(bins, ref_bins):
    """Attack-window metrics of one run from its window bins [(t, legit, attack, delay, goodput|None)]."""
    lm = [b[1] for b in bins]
    dl = [b[3] for b in bins if b[1] > 0]
    gp = [b[4] for b in bins]
    out = {
        "aw_legit_mbps": fmean(lm),
        "aw_attack_mbps": fmean(b[2] for b in bins),
        "aw_legit_delay_ms": fmean(dl),
        "aw_legit_goodput_mbps": fmean(gp) if gp and all(g is not None for g in gp) else None,
        "onset_legit_mbps": fmean(b[1] for b in bins if AWM.in_window(b[0], AWM.WIN_LO, 12.0)),
        "steady_legit_mbps": fmean(b[1] for b in bins if b[0] > 12.0 + AWM.EPS),
        "outage_frac": None,
    }
    if ref_bins is not None:
        matched = [(b[1], ref_bins[round(b[0], 6)]) for b in bins if round(b[0], 6) in ref_bins]
        if matched:
            out["outage_frac"] = sum(1 for x, r in matched if x < 0.5 * r) / len(matched)
    return out


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r14] no summary files match {prefix}_*_summary.csv")
        exp = set(expected_cells())
        sd = set(SEEDS)
        self.rows = defaultdict(dict)
        self.aw = {}
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    if r["scenario"] in exp and int(r["seed"]) in sd:
                        self.rows[r["scenario"]][int(r["seed"])] = r
        if aw_csv:
            with open(aw_csv, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    if r["scenario"] in exp and int(r["seed"]) in sd:
                        self.aw[(r["scenario"], int(r["seed"]))] = {
                            k: (float(r[k]) if r.get(k, "") != "" else None) for k in AW_KEYS}
            if not files:  # committed attack-window file only: its rows define which runs exist
                for (l, s), r in self.aw.items():
                    self.rows[l][s] = r
        else:
            bins = defaultdict(list)
            for f in files:
                with open(f, newline="", encoding="utf-8") as fh:
                    labels = {r["scenario"] for r in csv.DictReader(fh)} & exp
                with open(f.replace("_summary.csv", "_timeseries.csv"), newline="", encoding="utf-8") as fh:
                    for r in csv.DictReader(fh):
                        l = r["scenario"]
                        if l not in labels or int(r["seed"]) not in sd:
                            continue
                        t = float(r["time_s"])
                        if not AWM.in_window(t, AWM.WIN_LO, win_hi(l)):
                            continue
                        g = r.get("legit_goodput_mbps")
                        bins[(l, int(r["seed"]))].append(
                            (t, float(r["legit_mbps"]), float(r["attack_mbps"]), float(r["legit_delay_ms"]),
                             float(g) if g not in (None, "") else None))
            self.bins = bins
            refmap = {}
            for (l, s), b in bins.items():
                rl = ref_of(l)
                if l == rl:
                    refmap[(l, s)] = {round(x[0], 6): x[1] for x in b}
            for (l, s), b in bins.items():
                self.aw[(l, s)] = compute_aw(b, refmap.get((ref_of(l), s)))
        self._col, self._met, self._ok = {}, {}, {}

    def complete(self, label):
        """True iff the cell has all 30 seeds, each with an attack-window row."""
        if label not in self._ok:
            have = self.rows.get(label, {})
            self._ok[label] = all(s in have and (label, s) in self.aw for s in SEEDS)
        return self._ok[label]

    def ok(self, label):
        return self.complete(label) and self.complete(ref_of(label))

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows.get(label, {}).items():
                if name in AW_KEYS:
                    if (label, seed) not in self.aw:
                        continue
                    v = self.aw[(label, seed)][name]
                else:
                    v = r.get(name)
                if v not in ("", None) and not (isinstance(v, float) and math.isnan(v)):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def metric(self, label, kind):
        """{seed: value}: CDR variants (1 - x/x_ref), raw outage_frac ('outage') or raw delay ('delay')."""
        key = (label, kind)
        if key not in self._met:
            if kind == "outage":
                self._met[key] = self.col(label, "outage_frac")
            elif kind == "delay":
                self._met[key] = self.col(label, "aw_legit_delay_ms")
            else:
                c = KIND_COL[kind]
                a, b = self.col(label, c), self.col(ref_of(label), c)
                self._met[key] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._met[key]


def mci(v, q=0.975):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(q, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def contrast(diffs):
    n = len(diffs)
    m, h = mci(diffs)
    _, h90 = mci(diffs, 0.95)
    if n < 2:
        p = 1.0
    else:
        sd = st.stdev(diffs)
        p = (0.0 if m != 0 else 1.0) if sd == 0 else float(stats.ttest_1samp(diffs, 0.0).pvalue)
    return {"n": n, "m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90, "p": p}


def beats(r):
    return r is not None and r["hi"] < -MARGIN


def beaten(r):
    return r is not None and r["lo"] > MARGIN


def lose(r):
    return r["lo"] > 0


def equal(r):
    return r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN


def verdict_m(r):
    if r is None:
        return "n/a"
    return "beats" if beats(r) else ("beaten" if beaten(r) else ("equal(TOST)" if equal(r) else "inconclusive"))


def fmt(r):
    if r is None:
        return "n/a (metric unavailable, e.g. no goodput column)"
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}

    def peek(self, a, b, kind="cdr"):
        """Paired contrast a - b of a metric, NOT registered in the Holm family; None when no common seeds."""
        ca, cb = self.d.metric(a, kind), self.d.metric(b, kind)
        common = sorted(ca.keys() & cb.keys())
        return contrast([ca[s] - cb[s] for s in common]) if common else None

    def use(self, a, b, tags, kind="cdr", critical=True):
        """Registered contrast. critical tags feed 'holds after Holm'; non-critical ones are reported extras."""
        r = self.peek(a, b, kind)
        if r is None:
            return None
        key = (frozenset((a, b)), kind)
        f = self.family.setdefault(key, {"A": a, "B": b, "kind": kind, "rec": r, "tags": set(), "xtags": set()})
        f["tags" if critical else "xtags"].update([tags] if isinstance(tags, str) else tags)
        return r

    def missing(self, labels):
        return sorted({l for l in labels if not self.d.ok(l)})


class Out:
    def __init__(self):
        self.lines = []
        self.verdicts = []   # (rule, text, [tags whose contrasts the verdict uses])

    def p(self, s=""):
        print(s)
        self.lines.append(s)

    def verdict(self, rule, text, tags):
        self.p(f"{rule} verdict: {text}")
        self.verdicts.append((rule, text, tags))


def skip(o, what, miss):
    o.p(f"   SKIPPED {what}: incomplete cells (or reference): {', '.join(miss)}")


def durname(dur):
    return "30 s" if dur else "8 s"


def cmean(cm, l, k="cdr_mean"):
    return cm[l][k]


# ---------------------------------------------------------------- W_s^0.02
def sid_name(sid):
    return f"{sid[1]} {durname(sid[2])}"


def sl(sid, d):
    return lab(sid[0], sid[1], sid[2], d)


T_SIDS = [("r14t", p + s, dur) for p in "uv" for s in FL4 for dur in ("", "_L30")]
S_SIDS = [("r14s", "w" + s, "") for s in S6]


def compute_W(o, C, cm, sids):
    o.p("== W_s^0.02: best = lowest-mean CDR in D11 minus none; member iff upper 95% CI bound of (D - best) <= +0.02; "
        "old W_s = not 'loses' (CI lower bound <= 0)")
    W = {}
    for sid in sids:
        miss = C.missing([sl(sid, x) for x in WD])
        if miss:
            skip(o, f"W_s {sid_name(sid)}", miss)
            W[sid] = None
            continue
        key = lambda x: (cmean(cm, sl(sid, x)), x)  # noqa: E731
        best = min(WD, key=key)
        w02, wold = {best}, {best}
        for x in WD:
            if x == best:
                continue
            r = C.peek(sl(sid, x), sl(sid, best))
            if r["hi"] <= MARGIN:
                w02.add(x)
            if not lose(r):
                wold.add(x)
            o.p(f"   {sid_name(sid):14s} {x}-best({best}) {fmt(r)} -> {verdict_m(r)}")
        W[sid] = {"best": best, "w02": sorted(w02, key=key), "wold": sorted(wold, key=key)}
        o.p(f"W_s^0.02 [{sid_name(sid)}] best = {best}; W_s^0.02 = {{"
            + ", ".join(f"{x} ({cmean(cm, sl(sid, x)):.4f})" for x in W[sid]["w02"]) + "}; old W_s = {"
            + ", ".join(W[sid]["wold"]) + "}")
    return W


def tagW(C, W, sid, tags):
    """Register the (D - best) contrasts of a scenario under the given tags (they are used by that rule)."""
    if W.get(sid) is None:
        return
    best = W[sid]["best"]
    for x in WD:
        if x != best:
            C.use(sl(sid, x), sl(sid, best), tags)


def pending(avail, total):
    return f"PENDING ({avail}/{total} available)"


# ---------------------------------------------------------------- rules
def rule1(o, C, cm):
    o.p("== R14-1 attribution (same seeds, both populations), distz 8 s: pablip beats (CI < -0.02) every design "
        "without a per-source detector")
    res = {}
    for p in "uv":
        sid = ("r14t", p + "distz", "")
        P = sl(sid, "pablip")
        miss = C.missing([P] + [sl(sid, x) for x in NOSRC + ["thrpps"]])
        if miss:
            skip(o, f"R14-1 {p}", miss)
            res[p] = None
            continue
        tags = ["R14-1", f"R14-1:{p}"]
        nb = 0
        for x in NOSRC:
            r = C.use(P, sl(sid, x), tags)
            nb += beats(r)
            o.p(f"   {p} distz pablip-{x:8s} {fmt(r)} -> {verdict_m(r)}")
        for x in ("thrpps", "fqhost"):
            for kind in ("cdr", "outage", "gcdr"):
                r = C.use(P, sl(sid, x), "R14-1x", kind, critical=False) if not (x == "fqhost" and kind == "cdr") else \
                    C.peek(P, sl(sid, x), kind)
                o.p(f"   {p} distz pablip-{x:8s} [{kind:6s}] {fmt(r)}")
        res[p] = nb == len(NOSRC)
        o.p(f"   {p}: pablip beats {nb} of {len(NOSRC)} designs without a per-source detector")
    txt = "; ".join(f"{p}: " + ("PENDING" if res[p] is None else
                                ("PER-SOURCE ATTRIBUTION PAYS" if res[p] else "ATTRIBUTION DOES NOT PAY (not all beaten)"))
                    for p in "uv")
    o.verdict("R14-1", txt, [f"R14-1:{p}" for p in "uv"] + ["R14-1"])


def rule2(o, C, cm):
    o.p("== R14-2 outage at distz 8 s: outage(pablip) - outage(fqhost) CI above 0 in u; onset/steady CDR of both designs")
    res = None
    for p in "uv":
        sid = ("r14t", p + "distz", "")
        P, F = sl(sid, "pablip"), sl(sid, "fqhost")
        miss = C.missing([P, F])
        if miss:
            skip(o, f"R14-2 {p}", miss)
            continue
        r = C.use(P, F, ["R14-2"] if p == "u" else "R14-2x", "outage", critical=(p == "u"))
        o.p(f"   {p} distz outage pablip-fqhost {fmt(r)}")
        for x, l in (("pablip", P), ("fqhost", F)):
            o.p(f"   {p} distz {x:7s} outage mean {cmean(cm, l, 'outage_mean'):.4f}  onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}"
                f"  steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  CDR {cmean(cm, l):+.4f}")
        for kind in ("onset", "steady"):
            o.p(f"   {p} distz {kind} CDR pablip-fqhost {fmt(C.peek(P, F, kind))}")
        if p == "u":
            res = r["lo"] > 0
    o.verdict("R14-2", "PENDING" if res is None else
              ("TWO-LEVEL TRADES A DEEPER OUTAGE FOR ITS CDR (u outage CI above 0)" if res else
               "NO OUTAGE TRADE-OFF ESTABLISHED (u outage CI not above 0)"), ["R14-2"])


def rule3(o, C, cm, W):
    o.p("== R14-3 duration x transport: 8 s best design in the 30 s W_s^0.02 in >= 3 of 4 floods")
    res = {}
    for p in "uv":
        k = n = 0
        for s in FL4:
            s8, s30 = ("r14t", p + s, ""), ("r14t", p + s, "_L30")
            for sid in (s8, s30):
                tagW(C, W, sid, ["R14-3", f"R14-3:{p}"])
            if W[s8] is None or W[s30] is None:
                continue
            n += 1
            hit = W[s8]["best"] in W[s30]["w02"]
            k += hit
            o.p(f"   {p}{s:7s} 8 s best {W[s8]['best']} W^0.02 {{{', '.join(W[s8]['w02'])}}} | 30 s best {W[s30]['best']} "
                f"W^0.02 {{{', '.join(W[s30]['w02'])}}} -> 8 s best in 30 s set: {'yes' if hit else 'no'}")
        o.p(f"   {p}: 8 s best in the 30 s W_s^0.02 in {k} of {n} floods (4 registered)")
        res[p] = (k, n)
    txt = "; ".join(f"{p}: " + (f"PENDING ({res[p][0]}/{res[p][1]} so far)" if res[p][1] < 4 else
                                (f"THE 8 s RANKING HOLDS AT 30 s ({res[p][0]}/4)" if res[p][0] >= 3 else
                                 f"RANKINGS GIVEN PER DURATION ({res[p][0]}/4)")) for p in "uv")
    o.verdict("R14-3", txt, ["R14-3:u", "R14-3:v", "R14-3"])


def rule4(o, C, cm, W):
    o.p("== R14-4 length rule with diverse UDP users (w): (a) fsany in W_s^0.02 in >= 2 of 3 at 1024 B; "
        "(b) fsany NOT in W_s^0.02 in >= 2 of 3 for size-copying attackers")
    out = {}
    for name, ss in (("a", S_1024), ("b", S_COPY)):
        k = n = 0
        for s in ss:
            sid = ("r14s", "w" + s, "")
            tagW(C, W, sid, ["R14-4", f"R14-4:{name}"])
            if W[sid] is None:
                continue
            n += 1
            inw = "fsany" in W[sid]["w02"]
            k += inw
            o.p(f"   w{s:7s} fsany in W_s^0.02: {'yes' if inw else 'no'} (best {W[sid]['best']}); "
                f"fsany-best {fmt(C.peek(sl(sid, 'fsany'), sl(sid, W[sid]['best'])))}")
        out[name] = (k, n)
        o.p(f"   ({name}) fsany in W_s^0.02: {k} of {n} available scenarios (3 registered)")
    for s in S6:
        for x in ("fsany", "fsanyfq"):
            l = lab("r14s", "w" + s, "", x)
            dr = st.fmean(C.d.col(l, "legit_drops_by_mitigation").values()) if C.d.col(l, "legit_drops_by_mitigation") else math.nan
            o.p(f"   w{s:7s} {x:8s} legit packets dropped by the rule/mitigation per run (mean): {dr:.1f}")
    ka, na = out["a"]
    kb, nb = out["b"]
    ta = "PENDING" if na < 3 else ("USER SIZE DIVERSITY ALONE DOES NOT REMOVE THE LENGTH RULE'S ADVANTAGE" if ka >= 2
                                   else "USER SIZE DIVERSITY REMOVES THE LENGTH RULE'S ADVANTAGE")
    tb = "PENDING" if nb < 3 else ("THE LENGTH RULE FAILS AGAINST SIZE-COPYING ATTACKERS" if (nb - kb) >= 2
                                   else "THE LENGTH RULE DOES NOT FAIL AGAINST SIZE-COPYING ATTACKERS")
    o.verdict("R14-4", f"(a) {ta} (fsany in W_s^0.02 in {ka}/{na}); (b) {tb} (fsany outside W_s^0.02 in {nb - kb}/{nb})",
              ["R14-4:a", "R14-4:b", "R14-4"])


def lat_label(s, d, n):
    return lab("r14l", "u" + s, "_L30", f"{d}_d{n}")


def rule5(o, C, cm, d):
    o.p("== R14-5 install latency (u, 30 s): fsany_dN - fqhost and fsany_dN - pablip_dN; "
        "X_dN - X_d0 for every delayed design (reported)")
    cnt = {}
    for n in L_N:
        k = nav = 0
        for s in L_S:
            F, Q, P = lat_label(s, "fsany", n), lab("r14l", "u" + s, "_L30", "fqhost"), lat_label(s, "pablip", n)
            miss = C.missing([F, Q, P])
            if miss:
                skip(o, f"R14-5 N={n} {s}", miss)
                continue
            nav += 1
            r1 = C.use(F, Q, ["R14-5", f"R14-5:d{n}"])
            r2 = C.use(F, P, ["R14-5", f"R14-5:d{n}"])
            k += beats(r1)
            o.p(f"   u{s:7s} d{n:<2d} fsany_dN-fqhost {fmt(r1)} -> {verdict_m(r1)}")
            o.p(f"   u{s:7s} d{n:<2d} fsany_dN-pablip_dN {fmt(r2)} -> {verdict_m(r2)}")
        cnt[n] = (k, nav)
        o.p(f"   N={n}: fsany_dN beats fqhost in {k} of {nav} floods (3 registered)")
    for s in L_S:
        for x in L_D:
            for n in (5, 10):
                a, b = lat_label(s, x, n), lat_label(s, x, 0)
                if C.missing([a, b]):
                    continue
                o.p(f"   u{s:7s} {x:8s}_d{n:<2d} - _d0 {fmt(C.use(a, b, 'R14-5x', critical=False))}")
    # identity check: L d0 cells vs the same designs in group T (same seeds and arguments)
    o.p("== identity check: r14l_u<s>_L30_<d>_d0 vs r14t_u<s>_L30_<d> per seed (aw values and summary columns except scenario)")
    for s in L_S:
        for x in L_D:
            a, b = lat_label(s, x, 0), lab("r14t", "u" + s, "_L30", x)
            if not (d.complete(a) and d.complete(b)):
                o.p(f"   u{s:7s} {x:8s} SKIPPED (incomplete)")
                continue
            same = 0
            for sd in SEEDS:
                ra = {k: v for k, v in d.rows[a][sd].items() if k != "scenario"}
                rb = {k: v for k, v in d.rows[b][sd].items() if k != "scenario"}
                same += ra == rb and d.aw[(a, sd)] == d.aw[(b, sd)]
            o.p(f"   u{s:7s} {x:8s} identical on {same} of {len(SEEDS)} seeds" + ("" if same == len(SEEDS) else "  <-- NOT IDENTICAL"))
    ok = [n for n in L_N if cnt.get(n, (0, 0))[1] == 3 and cnt[n][0] >= 2]
    full = all(cnt.get(n, (0, 0))[1] == 3 for n in L_N)
    if not full:
        txt = f"PENDING (floods available per N: {', '.join(f'd{n}={cnt.get(n, (0, 0))[1]}/3' for n in L_N)})"
    elif ok and max(ok) >= 5:
        txt = f"A LENGTH RULE BEATS INLINE HOST-FAIR QUEUEING WITH N={max(ok)} WINDOWS OF INSTALL LATENCY (largest N in {ok})"
    else:
        txt = ("A LENGTH RULE DOES NOT BEAT INLINE HOST-FAIR QUEUEING WITH ANY TESTED LATENCY >= 5 "
               f"(N with fsany_dN beating fqhost in >= 2 of 3: {ok if ok else 'none'})")
    o.verdict("R14-5", txt, ["R14-5"] + [f"R14-5:d{n}" for n in L_N])


def rule6(o, C, cm):
    o.p("== R14-6 calibrated per-source cap at distz 8 s: hl05 - pablip and hl05 - hl1")
    parts = []
    for p in "uv":
        sid = ("r14t", p + "distz", "")
        H, P, H1 = sl(sid, "hl05"), sl(sid, "pablip"), sl(sid, "hl1")
        miss = C.missing([H, P, H1])
        if miss:
            skip(o, f"R14-6 {p}", miss)
            parts.append(f"{p}: PENDING")
            continue
        r1, r2 = C.use(H, P, ["R14-6", f"R14-6:{p}"]), C.use(H, H1, ["R14-6", f"R14-6:{p}"])
        o.p(f"   {p} distz hl05-pablip {fmt(r1)} -> {verdict_m(r1)}")
        o.p(f"   {p} distz hl05-hl1    {fmt(r2)} -> {verdict_m(r2)}")
        parts.append(f"{p}: hl05 vs pablip {verdict_m(r1)}, hl05 vs hl1 {verdict_m(r2)}")
    o.verdict("R14-6", "; ".join(parts) + " (descriptive)", ["R14-6"])


def rule7(o, C, cm):
    o.p("== R14-7 layered stack: fsanyfq - fsany, CI upper bound <= +0.02 in every flood of G-T and G-S")
    worst, nav, bad = None, 0, 0
    for sid in T_SIDS + S_SIDS:
        a, b = sl(sid, "fsanyfq"), sl(sid, "fsany")
        miss = C.missing([a, b])
        if miss:
            skip(o, f"R14-7 {sid_name(sid)}", miss)
            continue
        nav += 1
        r = C.use(a, b, "R14-7")
        ok = r["hi"] <= MARGIN
        bad += not ok
        if worst is None or r["m"] > worst[1]["m"]:
            worst = (sid, r)
        o.p(f"   {sid_name(sid):14s} fsanyfq-fsany {fmt(r)} -> {'upper bound <= +0.02' if ok else 'COST (upper bound > +0.02)'}")
    total = len(T_SIDS) + len(S_SIDS)
    if nav < total:
        txt = f"PENDING ({nav}/{total} floods)"
    elif bad == 0:
        txt = f"FQ-HOST BEHIND THE LENGTH RULE COSTS NOTHING (upper bound <= +0.02 in all {total} floods)"
    else:
        txt = (f"NOT SHOWN TO COST NOTHING: {bad} of {total} floods exceed +0.02; largest cost {worst[1]['m']:+.4f} "
               f"[{worst[1]['lo']:+.4f}, {worst[1]['hi']:+.4f}] at {sid_name(worst[0])}")
    o.verdict("R14-7", txt, ["R14-7"])


def rule8(o, C, cm, W, r12):
    o.p("== R14-8 replication of campaign-12 headline contrasts (u, 8 s): fsany in W_s^0.02 at dist, oog40, split15; "
        "pablip - fqhost negative and significant at distz")
    agree, nav = 0, 0
    for s in ("dist", "oog40", "split15"):
        sid = ("r14t", "u" + s, "")
        tagW(C, W, sid, "R14-8")
        if W[sid] is None:
            continue
        nav += 1
        hit = "fsany" in W[sid]["w02"]
        agree += hit
        o.p(f"   u{s:7s} fsany in W_s^0.02: {'yes' if hit else 'no'} (best {W[sid]['best']})")
    sid = ("r14t", "udistz", "")
    P, F = sl(sid, "pablip"), sl(sid, "fqhost")
    if not C.missing([P, F]):
        r = C.use(P, F, "R14-8")
        sig = r["m"] < 0 and r["hi"] < 0
        nav += 1
        agree += sig
        o.p(f"   udistz  pablip-fqhost {fmt(r)} -> {'negative and significant' if sig else 'NOT negative and significant'}")
    else:
        skip(o, "R14-8 udistz", C.missing([P, F]))
    o.p("   campaign-12 reference values (descriptive, seeds 1901-1930, not used by the criterion):")
    if r12:
        for s in ("udist", "uoog40", "usplit15"):
            vals = {x: r12.get(f"r12a_{s}_{x}") for x in ("fqhost", "fsany", "pablip", "thrpps", "b2ip", "hl1")}
            o.p(f"      r12a_{s}: CDR mean " + ", ".join(f"{x} {v:.4f}" for x, v in vals.items() if v is not None))
        a, b = r12.get("r12a_udistz_pablip"), r12.get("r12a_udistz_fqhost")
        if a is not None and b is not None:
            o.p(f"      r12a_udistz: pablip {a:.4f}, fqhost {b:.4f}, pablip-fqhost {a - b:+.4f} (plan: -0.043)")
    else:
        o.p("      (campaign-12 cell means not found: --r12-cells)")
    if nav < 4:
        txt = f"PENDING ({nav}/4 criteria available; {agree} agree so far)"
    elif agree == 4:
        txt = "REPLICATED (fsany in W_s^0.02 at dist, oog40, split15 and pablip - fqhost negative and significant at distz)"
    else:
        txt = f"NOT REPLICATED ({agree}/4 criteria agree)"
    o.verdict("R14-8", txt, ["R14-8"])


# ---------------------------------------------------------------- Holm
def holm(C, path, o):
    fam_all = sorted(C.family.values(), key=lambda f: (f["kind"], f["A"], f["B"]))
    fam, dropped = [], []
    for f in fam_all:
        a, b = C.d.col(f["A"], "aw_legit_mbps"), C.d.col(f["B"], "aw_legit_mbps")
        common = a.keys() & b.keys()
        if common and all(a[s] == b[s] for s in common):
            dropped.append(f)
        else:
            fam.append(f)
    o.p(f"== Holm family: {len(fam_all)} distinct contrasts; dropped {len(dropped)} with identical aw_legit on every seed"
        + "".join(f"\n   dropped {f['A']}-{f['B']} [{f['kind']}]" for f in dropped))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["kind"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired contrasts (CDR, outage, goodput CDR) used by R14-1..R14-8 "
             f"({len(dropped)} contrasts with identical aw_legit on every seed removed); alpha 0.05"]
    lines += [f"# dropped (identical aw_legit on every seed): {f['A']}-{f['B']} [{f['kind']}]" for f in dropped]
    lines.append("# id [metric] (verdict tags; x = reported extra) | estimate [95% CI] | raw p | Holm p | survives")
    surv = {}
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        surv[id(f)] = adj[i] < 0.05
        tg = ",".join(sorted(f["tags"]) + [t + "(x)" for t in sorted(f["xtags"])])
        lines.append(f"{f['A']}-{f['B']} [{f['kind']}] ({tg}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-14 family: {k} of {m} significant after adjustment")
    # a verdict holds after Holm iff every contrast it uses (verdict tags) survives; identical (dropped) pairs count as not surviving
    o.p("== verdicts with and without Holm (registered criteria decide; Holm column is the robustness check)")
    seen = set()
    for rule, text, tags in o.verdicts:
        for tg in tags:
            if tg in seen:
                continue
            seen.add(tg)
            used = [f for f in C.family.values() if tg in f["tags"]]
            if not used:
                o.p(f"{tg} holds after Holm: n/a (no contrasts evaluated)")
                continue
            ok = all(surv.get(id(f), False) for f in used)
            o.p(f"{tg} holds after Holm: {'yes' if ok else 'no'} ({sum(surv.get(id(f), False) for f in used)} of {len(used)} contrasts survive)")


# ---------------------------------------------------------------- post hoc (campaigns 12 and 13)
def r12_ref(label):
    pfx, scen, _ = label.split("_", 2)
    if pfx.startswith("r12p"):
        return f"{pfx}_base_none"
    if pfx == "r12v":
        return "r12v_hbase_none"
    if pfx in ("r12r", "r12l", "r12t"):
        return "r12a_ubase_none"
    return "r12a_ubase_none" if scen.startswith("u") else "r12a_base_none"


def r13_ref(label):
    pfx = label.split("_", 1)[0]
    return {"r13m": "r13m_mbase_none", "r13v": "r13v_vbase_none", "r13s": "r13s_ubase_none",
            "r13d": "r13d_ubase_none", "r13w": "r13w_ubase_none"}[pfx]


def posthoc(path_aw, camp, seeds, ref_fn, o):
    o.p(f"== POST HOC: W_s^0.02 for every attack scenario of campaign {camp[-2:]} with a full design set "
        f"(file {os.path.basename(path_aw)}; seeds {seeds[0]}-{seeds[-1]}; ref per the round-{camp[-2:]} analysis)")
    if not os.path.isfile(path_aw):
        o.p(f"   SKIPPED: {path_aw} not found")
        return
    aw = defaultdict(dict)
    with open(path_aw, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["aw_legit_mbps"] != "":
                aw[r["scenario"]][int(r["seed"])] = float(r["aw_legit_mbps"])
    full = lambda l: l in aw and all(s in aw[l] for s in seeds)  # noqa: E731
    groups = defaultdict(set)
    for l in aw:
        pfx, scen, design = l.split("_", 2)
        groups[(pfx, scen)].add(design)
    nsc = nskip = 0
    for (pfx, scen) in sorted(groups):
        if scen.endswith("base"):
            continue
        dset = next((ds for ds in PH_SETS[camp] if all(full(f"{pfx}_{scen}_{x}") for x in ds)), None)
        ref = ref_fn(f"{pfx}_{scen}_none")
        if dset is None or not full(ref):
            nskip += 1
            continue
        cdr = {x: {s: 1 - aw[f"{pfx}_{scen}_{x}"][s] / aw[ref][s] for s in seeds if aw[ref][s] != 0} for x in dset}
        mean = {x: st.mean(cdr[x].values()) for x in dset}
        best = min(dset, key=lambda x: (mean[x], x))
        w02, wold = {best}, {best}
        for x in dset:
            if x == best:
                continue
            r = contrast([cdr[x][s] - cdr[best][s] for s in sorted(cdr[x].keys() & cdr[best].keys())])
            if r["hi"] <= MARGIN:
                w02.add(x)
            if not lose(r):
                wold.add(x)
        key = lambda x: (mean[x], x)  # noqa: E731
        nsc += 1
        o.p(f"POST HOC {pfx}_{scen}: best {best} ({mean[best]:.4f}); W_s^0.02 = {{"
            + ", ".join(f"{x} ({mean[x]:.4f})" for x in sorted(w02, key=key)) + "}; old W_s = {"
            + ", ".join(sorted(wold, key=key)) + "}" + (f"  [design set of {len(dset)}]" if len(dset) < 9 else ""))
    o.p(f"   POST HOC campaign {camp[-2:]}: {nsc} scenarios ranked, {nskip} scenario groups skipped (incomplete design set or reference)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round14")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--r12-cells", default="results/p1/p1_round12_cells.csv")
    ap.add_argument("--r12-aw", default="results/p1/lab7_round12_attackwindow.csv")
    ap.add_argument("--r13-aw", default="results/p1/lab7_round13_attackwindow.csv")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    exp = expected_cells()
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r14] {len(incomplete)} of {len(exp)} expected cells lack seeds 2101-2130: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = sorted(l for l in d.rows if l in set(exp))
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round14_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["scenario", "seed"] + AW_KEYS)
            for (l, s) in sorted(d.aw):
                if l in d.rows:
                    w.writerow([l, s] + ["" if d.aw[(l, s)][k] is None else repr(d.aw[(l, s)][k]) for k in AW_KEYS])
    cm = {}
    nan = math.nan

    def mean_of(x):
        x = list(x)
        return st.mean(x) if x else nan

    for l in labels:
        cd = d.metric(l, "cdr")
        m, h = mci(cd.values())
        legit, atk = d.col(l, "aw_legit_mbps"), d.col(l, "aw_attack_mbps")
        dly = d.col(l, "aw_legit_delay_ms")
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "gcdr_mean": mean_of(d.metric(l, "gcdr").values()),
                 "outage_mean": mean_of(d.metric(l, "outage").values()),
                 "onset_cdr_mean": mean_of(d.metric(l, "onset").values()),
                 "steady_cdr_mean": mean_of(d.metric(l, "steady").values()),
                 "aw_legit_mean": mean_of(legit.values()), "aw_attack_mean": mean_of(atk.values()),
                 "aw_delay_mean": mean_of(dly.values())}
    for l in labels:
        p = parse(l)
        nl = lab(p["pfx"], p["pop"] + p["scen"], p["dur"], "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else nan
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "gcdr_mean", "outage_mean", "onset_cdr_mean", "steady_cdr_mean",
            "aw_legit_mean", "aw_attack_mean", "aw_delay_mean", "atk_ratio"]
    with open(os.path.join(a.out_dir, "p1_round14_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    r12 = {}
    if os.path.isfile(a.r12_cells):
        with open(a.r12_cells, newline="", encoding="utf-8") as fh:
            r12 = {r["label"]: float(r["cdr_mean"]) for r in csv.DictReader(fh)}
    o = Out()
    o.p(f"== round 14: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    C = Contrasts(d)
    W = compute_W(o, C, cm, T_SIDS + S_SIDS)
    rule1(o, C, cm)
    rule2(o, C, cm)
    rule3(o, C, cm, W)
    rule4(o, C, cm, W)
    rule5(o, C, cm, d)
    rule6(o, C, cm)
    rule7(o, C, cm)
    rule8(o, C, cm, W, r12)
    holm(C, os.path.join(a.out_dir, "p1_round14_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | legit delay (ms) | attack throughput ratio to None")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:36s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}"))
    with open(os.path.join(a.out_dir, "p1_round14_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")
    ph = Out()
    posthoc(a.r12_aw, "r12", SEEDS12, r12_ref, ph)
    posthoc(a.r13_aw, "r13", SEEDS13, r13_ref, ph)
    with open(os.path.join(a.out_dir, "p1_round14_posthoc.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(ph.lines) + "\n")


if __name__ == "__main__":
    main()
