"""p1_round10_analysis.py - round 10 of paper 1: per-cell statistics, rules R10-1..R10-6, Holm, onset decomposition.

Spec: docs/plans/2026-12-03-p1-round10.md (sections 2-4). 438 cells x 30 seeds (1701-1730); runner tools/run_p1_round10.sh;
labels r10<g>_<scenario>_<design>[_<variant>], g: a spread, r reps, p phase, l long, c crowd, v victim, m matrix, o ood;
variants _d8/_d30 (long), _tcp (crowd), _j<digits> (phase).

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round10_attackwindow.csv). Attack window (10, hi], hi = 40 for _d30, else 18.
    Round 7 (R10-6): results/p1/lab7_round7_attackwindow.csv and lab7_round7_addenda_attackwindow.csv (R7-7 victim
        addendum and source-IP Two-level-bytes, computed from their time series by attack_window_metrics.py).
Outputs (--out-dir): p1_round10_cells.csv, p1_round10_rules.txt, p1_round10_holm.txt, p1_round10_onset.csv,
    lab7_round10_attackwindow.csv (when computed from time series); stdout = full report.

Definitions follow round 9: CDR_s = 1 - aw_legit(cell, s) / aw_legit(ref, s); paired contrasts with 95% t CI;
wins: CI < 0; loses: CI > 0; equal: 90% CI inside [-0.02, 0.02].
Onset (descriptive): per cell, the first time-series sample t >= 10.5 s at which None's mean attack throughput is
>= 1 Mb/s and the cell's mean attack throughput is < 0.5 x None's. Post-onset CDR: CDR computed from the mean
legitimate throughput of the time-series samples with 13 < t <= hi.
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

N_CELLS = 438
MARGIN = 0.02
VAR_RE = re.compile(r"_(d8|d30|tcp|j\d+)$")
FLASHY = {"flash", "finplain", "finevade"}
S6 = ["evade", "dist", "split15", "flash", "finplain", "finevade"]
D8C = ["none", "fq", "fqhost", "hl1", "aggsig", "flowspec", "b2ip", "pablip"]
MATRIX_EXTRA = ["agg05", "agg1", "aggrl", "codel", "fqnoaqm", "fifo10k", "hl4", "hl1t", "thrbytesip", "pip", "pablip1k",
                "fqpablip", "pablipns"]
D9S = ["none", "fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip"]
SPREAD = ["oog40", "oog40z", "oog40pp", "distz"]
JIT = ["0", "0001", "001", "01", "05", "2"]
JVAL = {"0": 0.0, "0001": 0.001, "001": 0.01, "01": 0.1, "05": 0.5, "2": 2.0}
LONG_S = ["dist", "oog40p", "oog50p", "oog40"]


def parse(label):
    pfx, rest = label.split("_", 1)
    var = ""
    m = VAR_RE.search(rest)
    if m:
        var = m.group(1)
        rest = rest[:m.start()]
    scen, design = rest.split("_", 1)
    return pfx, scen, design, var


def lab(pfx, s, d, var=""):
    return f"{pfx}_{s}_{d}" + (f"_{var}" if var else "")


def ref_of(label):
    pfx, s, _, var = parse(label)
    if pfx in ("r10a", "r10r"):
        return "r10a_base_none"
    if pfx == "r10p":
        return "r10p_base_none"
    if pfx == "r10l":
        return f"r10l_base_none_{var}"
    if pfx == "r10c":
        return "r10c_flash_none_tcp" if var == "tcp" else "r10c_flash80_none"
    if pfx in ("r10v", "r10m"):
        return f"{pfx}_flash_none" if s in FLASHY else f"{pfx}_base_none"
    return "r10o_base_none"


def none_of(label):
    pfx, s, _, var = parse(label)
    if s in ("base", "flash", "flash80"):
        return None
    if pfx == "r10r":
        return f"r10a_{s}_none"
    return lab(pfx, s, "none", var)


def hi_of(label):
    return 40.0 if label.endswith("_d30") else 18.0


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(f for f in glob.glob(prefix + "_*_summary.csv"))
        if not files:
            raise SystemExit(f"[r10] no summary files match {prefix}_*_summary.csv")
        self.rows = defaultdict(dict)
        self.aw = {}
        self.ts_files = []
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.rows[r["scenario"]][int(r["seed"])] = r
        if aw_csv:
            with open(aw_csv, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.aw[(r["scenario"], int(r["seed"]))] = {k: (float(v) if k not in ("scenario",) else v)
                                                                for k, v in r.items()}
        else:
            for f in files:
                ts = f.replace("_summary.csv", "_timeseries.csv")
                self.ts_files.append(ts)
                with open(f, newline="", encoding="utf-8") as fh:
                    labels = {r["scenario"] for r in csv.DictReader(fh)}
                for h in sorted({hi_of(l) for l in labels}):
                    for r in AWM.compute([ts], hi=h):
                        if r["scenario"] in labels and hi_of(r["scenario"]) == h:
                            self.aw[(r["scenario"], int(r["seed"]))] = r
        self._col, self._cdr = {}, {}

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows[label].items():
                if name.startswith("aw_"):
                    v = self.aw[(label, seed)][name]
                else:
                    v = r[name]
                if v not in ("", None):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def cdr(self, label):
        if label not in self._cdr:
            a, b = self.col(label, "aw_legit_mbps"), self.col(ref_of(label), "aw_legit_mbps")
            self._cdr[label] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[label]

    def attack_ratio(self, label):
        none = none_of(label)
        if none is None or none not in self.rows:
            return math.nan
        a, b = self.col(label, "aw_attack_mbps"), self.col(none, "aw_attack_mbps")
        v = [a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0]
        return st.mean(v) if v else math.nan


def mci(v, q=0.975):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(q, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def contrast(diffs):
    n = len(diffs)
    if n == 0:
        raise SystemExit("[r10] no paired seeds")
    m, h = mci(diffs)
    _, h90 = mci(diffs, 0.95)
    if n < 2:
        p = 1.0
    else:
        sd = st.stdev(diffs)
        p = (0.0 if m != 0 else 1.0) if sd == 0 else float(stats.ttest_1samp(diffs, 0.0).pvalue)
    return {"n": n, "m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90, "p": p}


def win(r):
    return r["hi"] < 0


def lose(r):
    return r["lo"] > 0


def equal(r):
    return r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN


def sgn(r):
    return "<0" if win(r) else (">0" if lose(r) else "ns")


def verdict3(r):
    return "wins" if win(r) else ("loses" if lose(r) else ("equal(TOST)" if equal(r) else "inconclusive"))


def fmt(r):
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}

    def use(self, a, b, rule):
        ca, cb = self.d.cdr(a), self.d.cdr(b)
        r = contrast([ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())])
        key = frozenset((a, b))
        self.family.setdefault(key, {"A": a, "B": b, "rec": r, "rules": set()})["rules"].add(rule)
        return r


class Out:
    def __init__(self):
        self.lines = []

    def p(self, s=""):
        print(s)
        self.lines.append(s)


def agreement(o, name, items, need=0.8):
    den = agr = 0
    for desc, ref, new in items:
        if not (win(ref) or lose(ref)):
            o.p(f"   {desc:36s} ref {fmt(ref)} [ns] -> excluded")
            continue
        den += 1
        ok = (win(ref) and win(new)) or (lose(ref) and lose(new))
        agr += ok
        o.p(f"   {desc:36s} ref {fmt(ref)} [{sgn(ref)}] | new {fmt(new)} [{sgn(new)}] -> agrees: {'yes' if ok else 'no'}")
    if den == 0:
        o.p(f"{name} verdict: PASS (vacuous)")
        return
    o.p(f"   significant in reference: {den}; agreeing: {agr}; fraction {agr / den:.3f} (need >= {need})")
    o.p(f"{name} verdict: {'PASS' if agr / den >= need else 'FAIL'}")


# ---------------------------------------------------------------- rules
def rule1(o, C):
    o.p("== R10-1 signature strength (spread): pablip - X, X in D9S minus pablip, 4 scenarios")
    res = {}
    for s in SPREAD:
        for x in D9S:
            if x == "pablip":
                continue
            r = C.use(lab("r10a", s, "pablip"), lab("r10a", s, x), "R10-1")
            res[(s, x)] = r
            o.p(f"   {s:8s} pablip-{x:9s} {fmt(r)} -> {verdict3(r)}")
    a = res[("oog40", "fsany")]
    o.p(f"   (a) oog40 pablip-fsany {verdict3(a)} -> claim 'only Two-level protects users when ports spread': "
        f"{'KEPT' if win(a) else 'WITHDRAWN'}")
    base = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip"]
    for s in ("oog40z", "distz"):
        allw = all(win(res[(s, x)]) for x in base)
        o.p(f"   (b) {s}: Two-level beats every baseline: {'yes' if allw else 'no'}"
            + ("" if allw else " (not beaten: " + ", ".join(f"{x} {verdict3(res[(s, x)])}" for x in base
                                                         if not win(res[(s, x)])) + ")"))
    allz = all(win(res[("oog40z", x)]) for x in base)
    o.p(f"   (b) claim 'attribution pays when a many-host flood mimics ports and sizes': {'MADE' if allz else 'NOT MADE'}")
    o.p(f"   (c) oog40pp pablip-fsany {verdict3(res[('oog40pp', 'fsany')])}; pablip-flowspec "
        f"{verdict3(res[('oog40pp', 'flowspec')])}")
    return res


def rule2(o, C, cm):
    o.p("== R10-2 forest replicates: rs_k - B_s, B_s = best non-none, non-pablip design in spread at s")
    for s in ("oog40", "oog40z", "oog40pp"):
        cands = [x for x in D9S if x not in ("none", "pablip")]
        b = min(cands, key=lambda x: cm[lab("r10a", s, x)]["cdr_mean"])
        prim = C.use(lab("r10a", s, "pablip"), lab("r10a", s, b), "R10-2")
        k = 0
        for i in range(2, 12):
            r = C.use(lab("r10r", s, f"pablip_rs{i}"), lab("r10a", s, b), "R10-2")
            k += win(r)
            o.p(f"   {s:8s} rs{i:<2d} - {b:9s} {fmt(r)} [{sgn(r)}]  (rs{i} CDR {cm[lab('r10r', s, f'pablip_rs{i}')]['cdr_mean']:.4f})")
        if win(prim):
            o.p(f"   {s}: primary pablip-{b} {fmt(prim)} wins; replicates winning {k}/10 (need >= 8) -> "
                f"{'KEPT' if k >= 8 else 'FOREST-DEPENDENT'}")
        else:
            o.p(f"   {s}: primary pablip-{b} {fmt(prim)} does not win; replicates winning {k}/10 -> no claim to keep")


def rule3(o, C, cm):
    o.p("== R10-3 phase vs volume (phase): Delta_j = CDR_none(dist, j) - CDR_none(dist, 0)")
    d = {}
    for j in JIT[1:]:
        d[j] = C.use(lab("r10p", "dist", "none", f"j{j}"), lab("r10p", "dist", "none", "j0"), "R10-3")
        o.p(f"   jitter {JVAL[j]:<6} Delta {fmt(d[j])} [{sgn(d[j])}]")
    for j in JIT:
        o.p(f"   jitter {JVAL[j]:<6} CDR none {cm[lab('r10p', 'dist', 'none', f'j{j}')]['cdr_mean']:.4f} fqhost "
            f"{cm[lab('r10p', 'dist', 'fqhost', f'j{j}')]['cdr_mean']:.4f} flowspec "
            f"{cm[lab('r10p', 'dist', 'flowspec', f'j{j}')]['cdr_mean']:.4f} pablip "
            f"{cm[lab('r10p', 'dist', 'pablip', f'j{j}')]['cdr_mean']:.4f}")
        for x in ("fqhost", "flowspec"):
            r = C.use(lab("r10p", "dist", "pablip", f"j{j}"), lab("r10p", "dist", x, f"j{j}"), "R10-3")
            o.p(f"      pablip-{x:8s} {fmt(r)} -> {verdict3(r)}")
    ok = lose(d["001"]) and d["001"]["m"] >= 0.8 * d["2"]["m"]
    o.p(f"   Delta_0.01 {d['001']['m']:+.4f} vs 0.8 x Delta_2 {0.8 * d['2']['m']:+.4f}")
    o.p(f"R10-3 verdict: {'PHASE (the effect appears at 0.01 s jitter, where volume is unchanged)' if ok else 'NOT PHASE ALONE'}")


def rule4(o, C):
    o.p("== R10-4 attack duration (long): pablip - {fqhost,aggsig,flowspec,b2ip} x 4 scenarios at 8 s vs 30 s")
    items = []
    for s in LONG_S:
        for x in ("fqhost", "aggsig", "flowspec", "b2ip"):
            r8 = C.use(lab("r10l", s, "pablip", "d8"), lab("r10l", s, x, "d8"), "R10-4")
            r30 = C.use(lab("r10l", s, "pablip", "d30"), lab("r10l", s, x, "d30"), "R10-4")
            items.append((f"{s} pablip-{x}", r8, r30))
    agreement(o, "R10-4", items)


def rule5(o, C, cm):
    o.p("== R10-5 crowds")
    a = C.use(lab("r10c", "flash", "flowspec", "tcp"), lab("r10c", "flash", "b2ip", "tcp"), "R10-5")
    o.p(f"   (a) flash_tcp flowspec-b2ip {fmt(a)}; upper bound <= +0.02: {'yes' if a['hi'] <= MARGIN else 'no'} -> "
        f"FlowSpec crowd collateral {'IS' if a['hi'] <= MARGIN else 'is NOT'} a UDP-user artefact")
    for x in D8C:
        c = cm[lab("r10c", "flash", x, "tcp")]
        o.p(f"       flash_tcp {x:9s} CDR {c['cdr_mean']:.4f} legit drops/run {c['legit_drops_mit_mean']:.1f}")
    r = C.use(lab("r10c", "flash80", "flowspec"), lab("r10c", "flash80", "b2ip"), "R10-5")
    o.p(f"   flash80 flowspec-b2ip {fmt(r)} -> {verdict3(r)}")
    for s, var in (("finplain", "tcp"), ("finevade", "tcp"), ("finplain80", ""), ("finevade80", "")):
        for a_ in ("pablip", "b2ip"):
            for x in ("fq", "fqhost", "hl1", "aggsig", "flowspec"):
                r = C.use(lab("r10c", s, a_, var), lab("r10c", s, x, var), "R10-5")
                o.p(f"   {s + ('_' + var if var else ''):14s} {a_}-{x:8s} {fmt(r)} -> {verdict3(r)}")
        rr = C.use(lab("r10c", s, "pablip", var), lab("r10c", s, "b2ip", var), "R10-5")
        o.p(f"   {s + ('_' + var if var else ''):14s} pablip-b2ip     {fmt(rr)} -> {verdict3(rr)}")


def load_r7(paths):
    """Round-7 attack-window legit throughput. Every path is a committed attack-window CSV (main block and the
    R7-6/R7-7/source-IP addenda); a missing file is an error, so a verdict never silently loses contrasts."""
    aw = defaultdict(dict)
    for path in paths:
        with open(path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                aw[r["scenario"]][int(r["seed"])] = float(r["aw_legit_mbps"])
    return aw


def r7c(aw, a, b, ref):
    if a not in aw or b not in aw or ref not in aw:
        return None
    def cdr(c):
        return {k: 1 - aw[c][k] / aw[ref][k] for k in aw[c].keys() & aw[ref].keys() if aw[ref][k] != 0}
    ca, cb = cdr(a), cdr(b)
    return contrast([ca[k] - cb[k] for k in sorted(ca.keys() & cb.keys())])


def r7label(group, s, x):
    if group == "victim":
        return f"r7x_{s}_fqhost_sfqhost" if x == "fqhost_sfqhost" else f"r7v_{s}_{x}"
    if x == "thrbytesip":
        return f"r7y_{s}_thrbytesip"
    return f"r7_{s}_{x}"


def rule6(o, C, aw7):
    o.p("== R10-6 round-7 contrasts pablip - X under jitter (round 10) vs synchronised (round 7, seeds 1401-1430)")
    groups = {
        "matrix": ("r10m", S6, [x for x in D8C + MATRIX_EXTRA if x != "pablip"]),
        "victim": ("r10v", ["evade", "split15", "finplain"], ["none", "fq", "fqhost", "b2ip", "fqhost_sfqhost"]),
        "ood": ("r10o", [f"ood{k}" for k in range(1, 11)], ["none", "fq", "fqhost", "hl1", "b2ip", "aggsig", "flowspec"]),
    }
    for g, (pfx, scens, xs) in groups.items():
        items, new_only = [], []
        for s in scens:
            ref7 = "r7_flash_none" if s in FLASHY else "r7_base_none"
            for x in xs:
                a10, b10 = lab(pfx, s, "pablip"), lab(pfx, s, x)
                if b10 not in C.d.rows:
                    continue
                new = C.use(a10, b10, "R10-6")
                if g == "victim":
                    old = r7c(aw7, f"r7v_{s}_pablip", r7label(g, s, x), ref7)
                else:
                    old = r7c(aw7, f"r7_{s}_pablip", r7label(g, s, x), ref7)
                if old is None:
                    new_only.append((f"{s} pablip-{x}", new))
                else:
                    items.append((f"{s} pablip-{x}", old, new))
        o.p(f"-- {g}")
        agreement(o, f"R10-6 [{g}]", items)
        for desc, r in new_only:
            o.p(f"   (no round-7 counterpart) {desc:30s} {fmt(r)} -> {verdict3(r)}")


def holm(C, path, o):
    fam = sorted(C.family.values(), key=lambda f: (f["A"], f["B"]))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R10-1..R10-6; alpha 0.05",
             "# id (rules) | estimate [95% CI] | raw p | Holm p | survives"]
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-10 family: {k} of {m} significant after adjustment ({path})")


# ---------------------------------------------------------------- onset (descriptive)
def onset(d, labels, path, o):
    if not d.ts_files:
        o.p("== onset: skipped (no time series; run without --aw-csv to compute it)")
        return
    want = {l for l in labels if l.startswith(("r10a_", "r10l_", "r10p_"))}
    legit = defaultdict(lambda: defaultdict(dict))
    atk = defaultdict(lambda: defaultdict(list))
    for ts in d.ts_files:
        with open(ts, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                l = r["scenario"]
                if l not in want:
                    continue
                t = float(r["time_s"])
                if 10.0 <= t <= hi_of(l):
                    legit[l][int(r["seed"])][t] = float(r["legit_mbps"])
                    atk[l][t].append(float(r["attack_mbps"]))
    rows = []
    for l in sorted(want):
        none, ref = none_of(l), ref_of(l)
        if none is None or none not in atk:
            continue
        hi = hi_of(l)
        tn = {t: st.mean(v) for t, v in atk[none].items()}
        tc = {t: st.mean(v) for t, v in atk[l].items()}
        on = next((t for t in sorted(tc) if t >= 10.5 and tn.get(t, 0) >= 1.0 and tc[t] < 0.5 * tn[t]), math.nan)
        post = []
        for s, ser in legit[l].items():
            rs = legit[ref].get(s, {})
            a = [v for t, v in ser.items() if 13.0 < t <= hi]
            b = [v for t, v in rs.items() if 13.0 < t <= hi]
            if a and b and st.mean(b) > 0:
                post.append(1 - st.mean(a) / st.mean(b))
        pm, ph = mci(post)
        rows.append({"label": l, "onset_s": on, "post13_cdr_mean": pm, "post13_cdr_ci": ph})
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["label", "onset_s", "post13_cdr_mean", "post13_cdr_ci"])
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.6g}" if isinstance(v, float) else v) for k, v in r.items()})
    o.p(f"== onset decomposition (descriptive, {len(rows)} cells): {path}")
    for r in rows:
        o.p(f"   {r['label']:28s} onset {r['onset_s']:>5} s  post-13s CDR {r['post13_cdr_mean']:+.4f} +- {r['post13_cdr_ci']:.4f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round10")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--r7", default="results/p1/lab7_round7_attackwindow.csv")
    ap.add_argument("--allow-partial", action="store_true")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    labels = sorted(d.rows)
    ns = {len(d.rows[l]) for l in labels}
    if not a.allow_partial and (len(labels) != N_CELLS or ns != {30}):
        raise SystemExit(f"[r10] expected {N_CELLS} cells x 30 seeds, got {len(labels)} cells, n in {sorted(ns)}")
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round10_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
            keys = ["scenario", "seed", "n_samples", "n_delay_samples", "aw_legit_mbps", "aw_attack_mbps",
                    "aw_legit_delay_ms", "aw_legit_delay_bw_ms"]
            w = csv.DictWriter(fh, keys, extrasaction="ignore")
            w.writeheader()
            for (l, s) in sorted(d.aw):
                if l in d.rows:
                    w.writerow(d.aw[(l, s)])
    cm = {}
    for l in labels:
        pfx, s, des, var = parse(l)
        m, h = mci(d.cdr(l).values())
        cm[l] = {"label": l, "group": pfx, "scenario": s, "design": des, "variant": var, "n": len(d.rows[l]),
                 "cdr_mean": m, "cdr_ci": h, "cdr_ref": ref_of(l), "attack_ratio_mean": d.attack_ratio(l),
                 "aw_attack_mean": st.mean(d.col(l, "aw_attack_mbps").values()),
                 "legit_drops_mit_mean": st.mean(d.col(l, "legit_drops_by_mitigation").values())}
    with open(os.path.join(a.out_dir, "p1_round10_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, list(next(iter(cm.values())).keys()))
        w.writeheader()
        for l in labels:
            w.writerow({k: (f"{v:.8g}" if isinstance(v, float) else v) for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 10: {len(labels)} cells, n per cell {sorted(ns)}")
    for l in labels:
        c = cm[l]
        o.p(f"   {l:30s} CDR {c['cdr_mean']:+.4f} +- {c['cdr_ci']:.4f}  atk {c['attack_ratio_mean']:.3f}  "
            f"mit drops {c['legit_drops_mit_mean']:.1f}")
    C = Contrasts(d)
    rule1(o, C)
    rule2(o, C, cm)
    rule3(o, C, cm)
    rule4(o, C)
    rule5(o, C, cm)
    aw7 = load_r7([a.r7, "results/p1/lab7_round7_addenda_attackwindow.csv"])
    rule6(o, C, aw7)
    holm(C, os.path.join(a.out_dir, "p1_round10_holm.txt"), o)
    onset(d, labels, os.path.join(a.out_dir, "p1_round10_onset.csv"), o)
    with open(os.path.join(a.out_dir, "p1_round10_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(x for x in o.lines if not x.startswith("   r10") and not x.startswith("   jitter ") or "Delta" in x) + "\n")


if __name__ == "__main__":
    main()
