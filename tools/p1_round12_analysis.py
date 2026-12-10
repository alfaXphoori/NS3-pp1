"""p1_round12_analysis.py - round 12 of paper 1: per-cell statistics, rules R12-1..R12-6, Holm, onset (descriptive).

Spec: docs/plans/2026-12-03-p1-round12.md (sections 2-4). 384 cells x 30 seeds (1901-1930); runner tools/run_p1_round12.sh;
labels r12a_<scen>_<design> (attr3 / attr80), r12r_<uscen>_pablip_rs<k> (reps), r12l_uood<k>_<design> (load),
r12v_<hscen>_<design> (victim), r12p<jJwW>_<scen>_<design> (ramp), r12t_<uscen>_<design> (trig80), r12d_<scen>_fsanyd2 (delay).

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round12_attackwindow.csv). Attack window (10, 18].
Outputs (--out-dir): p1_round12_cells.csv, p1_round12_rules.txt, p1_round12_holm.txt, p1_round12_onset.csv,
    lab7_round12_attackwindow.csv (when computed from time series); stdout = full report.

CDR_s = 1 - aw_legit(cell, s) / aw_legit(ref, s); ref r12a_base_none (3 users: r12a, r12d 3-user cells),
r12a_ubase_none (80 users: r12a u-cells, r12r, r12l, r12t, r12d u-cells), r12v_hbase_none (victim),
r12p<tag>_base_none (ramp, per J and W); paired contrasts with 95% t CI; wins: CI < 0; loses: CI > 0;
equal: 90% CI inside [-0.02, 0.02]. Delay contrasts (aw_legit_delay_ms, ms) are descriptive and outside the Holm family.
With --allow-partial, contrasts whose cells (or references) lack any of the 30 seeds are skipped and listed.
"""
import argparse
import csv
import glob
import math
import os
import statistics as st
import sys
from collections import defaultdict

import numpy as np
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402

SEEDS = list(range(1901, 1931))
HI = 18.0
MARGIN = 0.02
B = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip"]
D10 = ["none", "fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip", "thrpps"]
DV = ["none", "fq", "fqhost", "fqhost_sfqhost", "fsany", "b2ip", "pablip", "thrpps"]
DR = ["none", "flowspec", "fsany", "fs1k", "fsany1k", "pablip", "pablip1k"]
ATTR = ["distz", "distzs", "distz40", "dist", "oog40", "split15", "evade"]
ATTR14 = ATTR + ["u" + s for s in ATTR]
A3_S = ATTR
A80_S = ["u" + s for s in ATTR]
REPS_S = ["udistzs", "udistz40"]
LOAD_S = [f"uood{k}" for k in range(1, 11)]
VICTIM_S = ["hevade", "hsplit15"]
RAMP_S = ["dist", "oog40"]
TRIG_S = ["ubase", "udist", "uoog40"]
TRIG_D = ["fs1k", "fsany1k", "pablip1k"]
DELAY_S = ["dist", "oog40", "split15", "udist", "uoog40", "usplit15"]
RAMP_TAGS = ["j" + str(j).replace(".", "") + "w" + str(w).replace(".", "") for j in (0.01, 0.5, 2) for w in (0.5, 1)]
ONSET_PAIRS = [x for x in DR if x != "none"]
N_BOOT = 2000


def lab(pfx, s, d):
    return f"{pfx}_{s}_{d}"


def parse(label):
    pfx, scen, design = label.split("_", 2)
    return pfx, scen, design


def ref_of(label):
    pfx, scen, _ = parse(label)
    if pfx.startswith("r12p"):
        return f"{pfx}_base_none"
    if pfx == "r12v":
        return "r12v_hbase_none"
    if pfx in ("r12r", "r12l", "r12t"):
        return "r12a_ubase_none"
    # r12a, r12d
    return "r12a_ubase_none" if scen.startswith("u") else "r12a_base_none"


def expected_cells():
    cells = [lab("r12a", "base", "none")]
    cells += [lab("r12a", s, d) for s in A3_S for d in D10]
    cells += [lab("r12a", "ubase", "none")]
    cells += [lab("r12a", s, d) for s in A80_S for d in D10]
    cells += [lab("r12r", s, f"pablip_rs{k}") for s in REPS_S for k in range(2, 12)]
    cells += [lab("r12l", s, d) for s in LOAD_S for d in D10]
    cells += [lab("r12v", "hbase", "none")]
    cells += [lab("r12v", s, d) for s in VICTIM_S for d in DV]
    for tag in RAMP_TAGS:
        cells += [lab("r12p" + tag, "base", "none")]
        cells += [lab("r12p" + tag, s, d) for s in RAMP_S for d in DR]
    cells += [lab("r12t", s, d) for s in TRIG_S for d in TRIG_D]
    cells += [lab("r12d", s, "fsanyd2") for s in DELAY_S]
    return cells


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files:
            raise SystemExit(f"[r12] no summary files match {prefix}_*_summary.csv")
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
                    self.aw[(r["scenario"], int(r["seed"]))] = {k: (float(v) if k != "scenario" else v)
                                                                for k, v in r.items()}
        else:
            for f in files:
                ts = f.replace("_summary.csv", "_timeseries.csv")
                self.ts_files.append(ts)
                with open(f, newline="", encoding="utf-8") as fh:
                    labels = {r["scenario"] for r in csv.DictReader(fh)}
                for r in AWM.compute([ts], hi=HI):
                    if r["scenario"] in labels:
                        self.aw[(r["scenario"], int(r["seed"]))] = r
        self._col, self._cdr, self._ok = {}, {}, {}

    def complete(self, label):
        """True iff the cell has all 30 seeds, each with an attack-window row."""
        if label not in self._ok:
            have = self.rows.get(label, {})
            self._ok[label] = all(s in have and (label, s) in self.aw for s in SEEDS)
        return self._ok[label]

    def ok(self, label):
        """A cell is usable for CDR when it and its reference are complete."""
        return self.complete(label) and self.complete(ref_of(label))

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows.get(label, {}).items():
                if name.startswith("aw_"):
                    if (label, seed) not in self.aw:
                        continue
                    v = self.aw[(label, seed)][name]
                else:
                    v = r[name]
                if v not in ("", None) and not (isinstance(v, float) and math.isnan(v)):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def cdr(self, label):
        if label not in self._cdr:
            a, b = self.col(label, "aw_legit_mbps"), self.col(ref_of(label), "aw_legit_mbps")
            self._cdr[label] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[label]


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
        raise SystemExit("[r12] no paired seeds")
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


def verdict3(r):
    return "wins" if win(r) else ("loses" if lose(r) else ("equal(TOST)" if equal(r) else "inconclusive"))


def fmt(r):
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


def fmtd(r):
    return f"{r['m']:+.2f} ms [{r['lo']:+.2f}, {r['hi']:+.2f}]"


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

    def dcontrast(self, a, b):
        """Paired difference of aw_legit_delay_ms (ms), same stats as contrast(); NOT in the Holm family."""
        ca, cb = self.d.col(a, "aw_legit_delay_ms"), self.d.col(b, "aw_legit_delay_ms")
        diffs = [ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())]
        return contrast(diffs) if diffs else None

    def missing(self, labels):
        return sorted({l for l in labels if not self.d.ok(l)})


class Out:
    def __init__(self):
        self.lines = []

    def p(self, s=""):
        print(s)
        self.lines.append(s)


def skip(o, what, miss):
    o.p(f"   SKIPPED {what}: incomplete cells (or reference): {', '.join(miss)}")


def dline(o, C, a, b, na, nb, indent="      "):
    r = C.dcontrast(a, b)
    o.p(f"{indent}delay {na}-{nb} " + (fmtd(r) if r else "n/a (no delay samples)"))


def cmean(cm, l):
    return cm[l]["cdr_mean"]


# ---------------------------------------------------------------- rules
R1_CASES = ["distz", "distzs", "distz40", "udistz", "udistzs", "udistz40"]
R1_CAT = {"wins": "FOREST-ADDS", "equal(TOST)": "ATTRIBUTION (forest or threshold)",
          "loses": "THRESHOLD-BEATS-FOREST", "inconclusive": "INCONCLUSIVE"}


def rule1(o, C, cm):
    o.p("== R12-1 forest vs packet-rate attribution: (a) pablip - X wins for all X in B; (b) pablip - thrpps")
    holds, cats = {}, {}
    for s in R1_CASES:
        prim, thr = lab("r12a", s, "pablip"), lab("r12a", s, "thrpps")
        miss = C.missing([prim, thr] + [lab("r12a", s, x) for x in B])
        if miss:
            skip(o, f"R12-1 {s}", miss)
            continue
        allw = True
        for x in B:
            r = C.use(prim, lab("r12a", s, x), "R12-1")
            allw &= win(r)
            o.p(f"   {s:8s} pablip-{x:9s} {fmt(r)} -> {verdict3(r)}")
        rt = C.use(prim, thr, "R12-1")
        cat = R1_CAT[verdict3(rt)]
        o.p(f"   {s:8s} pablip-thrpps   {fmt(rt)} -> {verdict3(rt)}")
        o.p(f"R12-1 [{s}] (a): {'HOLDS' if allw else 'FAILS'}; (b): {cat}")
        holds[s] = allw
        if allw:
            cats[cat] = cats.get(cat, 0) + 1
    if cats:
        top = max(cats.values())
        tops = [c for c, n in cats.items() if n == top]
        claim = tops[0] if len(tops) == 1 else "TIE (" + " / ".join(tops) + ")"
    else:
        claim = "NO CASE"
    k = sum(holds.values())
    o.p(f"R12-1 restated claim: {claim} (counts: {cats}); cases with (a): {k} of 6"
        + (f"; PARTIAL: {len(holds)} of 6 cases complete" if len(holds) < 6 else ""))
    o.p("== R12-1x thrpps - X (X in B) at the 14 attribution scenarios; pablip - thrpps at 8 scenarios")
    for s in ATTR14:
        thr = lab("r12a", s, "thrpps")
        miss = C.missing([thr] + [lab("r12a", s, x) for x in B])
        if miss:
            skip(o, f"R12-1x {s} thrpps-X", miss)
            continue
        for x in B:
            r = C.use(thr, lab("r12a", s, x), "R12-1x")
            o.p(f"   {s:8s} thrpps-{x:9s} {fmt(r)} -> {verdict3(r)}")
    for s in [x for x in ATTR14 if x.lstrip("u") in ("dist", "oog40", "split15", "evade")]:
        ls = [lab("r12a", s, "pablip"), lab("r12a", s, "thrpps")]
        miss = C.missing(ls)
        if miss:
            skip(o, f"R12-1x {s} pablip-thrpps", miss)
            continue
        r = C.use(ls[0], ls[1], "R12-1x")
        o.p(f"   {s:8s} pablip-thrpps   {fmt(r)} -> {verdict3(r)}")
    return holds


def rule2(o, C, cm, holds):
    o.p("== R12-2 size+shape and untrained rate: rs_k - B_s (k=2..11)")
    for s in ["udistzs", "udistz40"]:
        cl = [lab("r12a", s, x) for x in B]
        miss = C.missing(cl)
        if miss:
            skip(o, f"R12-2 {s}", miss)
            continue
        b = min(B, key=lambda x: (cmean(cm, lab("r12a", s, x)), x))
        bl = lab("r12a", s, b)
        o.p(f"   {s}: B_s = {b} (mean CDR {cmean(cm, bl):.4f})")
        k = navail = 0
        for i in range(2, 12):
            rl = lab("r12r", s, f"pablip_rs{i}")
            if C.missing([rl]):
                skip(o, f"R12-2 {s} rs{i}", [rl])
                continue
            navail += 1
            r = C.use(rl, bl, "R12-2")
            k += win(r)
            o.p(f"   {s:8s} rs{i:<2d} - {b:9s} {fmt(r)} -> {verdict3(r)}  (rs{i} mean CDR {cmean(cm, rl):.4f})")
        a = holds.get(s)
        if navail < 10 or a is None:
            o.p(f"R12-2 [{s}] verdict: PENDING ({navail}/10 replicates; R12-1(a) "
                f"{'unknown' if a is None else ('holds' if a else 'fails')}; {k} win so far)")
        elif not a:
            o.p(f"R12-2 [{s}] verdict: NOT APPLICABLE: (a) fails ({k}/10)")
        elif k >= 8:
            o.p(f"R12-2 [{s}] verdict: KEPT ({k}/10)")
        else:
            o.p(f"R12-2 [{s}] verdict: FOREST-DEPENDENT ({k}/10)")


R3_SCEN = LOAD_S + ["uevade", "usplit15"] + VICTIM_S
R3_ROWS = [("Hundreds of keys at low rate", ["uood7", "uood8"]),
           ("Few keys, link saturated", ["uevade", "usplit15", "uood3", "uood4", "uood9", "uood10"]),
           ("Victim link saturated", ["hevade", "hsplit15"])]


def r3_pfx(s):
    return "r12l" if s.startswith("uood") else ("r12v" if s.startswith("h") else "r12a")


def r3_designs(s):
    return [x for x in (DV if s.startswith("h") else D10) if x != "none"]


def rule3(o, C, cm):
    o.p("== R12-3 loaded users: W_S = best design and every design not significantly worse than it")
    W, best_of = {}, {}
    for s in R3_SCEN:
        pfx, ds = r3_pfx(s), r3_designs(s)
        miss = C.missing([lab(pfx, s, x) for x in ds])
        if miss:
            skip(o, f"R12-3 {s}", miss)
            W[s] = None
            continue
        key = lambda x: (cmean(cm, lab(pfx, s, x)), x)  # noqa: E731
        best = min(ds, key=key)
        best_of[s] = best
        w = {best}
        for x in ds:
            if x == best:
                continue
            r = C.use(lab(pfx, s, x), lab(pfx, s, best), "R12-3w")
            if not lose(r):
                w.add(x)
            o.p(f"   {s:8s} {x}-best({best}) {fmt(r)} -> {verdict3(r)}")
        for x in ds:
            if x != "pablip":
                r = C.use(lab(pfx, s, "pablip"), lab(pfx, s, x), "R12-3")
                o.p(f"   {s:8s} pablip-{x:14s} {fmt(r)} -> {verdict3(r)}")
        for x in ds:
            if x not in ("fqhost", "pablip"):  # fqhost-pablip is the same contrast as pablip-fqhost
                r = C.use(lab(pfx, s, "fqhost"), lab(pfx, s, x), "R12-3")
                o.p(f"   {s:8s} fqhost-{x:14s} {fmt(r)} -> {verdict3(r)}")
        W[s] = sorted(w, key=key)
        o.p(f"R12-3 [{s}] best = {best}; W_S (by mean CDR) = {{"
            + ", ".join(f"{x} ({cmean(cm, lab(pfx, s, x)):.4f})" for x in W[s]) + "}")
    for name, scens in R3_ROWS:
        need = math.ceil(0.8 * len(scens))
        have = [s for s in scens if W.get(s) is not None]
        if len(have) < len(scens):
            o.p(f"R12-3 [{name}] verdict: PENDING ({len(have)}/{len(scens)} scenarios complete)")
            continue
        counts = defaultdict(int)
        for s in scens:
            for x in W[s]:
                counts[x] += 1
        q = sorted((x for x, n in counts.items() if n >= need), key=lambda x: (-counts[x], x))
        cs = ", ".join(f"{x} {counts[x]}" for x in sorted(counts, key=lambda x: (-counts[x], x)))
        if q:
            o.p(f"R12-3 [{name}] verdict: {', '.join(q)} (in W_S in >= {need} of {len(scens)} scenarios; counts: {cs})")
        else:
            o.p(f"R12-3 [{name}] verdict: NONE QUALIFIES; per-scenario winners: "
                + ", ".join(f"{s}: {best_of[s]}" for s in scens) + f" (need {need} of {len(scens)}; counts: {cs})")


def rule4(o, C, cm):
    o.p("== R12-4 start ramp vs trigger level: Delta_R = R@1k - R@3k, Delta_T = pablip1k - pablip (CDR; delay descriptive)")
    R = {"dist": ("flowspec", "fs1k"), "oog40": ("fsany", "fsany1k")}
    res = {}
    for tag in RAMP_TAGS:
        pfx = "r12p" + tag
        for s in RAMP_S:
            r3, r1k = R[s]
            cl = [lab(pfx, s, x) for x in (r3, r1k, "pablip", "pablip1k")]
            miss = C.missing(cl)
            if miss:
                skip(o, f"R12-4 {tag} {s}", miss)
                continue
            for kind, a, b, na, nb in (("R", cl[1], cl[0], r1k, r3), ("T", cl[3], cl[2], "pablip1k", "pablip")):
                r = C.use(a, b, "R12-4")
                res[(tag, s, kind)] = win(r)
                o.p(f"   {tag:7s} {s:6s} D_{kind} {na}-{nb:8s} {fmt(r)} -> {verdict3(r)}")
                dline(o, C, a, b, na, nb)
            o.p("      means (CDR / delay ms): " + "; ".join(
                f"{x} {cmean(cm, lab(pfx, s, x)):+.4f} / {cm[lab(pfx, s, x)]['aw_delay_mean']:.2f}"
                for x in (r3, r1k, "pablip", "pablip1k")))
    A_t, Z_t, M_t = RAMP_TAGS[0:2], RAMP_TAGS[4:6], RAMP_TAGS[2:4]

    def tally(tags):
        keys = [(t, s, k) for t in tags for s in RAMP_S for k in ("R", "T") if (t, s, k) in res]
        return sum(res[k] for k in keys), len(keys)

    (aw_, an), (zw, zn), (mw, mn) = tally(A_t), tally(Z_t), tally(M_t)
    o.p(f"   wins: J=0.01 {aw_}/{an}; J=0.5 {mw}/{mn}; J=2 {zw}/{zn}")
    if an < 8 or zn < 8:
        if an == 8 and aw_ == 8:
            o.p("R12-4 verdict: KEPT (all 8 contrasts at J=0.01 win)")
        else:
            o.p(f"R12-4 verdict: PENDING (J=0.01 {an}/8 and J=2 {zn}/8 contrasts available)")
    elif aw_ == 8:
        o.p("R12-4 verdict: KEPT (all 8 contrasts at J=0.01 win)")
    elif zw == 8:
        o.p("R12-4 verdict: START-RAMP (J=0.01 not all win; all 8 at J=2 win)")
    else:
        o.p("R12-4 verdict: NEITHER")


def rule5(o, C, cm):
    o.p("== R12-5 1000 pps trigger with 80 users")
    flags, navail = [], 0
    for x in TRIG_D:
        l = lab("r12t", "ubase", x)
        if C.missing([l]):
            skip(o, f"R12-5 ubase {x}", [l])
            continue
        navail += 1
        m, h = mci(C.d.cdr(l).values())
        f = (m - h) > 0.02
        o.p(f"   ubase {x:9s} mean CDR {m:+.4f} [{m - h:+.4f}, {m + h:+.4f}]" + ("  FLAG (lo > 0.02)" if f else ""))
        if f:
            flags.append(f"ubase {x} CDR lo {m - h:+.4f} > 0.02")
    pairs = [("fs1k", "flowspec"), ("fsany1k", "fsany"), ("pablip1k", "pablip")]
    for s in ["udist", "uoog40"]:
        for x, y in pairs:
            la, lb = lab("r12t", s, x), lab("r12a", s, y)
            miss = C.missing([la, lb])
            if miss:
                skip(o, f"R12-5 {s} {x}-{y}", miss)
                continue
            navail += 1
            r = C.use(la, lb, "R12-5")
            o.p(f"   {s:6s} {x}-{y:8s} {fmt(r)} -> {verdict3(r)}" + ("  FLAG (loses)" if lose(r) else ""))
            if lose(r):
                flags.append(f"{s} {x}-{y} loses")
    if flags:
        o.p("R12-5 verdict: UNUSABLE WITH 80 USERS (" + "; ".join(flags) + ")")
    elif navail < 9:
        o.p(f"R12-5 verdict: PENDING ({navail}/9 checks available)")
    else:
        o.p("R12-5 verdict: WITHDRAW (sentence replaced by numbers)")


def rule6(o, C, cm):
    o.p("== R12-6 FlowSpec install latency: fsanyd2 - fsany, pablip - fsanyd2")
    wins = navail = 0
    for s in DELAY_S:
        d2, fa, pa = lab("r12d", s, "fsanyd2"), lab("r12a", s, "fsany"), lab("r12a", s, "pablip")
        miss = C.missing([d2, fa, pa])
        if miss:
            skip(o, f"R12-6 {s}", miss)
            continue
        navail += 1
        r1 = C.use(d2, fa, "R12-6")
        o.p(f"   {s:8s} fsanyd2-fsany   {fmt(r1)} -> {verdict3(r1)}")
        dline(o, C, d2, fa, "fsanyd2", "fsany")
        r2 = C.use(pa, d2, "R12-6")
        wins += win(r2)
        o.p(f"   {s:8s} pablip-fsanyd2  {fmt(r2)} -> {verdict3(r2)}")
        dline(o, C, pa, d2, "pablip", "fsanyd2")
    o.p(f"   pablip - fsanyd2 wins in {wins} of {navail} available cases (6 registered)")
    if wins >= 3:
        o.p(f"R12-6 verdict: ADD QUALIFIER ({wins}/6)")
    elif navail < 6:
        o.p(f"R12-6 verdict: PENDING ({navail}/6 cases complete; {wins} wins so far)")
    else:
        o.p(f"R12-6 verdict: NO QUALIFIER ({wins}/6)")


def holm(C, path, o):
    fam_all = sorted(C.family.values(), key=lambda f: (f["A"], f["B"]))
    fam, dropped = [], []
    for f in fam_all:
        a, b = C.d.col(f["A"], "aw_legit_mbps"), C.d.col(f["B"], "aw_legit_mbps")
        common = a.keys() & b.keys()
        if common and all(a[s] == b[s] for s in common):
            dropped.append(f)
        else:
            fam.append(f)
    o.p(f"== Holm family: {len(fam_all)} distinct contrasts; dropped {len(dropped)} with identical aw_legit on every seed"
        + ("".join(f"\n   dropped {f['A']}-{f['B']}" for f in dropped)))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R12-1..R12-6 "
             f"({len(dropped)} contrasts with identical aw_legit on every seed removed); alpha 0.05"]
    lines += [f"# dropped (identical aw_legit on every seed): {f['A']}-{f['B']}" for f in dropped]
    lines.append("# id (rules) | estimate [95% CI] | raw p | Holm p | survives")
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-12 family: {k} of {m} significant after adjustment")


# ---------------------------------------------------------------- onset (descriptive)
def first_onset(cell_mean, none_mean, times):
    """First sample time at which the cell's mean attack throughput is below half of None's; inf if never."""
    # same definition as round 10: samples after 10 s (t >= 10.5) where None delivers at least 1 Mb/s
    cond = (cell_mean < 0.5 * none_mean) & (none_mean >= 1.0) & (times >= 10.5)
    first = cond.argmax(axis=-1)
    return np.where(cond.any(axis=-1), times[first], np.inf)


def fnum(v):
    return f"{v:.6g}"


def onset(d, path, o):
    o.p("== onset (descriptive): first common sample t >= 10.5 s (None >= 1 Mb/s) with mean attack throughput < 0.5 x None's; "
        f"seed-bootstrap 95% CI ({N_BOOT} resamples, seed 0)")
    if not d.ts_files:
        o.p("   skipped (no time series; run without --aw-csv to compute it)")
        return
    want = {}
    for tag in RAMP_TAGS:
        for s in RAMP_S:
            pfx = "r12p" + tag
            none = lab(pfx, s, "none")
            if not d.complete(none):
                skip(o, f"onset {tag} {s}", [none])
                continue
            ds = [x for x in ONSET_PAIRS if d.complete(lab(pfx, s, x))]
            miss = [lab(pfx, s, x) for x in ONSET_PAIRS if not d.complete(lab(pfx, s, x))]
            if miss:
                skip(o, f"onset {tag} {s} (those designs)", miss)
            want[(tag, s)] = [none] + [lab(pfx, s, x) for x in ds]
    wl = {l for v in want.values() for l in v}
    atk = defaultdict(lambda: defaultdict(dict))
    for ts in d.ts_files:
        with open(ts, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                l = r["scenario"]
                if l not in wl:
                    continue
                t = float(r["time_s"])
                if 10.0 <= t <= HI:
                    atk[l][int(r["seed"])][round(t, 3)] = float(r["attack_mbps"])

    def mat(l, times):
        return np.array([[atk[l][sd][t] for t in times] for sd in SEEDS])

    rows = []
    for (tag, s), cells in want.items():
        none = cells[0]
        # one resample index matrix per (tag, scenario), shared by None and every design (paired resampling)
        idx = np.random.RandomState(0).randint(0, len(SEEDS), size=(N_BOOT, len(SEEDS)))
        res = {}
        for l in cells[1:]:
            times = sorted(set.intersection(*[set(atk[c][sd]) for c in (none, l) for sd in SEEDS]))
            if not times:
                skip(o, f"onset {l}", [l])
                continue
            tt = np.array(times)
            mn, mc = mat(none, times), mat(l, times)
            point = float(first_onset(mc.mean(axis=0), mn.mean(axis=0), tt))
            boot = first_onset(mc[idx].mean(axis=1), mn[idx].mean(axis=1), tt)
            # discrete onset times (inf = no onset): 'lower'/'higher' avoid interpolating across inf
            lo = float(np.percentile(boot, 2.5, method="lower"))
            hi = float(np.percentile(boot, 97.5, method="higher"))
            design = parse(l)[2]
            res[design] = (point, lo, hi)
            rows.append({"tag": tag, "scenario": s, "design": design, "onset": point, "lo": lo, "hi": hi})
        if not res:
            continue
        o.p(f"   {tag} {s}: " + ", ".join(f"{x} {('%.1f' % v[0]) if math.isfinite(v[0]) else 'none'} "
                                          f"[{v[1]:.1f}, {v[2]:.1f}]" for x, v in res.items()))
        pairs = []
        names = [x for x in ONSET_PAIRS if x in res]
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                (pa, la, ha), (pb, lb, hb) = res[a], res[b]
                if ha < lb:
                    pairs.append(f"{a} reacts sooner than {b} ({pa:g} [{la:g}, {ha:g}] vs {pb:g} [{lb:g}, {hb:g}])")
                elif hb < la:
                    pairs.append(f"{b} reacts sooner than {a} ({pb:g} [{lb:g}, {hb:g}] vs {pa:g} [{la:g}, {ha:g}])")
        o.p(f"   {tag} {s}: design pairs with non-overlapping onset CIs: " + ("; ".join(pairs) if pairs else "none"))
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["tag", "scenario", "design", "onset", "lo", "hi"])
        w.writeheader()
        for r in rows:
            w.writerow({k: (fnum(v) if isinstance(v, float) else v) for k, v in r.items()})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round12")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    exp = expected_cells()
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r12] {len(incomplete)} of {len(exp)} expected cells lack seeds 1901-1930: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = sorted(l for l in d.rows if l in set(exp))
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round12_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
            keys = ["scenario", "seed", "n_samples", "n_delay_samples", "aw_legit_mbps", "aw_attack_mbps",
                    "aw_legit_delay_ms", "aw_legit_delay_bw_ms"]
            w = csv.DictWriter(fh, keys, extrasaction="ignore")
            w.writeheader()
            for (l, s) in sorted(d.aw):
                if l in d.rows:
                    w.writerow(d.aw[(l, s)])
    cm = {}
    for l in labels:
        m, h = mci(d.cdr(l).values())
        legit, atk = d.col(l, "aw_legit_mbps"), d.col(l, "aw_attack_mbps")
        dly = d.col(l, "aw_legit_delay_ms")
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "aw_legit_mean": st.mean(legit.values()) if legit else math.nan,
                 "aw_attack_mean": st.mean(atk.values()) if atk else math.nan,
                 "aw_delay_mean": st.mean(dly.values()) if dly else math.nan}
    with open(os.path.join(a.out_dir, "p1_round12_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "aw_legit_mean", "aw_attack_mean",
                                "aw_delay_mean"])
        w.writeheader()
        for l in labels:
            w.writerow({k: (f"{v:.8g}" if isinstance(v, float) else v) for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 12: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    C = Contrasts(d)
    holds = rule1(o, C, cm)
    rule2(o, C, cm, holds)
    rule3(o, C, cm)
    rule4(o, C, cm)
    rule5(o, C, cm)
    rule6(o, C, cm)
    holm(C, os.path.join(a.out_dir, "p1_round12_holm.txt"), o)
    onset(d, os.path.join(a.out_dir, "p1_round12_onset.csv"), o)
    with open(os.path.join(a.out_dir, "p1_round12_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
