"""p1_round11_analysis.py - round 11 of paper 1: per-cell statistics, rules R11-1..R11-3, Holm, onset (descriptive).

Spec: docs/plans/2026-12-03-p1-round11.md (sections 1-3). 183 cells x 30 seeds (1801-1830); runner tools/run_p1_round11.sh;
labels r11k_<scen>_<design> (core1/core2), r11r_<scen>_pablip_rs<k> (reps), r11u_<uscen>_<design> (users80).

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round11_attackwindow.csv). Attack window (10, 18].
Outputs (--out-dir): p1_round11_cells.csv, p1_round11_rules.txt, p1_round11_holm.txt, p1_round11_onset.csv,
    lab7_round11_attackwindow.csv (when computed from time series); stdout = full report.

CDR_s = 1 - aw_legit(cell, s) / aw_legit(ref, s), ref r11k_base_none (core, reps) or r11u_ubase_none (users80);
paired contrasts with 95% t CI; wins: CI < 0; loses: CI > 0; equal: 90% CI inside [-0.02, 0.02].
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

SEEDS = list(range(1801, 1831))
HI = 18.0
MARGIN = 0.02
D9S = ["none", "fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip"]
D12 = D9S + ["fs1k", "fsany1k", "pablip1k"]
XS = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "fs1k", "fsany1k", "b2ip"]
R1_S = ["dist", "distz", "oog40p", "oog50p"]
CORE1_S = R1_S
CORE2_S = ["oog40", "evade", "split15", "split30"]
R2_S = R1_S + CORE2_S
R3_S = ["dist", "oog40p", "oog40", "evade", "split15"]
R3_D = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip"]
USERS1_S = ["udist", "uoog40p"]
USERS2_S = ["uoog40", "uevade", "usplit15"]
ONSET_PAIRS = ["flowspec", "fsany", "fs1k", "fsany1k", "pablip", "pablip1k"]
N_BOOT = 2000


def lab(pfx, s, d):
    return f"{pfx}_{s}_{d}"


def parse(label):
    pfx, scen, design = label.split("_", 2)
    return pfx, scen, design


def ref_of(label):
    return "r11u_ubase_none" if label.startswith("r11u_") else "r11k_base_none"


def expected_cells():
    cells = [lab("r11k", "base", "none")]
    cells += [lab("r11k", s, d) for s in CORE1_S + CORE2_S for d in D12]
    cells += [lab("r11r", s, f"pablip_rs{k}") for s in R1_S for k in range(2, 12)]
    cells += [lab("r11u", "ubase", "none")]
    cells += [lab("r11u", s, d) for s in USERS1_S + USERS2_S for d in D9S]
    # addendum R11-4 (plan section 5): udistz x D9S and udistz x pablip_rs{2..11}, seed-split prefixes p0..p5
    cells += [lab("r11u", "udistz", d) for d in D9S]
    cells += [lab("r11u", "udistz", f"pablip_rs{k}") for k in range(2, 12)]
    return cells


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files:
            raise SystemExit(f"[r11] no summary files match {prefix}_*_summary.csv")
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
                if v not in ("", None):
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
        raise SystemExit("[r11] no paired seeds")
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


# ---------------------------------------------------------------- rules
def rule1(o, C, cm):
    o.p("== R11-1 forest replicates (single-port floods): pablip - X (X in X_s), rs_k - B_s (k=2..11)")
    res = {}
    for s in R1_S:
        prim = lab("r11k", s, "pablip")
        miss = C.missing([prim] + [lab("r11k", s, x) for x in XS])
        if miss:
            skip(o, f"R11-1 {s}", miss)
            continue
        beaten = {}
        for x in XS:
            r = C.use(prim, lab("r11k", s, x), "R11-1")
            beaten[x] = r
            o.p(f"   {s:7s} pablip-{x:9s} {fmt(r)} -> {verdict3(r)}")
        b = min(XS, key=lambda x: cm[lab("r11k", s, x)]["cdr_mean"])
        o.p(f"   {s}: B_s = {b} (mean CDR {cm[lab('r11k', s, b)]['cdr_mean']:.4f}); primary pablip mean CDR "
            f"{cm[prim]['cdr_mean']:.4f}")
        allw = all(win(r) for r in beaten.values())
        k = nlose = navail = 0
        for i in range(2, 12):
            rl = lab("r11r", s, f"pablip_rs{i}")
            if C.missing([rl]):
                skip(o, f"R11-1 {s} rs{i}", [rl])
                continue
            navail += 1
            r = C.use(rl, lab("r11k", s, b), "R11-1")
            k += win(r)
            nlose += lose(r)
            o.p(f"   {s:7s} rs{i:<2d} - {b:9s} {fmt(r)} -> {verdict3(r)}  (rs{i} mean CDR {cm[rl]['cdr_mean']:.4f})")
        o.p(f"   {s}: replicates winning vs {b} {k}/{navail}; losing to {b}: {nlose}/{navail}")
        if navail < 10:
            o.p(f"R11-1 [{s}] verdict: PENDING (only {navail}/10 replicates complete); pablip beats all X: "
                f"{'yes' if allw else 'no'}")
        elif allw and k >= 8:
            o.p(f"R11-1 [{s}] verdict: BEATS-ALL (pablip wins vs all {len(XS)} baselines; {k}/10 replicates win)")
        elif allw:
            o.p(f"R11-1 [{s}] verdict: FOREST-DEPENDENT ({k}/10)")
        else:
            o.p(f"R11-1 [{s}] verdict: NO CLAIM (not beaten: "
                + ", ".join(f"{x} {verdict3(r)}" for x, r in beaten.items() if not win(r)) + ")")
        res[s] = (allw, k)
    return res


R4_X = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip"]


def rule4(o, C, cm):
    """Addendum R11-4: the distz claim with 80 mostly-TCP users (post hoc to R11-3, plan section 5)."""
    o.p("== R11-4 (addendum, post hoc to R11-3) distz with 80 users: pablip - X, rs_k - B")
    prim = lab("r11u", "udistz", "pablip")
    miss = C.missing([prim] + [lab("r11u", "udistz", x) for x in R4_X])
    if miss:
        skip(o, "R11-4", miss)
        return
    beaten = {}
    for x in R4_X:
        r = C.use(prim, lab("r11u", "udistz", x), "R11-4")
        beaten[x] = r
        o.p(f"   udistz  pablip-{x:9s} {fmt(r)} -> {verdict3(r)}")
    b = min(R4_X, key=lambda x: cm[lab("r11u", "udistz", x)]["cdr_mean"])
    o.p(f"   udistz: B = {b} (mean CDR {cm[lab('r11u', 'udistz', b)]['cdr_mean']:.4f}); pablip mean CDR "
        f"{cm[prim]['cdr_mean']:.4f}")
    allw = all(win(r) for r in beaten.values())
    k = navail = 0
    for i in range(2, 12):
        rl = lab("r11u", "udistz", f"pablip_rs{i}")
        if C.missing([rl]):
            skip(o, f"R11-4 rs{i}", [rl])
            continue
        navail += 1
        r = C.use(rl, lab("r11u", "udistz", b), "R11-4")
        k += win(r)
        o.p(f"   udistz  rs{i:<2d} - {b:9s} {fmt(r)} -> {verdict3(r)}  (rs{i} mean CDR {cm[rl]['cdr_mean']:.4f})")
    if navail < 10:
        o.p(f"R11-4 verdict: PENDING ({navail}/10 replicates)")
    elif allw and k >= 8:
        o.p(f"R11-4 verdict: CLAIM HOLDS WITH 80 USERS (pablip beats all {len(R4_X)}; {k}/10 replicates win)")
    elif allw:
        o.p(f"R11-4 verdict: FOREST-DEPENDENT WITH 80 USERS ({k}/10)")
    else:
        o.p("R11-4 verdict: RESTRICTED TO 3 LIGHT USERS (not beaten: "
            + ", ".join(f"{x} {verdict3(r)}" for x, r in beaten.items() if not win(r)) + ")")


def rule2(o, C):
    o.p("== R11-2 FlowSpec trigger and any-port rule")
    for s in R2_S:
        pairs = [("pablip", "flowspec"), ("pablip", "fsany"), ("pablip1k", "fs1k"), ("pablip1k", "fsany1k")]
        miss = C.missing([lab("r11k", s, x) for p in pairs for x in p])
        if miss:
            skip(o, f"R11-2 {s}", miss)
        else:
            rs = {}
            for a, b in pairs:
                r = C.use(lab("r11k", s, a), lab("r11k", s, b), "R11-2")
                rs[f"{a}-{b}"] = r
                o.p(f"   {s:7s} {a}-{b:8s} {fmt(r)} -> {verdict3(r)}")
            if all(win(r) for r in rs.values()):
                o.p(f"R11-2 [{s}] verdict: BEATS-FLOWSPEC")
            elif win(rs["pablip-flowspec"]):
                names = [n for n, r in rs.items() if not win(r)]
                o.p(f"R11-2 [{s}] verdict: VARIANT-DEPENDENT: {', '.join(names)}")
            else:
                o.p(f"R11-2 [{s}] verdict: NO CLAIM")
        for x in ("fs1k", "fsany"):
            ls = [lab("r11k", s, x), lab("r11k", s, "flowspec")]
            miss = C.missing(ls)
            if miss:
                skip(o, f"R11-2 {s} {x}-flowspec", miss)
                continue
            r = C.use(ls[0], ls[1], "R11-2")
            o.p(f"   {s:7s} {x}-flowspec {fmt(r)} -> {verdict3(r)}")


def rule3(o, C, cm):
    o.p("== R11-3 80 mostly-TCP users at ~50% load: does the 3-user recommendation transfer?")
    transfer = {}
    for s in R3_S:
        u = "u" + s
        cl = [lab("r11k", s, x) for x in R3_D]
        ul = [lab("r11u", u, x) for x in R3_D]
        miss = C.missing(cl + ul)
        if miss:
            skip(o, f"R11-3 {s}", miss)
            continue
        o.p(f"   {s}: mean CDR [95% CI]   design     3 users                      80 users")
        for x in R3_D:
            c3, c80 = cm[lab("r11k", s, x)], cm[lab("r11u", u, x)]
            o.p(f"      {x:9s} {c3['cdr_mean']:+.4f} [{c3['cdr_lo']:+.4f}, {c3['cdr_hi']:+.4f}]   "
                f"{c80['cdr_mean']:+.4f} [{c80['cdr_lo']:+.4f}, {c80['cdr_hi']:+.4f}]")
        best3 = min(R3_D, key=lambda x: cm[lab("r11k", s, x)]["cdr_mean"])
        bestu = min(R3_D, key=lambda x: cm[lab("r11u", u, x)]["cdr_mean"])
        for x in R3_D:
            if x != "pablip":
                r = C.use(lab("r11u", u, "pablip"), lab("r11u", u, x), "R11-3")
                o.p(f"   {u:9s} pablip-{x:8s} {fmt(r)} -> {verdict3(r)}")
        w = {bestu}
        for x in R3_D:
            if x == bestu:
                continue
            r = C.use(lab("r11u", u, bestu), lab("r11u", u, x), "R11-3")
            if not win(r):
                w.add(x)
            o.p(f"   {u:9s} bestU({bestu})-{x:8s} {fmt(r)} -> {'not significantly better' if not win(r) else 'significantly better'}")
        if best3 != bestu:
            r = C.use(lab("r11u", u, best3), lab("r11u", u, bestu), "R11-3")
            o.p(f"   {u:9s} best3({best3})-bestU({bestu}) {fmt(r)} -> {verdict3(r)}")
        t = best3 in w
        transfer[s] = t
        o.p(f"R11-3 [{s}] best3 = {best3}; bestU = {bestu}; W = {{{', '.join(x for x in R3_D if x in w)}}}; "
            f"transfers: {'yes' if t else 'no'}")
    if len(transfer) == len(R3_S):
        n = sum(transfer.values())
        fails = [s for s in R3_S if not transfer[s]]
        o.p(f"R11-3 verdict: {'PASS' if n >= 4 else 'FAIL'} ({n}/5 transfer)"
            + (f"; do not transfer: {', '.join(fails)}" if fails else ""))
    else:
        o.p(f"R11-3 verdict: PENDING ({len(transfer)}/5 scenarios complete; transfer so far "
            f"{sum(transfer.values())}/{len(transfer)})")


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
    o.p(f"== Holm family: {len(fam_all)} distinct contrasts; dropped {len(dropped)} identical by construction"
        + ("".join(f"\n   dropped {f['A']}-{f['B']}" for f in dropped)))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R11-1..R11-3 "
             f"({len(dropped)} identical-by-construction contrasts removed); alpha 0.05",
             "# id (rules) | estimate [95% CI] | raw p | Holm p | survives"]
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-11 family: {k} of {m} significant after adjustment")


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
    o.p("== onset (descriptive): first 0.5 s sample t >= 10.5 s (None >= 1 Mb/s) with mean attack throughput < 0.5 x None's; "
        f"seed-bootstrap 95% CI ({N_BOOT} resamples, seed 0)")
    if not d.ts_files:
        o.p("   skipped (no time series; run without --aw-csv to compute it)")
        return
    want = {}
    for s in R2_S:
        none = lab("r11k", s, "none")
        if not d.complete(none):
            skip(o, f"onset {s}", [none])
            continue
        ds = [x for x in D12 if x != "none" and d.complete(lab("r11k", s, x))]
        miss = [lab("r11k", s, x) for x in D12 if x != "none" and not d.complete(lab("r11k", s, x))]
        if miss:
            skip(o, f"onset {s} (those designs)", miss)
        want[s] = [none] + [lab("r11k", s, x) for x in ds]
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
    for s, cells in want.items():
        none = cells[0]
        # one resample index matrix per scenario, shared by None and every design (paired resampling)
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
            rows.append({"scenario": s, "design": design, "onset": point, "lo": lo, "hi": hi})
        if not res:
            continue
        o.p(f"   {s}: " + ", ".join(f"{x} {('%.1f' % v[0]) if math.isfinite(v[0]) else 'none'} "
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
        o.p(f"   {s}: design pairs with non-overlapping onset CIs: " + ("; ".join(pairs) if pairs else "none"))
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["scenario", "design", "onset", "lo", "hi"])
        w.writeheader()
        for r in rows:
            w.writerow({k: (fnum(v) if isinstance(v, float) else v) for k, v in r.items()})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round11")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    exp = expected_cells()
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r11] {len(incomplete)} of {len(exp)} expected cells lack seeds 1801-1830: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = sorted(l for l in d.rows if l in set(exp))
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round11_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "aw_legit_mean": st.mean(legit.values()) if legit else math.nan,
                 "aw_attack_mean": st.mean(atk.values()) if atk else math.nan}
    with open(os.path.join(a.out_dir, "p1_round11_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "aw_legit_mean", "aw_attack_mean"])
        w.writeheader()
        for l in labels:
            w.writerow({k: (f"{v:.8g}" if isinstance(v, float) else v) for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 11: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    C = Contrasts(d)
    rule1(o, C, cm)
    rule2(o, C)
    rule3(o, C, cm)
    rule4(o, C, cm)
    holm(C, os.path.join(a.out_dir, "p1_round11_holm.txt"), o)
    onset(d, os.path.join(a.out_dir, "p1_round11_onset.csv"), o)
    with open(os.path.join(a.out_dir, "p1_round11_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
