"""p1_round27_analysis.py - campaign 27 of paper 1: delay only on the network-wide copies of per-router rules.

Spec: docs/plans/2026-12-09-p1-round27.md. 34 cells x 30 seeds (3121-3150); runner tools/run_p1_round27.sh.
Derived from tools/p1_round26_analysis.py.
Attack-window metrics as tools/p1_round23_analysis.py (imported: compute_aw, window (10, 18]); CDR paired by seed against
r27k_<pop>base_none. Contrasts: mean and 95% t interval (one-sided 0.975 bounds), one-sided t test in the rule's direction,
Holm over all registered contrasts (familywise 0.025).
    ni : H0 delta >= +0.02 (holds if upper bound <= +0.02)
    lt0: H0 delta >= 0     (holds if upper bound < 0)
Outputs (--out-dir, default results/p1): p1_round27_cells.csv, p1_round27_rules.txt, lab7_round27_attackwindow.csv.
Usage: python tools/p1_round27_analysis.py [--prefix results/p1/lab7_round27] [--selfcheck]
"""
import argparse
import csv
import glob
import math
import os
import statistics as st
import sys
from collections import defaultdict

from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402
import p1_round23_analysis as R23  # noqa: E402

SEEDS = list(range(3121, 3151))
WIN_HI = 18.0
MARGIN = 0.02
ALPHA = 0.025
POPS = ["u", "v"]
HB = ["none"]
HA = ["fsany_S", "fsany_S_d1", "fsany_S_d2", "fsany_Pgh5", "fsany_Pgh5_d1", "fsany_Pgh5_d2", "fsany_Pgh5_r1", "fsany_Pgh5_r2"]
EXPECTED = []
for _p in POPS:
    EXPECTED += [f"r27k_{_p}base_{d}" for d in HB]
    for _f in ("dist", "split15"):
        EXPECTED += [f"r27k_{_p}{_f}_{d}" for d in HA]


def L(p, f, d):
    return f"r27k_{p}{f}_{d}"


def ref_of(label):
    return f"r27k_{label.split('_')[1][0]}base_none"


def load(prefix):
    rows = defaultdict(dict)
    bins = defaultdict(list)
    exp, sd = set(EXPECTED), set(SEEDS)
    for f in sorted(glob.glob(prefix + "_*_summary.csv")):
        for r in csv.DictReader(open(f, newline="", encoding="utf-8")):
            if r["scenario"] in exp and int(r["seed"]) in sd:
                rows[r["scenario"]][int(r["seed"])] = r
        for r in csv.DictReader(open(f.replace("_summary.csv", "_timeseries.csv"), newline="", encoding="utf-8")):
            l, s = r["scenario"], int(r["seed"])
            if l not in exp or s not in sd:
                continue
            t = float(r["time_s"])
            if not AWM.in_window(t, AWM.WIN_LO, WIN_HI):
                continue
            g = r.get("legit_goodput_mbps")
            bins[(l, s)].append((t, float(r["legit_mbps"]), float(r["attack_mbps"]), float(r["legit_delay_ms"]),
                                 float(g) if g not in (None, "") else None))
    refmap = {k: {round(x[0], 6): x[1] for x in b} for k, b in bins.items() if k[0] == ref_of(k[0])}
    aw = {}
    for (l, s), b in bins.items():
        b.sort()
        aw[(l, s)] = R23.compute_aw(b, refmap.get((ref_of(l), s)))
    return rows, aw, bins


def metric(rows, aw, label, kind):
    """{seed: value}: 'cdr' (attack window), 'onset', 'steady', 'wloss' (whole run), all 1 - x/x_ref."""
    ref = ref_of(label)
    out = {}
    for s in SEEDS:
        if kind == "wloss":
            if s in rows[label] and s in rows[ref]:
                a, b = float(rows[label][s]["legit_throughput_mbps"]), float(rows[ref][s]["legit_throughput_mbps"])
                if b:
                    out[s] = 1 - a / b
            continue
        col = {"cdr": "aw_legit_mbps", "onset": "onset_legit_mbps", "steady": "steady_legit_mbps"}[kind]
        if (label, s) in aw and (ref, s) in aw:
            a, b = aw[(label, s)][col], aw[(ref, s)][col]
            if a is not None and b:
                out[s] = 1 - a / b
    return out


def ci(v):
    v = list(v)
    if len(v) < 2:
        return (v[0] if v else math.nan), 0.0
    return st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def pone(diffs, null):
    """One-sided p of H0 delta >= null against delta < null."""
    n = len(diffs)
    m, sd = st.mean(diffs), st.stdev(diffs)
    if sd == 0:
        return 0.0 if m < null else 1.0
    return float(stats.t.cdf((m - null) / (sd / math.sqrt(n)), n - 1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round27")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    rows, aw, bins = load(a.prefix)
    incomplete = [l for l in EXPECTED if not all(s in rows[l] and (l, s) in aw for s in SEEDS)]
    if a.selfcheck:
        print(f"[r27] expected {len(EXPECTED)} cells; complete {len(EXPECTED) - len(incomplete)}; incomplete {len(incomplete)}")
        return
    if incomplete:
        raise SystemExit(f"[r27] incomplete cells ({len(incomplete)}): {', '.join(incomplete[:8])} ...")

    out = []

    def p(s=""):
        print(s)
        out.append(s)

    def diff(A, B, kind="cdr"):
        ma, mb = metric(rows, aw, A, kind), metric(rows, aw, B, kind)
        d = [ma[s] - mb[s] for s in SEEDS if s in ma and s in mb]
        m, h = ci(d)
        return {"d": d, "m": m, "lo": m - h, "hi": m + h}

    def cellv(A, kind="cdr"):
        d = list(metric(rows, aw, A, kind).values())
        m, h = ci(d)
        return {"d": d, "m": m, "lo": m - h, "hi": m + h}

    fam = []   # (rule, tag, p, holds)

    def test(rule, tag, r, mode):
        null = MARGIN if mode == "ni" else 0.0
        holds = r["hi"] <= MARGIN if mode == "ni" else r["hi"] < 0
        pv = pone(r["d"], null)
        if all(x == 0 for x in r["d"]):   # identical on every seed: verdict from the bounds, kept out of Holm (as campaign 23)
            p(f"   {tag:44s} identical on every seed (difference 0) -> {'holds' if holds else 'fails'} (not in Holm)")
            return holds
        fam.append((rule, tag, pv, holds))
        p(f"   {tag:44s} {r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p[{mode}]={pv:.3g} n={len(r['d'])} -> "
          f"{'holds' if holds else 'fails'}")
        return holds

    def verdict(rule, oks, text):
        k = sum(oks)
        p(f"{rule} verdict: {text}: {'HOLDS' if k == len(oks) else 'FAILS'} ({k}/{len(oks)})")

    p(f"== campaign 27: {len(EXPECTED)} cells x {len(SEEDS)} seeds complete; window (10, {WIN_HI:g}] s; CDR paired by seed "
      "against <pop>base_none")
    p("== R27-1 split15: fsany_S_d1 - fsany_Pgh5_r1 upper < 0")
    verdict("R27-1", [test("R27-1", f"{q}split15 S_d1-Pgh5_r1", diff(L(q, "split15", "fsany_S_d1"), L(q, "split15", "fsany_Pgh5_r1")), "lt0")
                      for q in POPS], "one detector 1 s late beats per-router rules whose network-wide copies are 1 s late")
    p("== R27-2 split15: fsany_S_d2 - fsany_Pgh5_r2 upper < 0")
    verdict("R27-2", [test("R27-2", f"{q}split15 S_d2-Pgh5_r2", diff(L(q, "split15", "fsany_S_d2"), L(q, "split15", "fsany_Pgh5_r2")), "lt0")
                      for q in POPS], "one detector 2 s late beats per-router rules whose network-wide copies are 2 s late")
    p("== R27-3 dist: fsany_S_d1 - fsany_Pgh5_r1 non-inferior (upper <= +0.02)")
    verdict("R27-3", [test("R27-3", f"{q}dist S_d1-Pgh5_r1", diff(L(q, "dist", "fsany_S_d1"), L(q, "dist", "fsany_Pgh5_r1")), "ni")
                      for q in POPS], "one detector 1 s late is within 0.02 of per-router rules with 1 s late copies on the 30 x 2 flood")


    # Holm
    p("== Holm (one-sided, familywise 0.025) over the registered contrasts")
    order = sorted(range(len(fam)), key=lambda i: fam[i][2])
    m = len(fam)
    surv = [False] * m
    for rank, i in enumerate(order):
        if fam[i][2] <= ALPHA / (m - rank):
            surv[i] = True
        else:
            break
    for i in order:
        r, t, pv, h = fam[i]
        p(f"   {r} {t:40s} p={pv:.3g} holm={'yes' if surv[i] else 'no'} (holds {h})")
    p(f"   {sum(surv)} of {m} survive")

    # reported
    p("== Reported (not registered): the three delay models on one seed block")
    for q in POPS:
        for f in ("dist", "split15"):
            for A, B in (("fsany_S", "fsany_Pgh5"),
                         ("fsany_S_d1", "fsany_Pgh5"), ("fsany_S_d1", "fsany_Pgh5_r1"), ("fsany_S_d1", "fsany_Pgh5_d1"),
                         ("fsany_S_d2", "fsany_Pgh5"), ("fsany_S_d2", "fsany_Pgh5_r2"), ("fsany_S_d2", "fsany_Pgh5_d2"),
                         ("fsany_S_d1", "fsany_S"), ("fsany_S_d2", "fsany_S"),
                         ("fsany_Pgh5_r1", "fsany_Pgh5"), ("fsany_Pgh5_r2", "fsany_Pgh5"),
                         ("fsany_Pgh5_d1", "fsany_Pgh5_r1"), ("fsany_Pgh5_d2", "fsany_Pgh5_r2")):
                r = diff(L(q, f, A), L(q, f, B))
                p(f"   {q}{f:8s} {A}-{B:14s} {r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}]")
    p("== Post hoc diagnostic: first mitigation time, never, attack over (15, 18] s")
    for q in POPS:
        for d in HA:
            l = L(q, "split15", d)
            fm = [float(rows[l][s]["first_mitigate_time"]) for s in SEEDS]
            acted = [x for x in fm if x >= 0]
            late = []
            for s in SEEDS:
                v = [b[2] for b in bins[(l, s)] if 15.0 < b[0] <= 18.0]
                late.append(sum(v) / len(v) if v else math.nan)
            p(f"   {l:30s} first median {st.median(acted) if acted else '-'} never {sum(x < 0 for x in fm)} "
              f"attack<1 Mb/s {sum(x < 1 for x in late)} of 30")


    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "onset_cdr_mean", "steady_cdr_mean", "wloss_mean", "wloss_lo",
            "wloss_hi", "aw_attack_mean", "aw_delay_mean", "drop_runs"]
    with open(os.path.join(a.out_dir, "p1_round27_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        p("== cells: CDR [CI] onset steady | whole-run loss | runs with user drops")
        for l in EXPECTED:
            c, wl = cellv(l), cellv(l, "wloss")
            on, sd = st.mean(metric(rows, aw, l, "onset").values()), st.mean(metric(rows, aw, l, "steady").values())
            atk = st.mean(aw[(l, s)]["aw_attack_mbps"] for s in SEEDS)
            dl = [aw[(l, s)]["aw_legit_delay_ms"] for s in SEEDS if aw[(l, s)]["aw_legit_delay_ms"] is not None]
            dr = sum(float(rows[l][s]["legit_drops_by_mitigation"]) > 0 for s in SEEDS)
            w.writerow([l, len(SEEDS)] + [f"{x:.8g}" for x in (c["m"], c["lo"], c["hi"], on, sd, wl["m"], wl["lo"], wl["hi"],
                                                                atk, st.mean(dl) if dl else math.nan)] + [dr])
            p(f"   {l:30s} {c['m']:.4f} [{c['lo']:.4f}, {c['hi']:.4f}] {on:.3f} {sd:.3f} | {wl['m']:.4f} | {dr}")
    with open(os.path.join(a.out_dir, "lab7_round27_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        keys = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "onset_legit_mbps", "steady_legit_mbps", "outage_frac"]
        w.writerow(["scenario", "seed"] + keys)
        for l in EXPECTED:
            for s in SEEDS:
                w.writerow([l, s] + ["" if aw[(l, s)][k] is None else f"{aw[(l, s)][k]:.10g}" for k in keys])
    with open(os.path.join(a.out_dir, "p1_round27_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
