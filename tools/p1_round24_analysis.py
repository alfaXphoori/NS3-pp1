"""p1_round24_analysis.py - campaign 24 of paper 1: rule hold-down under 7:1:1:1 split detection.

Spec: docs/plans/2026-12-09-p1-round24.md. 38 cells x 30 seeds (3031-3060); runner tools/run_p1_round24.sh.
Attack-window metrics as tools/p1_round23_analysis.py (imported: compute_aw, window (10, 18]); CDR paired by seed against
r24h_<pop>base_none. Contrasts: mean and 95% t interval (one-sided 0.975 bounds), one-sided t test in the rule's direction,
Holm over all registered contrasts (familywise 0.025).
    ni : H0 delta >= +0.02 (holds if upper bound <= +0.02)
    lt0: H0 delta >= 0     (holds if upper bound < 0)
Outputs (--out-dir, default results/p1): p1_round24_cells.csv, p1_round24_rules.txt, lab7_round24_attackwindow.csv.
Usage: python tools/p1_round24_analysis.py [--prefix results/p1/lab7_round24] [--selfcheck]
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

SEEDS = list(range(3031, 3061))
WIN_HI = 18.0
MARGIN = 0.02
ALPHA = 0.025
POPS = ["u", "v"]
HB = ["none", "fsany_P", "fsany_Pg", "fsany_Ph5", "fsany_Pgh5"]
HA = ["none", "fsany_S", "fsany_Sh5", "fsany_P", "fsany_Pg", "fsany_Ph5", "fsany_Pgh5"]
EXPECTED = []
for _p in POPS:
    EXPECTED += [f"r24h_{_p}base_{d}" for d in HB]
    for _f in ("dist", "split15"):
        EXPECTED += [f"r24h_{_p}{_f}_{d}" for d in HA]


def L(p, f, d):
    return f"r24h_{p}{f}_{d}"


def ref_of(label):
    return f"r24h_{label.split('_')[1][0]}base_none"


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
    ap.add_argument("--prefix", default="results/p1/lab7_round24")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    rows, aw, bins = load(a.prefix)
    incomplete = [l for l in EXPECTED if not all(s in rows[l] and (l, s) in aw for s in SEEDS)]
    if a.selfcheck:
        print(f"[r24] expected {len(EXPECTED)} cells; complete {len(EXPECTED) - len(incomplete)}; incomplete {len(incomplete)}")
        return
    if incomplete:
        raise SystemExit(f"[r24] incomplete cells ({len(incomplete)}): {', '.join(incomplete[:8])} ...")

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

    p(f"== campaign 24: {len(EXPECTED)} cells x {len(SEEDS)} seeds complete; window (10, {WIN_HI:g}] s; CDR paired by seed "
      "against <pop>base_none")
    p("== R24-1 split15: fsany_Pgh5 - fsany_S non-inferior (upper <= +0.02)")
    verdict("R24-1", [test("R24-1", f"{q}split15 Pgh5-S", diff(L(q, "split15", "fsany_Pgh5"), L(q, "split15", "fsany_S")), "ni")
                      for q in POPS], "network-wide rules with a 5-window hold-down are non-inferior to one detector")
    p("== R24-2 split15: fsany_Pgh5 - fsany_Pg upper < 0")
    verdict("R24-2", [test("R24-2", f"{q}split15 Pgh5-Pg", diff(L(q, "split15", "fsany_Pgh5"), L(q, "split15", "fsany_Pg")), "lt0")
                      for q in POPS], "the hold-down lowers network-wide rules' CDR")
    p("== R24-3 split15: fsany_Ph5 - fsany_P upper < 0")
    verdict("R24-3", [test("R24-3", f"{q}split15 Ph5-P", diff(L(q, "split15", "fsany_Ph5"), L(q, "split15", "fsany_P")), "lt0")
                      for q in POPS], "the hold-down lowers own rules' CDR")
    p("== R24-4 dist: fsany_Pgh5 - fsany_Pg non-inferior (upper <= +0.02)")
    verdict("R24-4", [test("R24-4", f"{q}dist Pgh5-Pg", diff(L(q, "dist", "fsany_Pgh5"), L(q, "dist", "fsany_Pg")), "ni")
                      for q in POPS], "the hold-down does not hurt on the 30 x 2 Mb/s flood")
    p("== R24-5 base: CDR of fsany_Pgh5 and fsany_Ph5 (users alone) upper <= +0.02")
    oks = []
    for q in POPS:
        for d in ("fsany_Pgh5", "fsany_Ph5"):
            r = cellv(L(q, "base", d))
            if all(x == 0 for x in r["d"]):
                p(f"   {q}base {d:36s} identical to the reference on every seed (CDR 0): holds (not tested)")
                oks.append(True)
            else:
                oks.append(test("R24-5", f"{q}base {d}", r, "ni"))
    verdict("R24-5", oks, "the hold-down costs users alone nothing")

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
    p("== Reported (not registered)")
    for q in POPS:
        for f in ("dist", "split15"):
            for A, B in (("fsany_Sh5", "fsany_S"), ("fsany_Ph5", "fsany_S"), ("fsany_Pgh5", "fsany_S"),
                         ("fsany_Pg", "fsany_S"), ("fsany_P", "fsany_S")):
                r = diff(L(q, f, A), L(q, f, B))
                p(f"   {q}{f:8s} {A}-{B:12s} {r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}]")
    p("== Post hoc diagnostic (as tools/p1_round23_posthoc.py): first mitigation time, never, attack over (15, 18] s")
    for q in POPS:
        for d in HA[1:]:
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
    with open(os.path.join(a.out_dir, "p1_round24_cells.csv"), "w", newline="", encoding="utf-8") as fh:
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
    with open(os.path.join(a.out_dir, "lab7_round24_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        keys = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "onset_legit_mbps", "steady_legit_mbps", "outage_frac"]
        w.writerow(["scenario", "seed"] + keys)
        for l in EXPECTED:
            for s in SEEDS:
                w.writerow([l, s] + ["" if aw[(l, s)][k] is None else f"{aw[(l, s)][k]:.10g}" for k in keys])
    with open(os.path.join(a.out_dir, "p1_round24_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
