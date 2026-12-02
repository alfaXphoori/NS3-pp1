"""p1_round7_contrasts.py - paired contrasts quoted in Section VI of paper 1 (round 7, seeds 1401-1430).

Each contrast is per-seed difference (A - B) of one metric, paired by seed: mean difference, 95% t-CI, p of the paired
t-test and d_z = mean / sd of the differences. Metrics (spec section 3 of docs/plans/2026-10-22-p1-round7.md):
    cdr   per-seed CDR against the scenario reference (same reference as tools/p1_round7_analysis.py)
    atk   attack-window attack throughput delivered to the victim, Mbps
    drops legitimate packets dropped by the mitigation, whole run
Cells are r7_<scenario>_<design> (main) or r7v_<scenario>_<design> (victim link 10 Mbps). Loader, references and CDR
definition are reused from tools/p1_round7_analysis.py.

A final section "bootstrap check" (appended after the contrast lines) re-estimates the headline, R7-6, R7-7, and
borderline contrasts with a BCa bootstrap (10,000 resamples of seeds, numpy default_rng(1)): finite-horizon 40 s metrics
are bounded (finite variance) but Pareto on/off periods induce finite-sample skewness at n = 30, so the t-interval is
checked against a skewness-adjusted distribution-free interval and the output says whether both exclude 0.

Usage (repository root):
    python3 tools/p1_round7_contrasts.py > results/p1/p1_round7_contrasts.txt
"""
import argparse
import math
import os
import statistics as st
import sys

import numpy as np
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1_round7_analysis as A  # noqa: E402
import p1_round7_r76 as R76  # noqa: E402
import p1_round7_r77 as R77  # noqa: E402

R = A.R

# (id, metric, scenario, design_a, design_b, variant prefix)
CONTRASTS = []


def add(cid, metric, scen, a, b, pfx="r7"):
    CONTRASTS.append((cid, metric, scen, a, b, pfx))


# B. link bottleneck, light users: host-fair queueing (and Hashlimit-1M) against attribution
for s in ["evade", "dist", "split15", "flash", "finplain", "finevade"]:
    add(f"B.cdr.{s}.fqhost-pablip", "cdr", s, "fqhost", "pablip")
for s in ["evade", "dist", "split15"]:
    add(f"B.atk.{s}.pablip-fqhost", "atk", s, "pablip", "fqhost")
for s in ["evade", "split15"]:
    add(f"B.cdr.{s}.fqpablip-pablip", "cdr", s, "fqpablip", "pablip")
    add(f"B.atk.{s}.fqpablip-pablip", "atk", s, "fqpablip", "pablip")
    add(f"B.cdr.{s}.fqpablip-fqhost", "cdr", s, "fqpablip", "fqhost")
    add(f"B.atk.{s}.fqpablip-fqhost", "atk", s, "fqpablip", "fqhost")
    add(f"B.cdr.{s}.hl1-pablip", "cdr", s, "hl1", "pablip")
    add(f"B.atk.{s}.hl1-pablip", "atk", s, "hl1", "pablip")
    add(f"B.atk.{s}.pablip1k-pablip", "atk", s, "pablip1k", "pablip")
add("B.cdr.flash.hl1-pablip", "cdr", "flash", "hl1", "pablip")
add("B.cdr.flash.hl1-none", "cdr", "flash", "hl1", "none")
add("B.drops.flash.hl1-pablip", "drops", "flash", "hl1", "pablip")
for s in ["evade", "split15"]:
    add(f"B.cdr.{s}.aggsig-none", "cdr", s, "aggsig", "none")
    add(f"B.atk.{s}.aggsig-none", "atk", s, "aggsig", "none")
    add(f"B.cdr.{s}.aggrl-none", "cdr", s, "aggrl", "none")
    add(f"B.cdr.{s}.agg1-none", "cdr", s, "agg1", "none")
for s in ["dist", "finplain"]:
    add(f"B.cdr.{s}.aggsig-none", "cdr", s, "aggsig", "none")
    add(f"B.cdr.{s}.aggsig-pablip", "cdr", s, "aggsig", "pablip")
add("B.cdr.dist.aggsig-pablip", "cdr", "dist", "aggsig", "pablip")
add("B.atk.dist.aggsig-pablip", "atk", "dist", "aggsig", "pablip")

# C. victim link of 10 Mbps
for s in ["evade", "split15", "finplain"]:
    add(f"C.cdr.{s}.pablip-fq", "cdr", s, "pablip", "fq", "r7v")
    add(f"C.cdr.{s}.pablip-fqhost", "cdr", s, "pablip", "fqhost", "r7v")
    add(f"C.atk.{s}.pablip-fqhost", "atk", s, "pablip", "fqhost", "r7v")
    add(f"C.cdr.{s}.fqpablip-pablip", "cdr", s, "fqpablip", "pablip", "r7v")
    add(f"C.cdr.{s}.pablip-b2ip", "cdr", s, "pablip", "b2ip", "r7v")
add("C.cdr.split15.b2ip-none", "cdr", "split15", "b2ip", "none", "r7v")

# D. crowds
for s in ["finplain", "finevade"]:
    add(f"D.cdr.{s}.b2ip-pablip", "cdr", s, "b2ip", "pablip")
    add(f"D.cdr.{s}.b2ip-fqhost", "cdr", s, "b2ip", "fqhost")
    add(f"D.cdr.{s}.pablip-fqhost", "cdr", s, "pablip", "fqhost")
    add(f"D.drops.{s}.pablip-b2ip", "drops", s, "pablip", "b2ip")
    add(f"D.atk.{s}.pablip-b2ip", "atk", s, "pablip", "b2ip")
for s in ["finplain80", "finevade80"]:
    add(f"D.cdr.{s}.pablip-b2ip", "cdr", s, "pablip", "b2ip")
    add(f"D.cdr.{s}.pablip-fqhost", "cdr", s, "pablip", "fqhost")
    add(f"D.cdr.{s}.pablip-hl1", "cdr", s, "pablip", "hl1")
    add(f"D.cdr.{s}.pablipns-pablip", "cdr", s, "pablipns", "pablip")
add("D.drops.finplain80.pablip-b2ip", "drops", "finplain80", "pablip", "b2ip")
add("D.drops.finevade80.pablip-b2ip", "drops", "finevade80", "pablip", "b2ip")
add("D.cdr.finevade80.pablip-fq", "cdr", "finevade80", "pablip", "fq")
add("D.cdr.finplain80.b2ip-fq", "cdr", "finplain80", "b2ip", "fq")
add("D.cdr.flash80.hl1-none", "cdr", "flash80", "hl1", "none")
add("D.drops.flash.pablip-b2ip", "drops", "flash", "pablip", "b2ip")
add("D.cdr.flash.hl1-none", "cdr", "flash", "hl1", "none")

# E. out-of-grid attacks
for s in ["ood2", "ood5", "ood6"]:
    add(f"E.atk.{s}.b2ip-none", "atk", s, "b2ip", "none")
    add(f"E.atk.{s}.pablip-none", "atk", s, "pablip", "none")
    add(f"E.atk.{s}.pablip-b2ip", "atk", s, "pablip", "b2ip")
for s in ["ood4"]:
    add(f"E.atk.{s}.pablip-none", "atk", s, "pablip", "none")
for s in ["ood7", "ood8"]:
    add(f"E.cdr.{s}.fq-none", "cdr", s, "fq", "none")
    add(f"E.cdr.{s}.fqhost-none", "cdr", s, "fqhost", "none")
    add(f"E.cdr.{s}.pablip-none", "cdr", s, "pablip", "none")
    add(f"E.cdr.{s}.hl1-none", "cdr", s, "hl1", "none")
    add(f"E.atk.{s}.pablip-none", "atk", s, "pablip", "none")
for s in ["ood9", "ood10"]:
    add(f"E.cdr.{s}.pablip-none", "cdr", s, "pablip", "none")
    add(f"E.atk.{s}.hl1-none", "atk", s, "hl1", "none")
for s in ["evade", "dist", "split15", "finevade"]:
    add(f"E.atk.{s}.thrbytes-none", "atk", s, "thrbytes", "none")
add("E.atk.finplain.thrbytes-none", "atk", "finplain", "thrbytes", "none")


def series(rows, aw, pfx, scen, design, metric):
    cell = f"{pfx}_{scen}_{design}"
    if cell not in rows:
        return None
    if metric == "cdr":
        return A.cdr_by_seed(rows, aw, cell, A.REF_OF[scen])
    if metric == "atk":
        return A.vals(rows, aw, cell, "aw_attack_mbps")
    if metric == "drops":
        return A.vals(rows, aw, cell, "legit_drops_by_mitigation")
    raise SystemExit(f"unknown metric {metric}")


def contrast(x, y):
    d = [x[k] - y[k] for k in sorted(x.keys() & y.keys())]
    n = len(d)
    m = st.mean(d)
    if n < 2:
        return n, m, math.nan, math.nan, math.nan, math.nan
    sd = st.stdev(d)
    h = stats.t.ppf(0.975, n - 1) * sd / math.sqrt(n)
    if sd == 0.0:
        return n, m, m - h, m + h, math.nan, math.nan
    t = m / (sd / math.sqrt(n))
    p = 2 * stats.t.sf(abs(t), n - 1)
    return n, m, m - h, m + h, p, m / sd


def zero_inflated_info(x, y):
    """Detect zero-inflated drop contrasts (e.g., 29/30 zeros + 1 spike) where Student's t is degenerate."""
    ks = sorted(x.keys() & y.keys())
    d = [x[k] - y[k] for k in ks]
    nz = [v for v in d if v != 0]
    n = len(d)
    if 0 < len(nz) <= 3:
        nx = sum(1 for k in ks if x[k] > 0)
        ny = sum(1 for k in ks if y[k] > 0)
        _, fp = stats.fisher_exact([[nx, n - nx], [ny, n - ny]])
        return len(nz), max(abs(v) for v in nz), float(fp)
    return None


# headline + R7-6 + R7-7 + borderline contrasts re-checked by BCa bootstrap
HEADLINE = ([f"B.cdr.{s}.fqhost-pablip" for s in ["evade", "dist", "split15", "flash", "finplain", "finevade"]]
            + [f"C.cdr.{s}.pablip-{o}" for s in ["evade", "split15", "finplain"] for o in ("fq", "fqhost")]
            + ["D.cdr.finplain.b2ip-pablip", "D.cdr.finevade.b2ip-pablip", "D.cdr.finevade80.pablipns-pablip",
               "B.atk.evade.pablip-fqhost", "B.atk.split15.pablip-fqhost", "B.atk.evade.hl1-pablip"])
N_BOOT = 10000


def boot_ci(x, y, rng):
    """BCa 95% bootstrap CI of the mean paired difference (falls back to percentile only if degenerate)."""
    d = np.array([x[k] - y[k] for k in sorted(x.keys() & y.keys())], dtype=float)
    if np.all(d == d[0]):
        return float(d[0]), float(d[0])
    try:
        res = stats.bootstrap((d,), np.mean, n_resamples=N_BOOT, method="BCa", random_state=rng)
        lo, hi = float(res.confidence_interval.low), float(res.confidence_interval.high)
        if math.isfinite(lo) and math.isfinite(hi):
            return lo, hi
    except Exception:
        pass
    means = d[rng.integers(0, len(d), size=(N_BOOT, len(d)))].mean(axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return float(lo), float(hi)


def fmt_p(p):
    if math.isnan(p):
        return "n/a"
    return "<1e-12" if p < 1e-12 else f"{p:.2e}" if p < 1e-3 else f"{p:.3f}"


def compute_all(prefix=R + "lab7_round7", aw_file=R + "lab7_round7_attackwindow.csv"):
    rows, aw = A.load(prefix, aw_file)
    out = []
    seen = set()
    for cid, metric, scen, da, db, pfx in CONTRASTS:
        if cid in seen:
            continue
        seen.add(cid)
        x, y = series(rows, aw, pfx, scen, da, metric), series(rows, aw, pfx, scen, db, metric)
        if x is None or y is None:
            out.append((cid, metric, da, db, pfx, scen, None))
            continue
        n, m, lo, hi, p, dz = contrast(x, y)
        zi = zero_inflated_info(x, y) if metric == "drops" else None
        out.append((cid, metric, da, db, pfx, scen, (n, m, lo, hi, p, dz, zi, x, y)))
    return rows, aw, out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", default=R + "lab7_round7")
    ap.add_argument("--aw", default=R + "lab7_round7_attackwindow.csv")
    a = ap.parse_args()
    rows, aw, results = compute_all(a.prefix, a.aw)
    print("# p1_round7_contrasts: paired by seed (1401-1430); diff = first - second; mean [95% t-CI] p d_z")
    print("# id | metric | A - B | n | mean diff [lo, hi] | p | d_z   (cdr: ratio; atk: Mbps; drops: packets per run)")
    for cid, metric, da, db, pfx, scen, info in results:
        if info is None:
            print(f"{cid} | {metric} | {da} - {db} | MISSING CELL")
            continue
        n, m, lo, hi, p, dz, zi, _, _ = info
        if zi is not None:
            k_nz, spike, fp = zi
            print(f"{cid} | {metric} | {da} - {db} | n={n} | {m:+.5f} [zero-inflated: {k_nz}/{n} nonzero, spike={spike:.0f}] | p=n/a (Fisher={fp:.3f}) | d_z=n/a")
            continue
        dzs = "n/a" if math.isnan(dz) else f"{dz:+.2f}"
        print(f"{cid} | {metric} | {da} - {db} | n={n} | {m:+.5f} [{lo:+.5f}, {hi:+.5f}] | p={fmt_p(p)} | d_z={dzs}")

    print()
    print("# bootstrap check: BCa 95% CI of the mean paired difference, {N} resamples of seeds, rng seed 1; "
          "agree = both intervals exclude 0 or both include 0".replace("{N}", str(N_BOOT)))
    print("# id | n | mean | t-CI | BCa bootstrap CI | agree on excluding 0")
    rng = np.random.default_rng(1)
    by_id = {r[0]: r for r in results}
    for cid in HEADLINE:
        info = by_id[cid][6]
        if info is None:
            print(f"{cid} | MISSING CELL")
            continue
        n, m, lo, hi, _, _, _, x, y = info
        blo, bhi = boot_ci(x, y, rng)
        t_ex, b_ex = not (lo <= 0 <= hi), not (blo <= 0 <= bhi)
        verdict = "agree" if t_ex == b_ex else "DISAGREE"
        print(f"{cid} | n={n} | {m:+.5f} | t [{lo:+.5f}, {hi:+.5f}] | boot [{blo:+.5f}, {bhi:+.5f}] | "
              f"{verdict} ({'excludes' if t_ex else 'includes'} 0)")

    # Check R7-6 and R7-7 rule contrasts with BCa bootstrap
    aw76 = R76.load(R + "lab7_round7_attackwindow.csv")
    if os.path.exists(R + "lab7_round7w_attackwindow.csv"):
        aw76.update(R76.load(R + "lab7_round7w_attackwindow.csv"))
        for s in R76.SCEN:
            px = R76.cdr(aw76, f"r7v_{s}_pablip", R76.REF[s])
            for q in ("sfq", "sfqhost"):
                py = R76.cdr(aw76, f"r7w_{s}_{q}", R76.REF[s])
                n, m, lo, hi, _, _ = contrast(px, py)
                blo, bhi = boot_ci(px, py, rng)
                t_ex, b_ex = not (lo <= 0 <= hi), not (blo <= 0 <= bhi)
                verdict = "agree" if t_ex == b_ex else "DISAGREE"
                print(f"R7-6.{s}.pablip-{q} | n={n} | {m:+.5f} | t [{lo:+.5f}, {hi:+.5f}] | boot [{blo:+.5f}, {bhi:+.5f}] | "
                      f"{verdict} ({'excludes' if t_ex else 'includes'} 0)")
    if os.path.exists(R + "lab7_round7x_attackwindow.csv"):
        aw77 = R77.load_aw(R + "lab7_round7_attackwindow.csv", R + "lab7_round7x_attackwindow.csv")
        for s in R77.SCEN:
            px = R77.cdr(aw77, f"r7v_{s}_pablip", R77.REF[s])
            py = R77.cdr(aw77, f"r7x_{s}_fqhost_sfqhost", R77.REF[s])
            n, m, lo, hi, _, _ = contrast(px, py)
            blo, bhi = boot_ci(px, py, rng)
            t_ex, b_ex = not (lo <= 0 <= hi), not (blo <= 0 <= bhi)
            verdict = "agree" if t_ex == b_ex else "DISAGREE"
            print(f"R7-7.{s}.pablip-fqhost_both | n={n} | {m:+.5f} | t [{lo:+.5f}, {hi:+.5f}] | boot [{blo:+.5f}, {bhi:+.5f}] | "
                  f"{verdict} ({'excludes' if t_ex else 'includes'} 0)")


if __name__ == "__main__":
    main()
