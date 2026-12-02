"""p1_round7_holm.py - Holm adjustment over every paired contrast of paper 1's round 7.

Family: all non-degenerate, deduplicated paired contrasts in tools/p1_round7_contrasts.py (computed from exact
unrounded floats; zero-variance and zero-inflated drop contrasts are excluded) plus the 6 R7-6 rule contrasts
(p1_round7_r76.py; the 3 descriptive pablip_sfqhost - sfqhost checks are omitted) and 3 R7-7 rule contrasts
(p1_round7_r77.py). Exact duplicate or sign-reversed pairs (identical unordered pair on the same scenario, metric,
and variant) are included once. Prints each contrast with exact raw and Holm-adjusted p, sorted by raw p, and a count
of those that stay below 0.05 after adjustment.

Usage (repository root):
    python3 tools/p1_round7_holm.py > results/p1/p1_round7_holm.txt
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1_round7_contrasts as C  # noqa: E402
import p1_round7_r76 as R76  # noqa: E402
import p1_round7_r77 as R77  # noqa: E402

R = "results/p1/"


def collect_family():
    fam = []
    seen_pairs = set()
    _, _, results = C.compute_all()
    for cid, metric, da, db, pfx, scen, info in results:
        if info is None:
            continue
        n, m, lo, hi, p, dz, zi, _, _ = info
        if zi is not None or math.isnan(p):
            continue
        pair_key = (pfx, scen, metric, tuple(sorted((da, db))))
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)
        est = f"{m:+.5f} [{lo:+.5f}, {hi:+.5f}]"
        fam.append((cid, est, float(p)))

    aw76 = R76.load(R + "lab7_round7_attackwindow.csv")
    aw76.update(R76.load(R + "lab7_round7w_attackwindow.csv"))
    for s in R76.SCEN:
        px = R76.cdr(aw76, f"r7v_{s}_pablip", R76.REF[s])
        for q in ("sfq", "sfqhost"):
            m, lo, hi, pv, _, _ = R76.paired(px, R76.cdr(aw76, f"r7w_{s}_{q}", R76.REF[s]))
            fam.append((f"R7-6.{s}.pablip-{q}", f"{m:+.4f} [{lo:+.4f}, {hi:+.4f}]", float(pv)))

    aw77 = R77.load_aw(R + "lab7_round7_attackwindow.csv", R + "lab7_round7x_attackwindow.csv")
    for s in R77.SCEN:
        m, lo, hi, pv, _, _ = R77.paired(
            R77.cdr(aw77, f"r7v_{s}_pablip", R77.REF[s]),
            R77.cdr(aw77, f"r7x_{s}_fqhost_sfqhost", R77.REF[s]),
        )
        fam.append((f"R7-7.{s}", f"{m:+.4f} [{lo:+.4f}, {hi:+.4f}]", float(pv)))
    return fam


def main():
    fam = collect_family()
    m = len(fam)
    order = sorted(range(m), key=lambda i: fam[i][2])
    adj = [0.0] * m
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * fam[i][2]))
        adj[i] = running
    print(f"# Holm adjustment over {m} deduplicated paired contrasts (round 7, R7-6, R7-7); alpha 0.05")
    print("# id | estimate [95% CI] | raw p | Holm p | survives")
    for i in order:
        cid, est, p = fam[i]
        print(f"{cid} | {est} | {p:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    print(f"# survive: {sum(a < 0.05 for a in adj)} of {m}")


if __name__ == "__main__":
    main()
