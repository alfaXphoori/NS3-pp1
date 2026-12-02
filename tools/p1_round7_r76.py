"""p1_round7_r76.py - rule R7-6 of paper 1 (docs/plans/2026-10-25-p1-round7-addendum-r7-6.md).

Two-level on the core link (r7v_<scen>_pablip, round 7) against fair queueing on the 10 Mb/s victim link
(r7w_<scen>_sfq = ns-3's default flow-fair FQ-CoDel there, r7w_<scen>_sfqhost = host-fair), paired by seed on
1401-1430. CDR uses the same unconstrained references as R7-3 (r7_base_none, r7_flash_none). Also prints the
descriptive items of the addendum: CDR against the 10 Mb/s references (r7w_base_none, r7w_flash_none), the
contrast pablip_sfqhost - sfqhost, and the structural check that r7w_*_sfq equals r7v_*_none.

Usage (repository root, after GROUP=victim2 with PREFIX_BASE=results/p1/lab7_round7w):
    python3 tools/attack_window_metrics.py results/p1/lab7_round7w_victim2_timeseries.csv \
        --out results/p1/lab7_round7w_attackwindow.csv
    python3 tools/p1_round7_r76.py > results/p1/p1_round7_r76.txt
"""
import csv
import math
import statistics as st

from scipy import stats

R = "results/p1/"
SCEN = ["evade", "split15", "finplain"]
REF = {"evade": "r7_base_none", "split15": "r7_base_none", "finplain": "r7_flash_none"}
REF10 = {"evade": "r7w_base_none", "split15": "r7w_base_none", "finplain": "r7w_flash_none"}


def load(path):
    out = {}
    for r in csv.DictReader(open(path)):
        out.setdefault(r["scenario"], {})[r["seed"]] = float(r["aw_legit_mbps"])
    return out


def cdr(aw, cell, ref):
    return {s: 1 - v / aw[ref][s] for s, v in aw[cell].items()}


def paired(a, b):
    ks = sorted(set(a) & set(b))
    d = [a[k] - b[k] for k in ks]
    m, sd = st.mean(d), st.stdev(d)
    h = stats.t.ppf(0.975, len(d) - 1) * sd / math.sqrt(len(d))
    p = stats.ttest_rel([a[k] for k in ks], [b[k] for k in ks]).pvalue
    return m, m - h, m + h, p, (m / sd if sd > 0 else float("nan")), len(d)


def main():
    aw = load(R + "lab7_round7_attackwindow.csv")
    aw.update(load(R + "lab7_round7w_attackwindow.csv"))
    for c, v in aw.items():
        if c.startswith("r7w_") and len(v) != 30:
            raise SystemExit(f"[r76] {c} has {len(v)} runs, need 30")
    print("== R7-6: paired CDR difference (Two-level on core - fair queueing on victim link), 95% CI")
    count = 0
    for s in SCEN:
        p = cdr(aw, f"r7v_{s}_pablip", REF[s])
        res = []
        for q in ("sfq", "sfqhost"):
            m, lo, hi, pv, dz, n = paired(p, cdr(aw, f"r7w_{s}_{q}", REF[s]))
            res.append(hi < 0)
            print(f"   {s:9s} pablip-{q:8s} {m:+.4f} [{lo:+.4f}, {hi:+.4f}] p={pv:.2g} d_z={dz:+.2f} n={n}")
        count += all(res)
        print(f"   {s:9s} both below 0: {'yes' if all(res) else 'no'}")
    print(f"   scenarios counted: {count}/3 (need >= 2)")
    print(f"R7-6 verdict: {'PASS' if count >= 2 else 'FAIL'}")
    print("\n== descriptive: mean CDR per cell (vs unconstrained reference | vs 10 Mb/s reference)")
    for s in SCEN:
        for c in (f"r7v_{s}_none", f"r7v_{s}_pablip", f"r7w_{s}_sfq", f"r7w_{s}_sfqhost", f"r7w_{s}_pablip_sfqhost"):
            a, b = cdr(aw, c, REF[s]), cdr(aw, c, REF10[s])
            print(f"   {c:28s} {st.mean(a.values()):.4f} | {st.mean(b.values()):.4f}")
    print("\n== descriptive: attribution on top of host-fair FQ at the victim (pablip_sfqhost - sfqhost)")
    for s in SCEN:
        m, lo, hi, pv, dz, n = paired(cdr(aw, f"r7w_{s}_pablip_sfqhost", REF[s]), cdr(aw, f"r7w_{s}_sfqhost", REF[s]))
        print(f"   {s:9s} {m:+.4f} [{lo:+.4f}, {hi:+.4f}] p={pv:.2g} d_z={dz:+.2f}")
    print("\n== structural check: r7w_<s>_sfq vs r7v_<s>_none (expected identical: default qdisc is FQ-CoDel)")
    for s in SCEN:
        a, b = aw[f"r7w_{s}_sfq"], aw[f"r7v_{s}_none"]
        diff = max(abs(a[k] - b[k]) for k in a)
        print(f"   {s:9s} max |aw_legit difference| = {diff:.3g} Mb/s")


if __name__ == "__main__":
    main()
