"""p1_round7_r77.py - rule R7-7 of paper 1 (docs/plans/2026-10-26-p1-round7-addendum-r7-7.md).

Two-level on the core (r7v_<scen>_pablip) against host-fair FQ on both the core and the 10 Mb/s victim link
(r7x_<scen>_fqhost_sfqhost), paired CDR by seed on 1401-1430 with the R7-3 references (r7_base_none,
r7_flash_none). Descriptive: delivered attack of both cells, and for r7v_<scen>_none the share of lost legitimate
packets dropped at the core queue (legit_drops_by_queue / (legit_tx_pkts - legit_rx_pkts)); the rest is lost
downstream, at the victim link.

Usage (repository root, after GROUP=victim3 with PREFIX_BASE=results/p1/lab7_round7x):
    python3 tools/attack_window_metrics.py results/p1/lab7_round7x_victim3_timeseries.csv \
        --out results/p1/lab7_round7x_attackwindow.csv
    python3 tools/p1_round7_r77.py > results/p1/p1_round7_r77.txt
"""
import csv
import math
import statistics as st

from scipy import stats

R = "results/p1/"
SCEN = ["evade", "split15", "finplain"]
REF = {"evade": "r7_base_none", "split15": "r7_base_none", "finplain": "r7_flash_none"}


def load_aw(*paths):
    out = {}
    for p in paths:
        for r in csv.DictReader(open(p)):
            out.setdefault(r["scenario"], {})[r["seed"]] = r
    return out


def col(aw, cell, c):
    return {s: float(r[c]) for s, r in aw[cell].items()}


def cdr(aw, cell, ref):
    a, b = col(aw, cell, "aw_legit_mbps"), col(aw, ref, "aw_legit_mbps")
    return {s: 1 - a[s] / b[s] for s in a}


def paired(a, b):
    ks = sorted(set(a) & set(b))
    d = [a[k] - b[k] for k in ks]
    m, sd = st.mean(d), st.stdev(d)
    h = stats.t.ppf(0.975, len(d) - 1) * sd / math.sqrt(len(d))
    p = stats.ttest_rel([a[k] for k in ks], [b[k] for k in ks]).pvalue
    return m, m - h, m + h, p, m / sd, len(d)


def main():
    aw = load_aw(R + "lab7_round7_attackwindow.csv", R + "lab7_round7x_attackwindow.csv")
    for s in SCEN:
        if len(aw[f"r7x_{s}_fqhost_sfqhost"]) != 30:
            raise SystemExit(f"[r77] r7x_{s}_fqhost_sfqhost needs 30 runs")
    print("== R7-7: paired CDR difference (Two-level on core - host-fair FQ on core and victim link), 95% CI")
    count = 0
    for s in SCEN:
        m, lo, hi, p, dz, n = paired(cdr(aw, f"r7v_{s}_pablip", REF[s]), cdr(aw, f"r7x_{s}_fqhost_sfqhost", REF[s]))
        count += hi < 0
        print(f"   {s:9s} {m:+.4f} [{lo:+.4f}, {hi:+.4f}] p={p:.2g} d_z={dz:+.2f} n={n} below 0: {'yes' if hi < 0 else 'no'}")
    print(f"   scenarios counted: {count}/3 (need >= 2)")
    print(f"R7-7 verdict: {'PASS' if count >= 2 else 'FAIL'}")
    print("\n== descriptive: mean CDR and delivered attack (aw Mb/s)")
    for s in SCEN:
        for c in (f"r7v_{s}_pablip", f"r7x_{s}_fqhost_sfqhost", f"r7v_{s}_fqhost"):
            print(f"   {c:28s} CDR {st.mean(cdr(aw, c, REF[s]).values()):.4f}"
                  f"  attack {st.mean(col(aw, c, 'aw_attack_mbps').values()):.3f}")
    print("\n== descriptive: where None loses legitimate packets in the victim cells (whole run)")
    summ = {}
    for r in csv.DictReader(open(R + "lab7_round7_victim_summary.csv")):
        summ.setdefault(r["scenario"], []).append(r)
    for s in SCEN:
        rows = summ[f"r7v_{s}_none"]
        lost = sum(float(r["legit_tx_pkts"]) - float(r["legit_rx_pkts"]) for r in rows)
        core = sum(float(r["legit_drops_by_queue"]) for r in rows)
        print(f"   r7v_{s}_none: lost {lost / len(rows):.1f} pkts/run, at core queue {core / len(rows):.1f}"
              f" ({100 * core / lost:.1f}%), downstream {100 * (1 - core / lost):.1f}%")


if __name__ == "__main__":
    main()
