"""p1_prose_numbers.py - attack-window numbers quoted in the prose of paper 1 (Section VI).

The tables use attack-window (10 < t <= 18 s) values; this script prints the same values,
with Welch p and pooled-SD Cohen's d for the contrasts the prose quotes, so that every
in-text number can be traced. A zero-variance arm is reported as such (no p or d).

Usage (container, ns-3 root):  python3 tools/p1_prose_numbers.py
"""
import csv, math, statistics as st
from collections import defaultdict
from scipy import stats

def load(summaries, awfile):
    rows = defaultdict(list)
    for f in summaries:
        for r in csv.DictReader(open(f)):
            rows[r["scenario"]].append(r)
    aw = {(r["scenario"], r["seed"]): r for r in csv.DictReader(open(awfile))}
    return rows, aw

def col(rows, aw, s, c):
    if c.startswith("aw_"):
        return [float(aw[(s, r["seed"])][c]) for r in rows[s] if aw[(s, r["seed"])][c] != ""]
    return [float(r[c]) for r in rows[s]]

def mci(v):
    return st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))

def contrast(rows, aw, a, b, c):
    x, y = col(rows, aw, a, c), col(rows, aw, b, c)
    (ma, ca), (mb, cb) = mci(x), mci(y)
    if st.pvariance(x) == 0 or st.pvariance(y) == 0:
        tail = "one arm constant: no p/d"
    else:
        p = stats.ttest_ind(x, y, equal_var=False).pvalue
        d = (ma - mb) / math.sqrt((st.variance(x) + st.variance(y)) / 2)
        tail = f"p={p:.3g} d={d:.2f}"
    print(f"  {c:26s} {a} {ma:.2f}+-{ca:.2f} vs {b} {mb:.2f}+-{cb:.2f}  {tail}")

def paired(rows, aw, a, b, c):
    """Seed-matched contrast within one block: paired t, mean difference with 95% CI, d_z."""
    def by_seed(s):
        if c.startswith("aw_"):
            return {r["seed"]: float(aw[(s, r["seed"])][c]) for r in rows[s] if aw[(s, r["seed"])][c] != ""}
        return {r["seed"]: float(r[c]) for r in rows[s]}
    x, y = by_seed(a), by_seed(b)
    ks = sorted(set(x) & set(y))
    d = [x[k] - y[k] for k in ks]
    m, sd = st.mean(d), st.stdev(d)
    h = stats.t.ppf(0.975, len(d) - 1) * sd / math.sqrt(len(d))
    p = stats.ttest_rel([x[k] for k in ks], [y[k] for k in ks]).pvalue
    print(f"  paired {c:19s} {a} vs {b}: diff {m:.2f} CI [{m - h:.2f}, {m + h:.2f}] p={p:.3g} d_z={m / sd:.2f} n={len(d)}")

R = "results/p1/"
print("== confirmatory block 301-330")
rows, aw = load([R + "lab7_rq5confirm_summary.csv"], R + "lab7_rq5confirm_attackwindow.csv")
for a, b in [("rq5_evade_twolevelcl", "rq5_evade_aggregate"), ("rq5_evade_twolevelcl", "rq5_evade_twolevel"),
             ("rq5_evade_twolevelcl", "rq5_evade_mladv"),
             ("rq5_dist_twolevelcl", "rq5_dist_aggregate"), ("rq5_flash_twolevelcl", "rq5_flash_aggregate")]:
    for c in ["aw_attack_mbps", "aw_legit_mbps", "aw_legit_delay_ms", "aw_legit_delay_bw_ms", "legit_drops_by_mitigation"]:
        contrast(rows, aw, a, b, c)
for s in ["rq5_agg1000_attack", "rq5_agg3000_attack", "rq5_agg6000_attack"]:
    print(f"  {s}: aw delay {mci(col(rows, aw, s, 'aw_legit_delay_ms'))[0]:.1f}  aw attack {mci(col(rows, aw, s, 'aw_attack_mbps'))[0]:.2f}")

print("== revision block 1101-1130")
groups = ["base", "trig", "split", "under", "fin", "clean", "bytes", "bytestrig"]
rows, aw = load([R + f"lab7_revision_{g}_summary.csv" for g in groups], R + "lab7_revision_attackwindow.csv")
for a, b in [("rev_trig1000_evade_twolevelcl", "rev_trig3000_evade_twolevelcl"),
             ("rev_fin_evade_twolevelcl", "rev_fin_evade_cladv"), ("rev_fin_plain_twolevelcl", "rev_fin_plain_cladv"),
             ("rev_bytes_3500k_trig1000_twolevelcl", "rev_bytes_3500k_twolevelcl")]:
    for c in ["aw_attack_mbps", "aw_legit_delay_ms"]:
        contrast(rows, aw, a, b, c)
    for c in ["aw_attack_mbps", "aw_legit_delay_bw_ms"]:
        paired(rows, aw, a, b, c)
for s in ["rev_base", "rev_bytes_3500k_none", "rev_bytes_3500k_trig2000_twolevelcl"]:
    print(f"  {s}: aw delay {mci(col(rows, aw, s, 'aw_legit_delay_ms'))[0]:.1f}  aw attack {mci(col(rows, aw, s, 'aw_attack_mbps'))[0]:.2f}")
