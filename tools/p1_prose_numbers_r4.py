"""p1_prose_numbers_r4.py - paired in-text statistics for Section VI of paper 1 (round 3 + round 4 blocks).

All cells are seeds 1201-1230 (n = 30). Each contrast A vs B is paired by seed (only seeds present
in both cells; 30 pairs are required). For every metric the script prints both cell means with 95%
t CIs, the mean paired difference (A - B) with its 95% paired-t CI, the paired t-test p value and
d_z = mean(diff) / sd(diff). If every per-seed difference is identical, p and d_z are not defined and
the script says so. Columns starting with aw_ come from the attack-window CSVs (keyed on scenario,
seed); all others come from the per-run summaries. An unknown scenario name stops the script and
lists close names.

Usage (repo root):  python3 tools/p1_prose_numbers_r4.py > results/p1/p1_prose_numbers_r4.txt
"""
import csv, difflib, glob, math, os, statistics as st, sys
from collections import defaultdict
from scipy import stats

R = "results/p1/"

def load():
    rows = defaultdict(dict)  # scenario -> seed -> summary row
    files = sorted(glob.glob(R + "lab7_round3_*_summary.csv") + glob.glob(R + "lab7_round4_*_summary.csv") + glob.glob(R + "lab7_round5_*_summary.csv"))
    for f in files:
        if "scores" in os.path.basename(f):
            continue
        for r in csv.DictReader(open(f)):
            rows[r["scenario"]].setdefault(r["seed"], r)
    aw = {}
    for f in (R + "lab7_round3_attackwindow.csv", R + "lab7_round4_attackwindow.csv", R + "lab7_round5_attackwindow.csv"):
        for r in csv.DictReader(open(f)):
            aw[(r["scenario"], r["seed"])] = r
    return rows, aw

def need(rows, s):
    if s not in rows:
        close = difflib.get_close_matches(s, list(rows), n=8, cutoff=0.5)
        sys.exit(f"ERROR: scenario '{s}' not found; close names: {close}")

def pairs(rows, aw, a, b, c):
    need(rows, a); need(rows, b)
    seeds = sorted(set(rows[a]) & set(rows[b]), key=int)
    x, y = [], []
    for sd in seeds:
        if c.startswith("aw_"):
            ra, rb = aw.get((a, sd)), aw.get((b, sd))
            if ra is None or rb is None or ra[c] == "" or rb[c] == "":
                continue
        else:
            ra, rb = rows[a][sd], rows[b][sd]
        x.append(float(ra[c])); y.append(float(rb[c]))
    if len(x) != 30:
        sys.exit(f"ERROR: {a} vs {b} [{c}]: {len(x)} pairs, expected 30")
    return x, y

def mci(v):
    return st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))

def contrast(rows, aw, a, b, c):
    x, y = pairs(rows, aw, a, b, c)
    (ma, ca), (mb, cb) = mci(x), mci(y)
    d = [p - q for p, q in zip(x, y)]
    md, cd = mci(d)
    head = f"  {c:26s} {a} {ma:.3f}+-{ca:.3f} | {b} {mb:.3f}+-{cb:.3f} | "
    if max(d) - min(d) < 1e-12:
        print(head + f"identical per seed (diff = {md:.3f})")
        return
    p = stats.ttest_rel(x, y).pvalue
    dz = md / st.stdev(d)
    print(head + f"diff {md:.3f} CI [{md - cd:.3f}, {md + cd:.3f}] p={p:.3g} d_z={dz:.2f} n={len(d)}")

CONTRASTS = [
    ("r3_split15_twolevelcl", "r3_split15_fq", ["aw_attack_mbps", "aw_legit_mbps"]),
    ("r3_split15_twolevelcl", "r3_split15_aggrl", ["aw_attack_mbps", "aw_legit_mbps"]),
    ("r4f_split15_twolevel_l1", "r3_split15_twolevelcl", ["aw_attack_mbps", "aw_legit_delay_bw_ms"]),
    ("r3_evade_fq", "r3_evade_twolevelcl", ["aw_legit_mbps", "aw_legit_delay_bw_ms"]),
    ("r3_evade_twolevel_l1", "r3_evade_twolevelcl", ["aw_attack_mbps", "aw_legit_delay_bw_ms"]),
    ("r4f_evade_twolevel_ip_l1", "r4f_evade_mladv_ip_l1", ["aw_attack_mbps"]),
    ("r3_evade_aggregate_l1", "r3_evade_aggregate", ["aw_attack_mbps", "aw_legit_mbps"]),
    ("r3_finplain_mladv_l1", "r3_finplain_twolevel_l1", ["aw_legit_mbps", "legit_drops_by_mitigation"]),
    ("r4ns_finplain_twolevelcl", "r3_finplain_twolevelcl", ["legit_drops_by_mitigation", "aw_legit_mbps"]),
    ("r4ns_finevade_twolevelcl", "r3_finevade_twolevelcl", ["legit_drops_by_mitigation", "aw_legit_mbps", "aw_attack_mbps"]),
    ("r4ns_evade_twolevelcl", "r3_evade_twolevelcl", ["aw_attack_mbps"]),
    ("r4ns_split15_twolevel_l1", "r4f_split15_twolevel_l1", ["aw_attack_mbps"]),
    ("r4sz_split15_twolevel_l1", "r4sz_split15_fq", ["aw_attack_mbps"]),
    ("r4sz_split15_twolevelcl", "r4sz_split15_twolevelthr", ["aw_attack_mbps"]),
    ("r4nst_flash_twolevelcl", "r3t_flash_twolevelcl", ["legit_drops_by_mitigation"]),
    ("r3_evade_aggregate_l1", "r3_evade_none", ["aw_legit_mbps"]),
    ("r5_split15_twolevel_ip_l1_ns", "r4f_split15_twolevel_ip_l1", ["aw_attack_mbps"]),
    ("r5_split15_twolevelcl_ip_ns", "r3_split15_twolevelcl_ip", ["aw_attack_mbps"]),
    ("r5t_finplain_mladv_l1", "r3t_finplain_fq", ["aw_legit_mbps", "aw_attack_mbps"]),
    ("r5t_flash_mladv_l1", "r3t_flash_twolevelcl", ["legit_drops_by_mitigation"]),
]

if __name__ == "__main__":
    rows, aw = load()
    print("== paired contrasts, seeds 1201-1230 (A - B, paired by seed)")
    for a, b, cols in CONTRASTS:
        print(f"{a} vs {b}")
        for c in cols:
            contrast(rows, aw, a, b, c)
