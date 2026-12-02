"""p1_round3_sensitivity.py - numbers for paper 1 sections sec:rev-scores and sec:rev-sens.

Reads the round-3 sensitivity groups (tau, pulse, queue; seeds 1201-1230) with their
attack-window metrics from results/p1/lab7_round3_attackwindow.csv, and P's per-row scores
from results/p1/lab7_round3_scores_features/*.csv (written with --extendedCsv=1).
Prints per-cell means (ESR, recall, attack-window attack throughput and delay, loss, legit
drops) and score quantiles of attacker and benign rows.

Usage (container, ns-3 root):  python3 tools/p1_round3_sensitivity.py
"""
import csv, glob, math, statistics as st
from collections import defaultdict
P = "results/p1/lab7_round3"
aw = {(r["scenario"], r["seed"]): r for r in csv.DictReader(open(f"{P}_attackwindow.csv"))}
rows = defaultdict(list)
for g in ["tau", "pulse", "queue"]:
    for r in csv.DictReader(open(f"{P}_{g}_summary.csv")): rows[r["scenario"]].append(r)
def m(s, c):
    v = [float(aw[(s, r["seed"])][c]) for r in rows[s] if aw[(s, r["seed"])][c] != ""] if c.startswith("aw_") \
        else [float(r[c]) for r in rows[s]]
    return (st.mean(v), 2.045 * st.stdev(v) / math.sqrt(len(v))) if len(v) > 1 else (float("nan"), 0)
for s in sorted(rows):
    esr = sum(float(r["ids_alerts"]) == 0 for r in rows[s]) / len(rows[s])
    a, ac = m(s, "aw_attack_mbps"); d, dc = m(s, "aw_legit_delay_ms")
    print(f"{s:34s} n={len(rows[s])} ESR={esr:.2f} rec={m(s,'recall')[0]:.3f} atk_aw={a:6.2f}+-{ac:.2f} "
          f"delay_aw={d:6.1f}+-{dc:.1f} loss={m(s,'legit_loss_pct')[0]:5.2f} ldrop={m(s,'legit_drops_by_mitigation')[0]:7.0f} "
          f"alerts={m(s,'ids_alerts')[0]:.2f}")
print("== scores (P, extended feature CSV): per group of rows")
for f in sorted(glob.glob(f"{P}_scores_features/*.csv")):
    att, ben = [], []
    for r in csv.DictReader(open(f)):
        (att if r["label"] == "1" else ben).append(float(r["score"]))
    q = lambda v, x: sorted(v)[min(len(v) - 1, int(x * len(v)))] if v else float("nan")
    gt = lambda v, th: sum(x >= th for x in v) / len(v) if v else float("nan")
    print(f"{f.split('/')[-1]:14s} attacker n={len(att)} p5={q(att,.05):.3f} p25={q(att,.25):.3f} med={q(att,.5):.3f} | "
          f"benign n={len(ben)} p99={q(ben,.99):.3f} max={max(ben) if ben else float('nan'):.3f} "
          f"frac>=0.04={gt(ben,.04):.4f} >=0.10={gt(ben,.10):.4f}")
