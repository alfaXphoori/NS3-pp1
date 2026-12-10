#!/usr/bin/env python3
"""Two-panel results figure for paper 1 -> papers/paper1/figs/fig_results.pdf (run from the repo root).

(a) users' throughput relative to no attack over time, campaign 17 group c, u population, distz flood (30 x 2 Mb/s, 300 B,
    port 8080), attack 8 s from t = 10 s; mean over 30 seeds of legit_mbps / reference legit_mbps per 0.5 s bin.
(b) mean registered CDR (cdr_mean of the cells files) against attacking hosts, campaign 14 group l and campaign 19 group l.
Prints the cross-checks (window CDR from the time series vs cdr_mean; every plotted point of panel b).
"""
import csv
import glob
import os
import sys
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results", "p1")
OUT = os.path.join(ROOT, "papers", "paper1", "figs", "fig_results.pdf")

plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
                     "mathtext.fontset": "stix", "font.size": 8, "axes.labelsize": 8, "legend.fontsize": 7,
                     "xtick.labelsize": 8, "ytick.labelsize": 8, "pdf.fonttype": 42, "axes.linewidth": 0.6})

# ---- panel (a)
REF = "r17c_ubase_none"
DES = [("None", "r17c_udistz_none", "k", "-", "o"),
       ("FQ-host", "r17c_udistz_fqhost", "tab:green", "-", "s"),
       ("Two-level", "r17c_udistz_pablip", "tab:blue", "--", "^"),
       ("Two-level-pps-82", "r17c_udistz_thrppsc", "tab:purple", "-.", "v"),
       ("FS-any+FQ-host", "r17c_udistz_fsanyfq", "tab:red", ":", "D")]
WLO, WHI = 10.0, 18.0

ts = defaultdict(dict)  # label -> {(seed, t): legit}
want = {REF} | {d[1] for d in DES}
for f in sorted(glob.glob(os.path.join(RES, "lab7_round17_b*_c_timeseries.csv"))):
    with open(f, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["scenario"] in want:
                ts[r["scenario"]][(int(r["seed"]), round(float(r["time_s"]), 6))] = float(r["legit_mbps"])
seeds = sorted({k[0] for k in ts[REF]})
times = sorted({k[1] for k in ts[REF]})
assert len(seeds) == 30, len(seeds)
cells = {}
with open(os.path.join(RES, "p1_round17_cells.csv"), newline="", encoding="utf-8") as fh:
    for r in csv.DictReader(fh):
        cells[r["label"]] = r

fig, (ax, bx) = plt.subplots(1, 2, figsize=(7.0, 2.4), gridspec_kw={"wspace": 0.30})
tt = [t for t in times if 8.0 <= t <= 20.0]
ax.axvspan(WLO, WHI, color="0.88", lw=0)
print("panel (a): window CDR = 1 - sum(design)/sum(ref) over (10,18], per seed, mean over seeds")
for name, lab, col, ls, mk in DES:
    rel = []
    for t in tt:
        v = [ts[lab][(s, t)] / ts[REF][(s, t)] for s in seeds if ts[REF][(s, t)] > 0]
        rel.append(sum(v) / len(v))
    ax.plot(tt, rel, color=col, ls=ls, marker=mk, ms=2.5, lw=0.9, markevery=2, label=name)
    cd = []
    for s in seeds:
        w = [t for t in times if WLO < t <= WHI]
        cd.append(1 - sum(ts[lab][(s, t)] for t in w) / sum(ts[REF][(s, t)] for t in w))
    m = sum(cd) / len(cd)
    c = float(cells[lab]["cdr_mean"])
    print(f"  {name:18s} {lab:24s} from series {m:.6f}  cells {c:.6f}  match3dp={abs(m - c) < 5e-4}")
ax.set_xlim(8, 20)
ax.set_ylim(-0.03, 1.25)
ax.set_xlabel("Time (s)")
ax.set_ylabel("Users' throughput / no-attack")
ax.text(0.03, 0.04, "(a)", transform=ax.transAxes, fontweight="bold", va="bottom")
ax.legend(loc="center right", frameon=True, framealpha=0.9, edgecolor="0.7", borderpad=0.3, labelspacing=0.25,
          handlelength=2.4, bbox_to_anchor=(0.83, 0.40))

# ---- panel (b)
def cdrs(prefix):
    d = {}
    with open(os.path.join(RES, prefix), newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            d[r["label"]] = float(r["cdr_mean"])
    return d

c14, c19 = cdrs("p1_round14_cells.csv"), cdrs("p1_round19_cells.csv")
# (hosts, scenario tag, campaign) ; campaign 14 dist (30 hosts) is not mimicry -> hollow marker
PTS = [(15, "r14l_usplit15_L30_{}", c14, False), (30, "r14l_udist_L30_{}", c14, True),
       (40, "r14l_uoog40_L30_{}", c14, False), (100, "r19l_ub100_L30_{}", c19, False),
       (500, "r19l_ub500_L30_{}", c19, False), (1000, "r19l_ub1000_L30_{}", c19, False)]
SER = [("FQ-host (inline)", "fqhost", "tab:green", "-", "s"),
       ("FS-any+FQ-host, 0 s", "fsanyfq_d0|fsanyfq", "tab:red", ":", "D"),
       ("FS-any+FQ-host, 10 s", "fsanyfq_d10", "tab:red", "-", "o"),
       ("FS-any, 10 s", "fsany_d10", "tab:blue", "--", "^")]
print("panel (b): hosts, series, source label, cdr_mean")
for name, suf, col, ls, mk in SER:
    xs, ys = [], []
    for h, pat, src, hollow in PTS:
        s = suf.split("|")[0] if src is c14 else suf.split("|")[-1]
        lab = pat.format(s)
        y = src[lab]
        xs.append(h)
        ys.append(y)
        print(f"  {h:5d}  {name:22s} {lab:30s} {y:.6f}")
    bx.plot(xs, ys, color=col, ls=ls, lw=0.9, label=name, zorder=2)
    for h, y in zip(xs, ys):
        hollow = h == 30
        bx.plot([h], [y], marker=mk, ms=3.8, mfc="white" if hollow else col, mec=col, mew=0.8, ls="none", zorder=3)
bx.set_xscale("log")
bx.set_xticks([15, 30, 40, 100, 500, 1000])
bx.set_xticklabels(["15", "30", "40", "100", "500", "1000"])
bx.minorticks_off()
bx.set_ylim(-0.03, 1.0)
bx.set_xlabel("Attacking hosts")
bx.set_ylabel("Mean CDR")
bx.text(0.03, 0.96, "(b)", transform=bx.transAxes, fontweight="bold", va="top")
bx.legend(loc="upper left", bbox_to_anchor=(0.0, 0.88), frameon=True, framealpha=0.9, edgecolor="0.7", borderpad=0.3,
          labelspacing=0.25, handlelength=2.4)
for a in (ax, bx):
    a.grid(True, lw=0.3, color="0.85")
    a.set_axisbelow(True)
os.makedirs(os.path.dirname(OUT), exist_ok=True)
fig.savefig(OUT, bbox_inches="tight", pad_inches=0.02)
print("wrote", OUT)
