"""Seed-to-seed SD of paired CDR differences, recovered from a campaign's Holm file (95% t CI, n=30).

Usage: python tools/p1_margin_sd.py results/p1/p1_round14_holm.txt
Paper 1, Section V (margin justification).
"""
import re
import statistics as st
import sys

T29 = 2.045  # t quantile 0.975, 29 df
sds = []
for line in open(sys.argv[1], encoding="utf-8"):
    m = re.search(r"\[cdr\].*\|\s*([+-][\d.]+) \[([+-][\d.]+), ([+-][\d.]+)\]", line)
    if m:
        sds.append((float(m.group(3)) - float(m.group(2))) / 2 * 30 ** 0.5 / T29)
sds.sort()
n = len(sds)
print(f"{n} cdr contrasts; median SD {st.median(sds):.4f}; IQR {sds[n // 4]:.4f}-{sds[3 * n // 4]:.4f}; max {sds[-1]:.4f}")
