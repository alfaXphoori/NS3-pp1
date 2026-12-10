"""p1_round23_posthoc.py - post-hoc diagnostics of campaign 23 (decide nothing; written after the registered analysis).

1. Split15 cells of group C (R23-2 failure): per design, the median / min / max first_mitigate_time over the 30 seeds,
   the number of runs in which no mitigation ever acted (first_mitigate_time < 0), and the number of runs whose mean
   attack throughput over (15, 18] s is below 1 Mb/s, 1-10 Mb/s and at least 10 Mb/s (from the timeseries files).
2. Users' mean one-way delay in the attack window for the rate action against discard (group W, 750 pps views).

Usage: python tools/p1_round23_posthoc.py [--prefix results/p1/lab7_round23]
"""
import argparse
import csv
import glob
import statistics as st
from collections import defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--prefix', default='results/p1/lab7_round23')
    a = ap.parse_args()

    print('== split15, group C: first mitigation time and late-window attack throughput (post hoc)')
    fm = defaultdict(list)
    for f in sorted(glob.glob(a.prefix + '_b*_c_summary.csv')):
        for r in csv.DictReader(open(f, encoding='utf-8')):
            if 'split15_fsany' in r['scenario']:
                fm[r['scenario']].append(float(r['first_mitigate_time']))
    late = defaultdict(lambda: defaultdict(list))
    for f in sorted(glob.glob(a.prefix + '_b*_c_timeseries.csv')):
        for r in csv.DictReader(open(f, encoding='utf-8')):
            s = r['scenario']
            if 'split15_fsany' in s and 15.0 < float(r['time_s']) <= 18.0:
                late[s][r['seed']].append(float(r['attack_mbps']))
    for s in sorted(fm):
        v = fm[s]
        acted = [x for x in v if x >= 0]
        means = [sum(x) / len(x) for x in late[s].values()]
        print(f'{s:32s} n={len(v)} first_mitigate median={st.median(acted) if acted else "-"} '
              f'min={min(acted) if acted else "-"} max={max(acted) if acted else "-"} never={sum(x < 0 for x in v)} | '
              f'attack (15,18] s: <1 Mb/s {sum(m < 1 for m in means)}, 1-10 {sum(1 <= m < 10 for m in means)}, '
              f'>=10 {sum(m >= 10 for m in means)} (of {len(means)})')

    print('== group W, 750 pps views: users\' attack-window delay, rate action vs discard (post hoc)')
    cells = {r['label']: r for r in csv.DictReader(open('results/p1/p1_round23_cells.csv', encoding='utf-8'))}
    for p in 'uv':
        for sc in ('base', 'dist', 'split15'):
            q = cells.get(f'r23w_{p}{sc}_fsany_Q')
            rl = cells.get(f'r23w_{p}{sc}_fsany_Qrl')
            if q and rl:
                print(f'{p}{sc:8s} delay ms: discard {float(q["aw_delay_mean"]):.1f}  rate {float(rl["aw_delay_mean"]):.1f}')


if __name__ == '__main__':
    main()
