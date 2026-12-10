#!/usr/bin/env bash
# Campaign 24 dispatcher: 6 jobs (group h x six 5-seed blocks of 3031-3060), all at once.
# Job (g, k) runs GROUP=g SEED_BASE=3030+5(k-1) SEEDS=5 PREFIX_BASE=results/p1/lab7_round24_b<k>, so its files are
# results/p1/lab7_round24_b<k>_<g>_{summary,timeseries}.csv and the analysis glob results/p1/lab7_round24_*_summary.csv
# finds all of them. Same cells, flags and seeds as tools/run_p1_round24.sh with no split.
# Queue log: results/p1/lab7_round24_queue.log (run as: bash tools/run_p1_round24_queue.sh > results/p1/lab7_round24_queue.log 2>&1)
set -uo pipefail
cd /workspace/ns-3-allinone/ns-3-dev
P=${P:-6}
jobs=()
for g in h; do for k in 1 2 3 4 5 6; do jobs+=("$g $k"); done; done
printf '%s\n' "${jobs[@]}" | xargs -P "$P" -L 1 bash -c '
    g=$1; k=$2
    GROUP=$g SEED_BASE=$((3030 + 5 * (k - 1))) SEEDS=5 PREFIX_BASE=results/p1/lab7_round24_b$k \
        bash tools/run_p1_round24.sh > results/p1/lab7_round24_b${k}_${g}.log 2>&1
    rc=$?
    echo "[queue] $(date +%H:%M:%S) job $g $k exit $rc"
' _
echo "[queue] $(date +%H:%M:%S) ALL DONE"
