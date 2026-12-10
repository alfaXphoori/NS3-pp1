#!/usr/bin/env bash
# Campaign 17 dispatcher: 24 jobs (groups t, c, s, x x six 5-seed blocks of 2401-2430), 8 at a time, in group order t c s x.
# Job (g, k) runs GROUP=g SEED_BASE=2400+5(k-1) SEEDS=5 PREFIX_BASE=results/p1/lab7_round17_b<k>, so its files are
# results/p1/lab7_round17_b<k>_<g>_{summary,timeseries}.csv and the analysis glob results/p1/lab7_round17_*_summary.csv
# finds all of them. Same cells, flags and seeds as tools/run_p1_round17.sh with no split.
set -uo pipefail
cd /workspace/ns-3-allinone/ns-3-dev
P=${P:-8}
jobs=()
for g in t c s x; do for k in 1 2 3 4 5 6; do jobs+=("$g $k"); done; done
printf '%s\n' "${jobs[@]}" | xargs -P "$P" -L 1 bash -c '
    g=$1; k=$2
    GROUP=$g SEED_BASE=$((2400 + 5 * (k - 1))) SEEDS=5 PREFIX_BASE=results/p1/lab7_round17_b$k \
        bash tools/run_p1_round17.sh > results/p1/lab7_round17_b${k}_${g}.log 2>&1
    echo "[queue] $(date +%H:%M:%S) job $g $k exit $?"
' _
echo "[queue] $(date +%H:%M:%S) ALL DONE"
