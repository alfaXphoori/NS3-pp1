#!/bin/bash
# p1_revision_stats.sh - Welch t / Cohen's d for the paper 1 revision campaign (seeds 1101-1130)
# Run from the ns-3 root inside the container; writes results/p1/lab7_revision_stats_*.csv
cd /workspace/ns-3-allinone/ns-3-dev
R=results/p1
M=/tmp/rev_merged_summary.csv
head -n 1 $R/lab7_revision_base_summary.csv > $M
for g in base trig split under fin; do tail -n +2 $R/lab7_revision_${g}_summary.csv >> $M; done
s () { python3 tools/stats_tests.py $M --proposed "$1" --baselines "$2" --out "$R/lab7_revision_stats_$3.csv" > /dev/null && echo "ok $3"; }
s rev_fin_plain_twolevelcl rev_fin_plain_none,rev_fin_plain_cladv,rev_fin_plain_aggregate fin_plain
s rev_fin_evade_twolevelcl rev_fin_evade_none,rev_fin_evade_cladv,rev_fin_evade_aggregate fin_evade
s rev_split_n15_twolevelcl rev_split_n15_mladv,rev_split_n15_aggregate split_n15
s rev_split_n30_twolevelcl rev_split_n30_mladv,rev_split_n30_aggregate split_n30
s rev_trig1000_evade_twolevelcl rev_trig3000_evade_twolevelcl,rev_evade_aggregate trig_evade
s rev_trig3000_evade_twolevelcl rev_evade_mladv,rev_evade_aggregate repl_evade
