#!/usr/bin/env bash
# p1_calibrate_users_r18.sh - measure the users' per-source peak rates for campaign 18's calibrated baselines.
# Runs attack-free 62 s simulations on seed 9001 (outside every seed block used by any campaign: 1-30, 101-130,
# 201-215, 301-330, 1101-1530, 1601-2430, 2501-2530) for the populations u, v, w (80 users) and U, V (240 users,
# 3x setting), writes the per-window feature rows and prints, per population, the maximum per-source packet rate and
# byte rate over all 1 s windows (label 0 = non-attack: users and background nodes). Run inside the container from the ns-3-dev directory.
set -euo pipefail
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
OUT=${OUT:-results/p1/calib_r18}
SEED=${SEED:-9001}
mkdir -p "$OUT"
declare -A POP=(
  [u]="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"
  [v]="--numClients=80 --legitRate=1Mbps --legitTransport=udp"
  [w]="--numClients=80 --legitRate=1Mbps --legitTransport=udp --legitSizeMix=1"
  [x]="--numClients=80 --legitRate=1Mbps --legitTransport=tcp --legitSizeMix=1"
)
for p in u v w x; do
  f="$OUT/feat_${p}_${SEED}.csv"; rm -f "$f"
  "$BIN" --numAttackers=0 ${POP[$p]} --defense=none --threshold=1000 --simTime=62 --attackStop=40 \
      --attackJitter=2 --idsWindow=1 --round7Csv=1 --RngRun=$SEED --scenario=calib_$p --featureCsv="$f" \
      --csvPrefix="$OUT/calib_${p}" > "$OUT/log_${p}.txt" 2>&1 || { echo "run $p failed"; tail -5 "$OUT/log_${p}.txt"; exit 1; }
  awk -F, -v p=$p 'NR>1 && $15==0 { n++; if ($6>mp) mp=$6; if ($7>mb) mb=$7 } END { printf "%s windows=%d max_pkt_rate=%.2f max_byte_rate=%.1f\n", p, n, mp, mb }' "$f"
done
