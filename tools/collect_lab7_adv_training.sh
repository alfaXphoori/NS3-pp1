#!/usr/bin/env bash
# =============================================================================
# collect_lab7_adv_training.sh - เก็บชุดข้อมูลเทรนแบบต้านทาน (adversarial retraining)
# ที่ใช้สร้าง results/p1/ids_model_adv.txt ของ Stage C/D
#
# ทำไมต้องมีสคริปต์นี้:
#   ขั้นนี้เดิมรันด้วยมือและไม่เคยถูกเขียนเป็นสคริปต์ เอกสารออกแบบ §8.4 บอกแค่ว่าเก็บ
#   "12x5, 15x4, 20x3, 30x2 Mbps ที่ seed 201-215 รวมกับชุดเดิม" ซึ่งไม่พอให้ทำซ้ำได้
#   เพราะ RandomForest สุ่ม bootstrap ตามตำแหน่งแถว ลำดับแถวจึงกำหนดต้นไม้ที่ได้
#   ลำดับด้านล่างถูกยืนยันแล้ว (2026-10-05) ว่าเทรนออกมาได้ ids_model_adv.txt ที่ commit
#   ไว้ตรงทุกไบต์ ส่วนลำดับตามเอกสาร (12 ก่อน) ได้ต้นไม้ตรงแค่ 44/50 ต้น
#
#     1) แถวทั้งหมดของ lab7_train_features.csv (seed 101-130) ตามลำดับเดิม
#     2) 15x4 Mbps, 20x3 Mbps, 30x2 Mbps, 12x5 Mbps ที่ seed 201-215 ตามลำดับนี้
#        (วนเครื่องรูปแบบละ 15 seed ก่อนขึ้นรูปแบบถัดไป เหมือน collect_lab7_training.sh)
#
#   ห้ามสลับลำดับรูปแบบหรือเปลี่ยน seed ไม่เช่นนั้นจะได้โมเดลคนละตัวกับที่เปเปอร์ใช้
#
# ทำไมใช้ seed 201-215:
#   ไม่ทับกับแคมเปญ (1-30) ข้อมูลเทรนเดิม (101-130) และบล็อกยืนยัน RQ5 (301-330)
#
# ทำไมเก็บด้วย --defense=none: เหตุผลเดียวกับ collect_lab7_training.sh
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์ หลัง collect_lab7_training.sh):
#   bash tools/collect_lab7_adv_training.sh
#   python3 tools/train_ids_model.py results/p1/lab7_train_features_adv.csv \
#       --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 \
#       --out results/p1/ids_model_adv.txt --golden results/p1/ids_model_adv_golden.csv
# =============================================================================
set -euo pipefail

BASE=${BASE:-results/p1/lab7_train_features.csv}
OUT=${OUT:-results/p1/lab7_train_features_adv.csv}
PREFIX=${PREFIX:-/tmp/lab7_train_adv}   # summary/timeseries ของรอบเก็บข้อมูล ไม่ใช่ผลของเปเปอร์
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[collect-adv] ไม่พบไบนารี: $BIN" >&2
    echo "[collect-adv] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi
if [[ ! -f "$BASE" ]]; then
    echo "[collect-adv] ไม่พบชุดข้อมูลเทรนเดิม: $BASE" >&2
    echo "[collect-adv] ต้องรัน bash tools/collect_lab7_training.sh ก่อน" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT")"

# เขียนแถวการโจมตีอัตราต่ำลงไฟล์ชั่วคราวก่อน แล้วค่อยต่อท้ายชุดเดิม ลำดับสุดท้ายจึง
# เป็น "ชุดเดิมทั้งหมด แล้วตามด้วยแถวใหม่" ตรงกับที่โมเดลที่ commit ไว้ถูกเทรนมา
ADV_ONLY="${OUT%.csv}_lowrate_only.csv"
rm -f "$ADV_ONLY" "$OUT"

total=0
for cfg in "15:4Mbps" "20:3Mbps" "30:2Mbps" "12:5Mbps"; do
    n="${cfg%%:*}"; rate="${cfg##*:}"
    printf '[collect-adv] %2s x %-6s seeds=201..215\n' "$n" "$rate"
    for s in $(seq 201 215); do
        ./ns3 run --no-build "$PROG --scenario=train_dist_n${n} --csvPrefix=$PREFIX --featureCsv=$ADV_ONLY \
                   --RngRun=$s --simTime=$SIMTIME --defense=none \
                   --numAttackers=$n --attackRate=$rate --numClients=3 --legitRate=2Mbps" \
            > /dev/null 2>&1 \
            || { echo "[collect-adv] FAILED: ${n}x${rate} seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
done

{ cat "$BASE"; tail -n +2 "$ADV_ONLY"; } > "$OUT"
rm -f "$ADV_ONLY"

echo "[collect-adv] เสร็จสิ้น: รันทั้งหมด $total ครั้ง -> $OUT"
echo "[collect-adv] จำนวนแถว: $(($(wc -l < "$OUT") - 1))"
echo "[collect-adv] ขั้นต่อไป:"
echo "  python3 tools/train_ids_model.py $OUT \\"
echo "      --train-seeds 101-120,201-212 --test-seeds 121-130,213-215 \\"
echo "      --out results/p1/ids_model_adv.txt --golden results/p1/ids_model_adv_golden.csv"
