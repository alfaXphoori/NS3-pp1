#!/usr/bin/env bash
# =============================================================================
# collect_lab7_training.sh - เก็บชุดข้อมูลสำหรับเทรนโมเดล IDS ของ Stage B
#
# ทำไมต้องมีสคริปต์นี้:
#   run_lab7_sweep.sh ต้องการไฟล์สเปกโมเดล และ train_ids_model.py ต้องการ feature CSV
#   ซึ่งเกิดจากการรัน lab7 --featureCsv เท่านั้น ถ้าไม่มีขั้นนี้ คำสั่งจะวนเป็นวงกลม
#   ("ไปเทรนก่อน" / "เอาข้อมูลมาจากไหน")
#
# ทำไมต้องใช้ seed คนละบล็อกกับแคมเปญ:
#   แคมเปญประเมินผลรันด้วย RngRun 1..30 ถ้าเก็บข้อมูลเทรนจากช่วงเดียวกัน โมเดลจะเคยเห็น
#   การรันชุดเดียวกับที่มันถูกวัดผล ซึ่งเป็นการปนเปื้อนระหว่างชุดเทรนกับชุดทดสอบ
#   (train/test contamination) และเป็นข้อผิดพลาดที่ Reviewer วารสาร Q1 จับได้แน่นอน
#   จึงเก็บจาก RngRun 101..130 ซึ่งไม่ทับกับแคมเปญเลย
#
# ทำไมเก็บด้วย --defense=none:
#   ต้องการ Feature ของทราฟฟิกที่ยังไม่ถูกมาตรการตอบโต้แทรกแซง ถ้าเก็บขณะมีมาตรการ
#   ทำงาน การแจกแจงของ Feature จะเป็นผลจากมาตรการเอง ไม่ใช่ของทราฟฟิกที่ต้องจำแนก
#   (ยังเหลือ Distribution Shift ตอนใช้งานจริงอยู่ ซึ่งเป็นข้อจำกัดที่ต้องเขียนในเปเปอร์)
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์):
#   bash tools/collect_lab7_training.sh
#   ปรับได้: SEEDS=10 SEED_BASE=200 OUT=results/p1/train_features.csv
# =============================================================================
set -euo pipefail

SEEDS=${SEEDS:-30}                 # จำนวน seed ที่เก็บ
SEED_BASE=${SEED_BASE:-100}        # RngRun จะเป็น SEED_BASE+1 .. SEED_BASE+SEEDS
OUT=${OUT:-results/p1/lab7_train_features.csv}
PREFIX=${PREFIX:-/tmp/lab7_train}  # summary/timeseries ของรอบเก็บข้อมูล ไม่ใช่ผลของเปเปอร์
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}

mkdir -p "$(dirname "$OUT")"

# รันด้วย --no-build เพื่อความเร็ว (ต่างกันประมาณ 0.4 วิ เทียบกับสิบกว่าวิต่อการรันหนึ่งครั้ง
# ซึ่งกับแคมเปญหลักพันครั้งคือความต่างระดับชั่วโมง) จึงต้องมีไบนารีอยู่ก่อน
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[collect] ไม่พบไบนารี: $BIN" >&2
    echo "[collect] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi


# เริ่มจากไฟล์ใหม่เสมอ มิฉะนั้นการรันซ้ำจะ append ต่อท้ายของเก่าจนชุดข้อมูลซ้ำซ้อน
# และสัดส่วนคลาสเพี้ยนโดยไม่มีอาการ
rm -f "$OUT"

total=0
collect () {
    local label="$1"; shift
    printf '[collect] %-20s seeds=%s..%s\n' "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for s in $(seq 1 "$SEEDS"); do
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --featureCsv=$OUT \
                   --RngRun=$((SEED_BASE + s)) --simTime=$SIMTIME --defense=none $*" \
            > /dev/null 2>&1 \
            || { echo "[collect] FAILED: $label seed=$((SEED_BASE + s))" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ต้องครอบทั้งกรณีที่มีการโจมตีและกรณีสุจริตล้วน มิฉะนั้นโมเดลจะไม่เคยเห็นตัวอย่างลบ
# ที่ "โหลดสูงแต่สุจริต" ซึ่งเป็นแหล่ง False Positive อันดับหนึ่งในระบบจริง (แผน §2 ปัจจัย D)
collect train_clean      --numAttackers=0 --numClients=3  --legitRate=2Mbps
collect train_dos1       --numAttackers=1 --numClients=3  --legitRate=2Mbps --attackRate=5Mbps
collect train_ddos3      --numAttackers=3 --numClients=3  --legitRate=2Mbps --attackRate=10Mbps
collect train_ddos6      --numAttackers=6 --numClients=3  --legitRate=2Mbps --attackRate=10Mbps
collect train_flash10    --numAttackers=0 --numClients=10 --legitRate=8Mbps
collect train_flash20    --numAttackers=0 --numClients=20 --legitRate=8Mbps

echo "[collect] เสร็จสิ้น: รันทั้งหมด $total ครั้ง -> $OUT"
echo "[collect] จำนวนแถว: $(($(wc -l < "$OUT") - 1))"
echo "[collect] ขั้นต่อไป (สังเกตว่าช่วง seed ต้องตรงกับที่เก็บไว้ข้างบน):"
echo "  python3 tools/train_ids_model.py $OUT \\"
echo "      --train-seeds $((SEED_BASE + 1))-$((SEED_BASE + SEEDS * 2 / 3)) \\"
echo "      --test-seeds $((SEED_BASE + SEEDS * 2 / 3 + 1))-$((SEED_BASE + SEEDS)) \\"
echo "      --out results/p1/ids_model.txt"
