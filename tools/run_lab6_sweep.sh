#!/usr/bin/env bash
# =============================================================================
# run_lab6_sweep.sh - รันชุดการทดลอง Lab 6 ครบทุกสถานการณ์ x ทุก Seed
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์ ซึ่ง ./tools ถูก mount ไว้แล้ว):
#   docker compose exec ns3 bash
#   bash tools/run_lab6_sweep.sh
#
# ปรับค่าได้ผ่าน environment variable:
#   SEEDS=10 PREFIX=results/p1/pilot bash tools/run_lab6_sweep.sh
#
# ผลลัพธ์: <PREFIX>_summary.csv (1 บรรทัด/การรัน) และ <PREFIX>_timeseries.csv
# =============================================================================
set -euo pipefail

SEEDS=${SEEDS:-30}                    # จำนวน Seed ต่อสถานการณ์ (Q1 ต้องการอย่างน้อย 30)
PREFIX=${PREFIX:-results/p1/lab6}        # คำนำหน้าไฟล์ผลลัพธ์
PROG=${PROG:-scratch/labs/lab6_network_security_ids}
SIMTIME=${SIMTIME:-40}                 # 40 วิ ไม่ใช่ 20: การโจมตีหยุดที่ 18 แต่คิวที่คอขวดใช้เวลาระบายอีก ~3.5 วิ
                                      # ถ้าจบที่ 20 จะวัด Detection-to-Mitigation Latency (RQ2) ไม่ได้เลย

mkdir -p "$(dirname "$PREFIX")"

total=0
run_scenario () {
    local label="$1"; shift
    local args="$*"
    printf '[sweep] %-22s seeds=1..%s\n' "$label" "$SEEDS"
    for s in $(seq 1 "$SEEDS"); do
        ./ns3 run "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME $args" > /dev/null 2>&1 \
            || { echo "[sweep] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ---------- Factor A: ความรุนแรงของการโจมตี (Attack intensity) ----------
# โหลดสุจริตคงที่ 3 ผู้ใช้ @2Mbps (~730 pps) ทุกสถานการณ์เพื่อให้เทียบกันได้
run_scenario baseline_noattack  --numAttackers=0 --numClients=3 --legitRate=2Mbps
run_scenario dos_1attacker      --numAttackers=1 --numClients=3 --legitRate=2Mbps --attackRate=5Mbps
run_scenario ddos_3attackers    --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps
run_scenario ddos_6attackers    --numAttackers=6 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps

# ---------- Factor B: เกณฑ์ของ IDS -> ใช้พล็อต Detection vs False Positive ----------
# ค่าอ้างอิง: ผู้ใช้สุจริตอย่างเดียว ~730 pps, ระหว่างถูกโจมตี 3 ตัว ~4,390 pps
# ชุดค่านี้กวาดคร่อมทั้งสองระดับ และเก็บถี่ในช่วง 3,800-5,000 ซึ่งเป็นจุดหักของเส้นโค้ง
# (pilot ยืนยันแล้วว่าค่า 1,000-4,000 ให้ผลเหมือนกันหมด จึงไม่มีประโยชน์ที่จะเก็บถี่ช่วงนั้น)
for th in 500 1000 2000 3000 3800 4200 4600 5000; do
    run_scenario "th_${th}_attack" --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps --threshold="$th"
    run_scenario "th_${th}_clean"  --numAttackers=0 --numClients=3 --legitRate=2Mbps --threshold="$th"
done

# ---------- Factor C: Flash crowd -> ผู้ใช้สุจริตจำนวนมากแต่ไม่มีการโจมตี ----------
# จำลอง "ฝูงผู้ใช้จริง" ด้วยการเพิ่มจำนวนผู้ใช้ที่อัตราปกติ ไม่ใช่เพิ่มอัตราต่อคน
# 10 ผู้ใช้ ~2,440 pps และ 20 ผู้ใช้ ~4,880 pps ซึ่งสูงพอจะหลอก IDS แบบ Threshold ได้
run_scenario flashcrowd_10users --numAttackers=0 --numClients=10 --legitRate=2Mbps
run_scenario flashcrowd_20users --numAttackers=0 --numClients=20 --legitRate=2Mbps

echo "[sweep] เสร็จสิ้น: รันทั้งหมด $total ครั้ง"
echo "[sweep] ผลลัพธ์: ${PREFIX}_summary.csv, ${PREFIX}_timeseries.csv"
echo "[sweep] ขั้นต่อไป: python3 tools/aggregate_lab6.py ${PREFIX}_summary.csv --timeseries ${PREFIX}_timeseries.csv --plot"
