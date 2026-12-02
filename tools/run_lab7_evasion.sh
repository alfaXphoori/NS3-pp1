#!/usr/bin/env bash
# =============================================================================
# run_lab7_evasion.sh - แคมเปญ Stage C: ผู้โจมตีที่ปรับตัวหลบ IDS
#
# ตอบ RQ3 ("หลบได้แค่ไหน และต้องจ่ายด้วยพลังโจมตีเท่าไร") ด้วยตัวชี้วัด
# Evasion Success Rate = สัดส่วนการรันที่ไม่เกิด Alert เลยทั้งที่มีการโจมตี (แผน §4 ข้อ 4)
#
# แบ่งเป็นสองกลวิธีหลบซึ่งข้อมูลชี้ว่าเป็นเรื่องคนละเรื่อง (ดูเอกสารออกแบบ §8.4-§8.5):
#   กลุ่ม A - กระจายเครื่อง: ตรึงกำลังรวม แล้วหั่นอัตราต่อเครื่องลง (หลบได้ฟรี)
#   กลุ่ม B - ปั้นรูปทราฟฟิก: Ablation 2^3 ของ evadeSize/evadePort/evadeShape (มีราคา)
#
# รันทั้งสองกลุ่มกับ **สองโมเดล** เพื่อวัดผลของการเทรนแบบต้านทาน:
#   MODEL      = โมเดล Stage B เดิม (ยังไม่เคยเห็นการโจมตีอัตราต่ำ)
#   MODEL_ADV  = โมเดลที่เทรนใหม่รวมข้อมูลการโจมตีอัตราต่ำแล้ว
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์):
#   bash tools/run_lab7_evasion.sh
#   ปรับได้: SEEDS=10 PREFIX=results/p1/evasion_pilot bash tools/run_lab7_evasion.sh
# =============================================================================
set -euo pipefail

SEEDS=${SEEDS:-30}
PREFIX=${PREFIX:-results/p1/lab7_evasion}
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL=${MODEL:-results/p1/ids_model.txt}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}

mkdir -p "$(dirname "$PREFIX")"

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[evasion] ไม่พบไบนารี: $BIN" >&2
    echo "[evasion] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi
for m in "$MODEL" "$MODEL_ADV"; do
    if [[ ! -f "$m" ]]; then
        echo "[evasion] ไม่พบไฟล์โมเดล: $m" >&2
        echo "[evasion] ลำดับที่ต้องทำก่อน: collect_lab7_training.sh -> train_ids_model.py" >&2
        exit 1
    fi
done

# ---- Resume: ข้ามคู่ (scenario, seed) ที่เก็บไว้แล้ว ----
# แคมเปญพวกนี้กินเวลาเป็นชั่วโมง ถ้าถูกฆ่ากลางทาง (เช่นเครื่องหน่วยความจำไม่พอ) การเริ่มใหม่
# ทั้งหมดคือการทิ้งงานหลายพันรันเปล่าๆ จึงอ่านคู่ที่มีอยู่ในไฟล์ผลเข้ามาเป็นชุดแล้วข้าม
# ตั้ง RESUME=0 เพื่อบังคับรันใหม่ทั้งหมด (ต้องลบไฟล์ผลเองก่อน มิฉะนั้นข้อมูลจะซ้อน)
RESUME=${RESUME:-1}
declare -A __DONE=()
if [[ "$RESUME" == "1" && -f "${PREFIX}_summary.csv" ]]; then
    while IFS= read -r __k; do __DONE["$__k"]=1; done < <(
        awk -F, '
            NR==1 { for (i=1;i<=NF;i++) { if ($i=="scenario") si=i; if ($i=="seed") ei=i } next }
            si && ei { print $si "|" $ei }
        ' "${PREFIX}_summary.csv")
    echo "[resume] พบผลที่เก็บแล้ว ${#__DONE[@]} รัน -> จะข้ามคู่ (scenario, seed) เหล่านั้น"
fi
skipped=0

total=0
run_scenario () {
    local label="$1"; shift
    printf '[evasion] %-30s seeds=1..%s\n' "$label" "$SEEDS"
    for s in $(seq 1 "$SEEDS"); do
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then
            skipped=$((skipped + 1)); total=$((total + 1)); continue
        fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME $*" \
            > /dev/null 2>&1 \
            || { echo "[evasion] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ---------------------------------------------------------------------------
# กลุ่ม A: หลบด้วยการกระจายเครื่อง
#
# ทุกแถวมีกำลังโจมตีรวมใกล้เคียงกัน (คอขวด 20 Mbps อิ่มตัวทุกกรณี) ต่างกันแค่
# "อัตราต่อเครื่อง" ซึ่งเป็นสิ่งที่ตัวตรวจจับรายต้นทางมองเห็น เส้นแบ่งที่คาดไว้อยู่
# ราว 4.2 Mbps ต่อต้นทาง ตามรากของต้นไม้ (byte_rate <= 525,936 B/s) จึงเก็บคร่อมจุดนั้น
# ---------------------------------------------------------------------------
# สถานการณ์ฐานสำหรับคำนวณ CDR: ไม่มีผู้โจมตีเลย โหลดสุจริตเท่ากับทุกแถวในแคมเปญนี้
# ต้องเป็นแถวที่ "ไม่ถูกโจมตี" มิฉะนั้น CDR จะเทียบการโจมตีหนึ่งกับการโจมตีอีกแบบ
# แล้วออกมาติดลบโดยไม่มีความหมาย
run_scenario "base_noattack" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=none

for cfg in "6:10Mbps" "10:6Mbps" "12:5Mbps" "15:4Mbps" "20:3Mbps" "30:2Mbps"; do
    n="${cfg%%:*}"; rate="${cfg##*:}"
    # ต้องมี none ด้วย เพราะเป็นตัวอ้างอิงที่ CDR ใช้ และเป็นตัววัดว่าแต่ละรูปแบบการกระจาย
    # สร้างความเสียหายต่อเหยื่อมากน้อยแค่ไหนเมื่อไม่มีใครขัดขวางเลย
    for defense in none threshold aggregate ml closedloop; do
        # ตัวตรวจจับระดับรวมต้องใช้เกณฑ์คนละสเกลกับรายต้นทาง มิฉะนั้นจะตาบอดหรือ
        # ยิงมั่วโดยไม่เกี่ยวกับการหลบเลย (เกณฑ์รวม 3000 pps อยู่กลางช่วงที่ §8.3 วัดไว้)
        th=1000
        [[ "$defense" == "aggregate" ]] && th=3000
        run_scenario "distA_n${n}_${rate}_${defense}" \
            --numAttackers="$n" --attackRate="$rate" --numClients=3 --legitRate=2Mbps \
            --defense="$defense" --threshold="$th" --modelFile="$MODEL"
    done
    # โมเดลที่เทรนแบบต้านทานแล้ว เทียบกับ ml ตัวเดิมบนสถานการณ์เดียวกันเป๊ะ
    run_scenario "distA_n${n}_${rate}_mladv" \
        --numAttackers="$n" --attackRate="$rate" --numClients=3 --legitRate=2Mbps \
        --defense=ml --threshold=1000 --modelFile="$MODEL_ADV"
    # วิธีที่เสนอจริง = โมเดลที่เทรนต้านทาน + วงป้อนกลับ λ ขาดเซลล์นี้ไปในรอบแรก
    # ซึ่งเป็นช่องว่างในการออกแบบสวีป: mladv ใช้ λ คงที่ 0.5 ซึ่ง §8.2 แสดงแล้วว่า
    # ไม่พอเมื่อผู้โจมตีมาก การเทียบ P กับ B2 จึงต้องมีเซลล์นี้
    run_scenario "distA_n${n}_${rate}_cladv" \
        --numAttackers="$n" --attackRate="$rate" --numClients=3 --legitRate=2Mbps \
        --defense=closedloop --threshold=1000 --modelFile="$MODEL_ADV"
    # Stage D: ตัวตรวจจับสองระดับ --threshold ที่นี่เป็นเกณฑ์ของ **ระดับ 1 (aggregate)**
    # จึงต้องใช้สเกลเดียวกับ --defense=aggregate (3000) ไม่ใช่สเกลรายต้นทาง (1000)
    run_scenario "distA_n${n}_${rate}_twolevel" \
        --numAttackers="$n" --attackRate="$rate" --numClients=3 --legitRate=2Mbps \
        --defense=twolevel --threshold=3000 --modelFile="$MODEL_ADV"
    # วิธีที่เสนอฉบับเต็ม: ตรวจจับสองระดับ + วงป้อนกลับ λ
    # ต้องแยกจาก twolevel เฉยๆ เพราะตัวนั้นใช้ λ คงที่ ซึ่งวัดแล้วว่าลด Delay ไม่ได้
    # (n30: twolevel ได้ 95.0 ms เท่ากับไม่ป้องกัน ส่วน cladv ได้ 45.2 ms)
    run_scenario "distA_n${n}_${rate}_twolevelcl" \
        --numAttackers="$n" --attackRate="$rate" --numClients=3 --legitRate=2Mbps \
        --defense=twolevel_cl --threshold=3000 --modelFile="$MODEL_ADV"
done

# ---------------------------------------------------------------------------
# กลุ่ม C: Flash crowd - จุดที่แยก "หลบไม่ได้" ออกจาก "ไม่ทำร้ายผู้ใช้"
#
# ไม่มีผู้โจมตีเลย แต่โหลดสุจริตสูงพอทำให้ระดับรวมยิง aggregate จะเหมารวมและทิ้ง
# แพ็กเก็ตสุจริตหลักหมื่น ส่วน twolevel ต้องยิงระดับ 1 แล้ว **ไม่ตราหน้าใครเลย**
# คู่ตัวเลขนี้คือเหตุผลที่ Stage D มีอยู่ ต้องอยู่ในแคมเปญ ไม่ใช่แค่ใน invariant
# ---------------------------------------------------------------------------
for defense in none aggregate ml twolevel twolevel_cl; do
    th=1000
    [[ "$defense" == aggregate || "$defense" == twolevel* ]] && th=3000
    run_scenario "flashC_${defense}" --numAttackers=0 --numClients=20 --legitRate=8Mbps \
        --defense="$defense" --threshold="$th" --modelFile="$MODEL_ADV"
done

# ---------------------------------------------------------------------------
# กลุ่ม B: หลบด้วยการปั้นรูปทราฟฟิก - Ablation ครบ 2^3
#
# ตรึงผู้โจมตีที่ 6 x 10 Mbps เพื่อ **แยกผลของการปั้นรูปออกจากผลของการกระจาย**
# ถ้าไม่ตรึง จะแยกไม่ออกว่าการหลบที่วัดได้มาจากรูปทราฟฟิกหรือมาจากอัตราต่อคีย์ที่ลดลง
# ทำกับทั้งสองโมเดล เพราะประเด็นคือการเทรนแบบต้านทานช่วยกับการหลบชนิดนี้ได้ไหม
# ---------------------------------------------------------------------------
for sz in 0 1; do
  for pt in 0 1; do
    for sh in 0 1; do
      lbl="shapeB_s${sz}p${pt}h${sh}"
      run_scenario "${lbl}_ml" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=ml --modelFile="$MODEL" \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
      run_scenario "${lbl}_mladv" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=ml --modelFile="$MODEL_ADV" \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
      # วิธีที่เสนอจริง (โมเดลต้านทาน + วงป้อนกลับ) ต้องมีในตาราง Ablation ด้วย
      run_scenario "${lbl}_cladv" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=closedloop --modelFile="$MODEL_ADV" \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
      # Stage D: วิธีที่เสนอ ต้องอยู่ในตาราง Ablation ทุกช่อง เพราะประเด็นคือช่องที่
      # โมเดลรายต้นทางถูกหลบ (0,1,1) ตัวนี้ยังต้องจับได้โดยไม่ทิ้งแพ็กเก็ตสุจริต
      run_scenario "${lbl}_twolevel" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=twolevel --threshold=3000 --modelFile="$MODEL_ADV" \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
      run_scenario "${lbl}_twolevelcl" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=twolevel_cl --threshold=3000 --modelFile="$MODEL_ADV" \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
      # ตัวตรวจจับระดับรวมควรภูมิคุ้มกันการหลบทั้งสองชนิด (การแบ่งไม่ลดผลรวม)
      # ต้องมีในตารางเพื่อยืนยันข้อนั้นด้วยข้อมูล ไม่ใช่ด้วยการให้เหตุผลอย่างเดียว
      run_scenario "${lbl}_aggregate" --numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps \
          --defense=aggregate --threshold=3000 \
          --evadeSize="$sz" --evadePort="$pt" --evadeShape="$sh"
    done
  done
done

echo "[evasion] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้ามเพราะมีอยู่แล้ว $skipped)"
echo "[evasion] ผลลัพธ์: ${PREFIX}_summary.csv, ${PREFIX}_timeseries.csv"
echo "[evasion] ขั้นต่อไป (คอลัมน์ ESR คือคำตอบของ RQ3):"
echo "  python3 tools/aggregate_lab6.py ${PREFIX}_summary.csv \\"
echo "      --group-by scenario,defense,evade_size,evade_port,evade_shape \\"
echo "      --baseline base_noattack --out results/p1/lab7_evasion_aggregated.csv"
