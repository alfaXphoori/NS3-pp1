#!/usr/bin/env bash
# =============================================================================
# run_lab7_sweep.sh - รันแคมเปญ Stage B (Closed-Loop ML-IDS) ครบทุกสถานการณ์ x seed
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์ ซึ่ง ./tools ถูก mount ไว้แล้ว):
#   docker compose exec ns3 bash
#   bash tools/run_lab7_sweep.sh
#
# ปรับค่าได้ผ่าน environment variable:
#   SEEDS=10 PREFIX=results/p1/pilot bash tools/run_lab7_sweep.sh
#
# ผลลัพธ์: <PREFIX>_summary.csv (1 บรรทัด/การรัน) และ <PREFIX>_timeseries.csv
#
# ก่อนรัน: ต้องมีไฟล์สเปกโมเดล (MODEL) อยู่แล้ว เพราะสถานการณ์ที่ใช้ --defense=ml
# หรือ --defense=closedloop ต้องโหลดโมเดลนี้ ลำดับที่ถูกต้องคือสามขั้น:
#   1) bash tools/collect_lab7_training.sh     <- เก็บ feature CSV จาก seed 101-130
#   2) python3 tools/train_ids_model.py ...    <- เทรนและ export สเปกโมเดล
#   3) bash tools/run_lab7_sweep.sh            <- แคมเปญประเมินผล seed 1-30
# ช่วง seed ของขั้น 1 กับขั้น 3 ต้องไม่ทับกัน มิฉะนั้นโมเดลจะเคยเห็นการรันชุดเดียวกับ
# ที่มันถูกวัดผล ซึ่งเป็นการปนเปื้อนระหว่างชุดเทรนกับชุดทดสอบ
# =============================================================================
set -euo pipefail

SEEDS=${SEEDS:-30}                          # จำนวน Seed ต่อสถานการณ์ (Q1 ต้องการอย่างน้อย 30)
PREFIX=${PREFIX:-results/p1/lab7}              # คำนำหน้าไฟล์ผลลัพธ์
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}                      # เหตุผลเดียวกับ Lab 6: คิวที่คอขวดต้องมีเวลาระบายหลังการโจมตีหยุด
MODEL=${MODEL:-results/p1/ids_model.txt}       # สเปกโมเดลที่ --defense=ml/closedloop ต้องใช้

mkdir -p "$(dirname "$PREFIX")"

# รันด้วย --no-build เพื่อความเร็ว (ต่างกันประมาณ 0.4 วิ เทียบกับสิบกว่าวิต่อการรันหนึ่งครั้ง
# ซึ่งกับแคมเปญหลักพันครั้งคือความต่างระดับชั่วโมง) จึงต้องมีไบนารีอยู่ก่อน
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[sweep] ไม่พบไบนารี: $BIN" >&2
    echo "[sweep] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi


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
    local args="$*"
    printf '[sweep] %-22s seeds=1..%s\n' "$label" "$SEEDS"
    for s in $(seq 1 "$SEEDS"); do
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then
            skipped=$((skipped + 1)); total=$((total + 1)); continue
        fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME $args" > /dev/null 2>&1 \
            || { echo "[sweep] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์ที่ใช้ ml/closedloop ต้องมีไฟล์โมเดลอยู่ก่อน มิฉะนั้นการรันนับพันครั้งจะพังทั้งหมด
# ตั้งแต่ครั้งแรกโดยเปล่าประโยชน์ จึงเช็คล่วงหน้าครั้งเดียวแล้วเลิกทันทีถ้าไม่พบ
if [[ ! -f "$MODEL" ]]; then
    echo "[sweep] ไม่พบไฟล์โมเดล: $MODEL" >&2
    echo "[sweep] สถานการณ์ในแคมเปญนี้ใช้ --defense=ml และ --defense=closedloop ซึ่งต้องโหลดโมเดล" >&2
    echo "[sweep] ต้องทำสองขั้นนี้ก่อน:" >&2
    echo "[sweep]   1) bash tools/collect_lab7_training.sh    (เก็บข้อมูลเทรนจาก seed 101-130)" >&2
    echo "[sweep]   2) python3 tools/train_ids_model.py results/p1/lab7_train_features.csv \\" >&2
    echo "[sweep]        --train-seeds 101-120 --test-seeds 121-130 --out $MODEL" >&2
    exit 1
fi

# ---------- กลุ่มที่ 1: ความรุนแรงของการโจมตี x ระบบป้องกัน ----------
# ตอบคำถามหลักของเปเปอร์: B0/B1/B2/P (none/threshold/ml/closedloop) รับมือกับ
# DoS เดี่ยวไปจน DDoS 6 เครื่องต่างกันแค่ไหน บนทราฟฟิกโมเดลเดียวกันเป๊ะ (§2 ปัจจัย A, B)
for defense in none threshold aggregate ml closedloop twolevel twolevel_cl; do
    # twolevel/twolevel_cl ตัดสินระดับ 1 จากอัตรา "รวมทั้งเราเตอร์" จึงใช้เกณฑ์สเกล
    # ระดับรวม 3000 ตรงกับที่แคมเปญ Stage C ใช้ เพื่อให้เทียบข้ามสองแคมเปญได้
    #
    # twolevel_cl (= P ฉบับเต็ม) ถูกเพิ่มทีหลังเพื่อให้ Fig. 1 มีเส้นของวิธีที่เสนอ
    # **ใช้ $MODEL ตัวเดียวกับทุกเส้นในแคมเปญนี้ (โมเดล Stage B) โดยเจตนา** ไม่ใช่
    # โมเดลที่เทรนต้านทานอย่างที่แคมเปญ Stage C/D ใช้ เพราะ Fig. 1 ต้องการแยกผลของ
    # "สถาปัตยกรรมตัวตรวจจับ" ออกมาให้เห็นตัวเดียว ถ้าเปลี่ยนโมเดลไปด้วยจะแยกไม่ออกว่า
    # ความต่างมาจากโครงสร้างสองระดับหรือมาจากข้อมูลเทรน และสถานการณ์กลุ่มนี้ไม่มีการหลบ
    # อยู่แล้ว การเทรนต้านทานจึงไม่ใช่ตัวแปรที่เกี่ยวข้อง
    #
    # ส่วน aggregate **คงไว้ที่ค่าเริ่มต้น 1000 โดยเจตนา** เพราะแคมเปญ Stage B ที่เก็บและ
    # commit ไปแล้วรันด้วยค่านี้ (ยืนยันได้: ddos3_aggregate ให้ตัวเลขตรงกับ agg_1000_attack
    # ทุกหลัก) ถ้าเปลี่ยนตรงนี้ ตัวเลขที่บันทึกไว้ในเอกสารจะทำซ้ำไม่ได้
    # การกวาดเกณฑ์ของ aggregate อยู่ที่กลุ่ม 5 (agg_*) ซึ่งครอบ 500-6000 อยู่แล้ว
    th=1000
    [[ "$defense" == twolevel* ]] && th=3000
    run_scenario "noattack_${defense}" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense="$defense" --threshold="$th" --modelFile="$MODEL"
    run_scenario "dos1_${defense}"     --numAttackers=1 --numClients=3 --legitRate=2Mbps --attackRate=5Mbps  --defense="$defense" --threshold="$th" --modelFile="$MODEL"
    run_scenario "ddos3_${defense}"    --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps --defense="$defense" --threshold="$th" --modelFile="$MODEL"
    run_scenario "ddos6_${defense}"    --numAttackers=6 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps --defense="$defense" --threshold="$th" --modelFile="$MODEL"
done

# ---------- กลุ่มที่ 2: กวาดค่า λ (ความก้าวร้าวของมาตรการตอบโต้) ----------
# ตรึงการโจมตีไว้ที่ 3 เครื่อง แล้วไล่ λ ตาม §2 ปัจจัย E เพื่อสร้างเส้นโค้ง
# trade-off ระหว่างการสกัดการโจมตีกับความเสียหายข้างเคียงต่อผู้ใช้สุจริต (RQ1)
for lam in 0 0.25 0.5 0.75 1.0; do
    lam_label=$(printf '%03d' "$(awk -v l="$lam" 'BEGIN{printf "%d", l*100}')")
    run_scenario "lam_${lam_label}_ml" --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps \
        --defense=ml --lambda="$lam" --modelFile="$MODEL"
done

# ---------- กลุ่มที่ 3: Flash crowd x ระบบป้องกัน ----------
# ผู้ใช้สุจริตจำนวนมากแต่ไม่มีผู้โจมตีเลย คือแหล่ง False Positive อันดับหนึ่งในระบบจริง
# (§2 ปัจจัย D) และเป็นจุดที่ IDS แบบ Threshold คาดว่าจะพังหนักที่สุด
for defense in none threshold aggregate ml closedloop twolevel twolevel_cl; do
    th=1000
    [[ "$defense" == twolevel* ]] && th=3000
    run_scenario "flash10_${defense}" --numAttackers=0 --numClients=10 --legitRate=8Mbps --defense="$defense" --threshold="$th" --modelFile="$MODEL"
    run_scenario "flash20_${defense}" --numAttackers=0 --numClients=20 --legitRate=8Mbps --defense="$defense" --threshold="$th" --modelFile="$MODEL"
done

# ---------- กลุ่มที่ 4: กวาดเกณฑ์ Threshold IDS (B1 เท่านั้น) ----------
# วาดกราฟ Detection Rate เทียบ False Positive Rate ของ Threshold IDS ใหม่บนทราฟฟิกโมเดล
# ที่สมจริงขึ้นของ Stage B เทียบกับเส้นเดิมที่ Stage A เคยวัดไว้ (§2 ปัจจัย C)
# ชุดค่าปรับใหม่จากผลแคมเปญรอบแรก: 250/500/1000 เคยให้ผลเหมือนกันเป๊ะ และ 2000/4000
# ตรวจไม่เจออะไรเลย (ผู้โจมตีอยู่ที่ ~1,220 pps) จุดหักจริงอยู่ระหว่าง 100-250 กับ
# ระหว่าง 1,220-2,000 จึงเก็บถี่สองช่วงนั้นแทนที่จะไล่แบบเว้นระยะเท่ากัน
for th in 100 150 200 250 400 700 1000 1300 1600 2000; do
    run_scenario "th_${th}_attack" --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps --defense=threshold --threshold="$th"
    run_scenario "th_${th}_clean"  --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=threshold --threshold="$th"
done

# ---------- กลุ่มที่ 5: กวาดเกณฑ์ของ B1-aggregate ----------
# เกณฑ์ระดับรวมทำงานคนละสเกลกับรายต้นทาง: ผู้ใช้สุจริต 3 คนรวมกันหลักร้อย pps
# ส่วนตอนถูกโจมตี 3 เครื่องรวมเป็นหลักหลายพัน และ flash crowd 20 คนก็หลายพันเช่นกัน
# ชุดนี้จึงต้องคร่อมให้เห็นว่าเกณฑ์ใดที่แยก "โจมตี" ออกจาก "ผู้ใช้เยอะ" ไม่ได้เลย
# ซึ่งเป็นข้อจำกัดเชิงหลักการของตัวตรวจจับระดับรวม ไม่ใช่เรื่องจูนเกณฑ์ให้ดีขึ้นได้
for th in 500 1000 2000 3000 4000 6000; do
    run_scenario "agg_${th}_attack" --numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps --defense=aggregate --threshold="$th"
    run_scenario "agg_${th}_clean"  --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=aggregate --threshold="$th"
    run_scenario "agg_${th}_flash"  --numAttackers=0 --numClients=20 --legitRate=8Mbps --defense=aggregate --threshold="$th"
done

echo "[sweep] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้ามเพราะมีอยู่แล้ว $skipped)"
echo "[sweep] ผลลัพธ์: ${PREFIX}_summary.csv, ${PREFIX}_timeseries.csv"
echo "[sweep] ขั้นต่อไป: python3 tools/aggregate_lab6.py ${PREFIX}_summary.csv --timeseries ${PREFIX}_timeseries.csv --group-by scenario,defense,lambda_init --plot"
