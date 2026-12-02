#!/usr/bin/env bash
# =============================================================================
# run_rq5_confirm.sh - รันยืนยัน RQ5 บนบล็อก seed ใหม่ที่ไม่เคยใช้
#
# ทำไมต้องมีสคริปต์แยก:
#   RQ5 ("ความละเอียดของการตรวจจับบังคับให้เลือกระหว่างหลบไม่ได้กับไม่ทำร้ายผู้ใช้หรือไม่")
#   ถูกตั้งขึ้น **หลัง** เห็นผลแคมเปญ Stage B/C ซึ่งรันด้วย seed 1-30 การรายงาน RQ5
#   ด้วยข้อมูลชุดเดียวกับที่ใช้ค้นพบมันคือ HARKing (Hypothesising After Results are Known)
#   สคริปต์นี้จึงรันเฉพาะสถานการณ์ตัดสินของ RQ5 บน **seed 301-330** ซึ่งไม่ทับกับ:
#     - seed 1-30      = แคมเปญที่ใช้ค้นพบ (exploratory)
#     - seed 101-130   = ข้อมูลเทรนโมเดล
#     - seed 201-215   = ข้อมูลเทรนแบบต้านทาน
#   โมเดลที่ใช้ (MODEL_ADV) เทรนจาก 101-130 + 201-215 จึงไม่เคยเห็น seed 301-330 เลย
#
#   ผลจากสคริปต์นี้คือตัวเลขที่ควรรายงานใน RQ5 ของเปเปอร์ ส่วนตัวเลขจาก seed 1-30
#   รายงานได้ในฐานะการค้นพบ (exploratory) โดยต้องระบุให้ชัดว่าเป็นคนละบทบาท
#
# สองข้ออ้างที่ต้องยืนยัน:
#   ก) ไม่มีเกณฑ์ระดับรวมค่าใดที่ทั้งจับการโจมตีได้และไม่ทำร้าย Flash crowd
#   ข) การแยกหน้าที่ "จุดชนวน" (ระดับรวม) ออกจาก "ชี้ตัวผู้กระทำ" (รายต้นทาง) เลี่ยงข้อ ก ได้
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์):
#   bash tools/run_rq5_confirm.sh
#   ปรับได้: SEEDS=10 SEED_BASE=400 PREFIX=results/p1/rq5_pilot
# =============================================================================
set -euo pipefail

SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-300}          # RngRun = SEED_BASE+1 .. SEED_BASE+SEEDS
PREFIX=${PREFIX:-results/p1/lab7_rq5confirm}
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}

mkdir -p "$(dirname "$PREFIX")"

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[rq5] ไม่พบไบนารี: $BIN" >&2
    echo "[rq5] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi
if [[ ! -f "$MODEL_ADV" ]]; then
    echo "[rq5] ไม่พบไฟล์โมเดล: $MODEL_ADV" >&2
    exit 1
fi

# ---- Resume: ข้ามคู่ (scenario, seed) ที่เก็บไว้แล้ว ----
# แคมเปญนี้กินเวลาหลายสิบนาที ถ้าถูกฆ่ากลางทางต้องรันต่อได้ ไม่ใช่เริ่มใหม่ทั้งหมด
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
    printf '[rq5] %-28s seeds=%s..%s\n' "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then
            skipped=$((skipped + 1)); total=$((total + 1)); continue
        fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME $*" \
            > /dev/null 2>&1 \
            || { echo "[rq5] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์ฐานสำหรับ CDR (ไม่มีการโจมตี โหลดสุจริตเท่ากับแถวที่มีการโจมตี)
run_scenario "rq5_base" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=none

# ---------------------------------------------------------------------------
# ข้ออ้าง ก: กวาดเกณฑ์ระดับรวม 3 ค่า x 3 สถานการณ์
#
# 1000 = ค่าที่จับการโจมตีได้ (คาดว่าจะทำร้าย Flash crowd ด้วย)
# 3000 = ค่ากลาง และเป็นเกณฑ์ระดับ 1 ที่ P ใช้ ทำให้เทียบ "จุดชนวนเดียวกัน" ได้ตรงๆ
# 6000 = ค่าที่ไว้ชีวิต Flash crowd (คาดว่าจะจับการโจมตีไม่ได้เลย)
# ถ้ามีค่าใดทั้งจับได้และไม่ทำร้าย Flash crowd ข้ออ้าง ก ถูกหักล้าง
# ---------------------------------------------------------------------------
for th in 1000 3000 6000; do
    run_scenario "rq5_agg${th}_attack" --numAttackers=3 --numClients=3 --legitRate=2Mbps \
        --attackRate=10Mbps --defense=aggregate --threshold="$th"
    run_scenario "rq5_agg${th}_clean"  --numAttackers=0 --numClients=3 --legitRate=2Mbps \
        --defense=aggregate --threshold="$th"
    run_scenario "rq5_agg${th}_flash"  --numAttackers=0 --numClients=20 --legitRate=8Mbps \
        --defense=aggregate --threshold="$th"
done

# ---------------------------------------------------------------------------
# ข้ออ้าง ข: สามสถานการณ์ตัดสิน x ตัวป้องกันที่ต้องเทียบ
#
#   evade = กระจายพอร์ต + ปั้นรูป คือช่องที่โมเดลรายต้นทางถูกหลบ (ESR 0.97)
#   flash = ไม่มีผู้โจมตีเลย คือช่องที่ตัวระดับรวมทำลายผู้ใช้สุจริต
#   dist  = กระจาย 30 เครื่อง คือช่องที่ต้องใช้วงป้อนกลับจึงจะลด Delay ได้
# ---------------------------------------------------------------------------
EVADE="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
DIST="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps"

for grp in evade flash dist; do
    case "$grp" in
        evade) ARGS="$EVADE" ;;
        flash) ARGS="$FLASH" ;;
        dist)  ARGS="$DIST" ;;
    esac
    run_scenario "rq5_${grp}_none"        --defense=none      --threshold=1000 $ARGS
    run_scenario "rq5_${grp}_mladv"       --defense=ml        --threshold=1000 --modelFile="$MODEL_ADV" $ARGS
    run_scenario "rq5_${grp}_cladv"       --defense=closedloop --threshold=1000 --modelFile="$MODEL_ADV" $ARGS
    run_scenario "rq5_${grp}_aggregate"   --defense=aggregate --threshold=3000 $ARGS
    run_scenario "rq5_${grp}_twolevel"    --defense=twolevel  --threshold=3000 --modelFile="$MODEL_ADV" $ARGS
    run_scenario "rq5_${grp}_twolevelcl"  --defense=twolevel_cl --threshold=3000 --modelFile="$MODEL_ADV" $ARGS
done

echo "[rq5] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้ามเพราะมีอยู่แล้ว $skipped)"
echo "[rq5] ผลลัพธ์: ${PREFIX}_summary.csv (seed $((SEED_BASE + 1))-$((SEED_BASE + SEEDS)))"
echo "[rq5] ขั้นต่อไป:"
echo "  python3 tools/aggregate_lab6.py ${PREFIX}_summary.csv \\"
echo "      --group-by scenario,defense --baseline rq5_base \\"
echo "      --out results/p1/lab7_rq5confirm_aggregated.csv"
