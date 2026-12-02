#!/usr/bin/env bash
# =============================================================================
# run_p1_revision.sh - การทดลองเพิ่มเติมตามคำวิจารณ์ของ Reviewer (paper 1, รอบแก้ไข)
#
# รันบน **seed 1101-1130** ซึ่งไม่ทับกับบล็อกใดของ paper 1 (1-30, 101-130, 201-215,
# 301-330) และของ paper 2 (401-1030) โมเดล ids_model_adv.txt จึงไม่เคยเห็น seed เหล่านี้
#
# สี่กลุ่ม แยก PREFIX เพื่อให้รันขนานกันได้ (แต่ละกลุ่มเขียนไฟล์ CSV ของตัวเอง):
#   GROUP=base  ฐานเปรียบเทียบบนบล็อกใหม่: none / mladv / aggregate@3000 ใน evade, flash, dist
#   GROUP=trig  (M7) กวาดเกณฑ์จุดชนวนของ P: 500..6000 pps x evade, flash, dist
#   GROUP=split (M3) ผู้โจมตีที่ทั้งกระจายเครื่องและปั้นรูป (15x4, 30x2 Mbps + port + shape)
#   GROUP=under (M3) ผู้โจมตีปั้นรูปที่อัตรารวมต่ำ (6x2, 6x4 Mbps + port + shape) อาจไม่ถึงจุดชนวน
#   GROUP=fin   (M6) การโจมตีที่ซ่อนอยู่ใน Flash crowd 20 คน (ธรรมดา 3x10, หลบ 6x10 port+shape)
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์):
#   GROUP=trig bash tools/run_p1_revision.sh
#   ปรับได้: SEEDS=2 PREFIX_BASE=/tmp/rev_pilot (ไฟล์ = ${PREFIX_BASE}_${GROUP}_summary.csv)
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=base|trig|split|under|fin|clean|bytes}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1100}         # RngRun = SEED_BASE+1 .. SEED_BASE+SEEDS
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_revision}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}

mkdir -p "$(dirname "$PREFIX")"

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[rev] ไม่พบไบนารี: $BIN" >&2
    echo "[rev] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi
if [[ ! -f "$MODEL_ADV" ]]; then
    echo "[rev] ไม่พบไฟล์โมเดล: $MODEL_ADV" >&2
    exit 1
fi

# ---- Resume: ข้ามคู่ (scenario, seed) ที่เก็บไว้แล้ว (เหมือน run_rq5_confirm.sh) ----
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
    printf '[rev:%s] %-30s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then
            skipped=$((skipped + 1)); total=$((total + 1)); continue
        fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME $*" \
            > /dev/null 2>&1 \
            || { echo "[rev] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์เดียวกับ run_rq5_confirm.sh ทุกประการ เพื่อให้เทียบกับบล็อก 301-330 ได้
EVADE="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
DIST="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps"
SHAPE="--evadePort=1 --evadeShape=1"
ADV="--modelFile=$MODEL_ADV"

# ตัวป้องกันชุดมาตรฐาน: ค่า --threshold ตรงกับ run_rq5_confirm.sh
# (B2/B3-cl ใช้ 1000 ซึ่งไม่ถูกอ่านเมื่อมีโมเดล, B1-agg และ P ใช้ 3000 เป็นจุดชนวน)
run_defenses () {
    local tag="$1"; shift
    run_scenario "${tag}_none"       --defense=none        --threshold=1000 "$@"
    run_scenario "${tag}_mladv"      --defense=ml          --threshold=1000 $ADV "$@"
    run_scenario "${tag}_cladv"      --defense=closedloop  --threshold=1000 $ADV "$@"
    run_scenario "${tag}_aggregate"  --defense=aggregate   --threshold=3000 "$@"
    run_scenario "${tag}_twolevelcl" --defense=twolevel_cl --threshold=3000 $ADV "$@"
}

case "$GROUP" in
    base)
        run_scenario "rev_base" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=none
        run_scenario "rev_flashbase" --defense=none --threshold=1000 $FLASH
        for grp in evade dist; do
            [[ "$grp" == evade ]] && ARGS="$EVADE" || ARGS="$DIST"
            run_scenario "rev_${grp}_none"      --defense=none      --threshold=1000 $ARGS
            run_scenario "rev_${grp}_mladv"     --defense=ml        --threshold=1000 $ADV $ARGS
            run_scenario "rev_${grp}_aggregate" --defense=aggregate --threshold=3000 $ARGS
        done
        run_scenario "rev_flash_mladv"     --defense=ml        --threshold=1000 $ADV $FLASH
        run_scenario "rev_flash_aggregate" --defense=aggregate --threshold=3000 $FLASH
        ;;
    trig)
        for th in 500 1000 2000 3000 4000 6000; do
            run_scenario "rev_trig${th}_evade_twolevelcl" --defense=twolevel_cl --threshold="$th" $ADV $EVADE
            run_scenario "rev_trig${th}_flash_twolevelcl" --defense=twolevel_cl --threshold="$th" $ADV $FLASH
            run_scenario "rev_trig${th}_dist_twolevelcl"  --defense=twolevel_cl --threshold="$th" $ADV $DIST
        done
        ;;
    split)
        run_defenses "rev_split_n15" --numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps $SHAPE
        run_defenses "rev_split_n30" --numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps $SHAPE
        ;;
    under)
        run_defenses "rev_under_2M" --numAttackers=6 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps $SHAPE
        run_defenses "rev_under_4M" --numAttackers=6 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps $SHAPE
        ;;
    fin)
        run_defenses "rev_fin_plain" --numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps
        run_defenses "rev_fin_evade" --numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps $SHAPE
        ;;
    clean)
        # (รอบ 2) ต้นทุนของจุดชนวนต่ำบนทราฟฟิกปกติ: P กับ B1-agg ที่เกณฑ์เดียวกัน ไม่มีผู้โจมตี
        # alerts ของ B1-agg = จำนวนหน้าต่างที่ผลรวมเกินเกณฑ์ = จำนวนหน้าต่างที่จุดชนวนของ P ทำงาน
        for th in 500 1000 2000 3000 4000 6000; do
            run_scenario "rev_trig${th}_clean_twolevelcl" --defense=twolevel_cl --threshold="$th" $ADV \
                --numAttackers=0 --numClients=3 --legitRate=2Mbps
            run_scenario "rev_trig${th}_clean_aggregate"  --defense=aggregate   --threshold="$th" \
                --numAttackers=0 --numClients=3 --legitRate=2Mbps
        done
        ;;
    bytes)
        # (รอบ 2) ผู้โจมตีอัตราคงที่ ไม่ปั้นรูป แพ็กเก็ต 1024 B (ขนาดใหญ่สุดที่โมเดลผู้โจมตีมี)
        # ไล่อัตรารวมให้เข้าใกล้ 3000 pps จากด้านล่าง เพื่อดูว่าซ่อนใต้จุดชนวนแล้วยังทำร้ายได้หรือไม่
        for r in 2000 2500 3000 3500; do
            ARGS="--numAttackers=6 --attackRate=${r}kbps --numClients=3 --legitRate=2Mbps"
            run_scenario "rev_bytes_${r}k_none"       --defense=none        --threshold=1000 $ARGS
            run_scenario "rev_bytes_${r}k_mladv"      --defense=ml          --threshold=1000 $ADV $ARGS
            run_scenario "rev_bytes_${r}k_aggregate"  --defense=aggregate   --threshold=3000 $ARGS
            run_scenario "rev_bytes_${r}k_twolevelcl" --defense=twolevel_cl --threshold=3000 $ADV $ARGS
        done
        ;;
    bytestrig)
        # (รอบ 2) จุดชนวนที่ต่ำลงปิดช่องผู้โจมตีอัตราคงที่ใต้ 3000 pps ได้หรือไม่ (6 x 3.5 Mbps)
        for th in 1000 2000; do
            run_scenario "rev_bytes_3500k_trig${th}_twolevelcl" --defense=twolevel_cl --threshold="$th" $ADV \
                --numAttackers=6 --attackRate=3500kbps --numClients=3 --legitRate=2Mbps
        done
        ;;
    *)
        echo "[rev] GROUP ไม่รู้จัก: $GROUP (ต้องเป็น base|trig|split|under|fin|clean|bytes|bytestrig)" >&2; exit 1 ;;
esac

echo "[rev:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้ามเพราะมีอยู่แล้ว $skipped)"
echo "[rev:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv (seed $((SEED_BASE + 1))-$((SEED_BASE + SEEDS)))"
