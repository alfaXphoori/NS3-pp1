#!/usr/bin/env bash
# =============================================================================
# run_p1_round3.sh - การทดลองตัดสิน D1-D4 ของรอบแก้ไขที่ 3 (paper 1, TNSM)
#
# รันบน **seed 1201-1230** ไม่ทับบล็อกใดของ paper 1 (1-30, 101-130, 201-215, 301-330,
# 1101-1130) และ paper 2 (401-1030) ทุกเซลล์ใช้ --round3Csv=1 (คอลัมน์ bg_drops, decision_key)
#
# กลุ่ม (แยก PREFIX เพื่อรันขนานกันได้):
#   GROUP=refs  B0/B2/B3-cl/B1-agg/P บนหกสถานการณ์ + ฐาน CDR (rev_base, rev_flashbase)
#   GROUP=agg   (D1) ตัวป้องกันระดับรวมที่ใช้ได้จริง: aggregate_rl (token bucket ขณะจุดชนวนทำงาน)
#               และ fq (FQ-CoDel ทั้งคิว ไม่มีตัวตรวจจับ)
#   GROUP=key   (D2) คีย์ตัดสินเป็น source IP อย่างเดียว สำหรับ B2/B3-cl/P
#   GROUP=lam   (D3) λ คงที่ 1.0 สำหรับ B2, P-abl และ B1-agg
#   GROUP=thr   (D4) สองระดับแบบไม่ใช้ ML: จุดชนวนรวม + เกณฑ์ pps รายต้นทาง 1000 -> 515 + วงป้อนกลับ
#   GROUP=trig1000  P และ aggregate_rl ที่จุดชนวน 1000 pps (ความไวต่อจุดชนวน ให้ทั้งสองฝั่งเท่ากัน)
#   GROUP=tcp       (S1) ผู้ใช้พอร์ต 80/443 เป็น TCP      GROUP=clean10 (S4) โหลดปกติ 10 ผู้ใช้
#   GROUP=tau       (S2) tau_low 0.06/0.08/0.10            GROUP=scores  (S2) dump คะแนนรายแถว
#   GROUP=pulse     (S3) ผู้โจมตี pulse-wave              GROUP=queue   (O1) ขนาดคิว 100p/250p
#
# เกณฑ์ตัดสินถูกกำหนดก่อนรัน (scratchpad fable_plan/revision_plan.md §2) ห้ามแก้หลังเห็นผล
#
# วิธีใช้ (ใน container จาก root ของ ns-3):
#   GROUP=agg bash tools/run_p1_round3.sh
#   ปรับได้: SEEDS=1 PREFIX_BASE=/tmp/r3_pilot
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=refs|agg|key|lam|thr|trig1000|tcp|clean10|tau|scores|pulse|queue}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1200}         # RngRun = SEED_BASE+1 .. SEED_BASE+SEEDS
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round3}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}

mkdir -p "$(dirname "$PREFIX")"
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
[[ -x "$BIN" ]] || { echo "[r3] ไม่พบไบนารี: $BIN (build ก่อน)" >&2; exit 1; }
[[ -f "$MODEL_ADV" ]] || { echo "[r3] ไม่พบไฟล์โมเดล: $MODEL_ADV" >&2; exit 1; }

# ---- Resume: ข้ามคู่ (scenario, seed) ที่เก็บไว้แล้ว (เหมือน run_p1_revision.sh) ----
RESUME=${RESUME:-1}
declare -A __DONE=()
if [[ "$RESUME" == "1" && -f "${PREFIX}_summary.csv" ]]; then
    while IFS= read -r __k; do __DONE["$__k"]=1; done < <(
        awk -F, '
            NR==1 { for (i=1;i<=NF;i++) { if ($i=="scenario") si=i; if ($i=="seed") ei=i } next }
            si && ei { print $si "|" $ei }
        ' "${PREFIX}_summary.csv")
    echo "[resume] พบผลที่เก็บแล้ว ${#__DONE[@]} รัน"
fi
skipped=0; total=0
run_scenario () {
    local label="$1"; shift
    printf '[r3:%s] %-34s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME --round3Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r3] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์เดียวกับ run_p1_revision.sh ทุกประการ
EVADE="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
DIST="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps"
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
SPLIT15="--numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
SPLIT30="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FINPLAIN="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps"
FINEVADE="--numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --evadePort=1 --evadeShape=1"
ADV="--modelFile=$MODEL_ADV"
declare -A SC=( [evade]="$EVADE" [dist]="$DIST" [flash]="$FLASH" [split15]="$SPLIT15" [finplain]="$FINPLAIN" [finevade]="$FINEVADE" )
SIX="evade dist flash split15 finplain finevade"

case "$GROUP" in
    refs)
        run_scenario "r3_base" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=none
        for s in $SIX; do
            A="${SC[$s]}"
            [[ "$s" == flash ]] || run_scenario "r3_${s}_none" --defense=none --threshold=1000 $A
            [[ "$s" == flash ]] && run_scenario "r3_flash_none" --defense=none --threshold=1000 $A
            run_scenario "r3_${s}_mladv"      --defense=ml          --threshold=1000 $ADV $A
            run_scenario "r3_${s}_cladv"      --defense=closedloop  --threshold=1000 $ADV $A
            run_scenario "r3_${s}_aggregate"  --defense=aggregate   --threshold=3000 $A
            run_scenario "r3_${s}_twolevelcl" --defense=twolevel_cl --threshold=3000 $ADV $A
        done
        ;;
    agg)
        for s in $SIX; do
            A="${SC[$s]}"
            run_scenario "r3_${s}_aggrl" --defense=aggregate_rl --threshold=3000 $A
            run_scenario "r3_${s}_fq"    --defense=fq                            $A
        done
        ;;
    key)
        for s in evade split15 finevade; do
            A="${SC[$s]}"
            run_scenario "r3_${s}_mladv_ip"      --defense=ml          --threshold=1000 --decisionKey=srcip $ADV $A
            run_scenario "r3_${s}_cladv_ip"      --defense=closedloop  --threshold=1000 --decisionKey=srcip $ADV $A
            run_scenario "r3_${s}_twolevelcl_ip" --defense=twolevel_cl --threshold=3000 --decisionKey=srcip $ADV $A
        done
        A="$SPLIT30"
        run_scenario "r3_split30_mladv_ip"      --defense=ml          --threshold=1000 --decisionKey=srcip $ADV $A
        run_scenario "r3_split30_cladv_ip"      --defense=closedloop  --threshold=1000 --decisionKey=srcip $ADV $A
        run_scenario "r3_split30_twolevelcl_ip" --defense=twolevel_cl --threshold=3000 --decisionKey=srcip $ADV $A
        ;;
    lam)
        for s in evade dist flash finplain finevade; do
            A="${SC[$s]}"
            run_scenario "r3_${s}_mladv_l1"    --defense=ml       --threshold=1000 --lambda=1.0 $ADV $A
            run_scenario "r3_${s}_twolevel_l1" --defense=twolevel --threshold=3000 --lambda=1.0 $ADV $A
        done
        for s in evade flash; do
            run_scenario "r3_${s}_aggregate_l1" --defense=aggregate --threshold=3000 --lambda=1.0 ${SC[$s]}
        done
        ;;
    thr)
        for s in $SIX; do
            run_scenario "r3_${s}_twolevelthr" --defense=twolevel_thr --threshold=3000 \
                --ppsLevel2=1000 --ppsLevel2Low=515 ${SC[$s]}
        done
        ;;
    trig1000)
        for s in $SIX; do
            A="${SC[$s]}"
            run_scenario "r3_${s}_twolevelcl_t1000" --defense=twolevel_cl  --threshold=1000 $ADV $A
            run_scenario "r3_${s}_aggrl_t1000"      --defense=aggregate_rl --threshold=1000 $A
        done
        ;;
    tcp)
        # (S1) ผู้ใช้จริงพอร์ต 80/443 เป็น TCP (flag ของ paper 2) พอร์ต 8080 ยังเป็น UDP
        T="--legitTransport=tcp"
        run_scenario "r3t_base" --numAttackers=0 --numClients=3 --legitRate=2Mbps --defense=none $T
        for s in evade dist flash finplain; do
            A="${SC[$s]} $T"
            run_scenario "r3t_${s}_none"       --defense=none         --threshold=1000 $A
            run_scenario "r3t_${s}_mladv"      --defense=ml           --threshold=1000 $ADV $A
            run_scenario "r3t_${s}_cladv"      --defense=closedloop   --threshold=1000 $ADV $A
            run_scenario "r3t_${s}_aggregate"  --defense=aggregate    --threshold=3000 $A
            run_scenario "r3t_${s}_aggrl"      --defense=aggregate_rl --threshold=3000 $A
            run_scenario "r3t_${s}_fq"         --defense=fq                            $A
            run_scenario "r3t_${s}_twolevelcl" --defense=twolevel_cl  --threshold=3000 $ADV $A
        done
        ;;
    clean10)
        # (S4) โหลดปกติที่หนักขึ้น 10 ผู้ใช้ ไม่มีผู้โจมตี: ต้นทุนของจุดชนวนต่ำบนทราฟฟิกปกติ
        A="--numAttackers=0 --numClients=10 --legitRate=2Mbps"
        run_scenario "r3c10_none"            --defense=none                         $A
        run_scenario "r3c10_twolevelcl_t1000" --defense=twolevel_cl  --threshold=1000 $ADV $A
        run_scenario "r3c10_twolevelcl_t3000" --defense=twolevel_cl  --threshold=3000 $ADV $A
        run_scenario "r3c10_aggregate_t1000" --defense=aggregate    --threshold=1000 $A
        run_scenario "r3c10_aggrl_t1000"     --defense=aggregate_rl --threshold=1000 $A
        ;;
    tau)
        # (S2) ความไวต่อ tau_low ของ P (ค่าในไฟล์โมเดล = 0.04)
        for t in 0.06 0.08 0.10; do
            tag=${t/./}
            for s in evade finplain finevade; do
                run_scenario "r3_${s}_twolevelcl_tau${tag}" --defense=twolevel_cl --threshold=3000 \
                    --tauLow="$t" $ADV ${SC[$s]}
            done
        done
        ;;
    scores)
        # (S2) dump คะแนนรายแถวของ P (extendedCsv เพิ่มคอลัมน์ score) สำหรับ histogram
        # summary ของกลุ่มนี้มี header แบบขยาย จึงแยก PREFIX และไม่ใช้รวมกับกลุ่มอื่น
        mkdir -p "${PREFIX_BASE}_scores_features"
        for s in evade flash finplain finevade; do
            run_scenario "r3_${s}_twolevelcl_scores" --defense=twolevel_cl --threshold=3000 $ADV ${SC[$s]} \
                --extendedCsv=1 --featureCsv="${PREFIX_BASE}_scores_features/${s}.csv"
        done
        ;;
    pulse)
        # (S3) ผู้โจมตีแบบ pulse-wave อัตราคงที่ 6 x 10 Mbps: เปิด 2 s ปิด 6 s และเปิด 2 s ปิด 2 s
        for p in "2 6" "2 2"; do
            set -- $p; tag="on$1off$2"
            A="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --pulseOn=$1 --pulseOff=$2"
            run_scenario "r3_pulse_${tag}_none"       --defense=none        --threshold=1000 $A
            run_scenario "r3_pulse_${tag}_aggregate"  --defense=aggregate   --threshold=3000 $A
            run_scenario "r3_pulse_${tag}_cladv"      --defense=closedloop  --threshold=1000 $ADV $A
            run_scenario "r3_pulse_${tag}_twolevelcl" --defense=twolevel_cl --threshold=3000 $ADV $A
        done
        ;;
    queue)
        # (O1) ขนาดคิวคอขวด: ที่ราบสูงของ delay เป็นผลของ drop-tail 1000 แพ็กเก็ตหรือไม่
        for q in 100p 250p; do
            A="${SC[evade]} --queueMaxSize=$q"
            run_scenario "r3_evade_q${q}_none"       --defense=none        --threshold=1000 $A
            run_scenario "r3_evade_q${q}_aggregate"  --defense=aggregate   --threshold=3000 $A
            run_scenario "r3_evade_q${q}_twolevelcl" --defense=twolevel_cl --threshold=3000 $ADV $A
        done
        ;;
    *) echo "[r3] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

echo "[r3:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r3:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
