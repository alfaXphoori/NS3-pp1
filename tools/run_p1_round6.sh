#!/usr/bin/env bash
# =============================================================================
# run_p1_round6.sh - การทดลองรอบ 6 ของ paper 1: ยืนยันบน seed block ใหม่ + replicate ของโมเดล
#
# seed 1301-1330 เป็น block ใหม่ที่ไม่เคยใช้ (รอบ 4/5 ถูกออกแบบหลังเห็นผลรอบ 3 แต่รันบน 1201-1230
# ชุดเดิม จึงต้องยืนยันบน block ที่ไม่ได้ใช้เลือกสมมติฐาน) ทุกเซลล์ใช้ --round3Csv=1
#
#   GROUP=confirm1  โมเดลหลัก (random_state 1, มี/ไม่มี share_of_total) บน evade, split15, size spoofing
#   GROUP=confirm2  โมเดลหลักบน flash crowd, attack in crowd ทั้งสองแบบ, TCP crowd และเซลล์อ้างอิง CDR
#   GROUP=reps K=k  โมเดล replicate random_state k (results/p1/replicates/) ทั้งสองชุด feature
#                   บน 5 เซลล์ของ P-abl (lambda=1) ที่ข้อสรุป C3 ใช้
#
# วิธีใช้ (ใน container จาก root ของ ns-3): GROUP=reps K=3 bash tools/run_p1_round6.sh
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=confirm1|confirm2|reps}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1300}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round6}
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
if [[ "$GROUP" == reps ]]; then
    K=${K:?GROUP=reps ต้องระบุ K (random_state ของโมเดล replicate)}
    PREFIX="${PREFIX_BASE}_reps_k${K}"
    MODEL_ADV=${MODEL_ADV:-results/p1/replicates/ids_model_adv_rs${K}.txt}
    MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/replicates/ids_model_adv_noshare_rs${K}.txt}
else
    PREFIX="${PREFIX_BASE}_${GROUP}"
    MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}
    MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/ids_model_adv_noshare.txt}
fi

mkdir -p "$(dirname "$PREFIX")"
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
[[ -x "$BIN" ]] || { echo "[r6] ไม่พบไบนารี: $BIN" >&2; exit 1; }
[[ -f "$MODEL_ADV" ]] || { echo "[r6] ไม่พบโมเดล: $MODEL_ADV" >&2; exit 1; }
[[ -f "$MODEL_NOSHARE" ]] || { echo "[r6] ไม่พบโมเดล: $MODEL_NOSHARE" >&2; exit 1; }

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
    printf '[r6:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME --round3Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r6] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์เดียวกับ run_p1_round3.sh / run_p1_round4.sh ทุกประการ
EVADE="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
SPLIT15="--numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FINPLAIN="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps"
FINEVADE="--numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --evadePort=1 --evadeShape=1"
BASE="--numAttackers=0 --numClients=3 --legitRate=2Mbps"
A1="--modelFile=$MODEL_ADV"
A0="--modelFile=$MODEL_NOSHARE"
IP="--decisionKey=srcip"
T="--legitTransport=tcp"
L1="--defense=twolevel --threshold=3000 --lambda=1.0"

case "$GROUP" in
    confirm1)
        for s in evade split15; do
            case $s in evade) A="$EVADE";; split15) A="$SPLIT15";; esac
            run_scenario "r6_${s}_none"            --defense=none         --threshold=1000 $A
            run_scenario "r6_${s}_fq"              --defense=fq                            $A
            run_scenario "r6_${s}_aggrl"           --defense=aggregate_rl --threshold=3000 $A
            run_scenario "r6_${s}_mladv_l1"        --defense=ml --threshold=1000 --lambda=1.0 $A1 $A
            run_scenario "r6_${s}_mladv_ip_l1"     --defense=ml --threshold=1000 --lambda=1.0 $IP $A1 $A
            run_scenario "r6_${s}_twolevelcl"      --defense=twolevel_cl  --threshold=3000 $A1 $A
            run_scenario "r6_${s}_twolevel_l1"     $L1 $A1 $A
            run_scenario "r6_${s}_twolevel_ip_l1"  $L1 $IP $A1 $A
            run_scenario "r6_${s}_twolevel_l1_ns"  $L1 $A0 $A
        done
        run_scenario "r6_split15_twolevel_ip_l1_ns" $L1 $IP $A0 $SPLIT15
        SZ="$SPLIT15 --evadeSize=1"
        run_scenario "r6sz_split15_fq"            --defense=fq                           $SZ
        run_scenario "r6sz_split15_twolevelcl"    --defense=twolevel_cl --threshold=3000 $A1 $SZ
        run_scenario "r6sz_split15_twolevel_l1"   $L1 $A1 $SZ
        run_scenario "r6sz_split15_twolevelcl_ns" --defense=twolevel_cl --threshold=3000 $A0 $SZ
        ;;
    confirm2)
        run_scenario "r6_base"        --defense=none --threshold=1000 $BASE
        run_scenario "r6_flash_none"  --defense=none --threshold=1000 $FLASH
        run_scenario "r6t_flash_none" --defense=none --threshold=1000 $FLASH $T
        run_scenario "r6_flash_aggregate"     --defense=aggregate    --threshold=3000 $FLASH
        run_scenario "r6_flash_aggrl"         --defense=aggregate_rl --threshold=3000 $FLASH
        run_scenario "r6_flash_fq"            --defense=fq                            $FLASH
        run_scenario "r6_flash_twolevelcl"    --defense=twolevel_cl  --threshold=3000 $A1 $FLASH
        run_scenario "r6_flash_twolevel_l1"   $L1 $A1 $FLASH
        run_scenario "r6_flash_twolevel_l1_ns" $L1 $A0 $FLASH
        for s in finplain finevade; do
            case $s in finplain) A="$FINPLAIN";; finevade) A="$FINEVADE";; esac
            run_scenario "r6_${s}_none"           --defense=none         --threshold=1000 $A
            run_scenario "r6_${s}_fq"             --defense=fq                            $A
            run_scenario "r6_${s}_aggrl"          --defense=aggregate_rl --threshold=3000 $A
            run_scenario "r6_${s}_mladv_l1"       --defense=ml --threshold=1000 --lambda=1.0 $A1 $A
            run_scenario "r6_${s}_twolevelcl"     --defense=twolevel_cl  --threshold=3000 $A1 $A
            run_scenario "r6_${s}_twolevel_l1"    $L1 $A1 $A
            run_scenario "r6_${s}_twolevelcl_ns"  --defense=twolevel_cl  --threshold=3000 $A0 $A
            run_scenario "r6_${s}_twolevel_l1_ns" $L1 $A0 $A
        done
        run_scenario "r6t_flash_twolevelcl"     --defense=twolevel_cl --threshold=3000 $A1 $FLASH $T
        run_scenario "r6t_flash_twolevelcl_ns"  --defense=twolevel_cl --threshold=3000 $A0 $FLASH $T
        run_scenario "r6t_flash_mladv_l1"       --defense=ml --threshold=1000 --lambda=1.0 $A1 $FLASH $T
        run_scenario "r6t_finplain_none"        --defense=none --threshold=1000 $FINPLAIN $T
        run_scenario "r6t_finplain_fq"          --defense=fq                    $FINPLAIN $T
        run_scenario "r6t_finplain_twolevelcl"  --defense=twolevel_cl --threshold=3000 $A1 $FINPLAIN $T
        run_scenario "r6t_finplain_twolevelcl_ns" --defense=twolevel_cl --threshold=3000 $A0 $FINPLAIN $T
        run_scenario "r6t_finplain_mladv_l1"    --defense=ml --threshold=1000 --lambda=1.0 $A1 $FINPLAIN $T
        ;;
    reps)
        for m in adv ns; do
            if [[ $m == adv ]]; then M="$A1"; sfx=""; else M="$A0"; sfx="_ns"; fi
            run_scenario "r6r${K}_flash_twolevel_l1${sfx}"      $L1 $M $FLASH
            run_scenario "r6r${K}_finplain_twolevel_l1${sfx}"   $L1 $M $FINPLAIN
            run_scenario "r6r${K}_finevade_twolevel_l1${sfx}"   $L1 $M $FINEVADE
            run_scenario "r6r${K}_split15_twolevel_l1${sfx}"    $L1 $M $SPLIT15
            run_scenario "r6r${K}_split15_twolevel_ip_l1${sfx}" $L1 $IP $M $SPLIT15
        done
        ;;
    *) echo "[r6] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

echo "[r6:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r6:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
