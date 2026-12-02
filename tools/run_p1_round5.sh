#!/usr/bin/env bash
# =============================================================================
# run_p1_round5.sh - การทดลองรอบ 5 ของ paper 1 (reviewer-requested cells)
#
# รันบน seed 1201-1230 ชุดเดียวกับรอบ 3 และ 4 (paired with rounds 3 and 4)
# ทุกเซลล์ใช้ --round3Csv=1
#
#   GROUP=cells  8 new cells requested by reviewers
#
# วิธีใช้ (ใน container จาก root ของ ns-3): GROUP=cells bash tools/run_p1_round5.sh
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=cells}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1200}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round5}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}
MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/ids_model_adv_noshare.txt}

mkdir -p "$(dirname "$PREFIX")"
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
[[ -x "$BIN" ]] || { echo "[r5] ไม่พบไบนารี: $BIN" >&2; exit 1; }
[[ -f "$MODEL_ADV" ]] || { echo "[r5] ไม่พบโมเดล: $MODEL_ADV" >&2; exit 1; }
if [[ "$GROUP" == cells ]]; then
    [[ -f "$MODEL_NOSHARE" ]] || { echo "[r5] ไม่พบโมเดล: $MODEL_NOSHARE" >&2; exit 1; }
fi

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
    printf '[r5:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME --round3Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r5] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# สถานการณ์เดียวกับ run_p1_round3.sh ทุกประการ
EVADE="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
SPLIT15="--numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
SPLIT30="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
FINPLAIN="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps"
FINEVADE="--numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --evadePort=1 --evadeShape=1"
A1="--modelFile=$MODEL_ADV"
A0="--modelFile=$MODEL_NOSHARE"
IP="--decisionKey=srcip"
declare -A SC=( [evade]="$EVADE" [flash]="$FLASH" [split15]="$SPLIT15" [split30]="$SPLIT30" [finplain]="$FINPLAIN" [finevade]="$FINEVADE" )

case "$GROUP" in
    cells)
        run_scenario "r5_split15_twolevelcl_ip_ns"  --defense=twolevel_cl --threshold=3000 $IP $A0 $SPLIT15
        run_scenario "r5_split15_twolevel_ip_l1_ns" --defense=twolevel    --threshold=3000 --lambda=1.0 $IP $A0 $SPLIT15
        run_scenario "r5t_flash_mladv_l1"     --defense=ml --threshold=1000 --lambda=1.0 $A1 $FLASH --legitTransport=tcp
        run_scenario "r5t_finplain_mladv_l1"  --defense=ml --threshold=1000 --lambda=1.0 $A1 $FINPLAIN --legitTransport=tcp
        run_scenario "r5_split30_none"        --defense=none         --threshold=1000 $SPLIT30
        run_scenario "r5_split30_fq"          --defense=fq                            $SPLIT30
        run_scenario "r5_split30_aggrl"       --defense=aggregate_rl --threshold=3000 $SPLIT30
        run_scenario "r5_split30_twolevelthr" --defense=twolevel_thr --threshold=3000 --ppsLevel2=1000 --ppsLevel2Low=515 $SPLIT30
        ;;
    *) echo "[r5] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

echo "[r5:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r5:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
