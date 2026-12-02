#!/usr/bin/env bash
# =============================================================================
# run_p1_round4.sh - การทดลองรอบ 4 ของ paper 1 (reframing เป็นการประเมินแบบ closed loop)
#
# รันบน seed 1201-1230 ชุดเดียวกับรอบ 3 โดยตั้งใจ: ทุกเซลล์เทียบแบบ paired กับเซลล์รอบ 3
# ได้ทีละ seed (common random numbers) ทุกเซลล์ใช้ --round3Csv=1
#
#   GROUP=noshare  โมเดลที่เทรนโดยไม่ใช้ share_of_total (ids_model_adv_noshare.txt) กับ P,
#                  P-abl (λ=1) และ B2 (λ=1, IP key) บนห้าสถานการณ์ + P/P-abl บน TCP crowd
#   GROUP=size     split+mimicry ที่ปลอมขนาดแพ็กเก็ตด้วย (--evadeSize=1) 15x4 และ 30x2 Mbps
#   GROUP=fill     เซลล์ λ=1 ที่ขาดบน split15/split30/evade (ทั้งสองคีย์) และแถวคีย์ (IP, port)
#                  ของ split30 สำหรับ B2/B3-cl/P
#
# วิธีใช้ (ใน container จาก root ของ ns-3): GROUP=size bash tools/run_p1_round4.sh
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=noshare|size|fill}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1200}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round4}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}
MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/ids_model_adv_noshare.txt}

mkdir -p "$(dirname "$PREFIX")"
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
[[ -x "$BIN" ]] || { echo "[r4] ไม่พบไบนารี: $BIN" >&2; exit 1; }
[[ -f "$MODEL_ADV" ]] || { echo "[r4] ไม่พบโมเดล: $MODEL_ADV" >&2; exit 1; }
if [[ "$GROUP" == noshare || "$GROUP" == size ]]; then
    [[ -f "$MODEL_NOSHARE" ]] || { echo "[r4] ไม่พบโมเดล: $MODEL_NOSHARE" >&2; exit 1; }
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
    printf '[r4:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME --round3Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r4] FAILED: $label seed=$s" >&2; exit 1; }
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
    noshare)
        for s in evade split15 flash finplain finevade; do
            A="${SC[$s]}"
            run_scenario "r4ns_${s}_twolevelcl"   --defense=twolevel_cl --threshold=3000 $A0 $A
            run_scenario "r4ns_${s}_twolevel_l1"  --defense=twolevel    --threshold=3000 --lambda=1.0 $A0 $A
            run_scenario "r4ns_${s}_mladv_ip_l1"  --defense=ml          --threshold=1000 --lambda=1.0 $IP $A0 $A
        done
        T="--legitTransport=tcp"
        for s in flash finplain; do
            A="${SC[$s]} $T"
            run_scenario "r4nst_${s}_twolevelcl"  --defense=twolevel_cl --threshold=3000 $A0 $A
            run_scenario "r4nst_${s}_twolevel_l1" --defense=twolevel    --threshold=3000 --lambda=1.0 $A0 $A
        done
        ;;
    size)
        for s in split15 split30; do
            A="${SC[$s]} --evadeSize=1"
            run_scenario "r4sz_${s}_none"           --defense=none         --threshold=1000 $A
            run_scenario "r4sz_${s}_fq"             --defense=fq                            $A
            run_scenario "r4sz_${s}_aggrl"          --defense=aggregate_rl --threshold=3000 $A
            run_scenario "r4sz_${s}_mladv_l1"       --defense=ml           --threshold=1000 --lambda=1.0 $A1 $A
            run_scenario "r4sz_${s}_mladv_ip_l1"    --defense=ml           --threshold=1000 --lambda=1.0 $IP $A1 $A
            run_scenario "r4sz_${s}_twolevelcl"     --defense=twolevel_cl  --threshold=3000 $A1 $A
            run_scenario "r4sz_${s}_twolevelcl_ip"  --defense=twolevel_cl  --threshold=3000 $IP $A1 $A
            run_scenario "r4sz_${s}_twolevel_l1"    --defense=twolevel     --threshold=3000 --lambda=1.0 $A1 $A
            run_scenario "r4sz_${s}_twolevelthr"    --defense=twolevel_thr --threshold=3000 --ppsLevel2=1000 --ppsLevel2Low=515 $A
            run_scenario "r4sz_${s}_twolevelcl_ns"  --defense=twolevel_cl  --threshold=3000 $A0 $A
        done
        ;;
    fill)
        for s in split15 split30; do
            A="${SC[$s]}"
            run_scenario "r4f_${s}_mladv_l1"       --defense=ml       --threshold=1000 --lambda=1.0 $A1 $A
            run_scenario "r4f_${s}_mladv_ip_l1"    --defense=ml       --threshold=1000 --lambda=1.0 $IP $A1 $A
            run_scenario "r4f_${s}_twolevel_l1"    --defense=twolevel --threshold=3000 --lambda=1.0 $A1 $A
            run_scenario "r4f_${s}_twolevel_ip_l1" --defense=twolevel --threshold=3000 --lambda=1.0 $IP $A1 $A
        done
        run_scenario "r4f_evade_mladv_ip_l1"    --defense=ml       --threshold=1000 --lambda=1.0 $IP $A1 $EVADE
        run_scenario "r4f_evade_twolevel_ip_l1" --defense=twolevel --threshold=3000 --lambda=1.0 $IP $A1 $EVADE
        run_scenario "r4f_split30_mladv"      --defense=ml          --threshold=1000 $A1 $SPLIT30
        run_scenario "r4f_split30_cladv"      --defense=closedloop  --threshold=1000 $A1 $SPLIT30
        run_scenario "r4f_split30_twolevelcl" --defense=twolevel_cl --threshold=3000 $A1 $SPLIT30
        ;;
    *) echo "[r4] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

echo "[r4:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r4:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
