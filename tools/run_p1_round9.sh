#!/usr/bin/env bash
# =============================================================================
# run_p1_round9.sh - การทดลองรอบ 9 ของ paper 1 (ตอบ panel รอบ 9)
# สเปก: docs/plans/2026-12-03-p1-round9.md §2-§3 (cells และ flags ถูกกำหนดไว้ก่อนรัน)
#
# seed 1601-1630 เป็น block ใหม่ ทุกเซลล์ใช้ --round7Csv=1; JIT = --attackJitter=2
# label เป็น r9<g>_<scenario>_<design> (ต้องไม่ซ้ำกันทั้งรอบ)
#
#   GROUP=jit     JIT × [base×none, {dist,oog40p,oog50p,oog40} × D9]                       37 cells
#   GROUP=sync    ไม่มี jitter × {dist,oog40p,oog50p,oog40} × D9                            36 cells
#   GROUP=ingrid  JIT × [flash × D9, {evade,split15,finplain,finevade} × D9]                45 cells
#   GROUP=tcp     JIT --legitTransport=tcp × [base×none, {dist,oog40p} × D8]                17 cells
#   D9 = none fq fqhost fqhost64k hl1 aggsig flowspec b2ip pablip ; D8 = D9 ไม่มี fqhost64k
#   (รวม 135 cells = 4,050 runs)
#
# env: GROUP (บังคับ), SEEDS=30, SEED_BASE=1600, PREFIX_BASE=results/p1/lab7_round9,
#      SIMTIME=40, PROG, RESUME=1, LIST=1 (พิมพ์ "<label>	<args>	<simTime>" และจำนวน cells โดยไม่รัน)
#
# รันขนาน: หนึ่ง GROUP ต่อหนึ่ง process (แต่ละ group เขียน prefix ของตัวเอง ไม่ชนกัน)
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=jit|sync|ingrid|tcp}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1600}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round9}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
LIST=${LIST:-0}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}
MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/ids_model_adv_noshare.txt}
MODEL_RS_DIR=${MODEL_RS_DIR:-results/p1/replicates}

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ "$LIST" != "1" ]]; then
    mkdir -p "$(dirname "$PREFIX")"
    [[ -x "$BIN" ]] || { echo "[r9] ไม่พบไบนารี: $BIN" >&2; exit 1; }
    __models=("$MODEL_ADV" "$MODEL_NOSHARE")
    for __m in "${__models[@]}"; do
        [[ -f "$__m" ]] || { echo "[r9] ไม่พบโมเดล: $__m" >&2; exit 1; }
    done
fi

RESUME=${RESUME:-1}
declare -A __DONE=()
if [[ "$LIST" != "1" && "$RESUME" == "1" && -f "${PREFIX}_summary.csv" ]]; then
    while IFS= read -r __k; do __DONE["$__k"]=1; done < <(
        awk -F, '
            NR==1 { for (i=1;i<=NF;i++) { if ($i=="scenario") si=i; if ($i=="seed") ei=i } next }
            si && ei { print $si "|" $ei }
        ' "${PREFIX}_summary.csv")
    echo "[resume] พบผลที่เก็บแล้ว ${#__DONE[@]} รัน"
fi
skipped=0; total=0
# CELL_SIMTIME (ถ้าตั้ง) override SIMTIME เฉพาะเซลล์
run_scenario () {
    local label="$1"; shift
    local st="${CELL_SIMTIME:-$SIMTIME}"
    if [[ "$LIST" == "1" ]]; then
        printf '%s\t%s\t%s\n' "$label" "$*" "$st"
        total=$((total + 1))
        return 0
    fi
    printf '[r9:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$st --round7Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r9] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ---- สถานการณ์ (ตรงกับ run_p1_round7.sh ทุกประการ) ----
MIM="--evadePort=1 --evadeShape=1"
S_evade="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps $MIM"
S_dist="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps"
S_flash="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
S_split15="--numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_finplain="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps"
S_finevade="--numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --evadePort=1 --evadeShape=1"
S_base="--numAttackers=0 --numClients=3 --legitRate=2Mbps"
# round 8: นอก training grid
S_oog40="--numAttackers=40 --attackRate=1.5Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_oog40p="--numAttackers=40 --attackRate=1.5Mbps --numClients=3 --legitRate=2Mbps"
S_oog50p="--numAttackers=50 --attackRate=1.2Mbps --numClients=3 --legitRate=2Mbps"
SIX="evade dist split15 flash finplain finevade"
ATK5="evade dist split15 finplain finevade"

# ---- designs ----
A1="--modelFile=$MODEL_ADV"
D_none="--defense=none --threshold=1000"
D_fq="--defense=fq"
D_hl1="--defense=hashlimit --hlRate=1Mbps"
D_fqhost="--defense=fq_host"
D_b2ip="--defense=ml --threshold=1000 --lambda=1.0 --decisionKey=srcip $A1"
D_pablip="--defense=twolevel --threshold=3000 --lambda=1.0 --decisionKey=srcip $A1"
D_fqhost64k="$D_fqhost --fqFlows=65536"   # round 9: ทดสอบ bucket collision ของ FQ-host
D_aggsig="--defense=aggregate_sig --threshold=3000"   # Policer-sig (นิยามเดียวกับ run_p1_round7.sh)
D_flowspec="--defense=flowspec --threshold=3000"

# cell <prefix> <scenario-id> <design-id> [extra args...]  (design/scenario อ่านจากตัวแปร D_*/S_*)
# CELL_SUFFIX ต่อท้าย label; CELL_NC แทน --numClients=3 ใน scenario ด้วยค่านี้
cell () {
    local pfx="$1" sc="$2" d="$3"; shift 3
    local dn="D_$d" sn="S_$sc"
    local sargs="${!sn}"
    if [[ -n "${CELL_NC:-}" ]]; then sargs="${sargs//--numClients=3/--numClients=$CELL_NC}"; fi
    run_scenario "${pfx}_${sc}_${d}${CELL_SUFFIX:-}" ${!dn} $sargs "$@"
}

JIT="--attackJitter=2"
D9="none fq fqhost fqhost64k hl1 aggsig flowspec b2ip pablip"
D8="none fq fqhost hl1 aggsig flowspec b2ip pablip"
MANY="dist oog40p oog50p oog40"

case "$GROUP" in
    jit)
        cell r9j base none $JIT
        for s in $MANY; do for d in $D9; do cell r9j "$s" "$d" $JIT; done; done
        ;;
    sync)
        for s in $MANY; do for d in $D9; do cell r9s "$s" "$d"; done; done
        ;;
    ingrid)
        for s in flash evade split15 finplain finevade; do for d in $D9; do cell r9i "$s" "$d" $JIT; done; done
        ;;
    tcp)
        cell r9t base none $JIT --legitTransport=tcp
        for s in dist oog40p; do for d in $D8; do cell r9t "$s" "$d" $JIT --legitTransport=tcp; done; done
        ;;
    *) echo "[r9] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

if [[ "$LIST" == "1" ]]; then
    echo "[r9:$GROUP] LIST: $total cells"
    exit 0
fi
echo "[r9:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r9:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
