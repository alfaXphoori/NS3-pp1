#!/usr/bin/env bash
# =============================================================================
# run_p1_round8.sh - การทดลองรอบ 8 ของ paper 1 (ตอบ panel รอบ 7)
# สเปก: docs/plans/2026-12-02-p1-round8.md §2-§3 (cells และ flags ถูกกำหนดไว้ก่อนรัน)
#
# seed 1501-1530 เป็น block ใหม่ ทุกเซลล์ใช้ --round7Csv=1
# label เป็น r8<g>_<scenario>_<design>[_<variant>] (ต้องไม่ซ้ำกันทั้งรอบ)
#
#   GROUP=victimcap  --serverRate={5,10,20}Mbps × [base,flash × none; {evade,split15,oog40,finplain} × {none,pablip,b2ip,fqhost_sfqhost}]  54 cells
#   GROUP=duration8  --attackStop=18 simTime=40: base,flash × none + 5 attack × {none,fq,fqhost,b2ip,pablip,pip}  32 cells
#   GROUP=duration30 --attackStop=40 simTime=62 แบบเดียวกัน                                32 cells
#   GROUP=duration60 --attackStop=70 simTime=92 แบบเดียวกัน                                32 cells
#   GROUP=jitter     --attackJitter=2 × 5 attack × {none,fq,fqhost,b2ip,pablip}             25 cells
#   GROUP=users      --numClients=10: base × none + {evade,dist,split15} × {none,fq,fqhost,b2ip,pablip}  16 cells
#   GROUP=replicates serverRate=10Mbps × {evade,split15,finplain} × pablip_rs{2..11}         30 cells
#   GROUP=oog        {oog40p,oog50p} × {none,fqhost,hl1,b2ip,pablip}                         10 cells
#   GROUP=flowspec   SIX × flowspec + serverRate=10Mbps × {evade,split15,finplain} × flowspec  9 cells
#   GROUP=tcp        --legitTransport=tcp: base,flash × none + {evade,dist,split15,finplain} × {none,fq,fqhost,b2ip,pablip}  22 cells
#   (รวม 262 cells = 7,860 runs; duration ใช้ ATK5 เพราะ flash ไม่มีผู้โจมตี จึงเป็น 32 ไม่ใช่ 38 ต่อกลุ่ม)
#
# env: GROUP (บังคับ), SEEDS=30, SEED_BASE=1500, PREFIX_BASE=results/p1/lab7_round8,
#      SIMTIME=40, PROG, RESUME=1, LIST=1 (พิมพ์ "<label>\t<args>\t<simTime>" และจำนวน cells
#      โดยไม่รันและไม่ต้องมีไบนารี/โมเดล)
#
# รันขนาน: หนึ่ง GROUP ต่อหนึ่ง process (แต่ละ group เขียน prefix ของตัวเอง ไม่ชนกัน)
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=victimcap|duration8|duration30|duration60|jitter|users|replicates|oog|flowspec|tcp}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1500}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round8}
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
    [[ -x "$BIN" ]] || { echo "[r8] ไม่พบไบนารี: $BIN" >&2; exit 1; }
    __models=("$MODEL_ADV" "$MODEL_NOSHARE")
    for __k in 2 3 4 5 6 7 8 9 10 11; do __models+=("$MODEL_RS_DIR/ids_model_adv_rs${__k}.txt"); done
    for __m in "${__models[@]}"; do
        [[ -f "$__m" ]] || { echo "[r8] ไม่พบโมเดล: $__m" >&2; exit 1; }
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
    printf '[r8:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$st --round7Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r8] FAILED: $label seed=$s" >&2; exit 1; }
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
D_pip="--defense=twolevel_cl --threshold=3000 --decisionKey=srcip $A1"
D_fqhost_sfqhost="$D_fqhost --serverQdisc=fqhost"   # host-fair ทั้ง core และลิงก์ victim
D_flowspec="--defense=flowspec --threshold=3000"
# pablip กับ forest replicate K=2..11: แทนที่ --modelFile ใน args ของ pablip
for __k in 2 3 4 5 6 7 8 9 10 11; do
    printf -v "D_pablip_rs${__k}" '%s' "${D_pablip/--modelFile=$MODEL_ADV/--modelFile=$MODEL_RS_DIR/ids_model_adv_rs${__k}.txt}"
done

# cell <prefix> <scenario-id> <design-id> [extra args...]  (design/scenario อ่านจากตัวแปร D_*/S_*)
# CELL_SUFFIX ต่อท้าย label; CELL_NC แทน --numClients=3 ใน scenario ด้วยค่านี้
cell () {
    local pfx="$1" sc="$2" d="$3"; shift 3
    local dn="D_$d" sn="S_$sc"
    local sargs="${!sn}"
    if [[ -n "${CELL_NC:-}" ]]; then sargs="${sargs//--numClients=3/--numClients=$CELL_NC}"; fi
    run_scenario "${pfx}_${sc}_${d}${CELL_SUFFIX:-}" ${!dn} $sargs "$@"
}

# duration <attackStop> <simTime> <suffix>
duration_group () {
    local stop="$1" st="$2" sfx="$3"
    CELL_SIMTIME="$st"; CELL_SUFFIX="_d${sfx}"
    cell r8d base none --attackStop="$stop"
    cell r8d flash none --attackStop="$stop"
    for s in $ATK5; do
        for d in none fq fqhost b2ip pablip pip; do cell r8d "$s" "$d" --attackStop="$stop"; done
    done
    unset CELL_SIMTIME CELL_SUFFIX
}

case "$GROUP" in
    victimcap)
        for cap in 5 10 20; do
            CELL_SUFFIX="_c${cap}"
            cell r8c base none --serverRate=${cap}Mbps
            cell r8c flash none --serverRate=${cap}Mbps
            for s in evade split15 oog40 finplain; do
                for d in none pablip b2ip fqhost_sfqhost; do cell r8c "$s" "$d" --serverRate=${cap}Mbps; done
            done
        done
        unset CELL_SUFFIX
        ;;
    duration8)  duration_group 18 40 8 ;;
    duration30) duration_group 40 62 30 ;;
    duration60) duration_group 70 92 60 ;;
    jitter)
        for s in $ATK5; do
            for d in none fq fqhost b2ip pablip; do cell r8j "$s" "$d" --attackJitter=2; done
        done
        ;;
    users)
        CELL_NC=10
        cell r8u base none
        for s in evade dist split15; do
            for d in none fq fqhost b2ip pablip; do cell r8u "$s" "$d"; done
        done
        unset CELL_NC
        ;;
    replicates)
        for s in evade split15 finplain; do
            for k in 2 3 4 5 6 7 8 9 10 11; do cell r8r "$s" "pablip_rs${k}" --serverRate=10Mbps; done
        done
        ;;
    oog)
        for s in oog40p oog50p; do
            for d in none fqhost hl1 b2ip pablip; do cell r8o "$s" "$d"; done
        done
        ;;
    flowspec)
        for s in $SIX; do cell r8f "$s" flowspec; done
        CELL_SUFFIX="_c10"
        for s in evade split15 finplain; do cell r8f "$s" flowspec --serverRate=10Mbps; done
        unset CELL_SUFFIX
        ;;
    tcp)
        cell r8t base none --legitTransport=tcp
        cell r8t flash none --legitTransport=tcp
        for s in evade dist split15 finplain; do
            for d in none fq fqhost b2ip pablip; do cell r8t "$s" "$d" --legitTransport=tcp; done
        done
        ;;
    *) echo "[r8] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

if [[ "$LIST" == "1" ]]; then
    echo "[r8:$GROUP] LIST: $total cells"
    exit 0
fi
echo "[r8:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r8:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
