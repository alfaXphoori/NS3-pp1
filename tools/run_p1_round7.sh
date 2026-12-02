#!/usr/bin/env bash
# =============================================================================
# run_p1_round7.sh - การทดลองรอบ 7 ของ paper 1 (ตอบ panel รอบ 6)
# สเปก: docs/plans/2026-10-22-p1-round7.md §1-§2 (cells และ flags ถูกกำหนดไว้ก่อนรัน)
#
# seed 1401-1430 เป็น block ใหม่ที่ไม่ซ้ำกับ block ใดที่เคยใช้ ทุกเซลล์ใช้ --round7Csv=1
# label เป็น r7_<scenario>_<design> (victim=r7v_, tcp=r7t_, profile=r7p_)
#
#   GROUP=refs     base×none + S6 × {none,fq,agg05,aggrl,b2ip,pablip,pip,pablport}      49 cells
#   GROUP=agg      S6 × {agg1,aggsig,hl1,hl4,hl1t}                                       30 cells
#   GROUP=queue    S6 × {fqhost,codel,fqnoaqm,fifo10k}                                   24 cells
#   GROUP=combo    S6 × {fqb2ip,fqpablip,fqpip}                                          18 cells
#   GROUP=ood1     ood1-ood5 × {none,fq,fqhost,hl1,b2ip,pablip,pip} + pablip rs2/rs10    45 cells
#   GROUP=ood2     ood6-ood10 แบบเดียวกับ ood1                                           45 cells
#   GROUP=crowd80  {flash80,finplain80,finevade80} × {none,aggrl,fq,fqhost,hl1,b2ip,pip,pablip,pablipns}  27 cells
#   GROUP=victim   --serverRate=10Mbps × {evade,split15,finplain} × {none,fq,fqhost,b2ip,pablip,fqpablip} 18 cells
#   GROUP=victim2 (addendum R7-6, label r7w_) --serverRate=10Mbps: base/flash × none, {evade,split15,finplain} × {sfq,sfqhost,pablip_sfqhost}  11 cells
#   GROUP=victim3 (addendum R7-7, label r7x_) --serverRate=10Mbps: {evade,split15,finplain} × fqhost_sfqhost      3 cells
#   GROUP=thr      S6 × {thrbytes,pablip1k}                                              12 cells
#   GROUP=thrip    S6 × thrbytesip (source-IP key addendum, label r7y_)                    6 cells
#   GROUP=tcp      split15 + --legitTransport=tcp × {none,fq,b2ip,pablip,fqpablip}        5 cells
#   GROUP=profile  {finevade80,split15,ood8} × pip + --profile=1                          3 cells
#   (276 primary cells = 8,280 runs; plus victim2/victim3/thrip addenda)
#
# env: GROUP (บังคับ), SEEDS=30, SEED_BASE=1400, PREFIX_BASE=results/p1/lab7_round7,
#      SIMTIME=40, PROG, RESUME=1, LIST=1 (พิมพ์ "<label>\t<args>" และจำนวน cells โดยไม่รัน
#      และไม่ต้องมีไบนารี/โมเดล)
#
# รันขนาน: หนึ่ง GROUP ต่อหนึ่ง process (แต่ละ group เขียน prefix ของตัวเอง ไม่ชนกัน)
# ood1, ood2, crowd80 ช้าที่สุด ให้เปิดก่อน
# ห้ามแก้ไฟล์นี้ระหว่างที่มันรันอยู่: bash อ่านสคริปต์ทีละส่วน
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?ต้องระบุ GROUP=refs|agg|queue|combo|ood1|ood2|crowd80|victim|victim2|victim3|thr|thrip|tcp|profile}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-1400}
if [[ -z "${PREFIX_BASE:-}" ]]; then
    case "$GROUP" in
        victim2) PREFIX_BASE="results/p1/lab7_round7w" ;;
        victim3) PREFIX_BASE="results/p1/lab7_round7x" ;;
        thrip)   PREFIX_BASE="results/p1/lab7_round7y" ;;
        *)       PREFIX_BASE="results/p1/lab7_round7" ;;
    esac
fi
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=${SIMTIME:-40}
LIST=${LIST:-0}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}
MODEL_NOSHARE=${MODEL_NOSHARE:-results/p1/ids_model_adv_noshare.txt}
MODEL_RS2=${MODEL_RS2:-results/p1/replicates/ids_model_adv_rs2.txt}
MODEL_RS10=${MODEL_RS10:-results/p1/replicates/ids_model_adv_rs10.txt}

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ "$LIST" != "1" ]]; then
    mkdir -p "$(dirname "$PREFIX")"
    [[ -x "$BIN" ]] || { echo "[r7] ไม่พบไบนารี: $BIN" >&2; exit 1; }
    for __m in "$MODEL_ADV" "$MODEL_NOSHARE" "$MODEL_RS2" "$MODEL_RS10"; do
        [[ -f "$__m" ]] || { echo "[r7] ไม่พบโมเดล: $__m" >&2; exit 1; }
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
run_scenario () {
    local label="$1"; shift
    if [[ "$LIST" == "1" ]]; then
        printf '%s\t%s\n' "$label" "$*"
        total=$((total + 1))
        return 0
    fi
    printf '[r7:%s] %-36s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$SIMTIME --round7Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r7] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ---- สถานการณ์ (S6 ตรงกับ run_p1_round3.sh ทุกประการ) ----
MIM="--evadePort=1 --evadeShape=1"
S_evade="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps $MIM"
S_dist="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps"
S_flash="--numAttackers=0 --numClients=20 --legitRate=8Mbps"
S_split15="--numAttackers=15 --attackRate=4Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_split30="--numAttackers=30 --attackRate=2Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_finplain="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps"
S_finevade="--numAttackers=6 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --evadePort=1 --evadeShape=1"
S_base="--numAttackers=0 --numClients=3 --legitRate=2Mbps"
S_ood1="--numAttackers=25 --attackRate=2.4Mbps --numClients=3 --legitRate=2Mbps"
S_ood2="$S_ood1 $MIM"
S_ood3="--numAttackers=8 --attackRate=7.5Mbps --numClients=3 --legitRate=2Mbps"
S_ood4="$S_ood3 $MIM"
S_ood5="$S_split15 --portSplit=proportional"
S_ood6="$S_split30 --portSplit=proportional"
S_ood7="--numAttackers=100 --attackRate=0.6Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_ood8="--numAttackers=200 --attackRate=0.3Mbps --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
S_ood9="--numAttackers=6 --attackRate=2.5Mbps --numClients=3 --legitRate=2Mbps"
S_ood10="--numAttackers=6 --attackRate=3Mbps --numClients=3 --legitRate=2Mbps"
S_flash80="--numAttackers=0 --numClients=80 --legitRate=2Mbps"
S_finplain80="--numAttackers=3 --attackRate=10Mbps --numClients=80 --legitRate=2Mbps"
S_finevade80="--numAttackers=6 --attackRate=10Mbps --numClients=80 --legitRate=2Mbps --evadePort=1 --evadeShape=1"
SIX="evade dist split15 flash finplain finevade"

# ---- designs (ตารางใน §2 ของสเปก) ----
A1="--modelFile=$MODEL_ADV"
A0="--modelFile=$MODEL_NOSHARE"
FQC="--innerQdisc=fqcodel"
D_none="--defense=none --threshold=1000"
D_fq="--defense=fq"
D_agg05="--defense=aggregate --threshold=3000 --lambda=0.5"
D_agg1="--defense=aggregate --threshold=3000 --lambda=1.0"
D_aggrl="--defense=aggregate_rl --threshold=3000"
D_aggsig="--defense=aggregate_sig --threshold=3000"
D_hl1="--defense=hashlimit --hlRate=1Mbps"
D_hl4="--defense=hashlimit --hlRate=4Mbps"
D_hl1t="--defense=hashlimit --hlRate=1Mbps --hlTriggered=1 --threshold=3000"
D_fqhost="--defense=fq_host"
D_codel="--defense=codel"
D_fqnoaqm="--defense=fq_noaqm"
D_fifo10k="--defense=none --threshold=1000 --queueMaxSize=10240p"
D_b2ip="--defense=ml --threshold=1000 --lambda=1.0 --decisionKey=srcip $A1"
D_pablip="--defense=twolevel --threshold=3000 --lambda=1.0 --decisionKey=srcip $A1"
D_pablport="--defense=twolevel --threshold=3000 --lambda=1.0 $A1"
D_pip="--defense=twolevel_cl --threshold=3000 --decisionKey=srcip $A1"
D_pablipns="--defense=twolevel --threshold=3000 --lambda=1.0 --decisionKey=srcip $A0"
D_fqb2ip="$D_b2ip $FQC"
D_fqpablip="$D_pablip $FQC"
D_fqpip="$D_pip $FQC"
D_thrbytes="--defense=twolevel_thr --threshold=3000 --level2Feature=byte_rate --bpsLevel2=876054 --bpsLevel2Low=451168"
D_thrbytesip="--defense=twolevel_thr --threshold=3000 --level2Feature=byte_rate --bpsLevel2=876054 --bpsLevel2Low=451168 --decisionKey=srcip"
D_pablip1k="--defense=twolevel --threshold=1000 --lambda=1.0 --decisionKey=srcip $A1"
# pablip กับ forest replicate: แทนที่ --modelFile ใน args ของ pablip
# round 7 (R7-6): fair queueing ที่ลิงก์ victim (ไม่มี detector; pablip_sfqhost = Two-level บน core + fqhost ที่ victim)
D_sfq="--defense=none --serverQdisc=fq"
D_sfqhost="--defense=none --serverQdisc=fqhost"
D_pablip_sfqhost="$D_pablip --serverQdisc=fqhost"
D_fqhost_sfqhost="$D_fqhost --serverQdisc=fqhost"   # R7-7: host-fair ทั้ง core และลิงก์ victim
D_pablip_rs2="${D_pablip/--modelFile=$MODEL_ADV/--modelFile=$MODEL_RS2}"
D_pablip_rs10="${D_pablip/--modelFile=$MODEL_ADV/--modelFile=$MODEL_RS10}"

# cell <prefix> <scenario-id> <design-id> [extra args...]  (design/scenario อ่านจากตัวแปร D_*/S_*)
cell () {
    local pfx="$1" sc="$2" d="$3"; shift 3
    local dn="D_$d" sn="S_$sc"
    run_scenario "${pfx}_${sc}_${d}" ${!dn} ${!sn} "$@"
}

case "$GROUP" in
    refs)
        cell r7 base none
        for s in $SIX; do
            for d in none fq agg05 aggrl b2ip pablip pip pablport; do cell r7 "$s" "$d"; done
        done
        ;;
    agg)
        for s in $SIX; do for d in agg1 aggsig hl1 hl4 hl1t; do cell r7 "$s" "$d"; done; done
        ;;
    queue)
        for s in $SIX; do for d in fqhost codel fqnoaqm fifo10k; do cell r7 "$s" "$d"; done; done
        ;;
    combo)
        for s in $SIX; do for d in fqb2ip fqpablip fqpip; do cell r7 "$s" "$d"; done; done
        ;;
    ood1|ood2)
        if [[ "$GROUP" == ood1 ]]; then OODS="ood1 ood2 ood3 ood4 ood5"; else OODS="ood6 ood7 ood8 ood9 ood10"; fi
        for s in $OODS; do
            for d in none fq fqhost hl1 b2ip pablip pip pablip_rs2 pablip_rs10; do cell r7 "$s" "$d"; done
        done
        ;;
    crowd80)
        for s in flash80 finplain80 finevade80; do
            for d in none aggrl fq fqhost hl1 b2ip pip pablip pablipns; do cell r7 "$s" "$d"; done
        done
        ;;
    victim)
        for s in evade split15 finplain; do
            for d in none fq fqhost b2ip pablip fqpablip; do cell r7v "$s" "$d" --serverRate=10Mbps; done
        done
        ;;
    victim2)
        # round 7 (R7-6): fair queueing วางที่ลิงก์ Server1 (คอขวดจริง) ตาม docs/plans/2026-10-25-p1-round7-addendum-r7-6.md
        cell r7w base none --serverRate=10Mbps
        cell r7w flash none --serverRate=10Mbps
        for s in evade split15 finplain; do
            cell r7w "$s" sfq --serverRate=10Mbps
            cell r7w "$s" sfqhost --serverRate=10Mbps
            cell r7w "$s" pablip_sfqhost --serverRate=10Mbps
        done
        ;;
    victim3)
        # round 7 (R7-7): host-fair FQ ทั้งที่ core และลิงก์ Server1 ตาม docs/plans/2026-10-26-p1-round7-addendum-r7-7.md
        # รันด้วย PREFIX_BASE=results/p1/lab7_round7x เพื่อไม่ปนกับ 276 cells ของ p1_round7_analysis.py
        for s in evade split15 finplain; do
            cell r7x "$s" fqhost_sfqhost --serverRate=10Mbps
        done
        ;;
    thr)
        for s in $SIX; do for d in thrbytes pablip1k; do cell r7 "$s" "$d"; done; done
        ;;
    thrip)
        for s in ${SCEN_FILTER:-$SIX}; do cell r7y "$s" thrbytesip; done
        ;;
    tcp)
        for d in none fq b2ip pablip fqpablip; do cell r7t split15 "$d" --legitTransport=tcp; done
        ;;
    profile)
        for s in finevade80 split15 ood8; do cell r7p "$s" pip --profile=1; done
        ;;
    *) echo "[r7] GROUP ไม่รู้จัก: $GROUP" >&2; exit 1 ;;
esac

if [[ "$LIST" == "1" ]]; then
    echo "[r7:$GROUP] LIST: $total cells"
    exit 0
fi
echo "[r7:$GROUP] เสร็จสิ้น: รวม $total ครั้ง (รันใหม่ $((total - skipped)), ข้าม $skipped)"
echo "[r7:$GROUP] ผลลัพธ์: ${PREFIX}_summary.csv"
