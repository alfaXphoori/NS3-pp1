#!/usr/bin/env bash
# =============================================================================
# run_p1_round27.sh - paper 1 campaign 27 (answers review panel r30: delay only on the network-wide copies)
# Spec: docs/plans/2026-12-09-p1-round27.md sections 2-3 (cells and flags fixed before any run)
#
# Seeds 3121-3150 (new block). Every cell passes --round7Csv=1 --attackJitter=2. Labels r27k_<pop><flood>_<design>.
# Generated from tools/run_p1_round23.sh (same scenario/design definitions). New suffix:
#   h5 = --flowspecHold=5; _dN = --actDelay=N (decision input delayed N windows); _rN = --remoteDelay=N
#   GROUP=k  attackers 7:1:1:1, users even, four access routers, sim 40 s                          34 cells
#   (1020 runs; {u,v}base_none is the CDR reference of its population)
#
# env: GROUP=k, SEEDS=30, SEED_BASE=3120, PREFIX_BASE=results/p1/lab7_round27, PROG, RESUME=1, DRYRUN=1, ALSO_DONE
# =============================================================================
set -euo pipefail

GROUP=${GROUP:?GROUP=k required}
SEEDS=${SEEDS:-30}
SEED_BASE=${SEED_BASE:-3120}
PREFIX_BASE=${PREFIX_BASE:-results/p1/lab7_round27}
PREFIX="${PREFIX_BASE}_${GROUP}"
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SIMTIME=40   # group s uses 62 (set in enumerate)
DRYRUN=${DRYRUN:-0}
MODEL_ADV=${MODEL_ADV:-results/p1/ids_model_adv.txt}

BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ "$DRYRUN" != "1" ]]; then
    mkdir -p "$(dirname "$PREFIX")"
    [[ -x "$BIN" ]] || { echo "[r27] binary not found: $BIN" >&2; exit 1; }
    [[ -f "$MODEL_ADV" ]] || { echo "[r27] model not found: $MODEL_ADV" >&2; exit 1; }
fi

RESUME=${RESUME:-1}
declare -A __DONE=()
if [[ "$DRYRUN" != "1" && "$RESUME" == "1" ]]; then
    for __f in "${PREFIX}_summary.csv" ${ALSO_DONE:-}; do
        [[ -f "$__f" ]] || continue
        while IFS= read -r __k; do __DONE["$__k"]=1; done < <(
            awk -F, '
                NR==1 { for (i=1;i<=NF;i++) { if ($i=="scenario") si=i; if ($i=="seed") ei=i } next }
                si && ei { print $si "|" $ei }
            ' "$__f")
    done
    echo "[resume] found ${#__DONE[@]} stored runs"
fi

# MODE: count (enumerate cells only), dry (print command lines), run
MODE=count
skipped=0; total=0; ncells=0
run_scenario () {
    local label="$1"; shift
    local st="${CELL_SIMTIME:-$SIMTIME}"
    if [[ "$MODE" == "count" ]]; then
        ncells=$((ncells + 1))
        return 0
    fi
    if [[ "$MODE" == "dry" ]]; then
        printf '%s\n    ./ns3 run --no-build "%s --scenario=%s --csvPrefix=%s --RngRun=%s --simTime=%s --round7Csv=1 %s"\n' \
            "$label" "$PROG" "$label" "$PREFIX" "$((SEED_BASE + 1))" "$st" "$*"
        return 0
    fi
    printf '[r27:%s] %-44s seeds=%s..%s\n' "$GROUP" "$label" "$((SEED_BASE + 1))" "$((SEED_BASE + SEEDS))"
    for i in $(seq 1 "$SEEDS"); do
        local s=$((SEED_BASE + i))
        if [[ -n "${__DONE["$label|$s"]:-}" ]]; then skipped=$((skipped + 1)); total=$((total + 1)); continue; fi
        ./ns3 run --no-build "$PROG --scenario=$label --csvPrefix=$PREFIX --RngRun=$s --simTime=$st --round7Csv=1 $*" \
            > /dev/null 2>&1 || { echo "[r27] FAILED: $label seed=$s" >&2; exit 1; }
        total=$((total + 1))
    done
}

# ---- topology and splits (spec section 3) ----
ACCESS="--accessRouters=4 --accessRate=100Mbps --accessDelays=2,10,25,50"  # as run_p1_round20.sh / run_p1_round21.sh
SPLIT_W="--accessWeights=4,3,2,1 --attackAccessWeights=4,3,2,1"
SPLIT_C="--attackAccessWeights=7,1,1,1"
L30="--attackStop=40"                                                    # group s: attack 10-40 s (sim 62 s)

# ---- scenarios (3-user definitions as run_p1_round14.sh / run_p1_round18.sh; 80-user variants by substitution) ----
MIM="--evadePort=1 --evadeShape=1"                                       # as run_p1_round14.sh
USERS3="--numClients=3 --legitRate=2Mbps"
S_base="--numAttackers=0 $USERS3"                                        # run_p1_round14.sh
S_dist="--numAttackers=30 --attackRate=2Mbps $USERS3"                    # run_p1_round14.sh
S_split15="--numAttackers=15 --attackRate=4Mbps $USERS3 $MIM"            # run_p1_round14.sh
S_oog40="--numAttackers=40 --attackRate=1.5Mbps $USERS3 $MIM"            # run_p1_round14.sh
S_distz="$S_dist --evadeSize=1"                                          # run_p1_round18.sh (30 x 2 Mb/s, 300 B on port 8080)
S_n100="--numAttackers=100 --attackRate=0.6Mbps $USERS3 --evadeSize=1"   # run_p1_round18.sh (100 hosts x 0.6 Mb/s of 300 B = 250 pps per host)
S_b100="--numAttackers=100 --attackRate=0.6Mbps $USERS3 $MIM"            # run_p1_round19.sh (60 Mb/s, 1024 B, port+shape mimicry)
# 80 users at legitRate 1 Mb/s (~10 Mb/s offered, ~50% of the 20 Mb/s bottleneck)
USERS80="--numClients=80 --legitRate=1Mbps --legitTransport=tcp"         # u: ports 80/443 TCP, 8080 UDP (run_p1_round18.sh / run_p1_round19.sh)
USERS80V="--numClients=80 --legitRate=1Mbps --legitTransport=udp"        # v: all UDP (run_p1_round18.sh)
for __s in base dist distz oog40 split15 n100 b100; do
    __v="S_${__s}"
    printf -v "S_u${__s}" '%s' "${!__v/$USERS3/$USERS80}"
    printf -v "S_v${__s}" '%s' "${!__v/$USERS3/$USERS80V}"
done

# ---- designs (definitions identical to run_p1_round21.sh) and the campaign-22 modes ----
A1="--modelFile=$MODEL_ADV"
D_none="--defense=none --threshold=1000"                                 # run_p1_round18.sh
D_fqhost="--defense=fq_host"                                             # run_p1_round18.sh
D_fsany="--defense=flowspec --threshold=3000 --flowspecAnyPort=1"        # run_p1_round18.sh
D_fsanyfq="$D_fsany --innerQdisc=fqhost"                                 # run_p1_round18.sh
D_thrppsc="--defense=twolevel_thr --threshold=3000 --ppsLevel2=1000 --ppsLevel2Low=82 --lambda=1.0 --lambdaStep=0 --decisionKey=srcip"
D_ppsaclc="--defense=twolevel_thr --threshold=0 --ppsLevel2=82 --ppsLevel2Low=82 --lambda=1.0 --lambdaStep=0 --decisionKey=srcip"
RL="--flowspecAction=rate --flowspecRate=2.5Mbps"                        # 1.1 x users' 300 B-class peak 2.24 Mb/s (calibration)
D_fsanyrl="$D_fsany $RL"
D_fsanyfqrl="$D_fsanyfq $RL"
GS="--flowspecScope=global"                                              # campaign 23
for __d in fsany fsanyfq thrppsc; do
    __v="D_${__d}"
    printf -v "D_${__d}_n1" '%s' "${!__v}"
    printf -v "D_${__d}_n100" '%s' "${!__v} --telemetrySample=100"
    printf -v "D_${__d}_n1000" '%s' "${!__v} --telemetrySample=1000"
    printf -v "D_${__d}_n1000w5" '%s' "${!__v} --telemetrySample=1000 --idsWindow=5"
    for __n in 10 30 300 3000; do printf -v "D_${__d}_n${__n}" '%s' "${!__v} --telemetrySample=${__n}"; done
    printf -v "D_${__d}_S" '%s' "${!__v}"
    printf -v "D_${__d}_P" '%s' "${!__v} --ingressViews=1"
    printf -v "D_${__d}_Q" '%s' "${!__v} --ingressViews=1 --viewThreshold=750"
    printf -v "D_${__d}_H" '%s' "${!__v} --ingressViews=1 --viewThresholds=1200,900,600,300"
done
# campaign 23 designs
for __m in P Q H; do
    for __d in fsany fsanyfq; do __v="D_${__d}_${__m}"; printf -v "D_${__d}_${__m}g" '%s' "${!__v} $GS"; done
done
D_fsany_Qrl="$D_fsany_Q $RL"
D_fsany_Qgrl="$D_fsany_Qg $RL"
D_fsany_n100rl="$D_fsany_n100 $RL"
D_fsany_n1000rl="$D_fsany_n1000 $RL"
# campaign 24 designs
HOLD="--flowspecHold=5"
for __d in fsany_S fsany_P fsany_Pg; do __v="D_${__d}"; printf -v "D_${__d}h5" '%s' "${!__v} $HOLD"; done
# campaign 25 designs
D_fsany_S_d1="$D_fsany_S --actDelay=1"
D_fsany_S_d2="$D_fsany_S --actDelay=2"
# campaign 26 designs
D_fsany_Pgh5_d1="$D_fsany_Pgh5 --actDelay=1"
D_fsany_Pgh5_d2="$D_fsany_Pgh5 --actDelay=2"
# campaign 27 designs (own rule at once, copies at the other ingresses N windows late)
D_fsany_Pgh5_r1="$D_fsany_Pgh5 --remoteDelay=1"
D_fsany_Pgh5_r2="$D_fsany_Pgh5 --remoteDelay=2"

JIT="--attackJitter=2"

# cell PFX SCEN DESIGN EXTRA...: label PFX_SCEN_DESIGN
cell () {
    local pfx="$1" sc="$2" d="$3"; shift 3
    local dn="D_$d" sn="S_$sc"
    run_scenario "${pfx}_${sc}_${d}" ${!dn} ${!sn} $JIT "$@"
}

KA="fsany_S fsany_S_d1 fsany_S_d2 fsany_Pgh5 fsany_Pgh5_d1 fsany_Pgh5_d2 fsany_Pgh5_r1 fsany_Pgh5_r2"

enumerate () {
    case "$GROUP" in
        k)
            for p in u v; do
                cell r27k "${p}base" none $ACCESS $SPLIT_C
                for s in dist split15; do for d in $KA; do cell r27k "${p}${s}" "$d" $ACCESS $SPLIT_C; done; done
            done
            ;;
        *) echo "[r27] unknown GROUP: $GROUP" >&2; exit 1 ;;
    esac
}

MODE=count
enumerate
echo "[r27:$GROUP] cells: $ncells"

if [[ "$DRYRUN" == "1" ]]; then
    MODE=dry
    enumerate
    exit 0
fi
MODE=run
enumerate

echo "[r27:$GROUP] DONE: $total runs (new $((total - skipped)), skipped $skipped)"
echo "[r27:$GROUP] results: ${PREFIX}_summary.csv"
