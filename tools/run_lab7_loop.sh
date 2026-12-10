#!/usr/bin/env bash
# run_lab7_loop.sh - orchestrator ของ retraining loop ของ paper 2
# (docs/specs/2026-10-08-feedback-induced-shift-design.md §5)
#
# ใช้งาน (ใน ns3_container จาก root ของ ns-3-dev):
#   bash tools/run_lab7_loop.sh m0                     # block 401-430 ไม่มี defense -> m0, m0_robust
#   bash tools/run_lab7_loop.sh round <r> <regime>     # r=1..4 เก็บข้อมูลด้วย model รอบ r-1 แล้ว train รอบ r
#   bash tools/run_lab7_loop.sh eval <regime> <r>      # model รอบ r บน block 1001-1030 สาม scenario
#   bash tools/run_lab7_loop.sh cf                     # counterfactual ของ eval (CF-none, CF-frozen)
#   bash tools/run_lab7_loop.sh evalmodel <model> <id> # model ใดก็ได้ บน block และ scenario ของ eval
#   bash tools/run_lab7_loop.sh forced <stage>         # block รอบ 1 ไม่มี defense ผู้โจมตีถูกตรึงที่ stage 1|2
# regime: static|naive|oracle|proposed|noipw|est|robust
# หมายเหตุ: robust ต้องใช้ m0_robust ซึ่ง train เองใน m0 เท่านั้น M0_OVERRIDE (UDP control) จึงไม่รองรับ regime robust
#
# แต่ละรันเขียนไฟล์ของตัวเอง ($WORK/runs/<group>/<label>_<seed>_*.csv) เพราะรันขนานกัน
# RESUME=1 (ค่าเริ่มต้น) ข้ามรันที่มี summary แล้ว และลบไฟล์ค้างของรันที่ตายกลางทาง
set -euo pipefail

WORK=${WORK:-results/p2/campaign}
JOBS=${JOBS:-4}
RESUME=${RESUME:-1}
EPS=${EPS:-0.10}
THRESH=${THRESH:-3000}
LEGIT_TRANSPORT=${LEGIT_TRANSPORT:-tcp}
ATTACKER_MODE=${ATTACKER_MODE:-reactive}
SIMTIME=${SIMTIME:-60}
ATTACK_START=${ATTACK_START:-10}
ATTACK_STOP=${ATTACK_STOP:-50}
SEEDS_PER_BLOCK=${SEEDS_PER_BLOCK:-30}
ROUND_SEED_BASE=${ROUND_SEED_BASE:-}
M0_OVERRIDE=${M0_OVERRIDE:-}
KS_THRESHOLD=${KS_THRESHOLD:-0.1}
RUNNER=${RUNNER:-./ns3 run --no-build}
SKIP_TRAIN=${SKIP_TRAIN:-0}
PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
SCORER=${SCORER:-./build/scratch/labs/ns3-dev-ids_score_tool-default}
ROBUST_FEATURES="mean_pkt_size,std_pkt_size,iat_cv,dst_port_entropy,share_of_total"

COMMON="--legitTransport=$LEGIT_TRANSPORT --attackerMode=$ATTACKER_MODE --attackStart=$ATTACK_START \
--attackStop=$ATTACK_STOP --simTime=$SIMTIME --extendedCsv=1"

# 6 scenario ของ paper 1 (collect_lab7_training.sh) + scenario ผสม (spec §5.3)
TRAIN_SCENARIOS=(
    "clean|--numAttackers=0 --numClients=3 --legitRate=2Mbps"
    "dos1|--numAttackers=1 --numClients=3 --legitRate=2Mbps --attackRate=5Mbps"
    "ddos3|--numAttackers=3 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps"
    "ddos6|--numAttackers=6 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps"
    "flash10|--numAttackers=0 --numClients=10 --legitRate=8Mbps"
    "flash20|--numAttackers=0 --numClients=20 --legitRate=8Mbps"
    "mixed|--numAttackers=3 --numClients=10 --legitRate=8Mbps --attackRate=10Mbps"
)
EVAL_SCENARIOS=(
    "ddos6|--numAttackers=6 --numClients=3 --legitRate=2Mbps --attackRate=10Mbps"
    "mixed|--numAttackers=3 --numClients=10 --legitRate=8Mbps --attackRate=10Mbps"
    "flash20|--numAttackers=0 --numClients=20 --legitRate=8Mbps"
)
EVAL_BASE=1001

die () { echo "[loop] $*" >&2; exit 1; }

if [[ "$RUNNER" == "./ns3 run --no-build" && ! -x build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default ]]; then
    die "ไม่พบไบนารีของ lab7: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4"
fi

block_base () { # <r> -> seed แรกของ block รอบ r
    local r="$1"
    if [[ "$r" -ge 1 && -n "$ROUND_SEED_BASE" ]]; then echo "$ROUND_SEED_BASE"; else echo $((401 + 100 * r)); fi
}

model_id () { # <regime> <r>
    local regime="$1" r="$2"
    if [[ "$r" == "0" ]]; then
        [[ "$regime" == "robust" ]] && echo m0_robust || echo m0
    elif [[ "$regime" == "static" ]]; then
        echo m0
    else
        echo "${regime}_m${r}"
    fi
}

model_path () { # <regime> <r>
    local id; id=$(model_id "$1" "$2")
    if [[ "$id" == "m0" && -n "$M0_OVERRIDE" ]]; then echo "$M0_OVERRIDE"; else echo "$WORK/models/$id.txt"; fi
}

# model_hash <path> : hash ของเนื้อไฟล์ model (ใช้ใน signature ของรัน)
model_hash () {
    if [[ -f "$1" ]]; then sha256sum < "$1" | cut -d' ' -f1; else echo "missing:$1"; fi
}

# binary_hash : hash ของไบนารี lab7 ที่ใช้รัน เพราะ rebuild ด้วยโค้ดใหม่ให้ผลต่างจากเดิมได้ทั้งที่ flag/model เท่าเดิม
# RUNNER ปลอม (เทสต์ของ orchestrator) ไม่มีไบนารีจริงจึงใช้ค่าคงที่
binary_hash () {
    local bin=build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default
    if [[ "$RUNNER" != "./ns3 run --no-build" ]]; then echo "fake-runner"
    elif [[ -f "$bin" ]]; then sha256sum < "$bin" | cut -d' ' -f1
    else echo "missing:$bin"; fi
}

# run_jobs <group> : อ่านบรรทัด "label|seed|args" จาก stdin แล้วรันขนานกัน
# ตัวตนของรันคือ <label>_<seed> อย่างเดียว ถ้าเปลี่ยน model/flag แล้ว RESUME จะเอารันเก่ามาปนได้
# จึงเก็บ signature ต่อ label ($outdir/.sig_<label>) แล้วปฏิเสธการ resume ถ้า signature ไม่ตรง
run_jobs () {
    local group="$1" outdir="$WORK/runs/$1"
    mkdir -p "$outdir"
    local jobfile="$outdir/.jobs" skipped=0 queued=0
    : > "$jobfile"
    local -a lines=() order=()
    local -A seen=()
    local line label
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        lines+=("$line")
        label=${line%%|*}
        if [[ -z "${seen[$label]:-}" ]]; then seen[$label]=1; order+=("$label"); fi
    done
    for label in ${order[@]+"${order[@]}"}; do
        local sig m sigfile="$outdir/.sig_$label"
        sig=$({
            for line in "${lines[@]}"; do [[ "${line%%|*}" == "$label" ]] && printf '%s
' "$line"; done
            printf '%s
' "$COMMON"
            for m in $(for line in "${lines[@]}"; do [[ "${line%%|*}" == "$label" ]] && grep -o -- '--modelFile=[^ ]*' <<< "$line"; done | sort -u); do
                model_hash "${m#--modelFile=}"
            done
            binary_hash
        } | sha256sum | cut -d' ' -f1)
        if [[ ! -f "$sigfile" ]]; then
            echo "$sig" > "$sigfile"
        elif [[ "$(cat "$sigfile")" != "$sig" ]]; then
            if compgen -G "$outdir/${label}_*_summary.csv" > /dev/null; then
                die "รันของ $label ใน $outdir เก็บไว้ด้วย model/flag คนละชุดกับตอนนี้ ลบรัน ${label}_* ในไดเรกทอรีนั้นก่อนแล้วรันใหม่"
            fi
            echo "$sig" > "$sigfile"
        fi
    done
    local seed args
    for line in ${lines[@]+"${lines[@]}"}; do
        IFS='|' read -r label seed args <<< "$line"
        local pre="$outdir/${label}_${seed}"
        if [[ "$RESUME" == "1" && -s "${pre}_summary.csv" ]]; then skipped=$((skipped + 1)); continue; fi
        rm -f "${pre}_summary.csv" "${pre}_timeseries.csv" "${pre}_features.csv"
        printf '%s "%s --scenario=%s --RngRun=%s --csvPrefix=%s --featureCsv=%s_features.csv %s %s" > %s.log 2>&1 || { echo "[loop] FAILED %s" >&2; exit 1; }
'             "$RUNNER" "$PROG" "$label" "$seed" "$pre" "$pre" "$COMMON" "$args" "$pre" "$pre" >> "$jobfile"
        queued=$((queued + 1))
    done
    echo "[loop] $group: ข้าม $skipped รัน, รันใหม่ $queued รัน (JOBS=$JOBS)"
    [[ "$queued" -eq 0 ]] || xargs -P "$JOBS" -d '
' -I{} bash -c '{}' < "$jobfile"
}

# merge <group> <kind> <out> : รวมไฟล์ของรันที่มี summary เท่านั้น
merge () {
    local group="$1" kind="$2" out="$3" first=1
    compgen -G "$WORK/runs/$group/*_summary.csv" > /dev/null || die "ไม่มีรันที่มี summary ใน $WORK/runs/$group ไม่มีอะไรให้ merge"
    mkdir -p "$(dirname "$out")"
    : > "$out"
    for s in $(ls "$WORK/runs/$group"/*_summary.csv | sort); do
        local f="${s%_summary.csv}_${kind}.csv"
        [[ -f "$f" ]] || die "ไม่พบ $f"
        if [[ "$first" == "1" ]]; then cat "$f" >> "$out"; first=0; else tail -n +2 "$f" >> "$out"; fi
    done
}

eval_jobs () { # <model> <id> : บรรทัดงานของ eval บน block 1001-1030 ทุก scenario ของ EVAL_SCENARIOS
    local model="$1" id="$2"
    for sc in "${EVAL_SCENARIOS[@]}"; do
        local name=${sc%%|*} args=${sc#*|}
        for i in $(seq 0 $((SEEDS_PER_BLOCK - 1))); do
            echo "${id}__${name}|$((EVAL_BASE + i))|$args --defense=twolevel_cl --threshold=$THRESH --modelFile=$model"
        done
    done
}

scenario_jobs () { # <base> <extra-args> <scenario list...>
    local base="$1" extra="$2"; shift 2
    for sc in "$@"; do
        local name=${sc%%|*} args=${sc#*|}
        for i in $(seq 0 $((SEEDS_PER_BLOCK - 1))); do
            echo "${name}|$((base + i))|$args $extra"
        done
    done
}

train () { # <data.csv> <base> <out-id> [extra train args...]
    local data="$1" base="$2" id="$3"; shift 3
    [[ "$SKIP_TRAIN" == "1" ]] && return 0
    local ntrain=$((SEEDS_PER_BLOCK * 2 / 3))
    mkdir -p "$WORK/models"
    python3 tools/train_ids_model.py "$data" \
        --train-seeds "$base-$((base + ntrain - 1))" \
        --test-seeds "$((base + ntrain))-$((base + SEEDS_PER_BLOCK - 1))" \
        --out "$WORK/models/$id.txt" --golden "$WORK/models/${id}_golden.csv" "$@" \
        > "$WORK/models/$id.train.log"
    python3 tools/test_model_roundtrip.py --model "$WORK/models/$id.txt" \
        --golden "$WORK/models/${id}_golden.csv" --scorer "$SCORER" > /dev/null \
        || die "round-trip ของ $id ไม่ผ่าน"
    echo "[loop] train $id เสร็จ"
}

cmd=${1:-}
case "$cmd" in
m0)
    base=$(block_base 0)
    scenario_jobs "$base" "--defense=none" "${TRAIN_SCENARIOS[@]}" | run_jobs m0
    merge m0 features "$WORK/data/m0.csv"
    if [[ -z "$M0_OVERRIDE" ]]; then
        train "$WORK/data/m0.csv" "$base" m0
        train "$WORK/data/m0.csv" "$base" m0_robust --features "$ROBUST_FEATURES"
    fi
    ;;
round)
    r=${2:?round ต้องระบุ r}; regime=${3:?round ต้องระบุ regime}
    [[ "$r" -ge 1 && "$r" -le 4 ]] || die "r ต้องอยู่ใน 1..4"
    [[ "$regime" == "static" ]] && { echo "[loop] static ไม่ retrain"; exit 0; }
    base=$(block_base "$r")
    prev=$(model_path "$regime" $((r - 1)))
    case "$regime" in
        oracle) extra="--defense=none" ;;
        naive|est|robust) extra="--defense=twolevel_cl --threshold=$THRESH --modelFile=$prev" ;;
        proposed|noipw) extra="--defense=twolevel_cl --threshold=$THRESH --modelFile=$prev --holdoutEps=$EPS" ;;
        *) die "regime ไม่รู้จัก: $regime" ;;
    esac
    [[ "$regime" == "oracle" || "$SKIP_TRAIN" == "1" || -f "$prev" ]] || die "ไม่พบ model รอบก่อน: $prev"
    group="${regime}_r${r}"
    scenario_jobs "$base" "$extra" "${TRAIN_SCENARIOS[@]}" | run_jobs "$group"
    merge "$group" features "$WORK/data/${group}.csv"
    merge "$group" summary "$WORK/data/${group}_summary.csv"
    id=$(model_id "$regime" "$r")
    case "$regime" in
        proposed) train "$WORK/data/${group}.csv" "$base" "$id" --weight-scheme ipw ;;
        est)      train "$WORK/data/${group}.csv" "$base" "$id" --weight-scheme est ;;
        robust)
            rc=0
            if [[ "$SKIP_TRAIN" != "1" ]]; then
                mkdir -p "$WORK/models"
                # exit 3 = alarm ดัง, 0 = ไม่ดัง, อย่างอื่น = เครื่องมือพัง (ห้ามตีความเป็น alarm)
                python3 tools/shift_metrics.py ks-alarm --reference "$WORK/data/m0.csv" \
                    --candidate "$WORK/data/${group}.csv" --features "$ROBUST_FEATURES" \
                    --threshold "$KS_THRESHOLD" >> "$WORK/models/robust_alarm.log" || rc=$?
            fi
            if [[ "$rc" == "3" ]]; then
                cp "$prev" "$WORK/models/$id.txt"
                echo "round $r: alarm -> คง model รอบก่อน" >> "$WORK/models/robust_alarm.log"
                echo "[loop] robust รอบ $r: KS alarm ดัง ใช้ model รอบก่อน"
            elif [[ "$rc" != "0" ]]; then
                die "ks-alarm ล้มเหลว (exit $rc) ดู $WORK/models/robust_alarm.log"
            else
                train "$WORK/data/${group}.csv" "$base" "$id" --features "$ROBUST_FEATURES"
            fi
            ;;
        *) train "$WORK/data/${group}.csv" "$base" "$id" ;;
    esac
    ;;
eval)
    regime=${2:?eval ต้องระบุ regime}; r=${3:?eval ต้องระบุ r}
    model=$(model_path "$regime" "$r"); id=$(model_id "$regime" "$r")
    [[ "$SKIP_TRAIN" == "1" || -f "$model" ]] || die "ไม่พบ model: $model"
    eval_jobs "$model" "$id" | run_jobs eval
    merge eval summary "$WORK/eval_summary.csv"
    ;;
evalmodel)
    # model ที่ไม่ได้มาจาก loop (ablation ของแผนวิเคราะห์ 2026-10-12) ใช้ block และ scenario เดียวกับ eval
    model=${2:?evalmodel ต้องระบุ path ของ model}; id=${3:?evalmodel ต้องระบุ id}
    [[ -f "$model" ]] || die "ไม่พบ model: $model"
    [[ "$id" != *__* ]] || die "id ห้ามมี __ (ใช้แยก model กับ scenario ใน label)"
    eval_jobs "$model" "$id" | run_jobs eval
    merge eval summary "$WORK/eval_summary.csv"
    ;;
forced)
    # counterfactual ที่บังคับขั้นของผู้โจมตี (ablation A3): ไม่มี defense บน block รอบ 1 เฉพาะ scenario ที่มีผู้โจมตี
    s=${2:?forced ต้องระบุ stage}
    [[ "$s" == "1" || "$s" == "2" ]] || die "stage ต้องเป็น 1 หรือ 2"
    attack_scenarios=()
    for sc in "${TRAIN_SCENARIOS[@]}"; do
        [[ "$sc" == *"--numAttackers=0 "* ]] || attack_scenarios+=("$sc")
    done
    group="forced_s${s}"
    scenario_jobs "$(block_base 1)" "--defense=none --attackerForceStage=$s" "${attack_scenarios[@]}" | run_jobs "$group"
    merge "$group" features "$WORK/data/${group}.csv"
    merge "$group" summary "$WORK/data/${group}_summary.csv"
    ;;
cf)
    m0=$(model_path static 0)
    for sc in "${EVAL_SCENARIOS[@]}"; do
        name=${sc%%|*}; args=${sc#*|}
        for i in $(seq 0 $((SEEDS_PER_BLOCK - 1))); do
            echo "cfnone__${name}|$((EVAL_BASE + i))|$args --defense=none"
            echo "cffrozen__${name}|$((EVAL_BASE + i))|$args --attackerForceStage=0 --defense=twolevel_cl --threshold=$THRESH --modelFile=$m0"
        done
    done | run_jobs cf
    merge cf summary "$WORK/cf_summary.csv"
    ;;
*)
    die "ใช้งาน: $0 m0 | round <r> <regime> | eval <regime> <r> | evalmodel <model> <id> | forced <stage> | cf"
    ;;
esac
