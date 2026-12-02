#!/usr/bin/env bash
# =============================================================================
# test_legit_rate_scaling.sh - ตรวจว่า --legitRate สเกลโหลดสุจริตเป็นเชิงเส้นจริง
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์ ซึ่ง ./tools ถูก mount ไว้แล้ว):
#   docker compose exec ns3 bash
#   bash tools/test_legit_rate_scaling.sh
#
# ปรับค่าได้ผ่าน environment variable:
#   PROG=... SIMTIME=8 TOL=0.12 bash tools/test_legit_rate_scaling.sh
#
# ทำไมต้องมีเทสต์นี้: rateScale เคยคำนวณจาก GetBitRate() / GetBitRate() ซึ่งเป็น
# uint64_t ทั้งคู่ จึงเป็น integer division ก่อนแปลงเป็น double ผลคือ
#   --legitRate=1Mbps -> 1000000/2000000 = 0 -> DataRate เป็นศูนย์ -> OnOffApplication
#     คิด nextTime = bits/0 ได้ +inf ซึ่งกลายเป็น Time 0 ซิมวนส่งที่เวลาเดิมไม่รู้จบ
#   --legitRate=3Mbps -> 3000000/2000000 = 1 -> เหมือน 2Mbps เงียบ ๆ (ควรเป็น 1.5 เท่า)
# แคมเปญทั้งหมดใช้ 2Mbps กับ 8Mbps ซึ่งเป็นพหุคูณพอดีของค่าอ้างอิง จึงไม่โดนผลนี้
# แต่ค่าอื่นโดนเต็ม ๆ เทสต์นี้กันไม่ให้มันกลับมาอีก
#
# ออกด้วย exit code ไม่ศูนย์ถ้าข้อใดข้อหนึ่งไม่ผ่าน
# =============================================================================
set -uo pipefail

PROG=${PROG:-./build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default}
SIMTIME=${SIMTIME:-8}       # สั้นพอให้เร็ว แต่ยาวพอให้ผู้ใช้สุจริตส่งหลายร้อยแพ็กเก็ต
TOL=${TOL:-0.12}            # ความคลาดเคลื่อนที่ยอมรับของอัตราส่วน (Pareto on/off ทำให้ไม่เป๊ะ)
TIMEOUT=${TIMEOUT:-60}      # ถ้าเกินนี้ถือว่าค้าง ไม่ใช่แค่ช้า
SCRATCH_DIR=${SCRATCH_DIR:-/tmp/legit_rate_test}

if [ ! -x "$PROG" ]; then
    echo "[scale] ไม่พบไฟล์รัน: $PROG" >&2
    echo "[scale] คอมไพล์ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 2
fi

rm -rf "$SCRATCH_DIR"
mkdir -p "$SCRATCH_DIR"

# อัตราที่ทดสอบ และตัวคูณที่คาดหวังเทียบกับ 2Mbps (= kNominalLegitRate)
RATES="2Mbps 1Mbps 3Mbps 4Mbps"
expected_for() {
    case "$1" in
        1Mbps) echo 0.5 ;;
        2Mbps) echo 1.0 ;;
        3Mbps) echo 1.5 ;;
        4Mbps) echo 2.0 ;;
    esac
}

base=""
fail=0

for r in $RATES; do
    timeout "$TIMEOUT" "$PROG" --simTime="$SIMTIME" --defense=none --legitRate="$r" \
        --csvPrefix="$SCRATCH_DIR/$r" > /dev/null 2>&1
    rc=$?
    if [ $rc -ne 0 ]; then
        if [ $rc -eq 124 ]; then
            echo "[scale] FAIL: --legitRate=$r ไม่จบใน ${TIMEOUT}s (ค้าง - น่าจะ rateScale = 0)"
        else
            echo "[scale] FAIL: --legitRate=$r ออกด้วย exit code $rc"
        fi
        fail=1
        continue
    fi

    tx=$(awk -F, 'NR==1{for(i=1;i<=NF;i++)h[$i]=i} NR==2{print $h["legit_tx_pkts"]}' \
         "$SCRATCH_DIR/${r}_summary.csv")
    if [ -z "$tx" ] || [ "$tx" = "0" ]; then
        echo "[scale] FAIL: --legitRate=$r ไม่มี legit_tx_pkts ในไฟล์ผล"
        fail=1
        continue
    fi

    [ -z "$base" ] && base="$tx"
    want=$(expected_for "$r")
    read -r ratio verdict <<< "$(awk -v a="$tx" -v b="$base" -v w="$want" -v t="$TOL" \
        'BEGIN{r=a/b; printf "%.3f %s", r, (r > w-t && r < w+t) ? "PASS" : "FAIL"}')"

    if [ "$verdict" = "PASS" ]; then
        echo "[scale] PASS: --legitRate=$r -> tx=$tx อัตราส่วน=$ratio (คาดหวัง ~$want)"
    else
        echo "[scale] FAIL: --legitRate=$r -> tx=$tx อัตราส่วน=$ratio แต่คาดหวัง ~$want"
        fail=1
    fi
done

# --legitRate=0 ต้องถูกปฏิเสธตั้งแต่ตรวจ argument ไม่ใช่ปล่อยให้วนไม่รู้จบ
timeout "$TIMEOUT" "$PROG" --simTime="$SIMTIME" --defense=none --legitRate=0Mbps \
    --csvPrefix="$SCRATCH_DIR/zero" > /dev/null 2>&1
rc=$?
if [ $rc -eq 1 ]; then
    echo "[scale] PASS: --legitRate=0Mbps ถูกปฏิเสธด้วย exit 1 (ไม่ค้าง)"
elif [ $rc -eq 124 ]; then
    echo "[scale] FAIL: --legitRate=0Mbps ค้างจนครบ ${TIMEOUT}s แทนที่จะถูกปฏิเสธ"
    fail=1
else
    echo "[scale] FAIL: --legitRate=0Mbps ควรออกด้วย exit 1 แต่ได้ $rc"
    fail=1
fi

echo "[scale] -----------------------------------------------------------"
if [ $fail -eq 0 ]; then
    echo "[scale] ผ่านครบทุกข้อ"
else
    echo "[scale] มีข้อที่ไม่ผ่าน" >&2
fi
exit $fail
