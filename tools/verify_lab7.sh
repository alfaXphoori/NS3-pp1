#!/usr/bin/env bash
# =============================================================================
# verify_lab7.sh - ตรวจสมบัติ (invariants) ที่ต้องเป็นจริงเสมอสำหรับ Lab 7
# (Stage B Closed-Loop ML-IDS) ก่อนเชื่อตัวเลขใด ๆ ที่ตัวจำลองผลิตออกมา
#
# วิธีใช้ (รันจาก root ของ ns-3 ในคอนเทนเนอร์ ซึ่ง ./tools ถูก mount ไว้แล้ว):
#   docker compose exec ns3 bash
#   bash tools/verify_lab7.sh
#
# ปรับค่าได้ผ่าน environment variable:
#   PROG=scratch/labs/lab7_closed_loop_ids SIMTIME=13 SCRATCH_DIR=/tmp/lab7_verify \
#       bash tools/verify_lab7.sh
#
# ทำงานอย่างไร: รันการจำลองสั้น ๆ (12-15 วิ) หลายครั้งเข้า scratch prefix ใต้ /tmp
# แล้วอ่านค่าจาก CSV **ด้วยชื่อคอลัมน์จากบรรทัดหัวตาราง** (ไม่อิงตำแหน่งคงที่) เพราะ
# ชุดคอลัมน์ของ Stage B ยังเปลี่ยนอยู่ ออกด้วย exit code ไม่ศูนย์ถ้าข้อใดข้อหนึ่งไม่ผ่าน
# =============================================================================
set -euo pipefail

PROG=${PROG:-scratch/labs/lab7_closed_loop_ids}
# 16 วินาที: การโจมตีเริ่มที่ t=10 หน้าต่าง IDS บานแรกปิดที่ t=11 และมาตรการเริ่มทิ้งจริง
# ที่ t=12 ค่านี้จึงต้องมากพอให้เหลือหน้าต่าง "หลังมาตรการทำงานแล้ว" หลายบานให้ข้อ 3 ตรวจ
# ถ้าตั้ง 13 จะเหลือแค่ 2-3 บาน ซึ่งบางเกินกว่าจะเชื่อผลได้
SIMTIME=${SIMTIME:-16}
SCRATCH_DIR=${SCRATCH_DIR:-/tmp/lab7_verify} # ผลลัพธ์ของการทดสอบทิ้งไว้ใต้ /tmp เท่านั้น ไม่ปนกับ results/

mkdir -p "$SCRATCH_DIR"

# สคริปต์นี้รันด้วย --no-build เพื่อความเร็ว จึงต้องมีไบนารีอยู่แล้ว ถ้าไม่มีจะล้มด้วย
# ข้อความของ ns3 ที่อ่านยาก จึงเช็คเองล่วงหน้าและบอกคำสั่ง build ให้ตรงๆ
BIN="build/scratch/labs/ns3-dev-lab7_closed_loop_ids-default"
if [[ ! -x "$BIN" ]]; then
    echo "[verify] ไม่พบไบนารี: $BIN" >&2
    echo "[verify] กรุณา build ก่อน: cmake --build cmake-cache --target scratch_labs_lab7_closed_loop_ids -j 4" >&2
    exit 1
fi

fail_count=0
check_count=0

# นับข้อที่รันจริง แทนการ hardcode จำนวนไว้ในข้อความสรุป ซึ่งจะเพี้ยนทันทีที่เพิ่มข้อใหม่
pass () { check_count=$((check_count + 1)); printf '[verify] PASS: %s\n' "$1"; }
fail () { check_count=$((check_count + 1)); fail_count=$((fail_count + 1)); printf '[verify] FAIL: %s\n' "$1" >&2; }

# ---- helper: อ่านค่าคอลัมน์ตามชื่อ (ไม่อิงตำแหน่ง) จากแถวข้อมูลที่ N ของ CSV ----
# CSV ของ lab7/lab6 เป็น comma-separated ธรรมดา ไม่มีการ quote ฟิลด์
get_col () {
    local file="$1" col="$2" row="${3:-1}"
    awk -F',' -v col="$col" -v want="$row" '
        NR==1 {
            for (i=1;i<=NF;i++) if ($i==col) idx=i
            if (idx=="") { print "__COLUMN_NOT_FOUND__:" col; exit 1 }
            next
        }
        { n++; if (n==want) { print $idx; exit } }
    ' "$file"
}

# ---- helper: หาตำแหน่งคอลัมน์ตามชื่อ (ใช้เมื่อต้อง group-by เองด้วย awk) ----
get_col_index () {
    local file="$1" col="$2"
    awk -F',' -v col="$col" '
        NR==1 {
            for (i=1;i<=NF;i++) if ($i==col) { print i; exit }
            exit 1
        }
    ' "$file"
}

# ---- helper: เทียบเลขทศนิยมภายในค่าคลาดเคลื่อนสัมพัทธ์ (relative tolerance) ----
# คืน 0 (ผ่าน) เมื่อ |a-b| / max(|a|,|b|,epsilon) <= tol
approx_equal () {
    awk -v a="$1" -v b="$2" -v tol="$3" 'BEGIN {
        d = a - b; if (d < 0) d = -d
        base = (a < 0 ? -a : a); bb = (b < 0 ? -b : b); if (bb > base) base = bb
        if (base < 1e-9) base = 1e-9
        exit (d / base <= tol) ? 0 : 1
    }'
}

run_lab7 () {
    # เรียกโปรแกรมทดลอง แล้วปล่อยให้ exit code ไหลผ่านไปยังผู้เรียก (ไม่ใช้ || exit ที่นี่
    # เพราะบางข้อทดสอบ เช่น ข้อ 5 ต้องการให้โปรแกรม exit ไม่ศูนย์เป็นผลลัพธ์ที่ถูกต้อง)
    #
    # --no-build: ./ns3 run จะตรวจและสั่ง build ใหม่ทุกครั้งถ้าไม่ใส่ ทำให้การรันหนึ่งครั้ง
    # ใช้เวลาสิบกว่าวินาทีแทนที่จะเป็น 0.4 วินาที ผู้เรียกต้อง build เองก่อน (ดูข้อความ
    # ตรวจสอบด้านบน) ซึ่งเหมาะกว่าอยู่แล้วเพราะสคริปต์นี้ต้องทดสอบไบนารีตัวที่จะใช้จริง
    ./ns3 run --no-build "$PROG $*" > "$SCRATCH_DIR/last_run.log" 2>&1
}

COMMON="--numAttackers=3 --numClients=3 --attackRate=10Mbps --legitRate=2Mbps --simTime=$SIMTIME --RngRun=1"

# =============================================================================
# ข้อ 1: --defense=none ต้องได้ mitigation_drops == 0 และ legit_drops_by_mitigation == 0
# เหตุผล: ถ้าไม่เป็นศูนย์ แปลว่าคิว MitigationQueueDisc ทิ้งแพ็กเก็ตเองโดยไม่มีใครสั่ง
# (แม้ยังติดคิวเดียวกันทุกเงื่อนไขตาม §5) และตัวเลข Collateral Damage ทุกตัวจะผิดหมด
# =============================================================================
P1="$SCRATCH_DIR/chk1_none"
rm -f "${P1}_summary.csv" "${P1}_timeseries.csv"
if run_lab7 --scenario=chk1_none --csvPrefix="$P1" --defense=none $COMMON; then
    drops=$(get_col "${P1}_summary.csv" mitigation_drops)
    legit_drops=$(get_col "${P1}_summary.csv" legit_drops_by_mitigation)
    if awk -v a="$drops" 'BEGIN{exit (a==0)?0:1}' && awk -v a="$legit_drops" 'BEGIN{exit (a==0)?0:1}'; then
        pass "1. defense=none -> mitigation_drops=0, legit_drops_by_mitigation=0"
    else
        fail "1. defense=none ได้ mitigation_drops=$drops legit_drops_by_mitigation=$legit_drops (ต้องเป็น 0 ทั้งคู่)"
    fi
else
    fail "1. รันสถานการณ์ defense=none ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 2: --defense=oracle --lambda=0 ต้องได้ throughput ผู้ใช้สุจริตเท่ากับ defense=none
# ภายใน 1% เหตุผล: พิสูจน์ว่า lambda=0 คือ no-op จริง แยกผลของชนิดคิว (ที่ติดทุกเงื่อนไข
# รวม B0 ตาม §5) ออกจากผลของการทิ้งแพ็กเก็ตจริง ถ้าต่างกันเกิน 1% แปลว่าคิวเปลี่ยน
# พฤติกรรมไปเองแม้ lambda=0
# =============================================================================
P2="$SCRATCH_DIR/chk2_oracle_lam0"
rm -f "${P2}_summary.csv" "${P2}_timeseries.csv"
if run_lab7 --scenario=chk2_oracle_lam0 --csvPrefix="$P2" --defense=oracle --lambda=0 $COMMON; then
    if [[ -f "${P1}_summary.csv" ]]; then
        base_tput=$(get_col "${P1}_summary.csv" legit_throughput_mbps)
        oracle_tput=$(get_col "${P2}_summary.csv" legit_throughput_mbps)
        if approx_equal "$base_tput" "$oracle_tput" 0.01; then
            pass "2. defense=oracle lambda=0 -> legit_throughput_mbps=$oracle_tput ตรงกับ none=$base_tput ภายใน 1%"
        else
            fail "2. legit_throughput_mbps ต่างกันเกิน 1%: none=$base_tput oracle(lambda=0)=$oracle_tput"
        fi
    else
        fail "2. ไม่มีผลจากข้อ 1 (${P1}_summary.csv หาย) จึงเทียบไม่ได้"
    fi
else
    fail "2. รันสถานการณ์ defense=oracle lambda=0 ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 3: --defense=oracle --lambda=1 -> ทุกหน้าต่างใน Time-series ที่เกิดหลังจุดที่
# มาตรการเริ่มทำงาน (first_mitigate_time) ต้องมี attack_mbps เป็นศูนย์
# เหตุผล: พิสูจน์ว่า actuator (MitigationQueueDisc) ทำงานจริง แยกจากคุณภาพของตัวโมเดล
# เพราะ oracle ใช้เฉลย labelAttack ตราหน้าถูก 100%
#
# หมายเหตุสำคัญ - ทำไมไม่วัดจากค่ารวมทั้งการรัน:
#   IDS ตัดสินเป็นหน้าต่างละ 1 วินาที จึงมีช่วงตั้งแต่การโจมตีเริ่ม (t=10) จนหน้าต่าง
#   บานแรกปิดและมาตรการเริ่มทิ้ง (t=12) ที่ทราฟฟิกโจมตีผ่านไปเต็มอัตราเสมอ เป็นข้อจำกัด
#   ทางฟิสิกส์ ไม่ใช่บั๊ก การเรียกร้องให้ค่าเฉลี่ยทั้งการรันต่ำกว่า 1% จึงเป็นเงื่อนไขที่
#   เป็นไปไม่ได้ (วัดจริงได้ 4.22 -> 0.74 Mbps คือลดลง 82% โดยที่หลัง t=12 เป็นศูนย์สนิท)
#   ตัวเลขที่มีความหมายคือ "หลังมาตรการทำงานแล้วกดได้สนิทหรือไม่" ซึ่งตรวจที่นี่
# =============================================================================
P3="$SCRATCH_DIR/chk3_oracle_lam1"
rm -f "${P3}_summary.csv" "${P3}_timeseries.csv"
if run_lab7 --scenario=chk3_oracle_lam1 --csvPrefix="$P3" --defense=oracle --lambda=1 $COMMON; then
    mit_t=$(get_col "${P3}_summary.csv" first_mitigate_time)
    verdict=$(awk -F, -v mit="$mit_t" '
        NR == 1 {
            for (i = 1; i <= NF; i++) { col[$i] = i }
            next
        }
        {
            t = $(col["time_s"]); a = $(col["attack_mbps"])
            if (t <= mit) { if (a > 0) seen_before = 1; next }
            after++
            if (a > 1e-9) { bad++; if (worst < a) worst = a }
        }
        END {
            if (mit <= 0)      { print "nomit 0 0 0";      exit }
            if (!seen_before)  { print "vacuous 0 0 0";    exit }
            if (after == 0)    { print "nowindows 0 0 0";  exit }
            printf "%s %d %d %.6f\n", (bad ? "bad" : "ok"), after, bad + 0, worst + 0
        }' "${P3}_timeseries.csv")
    read -r v_kind v_after v_bad v_worst <<< "$verdict"
    case "$v_kind" in
        ok)
            pass "3. defense=oracle lambda=1 -> attack_mbps เป็นศูนย์ครบทั้ง $v_after หน้าต่างหลัง t=$mit_t" ;;
        bad)
            fail "3. ยังมีทราฟฟิกโจมตีหลุดหลังมาตรการทำงาน: $v_bad จาก $v_after หน้าต่าง สูงสุด $v_worst Mbps" ;;
        nomit)
            fail "3. first_mitigate_time=$mit_t แปลว่ามาตรการไม่เคยทิ้งแพ็กเก็ตเลย ทั้งที่ oracle ควรตราหน้าผู้โจมตีได้ 100%" ;;
        vacuous)
            fail "3. ไม่พบทราฟฟิกโจมตีเลยก่อน t=$mit_t การทดสอบนี้จึงไม่ได้พิสูจน์อะไร (ตรวจสถานการณ์ที่ตั้งไว้)" ;;
        nowindows)
            fail "3. ไม่มีหน้าต่างใดเกิดหลัง t=$mit_t เลย ให้เพิ่ม SIMTIME" ;;
        *)
            fail "3. อ่านผลจาก Time-series ไม่ได้ (verdict=$verdict)" ;;
    esac
else
    fail "3. รันสถานการณ์ defense=oracle lambda=1 ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 4: ความสอดคล้องภายในของ featureCsv - หนึ่งแถวต่อ (หน้าต่าง, คีย์) ที่ "มีทราฟฟิกจริง"
# เหตุผล: จับบั๊กหน้าต่างหาย หรือคีย์ถูกนับซ้ำระหว่าง CloseWindow()
#
# หมายเหตุสำคัญ - ทำไมไม่ใช่ หน้าต่าง x คีย์ เป๊ะๆ:
#   ฉบับแรกของสมบัตินี้เรียกร้องให้ แถว = หน้าต่าง x คีย์ ซึ่งตั้งอยู่บนสมมติฐานว่าทุกคีย์
#   ส่งข้อมูลทุกหน้าต่าง สมมติฐานนั้น *ขัดกับโมเดลทราฟฟิกของ Stage B เอง*: ผู้ใช้สุจริตเป็น
#   OnOffApplication ที่ OffTime มาจาก Pareto หางยาว จึงเงียบสนิทเป็นวินาทีๆ และผู้โจมตี
#   ส่งเฉพาะช่วง t=10-18 เท่านั้น วัดจริงได้ 80 แถวจาก 14 หน้าต่าง x 10 คีย์ โดยผู้โจมตี
#   โผล่ตัวละ 6 หน้าต่างพอดี (ตรงกับช่วงโจมตี) และผู้ใช้คนหนึ่งโผล่แค่ 3 หน้าต่าง
#   ซึ่งคือ Burstiness ที่ตั้งใจให้เกิด ไม่ใช่ข้อมูลหาย
#   สิ่งที่ตรวจได้จริงจึงเป็น: ไม่มีแถวซ้ำของ (t_end, src, port), จำนวนหน้าต่างไม่เกิน
#   ที่เป็นไปได้, ทุกคีย์โผล่อย่างน้อยหนึ่งครั้ง และแถวรวมไม่เกินขอบบน
# =============================================================================
P4="$SCRATCH_DIR/chk4_features"
FCSV="$SCRATCH_DIR/chk4_features.csv"
rm -f "${P4}_summary.csv" "${P4}_timeseries.csv" "$FCSV"
if run_lab7 --scenario=chk4_features --csvPrefix="$P4" --defense=none --featureCsv="$FCSV" $COMMON; then
    if [[ -s "$FCSV" ]]; then
        src_idx=$(get_col_index "$FCSV" src_ip)
        port_idx=$(get_col_index "$FCSV" dst_port)
        tend_idx=$(get_col_index "$FCSV" t_end)
        read -r n_windows n_keys n_rows n_dup <<< "$(awk -F',' -v si="$src_idx" -v pi="$port_idx" -v ti="$tend_idx" '
            NR>1 {
                wins[$ti]=1
                keys[$si "," $pi]=1
                cell[$ti "|" $si "|" $pi]++
                total++
            }
            END {
                dup = 0
                for (c in cell) { if (cell[c] > 1) dup++ }
                print length(wins), length(keys), total+0, dup
            }
        ' "$FCSV")"
        upper=$((n_windows * n_keys))
        if [[ "$n_windows" -le 0 || "$n_keys" -le 0 || "$n_rows" -le 0 ]]; then
            fail "4. featureCsv ว่างหรือผิดรูป: หน้าต่าง=$n_windows คีย์=$n_keys แถว=$n_rows"
        elif [[ "$n_dup" -ne 0 ]]; then
            # หนึ่งคีย์ต้องได้แถวเดียวต่อหนึ่งหน้าต่างเท่านั้น ถ้าซ้ำแปลว่า CloseWindow()
            # ไม่ได้ล้างสถานะสะสม หรือปิดหน้าต่างซ้อนกัน ซึ่งทำให้ Feature ทุกตัวเพี้ยน
            fail "4. featureCsv มี (t_end, src, port) ซ้ำ $n_dup ชุด - แปลว่าหน้าต่างถูกปิดซ้อนหรือสถานะไม่ถูกล้าง"
        elif [[ "$n_rows" -gt "$upper" ]]; then
            fail "4. featureCsv มีแถวเกินขอบบน: แถว=$n_rows > หน้าต่าง($n_windows) x คีย์($n_keys) = $upper"
        elif [[ "$n_rows" -lt "$n_keys" ]]; then
            fail "4. featureCsv มีคีย์ที่ไม่โผล่เลยสักหน้าต่าง: แถว=$n_rows < คีย์=$n_keys"
        else
            pass "4. featureCsv สอดคล้อง: แถว=$n_rows จาก หน้าต่าง=$n_windows x คีย์=$n_keys (ขอบบน $upper) ไม่มีแถวซ้ำ"
        fi
    else
        fail "4. ไม่พบไฟล์ featureCsv หรือไฟล์ว่าง: $FCSV"
    fi
else
    fail "4. รันสถานการณ์เพื่อสร้าง featureCsv ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 6: --defense=aggregate ต้อง "เห็น" Flash crowd ที่ --defense=threshold มองไม่เห็น
# และการเห็นนั้นต้องแลกมาด้วยการทิ้งแพ็กเก็ตของผู้ใช้สุจริตจริงๆ
#
# เหตุผล: นี่คือความต่างเชิงหลักการระหว่าง B1 ของ Stage A (นับรวมทั้งเราเตอร์) กับ B1
# ของ Stage B (นับรายต้นทาง) ถ้าข้อนี้ล้ม แปลว่า BeginWindow() ไม่ถูกเรียก หรือ
# AggregateThresholdDetector กลับไปตัดสินรายแถว ซึ่งจะทำให้ผลเปรียบเทียบใน §8.3
# ของเอกสารออกแบบใช้ไม่ได้ทั้งหมดโดยไม่มีอาการอื่นให้จับได้
# =============================================================================
FLASH="--numAttackers=0 --numClients=20 --legitRate=8Mbps --simTime=$SIMTIME --RngRun=1"
P6A="$SCRATCH_DIR/chk6_flash_threshold"
P6B="$SCRATCH_DIR/chk6_flash_aggregate"
rm -f "${P6A}"_*.csv "${P6B}"_*.csv
if run_lab7 --scenario=chk6_flash_threshold --csvPrefix="$P6A" --defense=threshold $FLASH &&
   run_lab7 --scenario=chk6_flash_aggregate --csvPrefix="$P6B" --defense=aggregate --lambda=0.5 $FLASH; then
    th_alerts=$(get_col "${P6A}_summary.csv" ids_alerts)
    ag_alerts=$(get_col "${P6B}_summary.csv" ids_alerts)
    ag_legit_drops=$(get_col "${P6B}_summary.csv" legit_drops_by_mitigation)
    if [[ "$th_alerts" -ne 0 ]]; then
        fail "6. threshold รายต้นทางไม่ควรเห็น Flash crowd แต่แจ้งเตือน $th_alerts ครั้ง"
    elif [[ "$ag_alerts" -le 0 ]]; then
        fail "6. aggregate ควรเห็น Flash crowd แต่แจ้งเตือน $ag_alerts ครั้ง (BeginWindow ถูกเรียกหรือไม่)"
    elif [[ "$ag_legit_drops" -le 0 ]]; then
        fail "6. aggregate แจ้งเตือนแล้วแต่ไม่ได้ทิ้งแพ็กเก็ตสุจริตเลย ($ag_legit_drops) - การเหมารวมไม่ทำงาน"
    else
        pass "6. Flash crowd: threshold=$th_alerts alerts (มองไม่เห็น) vs aggregate=$ag_alerts alerts พร้อมทิ้งแพ็กเก็ตสุจริต $ag_legit_drops"
    fi
else
    fail "6. รันสถานการณ์ Flash crowd ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 7: ปิดธงหลบทั้งสามตัว (--evadeSize/--evadePort/--evadeShape = 0) ต้องได้ผลเท่ากับ
# ไม่ส่งธงมาเลย ทุกคอลัมน์ตัวเลข
#
# เหตุผล: ผู้โจมตีที่ปรับตัวของ Stage C ถูกเพิ่มเข้าไปในไบนารีตัวเดียวกับที่ผลิตผล
# Stage B ถ้าเส้นทาง "ปิดธง" เพี้ยนไปแม้แต่นิด ผลของสองสเตจจะเทียบกันไม่ได้ทั้งหมด
# และจะเป็นความผิดพลาดแบบเงียบ เพราะตัวเลขยังดูสมเหตุสมผลอยู่
# =============================================================================
P7A="$SCRATCH_DIR/chk7_noflags"
P7B="$SCRATCH_DIR/chk7_flagszero"
rm -f "${P7A}"_*.csv "${P7B}"_*.csv
if run_lab7 --scenario=chk7 --csvPrefix="$P7A" --defense=threshold $COMMON &&
   run_lab7 --scenario=chk7 --csvPrefix="$P7B" --defense=threshold --evadeSize=0 --evadePort=0 --evadeShape=0 $COMMON; then
    n_diff=$(awk -F, '
        FNR==NR { if (FNR==1) { for(i=1;i<=NF;i++) h[i]=$i } else { for(i=1;i<=NF;i++) a[h[i]]=$i } ; next }
        FNR==1  { for(i=1;i<=NF;i++) g[i]=$i; next }
        { for(i=1;i<=NF;i++) if (a[g[i]] != $i) d++ }
        END { print d+0 }
    ' "${P7A}_summary.csv" "${P7B}_summary.csv")
    if [[ "$n_diff" -eq 0 ]]; then
        pass "7. ปิดธงหลบทั้งสาม -> ผลตรงกับไม่ส่งธงเลยทุกคอลัมน์"
    else
        fail "7. ปิดธงหลบแล้วยังได้ผลต่างจากเดิม $n_diff คอลัมน์ - เส้นทางโค้ดของ Stage B ถูกเปลี่ยน"
    fi
else
    fail "7. รันสถานการณ์เทียบธงหลบไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# =============================================================================
# ข้อ 8: ตัวตรวจจับสองระดับ (--defense=twolevel, วิธีที่เสนอ) ต้องมีสมบัติสามข้อพร้อมกัน
#
#   8a) Flash crowd ที่ไม่มีผู้โจมตีเลย -> ต้องไม่ทิ้งแพ็กเก็ตสุจริตแม้แต่ตัวเดียว
#       ระดับ 1 (aggregate) ยิงแน่นอนเพราะอัตรารวมสูง แต่ต้องไม่มีใครข้าม threshold_low
#       นี่คือสมบัติที่ --defense=aggregate ละเมิดอย่างรุนแรง (ทิ้ง ~51,000 แพ็กเก็ต)
#       ถ้าข้อนี้ล้ม แปลว่า twolevel เสื่อมลงเป็น aggregate และเสียเหตุผลที่มีอยู่ทั้งหมด
#
#   8b) สถานการณ์ที่ ml ถูกหลบสำเร็จ (port+shape) -> twolevel ต้องยังแจ้งเตือนได้
#       ถ้าข้อนี้ล้ม แปลว่าระดับ 1 ไม่ได้สลับเกณฑ์ หรือ threshold_low ไม่ถูกอ่านจากสเปก
#
#   8c) การโจมตีตรงๆ ที่ไม่หลบ -> twolevel ต้องให้ผลเท่ากับ ml ทุกคอลัมน์ตัวเลข
#       เพราะระดับ 1 ยิงแล้วก็ยังใช้โมเดลตัวเดิมชี้ตัว ผลจึงต้องไม่ต่างจาก B2
#       ถ้าข้อนี้ล้ม แปลว่าเราเปลี่ยนพฤติกรรมของเงื่อนไขที่เก็บผลไปแล้วโดยไม่รู้ตัว
# =============================================================================
MODEL_2L=${MODEL_2L:-results/p1/ids_model_adv.txt}
if [[ ! -f "$MODEL_2L" ]]; then
    fail "8. ไม่พบไฟล์โมเดลสำหรับทดสอบ twolevel: $MODEL_2L (ตั้ง MODEL_2L= ได้)"
else
    FLASH8="--numAttackers=0 --numClients=20 --legitRate=8Mbps --simTime=$SIMTIME --RngRun=1"
    EVADE8="--numAttackers=6 --attackRate=10Mbps --numClients=3 --legitRate=2Mbps --simTime=$SIMTIME --RngRun=1 --evadePort=1 --evadeShape=1"
    P8F="$SCRATCH_DIR/chk8_flash"; P8E="$SCRATCH_DIR/chk8_evade"
    P8M="$SCRATCH_DIR/chk8_plain_ml"; P8T="$SCRATCH_DIR/chk8_plain_2l"
    rm -f "${P8F}"_*.csv "${P8E}"_*.csv "${P8M}"_*.csv "${P8T}"_*.csv

    # 8a
    if run_lab7 --scenario=chk8_flash --csvPrefix="$P8F" --defense=twolevel             --modelFile="$MODEL_2L" --threshold=3000 $FLASH8; then
        d8=$(get_col "${P8F}_summary.csv" legit_drops_by_mitigation)
        if awk -v a="$d8" 'BEGIN{exit (a==0)?0:1}'; then
            pass "8a. twolevel บน Flash crowd -> ไม่ทิ้งแพ็กเก็ตสุจริตเลย (0)"
        else
            fail "8a. twolevel ทิ้งแพ็กเก็ตสุจริต $d8 แพ็กเก็ตบน Flash crowd ที่ไม่มีผู้โจมตี - เสื่อมเป็น aggregate"
        fi
    else
        fail "8a. รัน twolevel บน Flash crowd ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
    fi

    # 8b
    if run_lab7 --scenario=chk8_evade_ml --csvPrefix="$P8E" --defense=ml             --modelFile="$MODEL_2L" $EVADE8 &&
       run_lab7 --scenario=chk8_evade_2l --csvPrefix="$P8E" --defense=twolevel             --modelFile="$MODEL_2L" --threshold=3000 $EVADE8; then
        a_ml=$(get_col "${P8E}_summary.csv" ids_alerts 1)
        a_2l=$(get_col "${P8E}_summary.csv" ids_alerts 2)
        if [[ "$a_ml" -eq 0 && "$a_2l" -gt 0 ]]; then
            pass "8b. สถานการณ์ที่หลบ ml สำเร็จ (alerts=$a_ml) -> twolevel ยังเตือนได้ (alerts=$a_2l)"
        elif [[ "$a_ml" -ne 0 ]]; then
            fail "8b. ml ไม่ได้ถูกหลบในสถานการณ์นี้ (alerts=$a_ml) การทดสอบไม่ได้พิสูจน์อะไร - ตรวจ MODEL_2L/SIMTIME"
        else
            fail "8b. twolevel ก็ถูกหลบเหมือน ml (alerts=$a_2l) - ระดับ 1 ไม่ได้สลับเกณฑ์ หรือ threshold_low ไม่ถูกอ่าน"
        fi
    else
        fail "8b. รันสถานการณ์หลบไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
    fi

    # 8c
    if run_lab7 --scenario=chk8_plain --csvPrefix="$P8M" --defense=ml             --modelFile="$MODEL_2L" $COMMON &&
       run_lab7 --scenario=chk8_plain --csvPrefix="$P8T" --defense=twolevel             --modelFile="$MODEL_2L" --threshold=3000 $COMMON; then
        # เทียบทุกคอลัมน์ ยกเว้นที่ต้องต่างกันโดยธรรมชาติ (ชื่อเงื่อนไข และเกณฑ์ที่ส่งเข้าไป)
        n8=$(awk -F, '
            FNR==NR { if (FNR==1) { for(i=1;i<=NF;i++) h[i]=$i } else { for(i=1;i<=NF;i++) a[h[i]]=$i } ; next }
            FNR==1  { for(i=1;i<=NF;i++) g[i]=$i; next }
            {
                for(i=1;i<=NF;i++) {
                    k=g[i]
                    if (k=="defense" || k=="threshold") continue
                    if (a[k] != $i) d++
                }
            }
            END { print d+0 }
        ' "${P8M}_summary.csv" "${P8T}_summary.csv")
        if [[ "$n8" -eq 0 ]]; then
            pass "8c. การโจมตีตรงๆ -> twolevel ให้ผลเท่ากับ ml ทุกคอลัมน์ (ไม่มี regression)"
        else
            fail "8c. twolevel ต่างจาก ml $n8 คอลัมน์บนการโจมตีตรงๆ ที่ไม่ควรต่างกันเลย"
        fi
    else
        fail "8c. รันสถานการณ์เทียบ ml กับ twolevel ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
    fi
fi

# =============================================================================
# ข้อ 5: ป้อนสเปกโมเดลที่บรรทัด features: ถูกสลับลำดับให้ --defense=ml ต้องทำให้
# โปรแกรม exit ไม่ศูนย์ เหตุผล: พิสูจน์ว่าด่านกัน label leakage/ลำดับ feature สลับ
# (§3.2, §4.1) ทำงานจริง มิฉะนั้นบั๊กลำดับ feature จะเป็นบั๊กเงียบที่ทำให้ผลผิดโดยไม่มีอาการ
# =============================================================================
BROKEN_MODEL="$SCRATCH_DIR/broken_model.txt"
cat > "$BROKEN_MODEL" <<'EOF'
version: 1
features: byte_rate,pkt_rate,mean_pkt_size,std_pkt_size,iat_mean,iat_cv,burstiness,dst_port_entropy,share_of_total
type: tree_ensemble
threshold: 0.5
ntrees: 1
tree 0
node 0 leaf 0.500000
EOF

P5="$SCRATCH_DIR/chk5_broken_model"
rm -f "${P5}_summary.csv" "${P5}_timeseries.csv"
if run_lab7 --scenario=chk5_broken_model --csvPrefix="$P5" --defense=ml --modelFile="$BROKEN_MODEL" $COMMON; then
    fail "5. โปรแกรม exit ปกติ (0) แม้สเปกโมเดลสลับลำดับ features: ด่านกัน label leakage ไม่ทำงาน"
else
    pass "5. สเปกโมเดล features: สลับลำดับ -> โปรแกรม exit ไม่ศูนย์ตามที่คาด"
fi

# =============================================================================
# paper 2 (docs/specs/2026-10-08-feedback-induced-shift-design.md §9)
# =============================================================================
P2="--legitTransport=tcp --attackerMode=reactive --attackStart=10 --attackStop=50 --simTime=60 --extendedCsv=1"

# ข้อ 9 (GATE9=1 เท่านั้น ราว 30 นาที): ค่า default ให้ผล seed 1 ของทั้งสาม campaign ตรงกับที่ commit
if [[ "${GATE9:-0}" == "1" ]]; then
    G9="$SCRATCH_DIR/gate9"; rm -rf "$G9"; mkdir -p "$G9"
    if SEEDS=1 PREFIX="$G9/camp_b" bash tools/run_lab7_sweep.sh > "$G9/b.log" 2>&1 \
       && SEEDS=1 PREFIX="$G9/camp_e" bash tools/run_lab7_evasion.sh > "$G9/e.log" 2>&1 \
       && SEEDS=1 PREFIX="$G9/camp_r" bash tools/run_rq5_confirm.sh > "$G9/r.log" 2>&1 \
       && python3 tools/compare_summaries.py "$G9/camp_b_summary.csv" results/p1/lab7_summary.csv \
       && python3 tools/compare_summaries.py "$G9/camp_e_summary.csv" results/p1/lab7_evasion_summary.csv \
       && python3 tools/compare_summaries.py "$G9/camp_r_summary.csv" results/p1/lab7_rq5confirm_summary.csv; then
        pass "9. ค่า default ให้ผล seed 1 ของทั้งสาม campaign ตรงกับที่ commit ทุกคอลัมน์"
    else
        fail "9. ผลของ paper 1 เปลี่ยน (ดู $G9/*.log และผลของ compare_summaries ด้านบน)"
    fi
fi

# ข้อ 10: shift เป็นศูนย์โดยโครงสร้าง: UDP + ผู้โจมตี static, none กับ oracle λ=1 ได้ featureCsv เดียวกันทุกไบต์
P10N="$SCRATCH_DIR/chk10_none"; P10O="$SCRATCH_DIR/chk10_oracle"
rm -f "${P10N}"_* "${P10O}"_*
if run_lab7 --scenario=chk10 --featureCsv="${P10N}_f.csv" --defense=none $COMMON \
   && run_lab7 --scenario=chk10 --featureCsv="${P10O}_f.csv" --defense=oracle --lambda=1 $COMMON; then
    if cmp -s "${P10N}_f.csv" "${P10O}_f.csv"; then
        pass "10. UDP+static: featureCsv ของ none และ oracle λ=1 เหมือนกันทุกไบต์"
    else
        fail "10. featureCsv ต่างกัน: mitigation เปลี่ยนสิ่งที่ IDS เห็นทั้งที่ไม่มีช่องทาง feedback"
    fi
else
    fail "10. รันไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 11: feedback เกิดจริง: ผู้ใช้ TCP ที่โดน flag ต้องส่งน้อยลงเมื่อเทียบกับรันคู่ที่ไม่มี mitigation
# ใช้ผลรวม pkt_rate ต่อ source (ไม่ใช่ค่าเฉลี่ยของแถวที่เห็น) เพราะ source ที่เงียบจะหายไปจากไฟล์
# รวมสามซีดแทนซีดเดียว: ซีดเดียวมีสัญญาณรบกวนเกินกว่าจะใช้ขอบคงที่ (วัดจริงได้อัตราส่วน
# 0.67-0.83 ข้ามซีด 1-3) เกณฑ์ของสเปกคือ "ต่ำกว่ารันคู่ที่ไม่มี mitigation" ส่วน 0.9 คือ
# ตัวกันสัญญาณรบกวน ไม่ใช่ขอบที่คาดเดาเอาเอง
sum_tcp () { awk -F, 'NR>1 && $4 ~ /^10\.2\./ && ($5==80 || $5==443) && $3>=5 {s+=$6} END {print s+0}' "$1"; }
g11=1; sN=0; sT=0; r11=""
for s in 1 2 3; do
    P11N="$SCRATCH_DIR/chk11_none_$s"; P11T="$SCRATCH_DIR/chk11_thr_$s"
    rm -f "${P11N}"_* "${P11T}"_*
    A11="--legitTransport=tcp --numAttackers=0 --numClients=3 --simTime=$SIMTIME --RngRun=$s --extendedCsv=1"
    if run_lab7 --scenario=chk11 --featureCsv="${P11N}_f.csv" --defense=none $A11        && run_lab7 --scenario=chk11 --featureCsv="${P11T}_f.csv" --defense=threshold --threshold=20 --lambda=1 $A11; then
        n=$(sum_tcp "${P11N}_f.csv"); t=$(sum_tcp "${P11T}_f.csv")
        sN=$((sN + n)); sT=$((sT + t))
        r11="$r11 seed$s=$(awk -v n="$n" -v t="$t" 'BEGIN{printf "%.3f", (n>0)?t/n:0}')"
    else
        g11=0
    fi
done
if [[ "$g11" == "1" ]]; then
    ratio=$(awk -v n="$sN" -v t="$sT" 'BEGIN{printf "%.3f", (n>0)?t/n:0}')
    if awk -v n="$sN" -v t="$sT" 'BEGIN{exit (n>0 && t < 0.9*n)?0:1}'; then
        pass "11. ผู้ใช้ TCP ที่โดน flag ส่งน้อยลง (รวม 3 ซีด Σpkt_rate $sT vs $sN, อัตราส่วน $ratio;$r11)"
    else
        fail "11. ไม่เห็น feedback: รวม 3 ซีด Σpkt_rate โดน flag = $sT, ไม่มี mitigation = $sN, อัตราส่วน $ratio;$r11"
    fi
else
    fail "11. รันไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 12: holdout
MODEL12=${MODEL_2L:-results/p1/ids_model_adv.txt}
D12="--defense=twolevel_cl --threshold=3000 --modelFile=$MODEL12 --numAttackers=3 --attackRate=10Mbps --simTime=$SIMTIME --RngRun=1"
P12A="$SCRATCH_DIR/chk12_absent"; P12Z="$SCRATCH_DIR/chk12_zero"; P12O="$SCRATCH_DIR/chk12_one"; P12E="$SCRATCH_DIR/chk12_eps"
rm -f "${P12A}"_* "${P12Z}"_* "${P12O}"_* "${P12E}"_*
if run_lab7 --scenario=chk12 --csvPrefix="$P12A" --featureCsv="${P12A}_f.csv" $D12 \
   && run_lab7 --scenario=chk12 --csvPrefix="$P12Z" --featureCsv="${P12Z}_f.csv" --holdoutEps=0 $D12 \
   && cmp -s "${P12A}_summary.csv" "${P12Z}_summary.csv" && cmp -s "${P12A}_f.csv" "${P12Z}_f.csv"; then
    pass "12a. --holdoutEps=0 ให้ผลเหมือนไม่ใส่ flag ทุกไบต์"
else
    fail "12a. --holdoutEps=0 ให้ผลต่างจากไม่ใส่ flag"
fi
if run_lab7 --scenario=chk12 --csvPrefix="$P12O" --extendedCsv=1 --holdoutEps=1 --holdoutSpell=1000 \
       --holdoutMaxConcurrent=1000 $D12; then
    d=$(get_col "${P12O}_summary.csv" mitigation_drops)
    [[ "$d" == "0" ]] && pass "12b. ε=1 (ยกเว้นทุก spell ตลอดรัน) -> mitigation_drops=0" \
                      || fail "12b. ε=1 ได้ mitigation_drops=$d (ต้องเป็น 0)"
else
    fail "12b. รันไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi
if run_lab7 --scenario=chk12 --csvPrefix="$P12E" --extendedCsv=1 --holdoutEps=0.1 $D12; then
    ex=$(get_col "${P12E}_summary.csv" exempt_attack_pkts); tx=$(get_col "${P12E}_summary.csv" attack_tx_pkts)
    # ยกเว้นพร้อมกันได้ 1 source -> leakage ไม่เกินส่วนแบ่งของผู้โจมตีหนึ่งเครื่อง (spec §4.2)
    if awk -v e="$ex" -v t="$tx" 'BEGIN{exit (e <= t/3)?0:1}'; then
        pass "12c. ε=0.1: exempt_attack_pkts=$ex ไม่เกินส่วนแบ่งของหนึ่งเครื่อง ($tx/3)"
    else
        fail "12c. leakage เกินงบ: exempt_attack_pkts=$ex, attack_tx_pkts=$tx"
    fi
else
    fail "12c. รันไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 13: ผู้โจมตี reactive ไม่ยกระดับเมื่อไม่มี mitigation และแรงรวมคงที่ทุกขั้น
g13=1
for s in 1 2 3; do
    for sc in "ddos6|--numAttackers=6 --numClients=3 --legitRate=2Mbps" \
              "mixed|--numAttackers=3 --numClients=10 --legitRate=8Mbps"; do
        name=${sc%%|*}; args=${sc#*|}
        P13="$SCRATCH_DIR/chk13_${name}_$s"; rm -f "${P13}"_*
        if run_lab7 --scenario=chk13 --csvPrefix="$P13" --defense=none --attackRate=10Mbps --RngRun=$s $args $P2; then
            st=$(get_col "${P13}_summary.csv" attacker_final_stage)
            [[ "$st" == "0" ]] || { g13=0; echo "[verify] 13: $name seed=$s ยกระดับถึงขั้น $st ทั้งที่ไม่มี mitigation" >&2; }
        else
            g13=0; echo "[verify] 13: $name seed=$s รันไม่สำเร็จ" >&2
        fi
    done
done
[[ "$g13" == "1" ]] && pass "13a. ไม่มี mitigation -> ผู้โจมตีอยู่ขั้น 0 ตลอด (ddos6, mixed × seed 1-3)" \
                    || fail "13a. ผู้โจมตียกระดับเองโดยไม่มี mitigation (ดูข้อความด้านบน)"
for fs in 1 2; do
    P13F="$SCRATCH_DIR/chk13_force$fs"; rm -f "${P13F}"_*
    if run_lab7 --scenario=chk13f --csvPrefix="$P13F" --defense=none --numAttackers=6 --attackRate=10Mbps \
           --RngRun=1 --attackerForceStage=$fs $P2; then
        n0=$(get_col "${P13F}_summary.csv" attack_nominal_bps_s0); nX=$(get_col "${P13F}_summary.csv" attack_nominal_bps_s$fs)
        by=$(get_col "${P13F}_summary.csv" attack_tx_bytes_app)
        meas=$(awk -v b="$by" 'BEGIN{print b*8/40}')
        tol=$([[ "$fs" == "1" ]] && echo 0.02 || echo 0.35)
        if approx_equal "$n0" "$nX" 1e-4 && approx_equal "$meas" "$nX" "$tol"; then
            pass "13b. ขั้น $fs: แรงที่ตั้ง = $nX bps เท่าขั้น 0, ส่งจริง $meas bps (tol $tol)"
        else
            fail "13b. ขั้น $fs: ตั้ง s0=$n0 s$fs=$nX ส่งจริง $meas bps (tol $tol)"
        fi
    else
        fail "13b. ขั้น $fs รันไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
    fi
done

# ข้อ 14: train ที่น้ำหนักทุกแถวเป็น 1 ต้องได้ model เดียวกับไม่ถ่วงน้ำหนักทุกไบต์ และผ่าน round-trip
F14="$SCRATCH_DIR/chk14_f.csv"; rm -f "$F14" "$SCRATCH_DIR"/chk14_*
g14=1
for s in 1 2 3; do
    run_lab7 --scenario=chk14 --featureCsv="$F14" --defense=none --numAttackers=3 --attackRate=10Mbps \
        --simTime=$SIMTIME --RngRun=$s --extendedCsv=1 || g14=0
done
if [[ "$g14" == "1" ]] \
   && python3 tools/train_ids_model.py "$F14" --train-seeds 1-2 --test-seeds 3 \
        --out "$SCRATCH_DIR/chk14_none.txt" --golden "$SCRATCH_DIR/chk14_none_g.csv" > /dev/null \
   && python3 tools/train_ids_model.py "$F14" --train-seeds 1-2 --test-seeds 3 --weight-scheme ipw \
        --out "$SCRATCH_DIR/chk14_ipw.txt" --golden "$SCRATCH_DIR/chk14_ipw_g.csv" > /dev/null \
   && cmp -s "$SCRATCH_DIR/chk14_none.txt" "$SCRATCH_DIR/chk14_ipw.txt" \
   && python3 tools/test_model_roundtrip.py --model "$SCRATCH_DIR/chk14_ipw.txt" \
        --golden "$SCRATCH_DIR/chk14_ipw_g.csv" --scorer ./build/scratch/labs/ns3-dev-ids_score_tool-default > /dev/null; then
    pass "14. น้ำหนัก ipw ที่ p=1 ทุกแถวได้ model เดียวกับ none ทุกไบต์ และผ่าน round-trip"
else
    fail "14. model ที่ถ่วงน้ำหนัก 1 ต่างจากไม่ถ่วงน้ำหนัก หรือ round-trip ไม่ผ่าน"
fi

# =============================================================================
# round 7 (docs/plans/2026-10-22-p1-round7.md §1): ข้อ 15-21 ตรวจ flags/defenses ใหม่
# =============================================================================
MODEL_R7=${MODEL_2L:-results/p1/ids_model_adv.txt}

# ข้อ 15: ค่า default ของทุก flag ใหม่ต้องไม่เปลี่ยนผลเดิม: ส่ง flag ใหม่ทั้งหมดที่ค่า default
# ต้องได้ summary ตรงกันทุกคอลัมน์ และ timeseries ตรงกันทุกแถวทุกคอลัมน์กับไม่ส่งเลย
# เหตุผล: ผลของรอบ 3-6 ต้องทำซ้ำได้ ถ้า flag ใหม่เปลี่ยนเส้นทางโค้ดเดิม ตัวเลขเก่าทั้งหมดเพี้ยนแบบเงียบ
P15A="$SCRATCH_DIR/chk15_noflags"; P15B="$SCRATCH_DIR/chk15_defaults"
rm -f "${P15A}"_*.csv "${P15B}"_*.csv
D15="--defense=twolevel_cl --threshold=3000 --modelFile=$MODEL_R7"
if run_lab7 --scenario=chk15 --csvPrefix="$P15A" $D15 $COMMON &&
   run_lab7 --scenario=chk15 --csvPrefix="$P15B" $D15 --innerQdisc=fifo --portSplit=equal --serverRate=100Mbps \
       --level2Feature=pkt_rate --hlTriggered=0 --profile=0 --round7Csv=0 --serverQdisc=none $COMMON; then
    n15=$(awk -F, '
        FNR==NR { if (FNR==1) { for(i=1;i<=NF;i++) h[i]=$i; nh=NF } else { for(i=1;i<=NF;i++) a[h[i]]=$i } ; next }
        FNR==1  { if (NF != nh) d++; for(i=1;i<=NF;i++) g[i]=$i; next }
        { for(i=1;i<=NF;i++) if (a[g[i]] != $i) d++ }
        END { print d+0 }
    ' "${P15A}_summary.csv" "${P15B}_summary.csv")
    if [[ "$n15" -eq 0 ]] && cmp -s "${P15A}_timeseries.csv" "${P15B}_timeseries.csv"; then
        pass "15. flag ใหม่ที่ค่า default -> summary ตรงกันทุกคอลัมน์ และ timeseries ตรงกันทุกแถว"
    else
        fail "15. flag ใหม่ที่ค่า default เปลี่ยนผล: summary ต่าง $n15 คอลัมน์ หรือ timeseries ต่าง"
    fi
else
    fail "15. รันสถานการณ์เทียบ default ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 16: hashlimit ที่ 1Gbps ต้องเป็น no-op (token bucket ไม่มีทางหมด) เหมือน defense=none
# เหตุผล: แยกผลของตัว policer ออกจากผลของชนิดคิว ถ้า drop ได้แสดงว่า bucket คิดผิด
P16A="$SCRATCH_DIR/chk16_hl"; P16B="$SCRATCH_DIR/chk16_none"
rm -f "${P16A}"_*.csv "${P16B}"_*.csv
if run_lab7 --scenario=chk16 --csvPrefix="$P16A" --defense=hashlimit --hlRate=1Gbps $COMMON &&
   run_lab7 --scenario=chk16 --csvPrefix="$P16B" --defense=none $COMMON; then
    l16a=$(get_col "${P16A}_summary.csv" legit_rx_pkts); l16b=$(get_col "${P16B}_summary.csv" legit_rx_pkts)
    t16a=$(get_col "${P16A}_summary.csv" attack_rx_pkts); t16b=$(get_col "${P16B}_summary.csv" attack_rx_pkts)
    m16=$(get_col "${P16A}_summary.csv" mitigation_drops)
    if [[ "$l16a" == "$l16b" && "$t16a" == "$t16b" ]] && awk -v a="$m16" 'BEGIN{exit (a==0)?0:1}'; then
        pass "16. hashlimit 1Gbps เป็น no-op: legit_rx=$l16a attack_rx=$t16a เท่า none, mitigation_drops=0"
    else
        fail "16. hashlimit 1Gbps ไม่เป็น no-op: legit_rx $l16a vs $l16b, attack_rx $t16a vs $t16b, mitigation_drops=$m16"
    fi
else
    fail "16. รันสถานการณ์ hashlimit/none ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 17: เมื่อทุกโฮสต์มีหนึ่ง flow (COMMON: ผู้โจมตีธรรมดา พอร์ตเดียว) fq_host ต้องเท่ากับ fq ภายใน 1%
# เหตุผล: host-fair กับ flow-fair ต่างกันเฉพาะเมื่อโฮสต์มีหลาย flow ถ้าต่างตอนนี้ แปลว่า filter ผิด
P17A="$SCRATCH_DIR/chk17_fqhost"; P17B="$SCRATCH_DIR/chk17_fq"
rm -f "${P17A}"_*.csv "${P17B}"_*.csv
if run_lab7 --scenario=chk17 --csvPrefix="$P17A" --defense=fq_host $COMMON &&
   run_lab7 --scenario=chk17 --csvPrefix="$P17B" --defense=fq $COMMON; then
    h17=$(get_col "${P17A}_summary.csv" legit_throughput_mbps); f17=$(get_col "${P17B}_summary.csv" legit_throughput_mbps)
    if approx_equal "$h17" "$f17" 0.01; then
        pass "17. fq_host ≈ fq เมื่อหนึ่ง flow ต่อโฮสต์: legit_throughput_mbps $h17 vs $f17 (1%)"
    else
        fail "17. fq_host ต่างจาก fq เกิน 1% ทั้งที่หนึ่ง flow ต่อโฮสต์: $h17 vs $f17"
    fi
else
    fail "17. รันสถานการณ์ fq_host/fq ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 18: wrapper ที่ λ=0 ต้องเป็น FQ ล้วน (ไม่ทิ้งเองเลย) และ policy ต้องทำงานผ่าน wrapper
# เมื่อ λ=1 เหตุผล: ถ้า λ=0 ต่างจาก fq แปลว่า wrapper เพิ่มผลข้างเคียง ถ้า λ=1 ไม่ทิ้งเลยแปลว่า
# policy ไม่ถูกเรียกก่อนส่งเข้า FqCoDel ลูก ซึ่งทำให้ cells FQ+Forest ทั้งหมดไร้ความหมาย
P18A="$SCRATCH_DIR/chk18_wrap0"; P18B="$SCRATCH_DIR/chk18_fq"; P18C="$SCRATCH_DIR/chk18_wrap1"
rm -f "${P18A}"_*.csv "${P18B}"_*.csv "${P18C}"_*.csv
if run_lab7 --scenario=chk18 --csvPrefix="$P18A" --defense=twolevel --threshold=3000 --lambda=0 --innerQdisc=fqcodel \
       --modelFile="$MODEL_R7" $COMMON &&
   run_lab7 --scenario=chk18 --csvPrefix="$P18B" --defense=fq $COMMON &&
   run_lab7 --scenario=chk18 --csvPrefix="$P18C" --defense=ml --threshold=1000 --lambda=1.0 --innerQdisc=fqcodel \
       --modelFile="$MODEL_R7" $COMMON; then
    w18=$(get_col "${P18A}_summary.csv" legit_throughput_mbps); f18=$(get_col "${P18B}_summary.csv" legit_throughput_mbps)
    wm18=$(get_col "${P18A}_summary.csv" mitigation_drops); w1m18=$(get_col "${P18C}_summary.csv" mitigation_drops)
    if approx_equal "$w18" "$f18" 0.01 && awk -v a="$wm18" 'BEGIN{exit (a==0)?0:1}'; then
        pass "18a. wrapper λ=0 = FQ: legit_throughput_mbps $w18 vs $f18 (1%), mitigation_drops=0"
    else
        fail "18a. wrapper λ=0 ไม่เท่า FQ: $w18 vs $f18, mitigation_drops=$wm18"
    fi
    if awk -v a="$w1m18" 'BEGIN{exit (a>0)?0:1}'; then
        pass "18b. policy ทำงานผ่าน wrapper (ml λ=1 + fqcodel): mitigation_drops=$w1m18 > 0"
    else
        fail "18b. ml λ=1 + innerQdisc=fqcodel ไม่ทิ้งแพ็กเก็ตเลย (mitigation_drops=$w1m18)"
    fi
else
    fail "18. รันสถานการณ์ wrapper ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 19: คอลัมน์ round7 ครบ และการนับ drop ของคิวถูกบันทึก
# เหตุผล: *_drops_by_queue คือหลักฐานว่า FQ ได้ legit drops=0 โดยโครงสร้างหรือไม่ ถ้านับเป็นศูนย์
# ตลอดทั้งที่คอขวดล้น ตารางในรอบ 7 จะสรุปผิด
R7COLS="legit_drops_by_queue bg_drops_by_queue attack_drops_by_queue inner_qdisc hl_rate port_split server_rate level2_feature keys_max score_us_mean server_qdisc"
P19A="$SCRATCH_DIR/chk19_none"; P19B="$SCRATCH_DIR/chk19_fq"
rm -f "${P19A}"_*.csv "${P19B}"_*.csv
if run_lab7 --scenario=chk19 --csvPrefix="$P19A" --defense=none --round7Csv=1 $COMMON &&
   run_lab7 --scenario=chk19 --csvPrefix="$P19B" --defense=fq --round7Csv=1 $COMMON; then
    miss19=""
    for c in $R7COLS; do
        v=$(get_col "${P19A}_summary.csv" "$c" 1 2>/dev/null) || v="__COLUMN_NOT_FOUND__"
        [[ "$v" == __COLUMN_NOT_FOUND__* ]] && miss19="$miss19 $c"
    done
    ad19=$(get_col "${P19A}_summary.csv" attack_drops_by_queue 2>/dev/null) || ad19=0
    q19=$(awk -F, 'NR==1 { for (i=1;i<=NF;i++) c[$i]=i; next }
        { print $(c["legit_drops_by_queue"]) + $(c["bg_drops_by_queue"]) + $(c["attack_drops_by_queue"]); exit }' \
        "${P19B}_summary.csv")
    if [[ -n "$miss19" ]]; then
        fail "19. --round7Csv=1 ขาดคอลัมน์:$miss19"
    elif ! awk -v a="$ad19" 'BEGIN{exit (a>0)?0:1}'; then
        fail "19. defense=none ท่วมคอขวดแต่ attack_drops_by_queue=$ad19 (ต้อง > 0)"
    elif ! awk -v a="$q19" 'BEGIN{exit (a>0)?0:1}'; then
        fail "19. defense=fq ท่วมคอขวดแต่ผลรวม *_drops_by_queue=$q19 (ต้อง > 0)"
    else
        pass "19. คอลัมน์ round7 ครบ; none: attack_drops_by_queue=$ad19, fq: Σ*_drops_by_queue=$q19"
    fi
else
    fail "19. รันสถานการณ์ round7Csv ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi

# ข้อ 20: ผู้โจมตี 100/200 เครื่องต้องรันได้ (เดิม abort เพราะ attacker stream ล้น block 3000)
# เหตุผล: ood7/ood8 ต้องรันได้ และการกระโดดไป block 5000+ ต้องไม่ทำให้ล้ม
g20=1
for sc20 in "100|0.6Mbps" "200|0.3Mbps"; do
    n20=${sc20%%|*}; r20=${sc20#*|}
    if ! run_lab7 --scenario=chk20 --csvPrefix="$SCRATCH_DIR/chk20_$n20" --numAttackers=$n20 --attackRate=$r20 \
           --numClients=3 --legitRate=2Mbps --evadePort=1 --evadeShape=1 --defense=none --simTime=12 --RngRun=1; then
        g20=0; echo "[verify] 20: numAttackers=$n20 exit ไม่ศูนย์" >&2
    fi
done
[[ "$g20" == "1" ]] && pass "20. ผู้โจมตี 100 และ 200 เครื่อง (mimicry) รันจบด้วย exit 0" \
                    || fail "20. ผู้โจมตี 100/200 เครื่องรันไม่สำเร็จ (stream overflow?)"

# ข้อ 21: flag ที่ไม่ถูกต้องต้องถูกปฏิเสธ (exit ไม่ศูนย์) ไม่ใช่ถูกมองข้ามเงียบ ๆ
g21=1
for bad in "--defense=aggregate_sig --decisionKey=srcip" "--innerQdisc=foo" "--portSplit=foo" \
           "--level2Feature=foo" "--innerQdisc=fqcodel --defense=none"; do
    if run_lab7 --scenario=chk21 --csvPrefix="$SCRATCH_DIR/chk21" $bad $COMMON; then
        g21=0; echo "[verify] 21: '$bad' ถูกยอมรับ (ต้องถูกปฏิเสธ)" >&2
    fi
done
[[ "$g21" == "1" ]] && pass "21. flag ไม่ถูกต้องทั้ง 5 แบบถูกปฏิเสธด้วย exit ไม่ศูนย์" \
                    || fail "21. มี flag ไม่ถูกต้องที่ถูกยอมรับ (ดูข้อความด้านบน)"

# ข้อ 22 (round 7, R7-6): --serverQdisc วาง qdisc ที่ลิงก์ SiteRouter->Server1 จริง
# หมายเหตุสำคัญ: qdisc ค่าเริ่มต้นของ ns-3 รุ่นนี้ (TrafficControlHelper::Default) คือ FqCoDelQueueDisc (hash 5-tuple)
# ไม่ใช่ pfifo_fast ดังนั้น --serverQdisc=fq ต้องเท่ากับ none ทุกไบต์ (ข้อ 22a) และผลต่างที่วัดได้มีเฉพาะ fqhost
# (hash ด้วย source IP) ในสถานการณ์ที่โฮสต์มีหลาย flow และคอขวดอยู่ที่ลิงก์ victim (ข้อ 22b)
# COMMON ไม่พอสำหรับ 22b เพราะโหลดต่ำจนลิงก์ 10Mbps ไม่เต็ม จึงใช้ 20 ผู้ใช้ x 8Mbps + 3 ผู้โจมตี
S22="--numAttackers=3 --attackRate=10Mbps --numClients=20 --legitRate=8Mbps --simTime=$SIMTIME --RngRun=1"
P22A="$SCRATCH_DIR/chk22_none"; P22B="$SCRATCH_DIR/chk22_fq"; P22C="$SCRATCH_DIR/chk22_fqhost"
rm -f "${P22A}"_*.csv "${P22B}"_*.csv "${P22C}"_*.csv
if run_lab7 --scenario=chk22 --csvPrefix="$P22A" --serverQdisc=none --serverRate=10Mbps --defense=none $S22 &&
   run_lab7 --scenario=chk22 --csvPrefix="$P22B" --serverQdisc=fq --serverRate=10Mbps --defense=none $S22 &&
   run_lab7 --scenario=chk22 --csvPrefix="$P22C" --serverQdisc=fqhost --serverRate=10Mbps --defense=none $S22; then
    n22=$(get_col "${P22A}_summary.csv" legit_throughput_mbps); f22=$(get_col "${P22B}_summary.csv" legit_throughput_mbps)
    h22=$(get_col "${P22C}_summary.csv" legit_throughput_mbps)
    if approx_equal "$n22" "$f22" 0.000001; then
        pass "22a. --serverQdisc=fq = default ของ ns-3 (FqCoDel 5-tuple): legit_throughput_mbps none=$n22 fq=$f22"
    else
        fail "22a. --serverQdisc=fq ต่างจาก none ($n22 vs $f22) ทั้งที่ default ของ ns-3 คือ FqCoDel เดียวกัน"
    fi
    if approx_equal "$n22" "$h22" 0.0001; then
        fail "22b. --serverQdisc=fqhost ไม่เปลี่ยนผลที่ลิงก์ victim (legit_throughput_mbps $n22 vs $h22) qdisc อาจไม่ถูกติดตั้ง"
    else
        pass "22b. --serverQdisc=fqhost เปลี่ยนผลที่ลิงก์ victim: legit_throughput_mbps none=$n22 fqhost=$h22"
    fi
else
    fail "22. รันสถานการณ์ --serverQdisc=none/fq/fqhost ไม่สำเร็จ (ดู $SCRATCH_DIR/last_run.log)"
fi
if run_lab7 --scenario=chk22 --csvPrefix="$SCRATCH_DIR/chk22_bad" --serverQdisc=foo $COMMON; then
    fail "22c. --serverQdisc=foo ถูกยอมรับ (ต้องถูกปฏิเสธ)"
else
    pass "22c. --serverQdisc=foo ถูกปฏิเสธด้วย exit ไม่ศูนย์"
fi

# =============================================================================
echo "[verify] -----------------------------------------------------------"
if [[ "$fail_count" -eq 0 ]]; then
    echo "[verify] ผ่านครบทั้ง $check_count ข้อ"
    exit 0
else
    echo "[verify] ไม่ผ่าน $fail_count จาก $check_count ข้อ ดูรายละเอียด FAIL ด้านบน"
    exit 1
fi
