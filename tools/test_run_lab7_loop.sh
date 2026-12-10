#!/usr/bin/env bash
# test_run_lab7_loop.sh - เทสต์ RESUME และ merge ของ run_lab7_loop.sh ด้วย runner ปลอม
# runner ปลอมรับ argument เดียวแบบเดียวกับ ./ns3 run แล้วเขียน summary/features ตาม --csvPrefix
# ถ้า seed ตรงกับ $FAKE_FAIL_SEED จะเขียน features ครึ่งไฟล์แล้ว exit 1 (จำลองรันตายกลางทาง)
set -uo pipefail
T=$(mktemp -d)
cat > "$T/fake.sh" <<'EOF'
#!/usr/bin/env bash
args="$1"
pre=$(sed -n 's/.*--csvPrefix=\([^ ]*\).*/\1/p' <<< "$args")
feat=$(sed -n 's/.*--featureCsv=\([^ ]*\).*/\1/p' <<< "$args")
seed=$(sed -n 's/.*--RngRun=\([^ ]*\).*/\1/p' <<< "$args")
printf 'scenario,seed,t_end,label\n' > "$feat"
printf 'x,%s,1,0\n' "$seed" >> "$feat"
if [[ "$seed" == "${FAKE_FAIL_SEED:-}" ]]; then exit 1; fi
printf 'x,%s,2,1\n' "$seed" >> "$feat"
printf 'scenario,seed\nx,%s\n' "$seed" > "${pre}_summary.csv"
EOF
chmod +x "$T/fake.sh"
fails=0
export WORK="$T/work" RUNNER="$T/fake.sh" SKIP_TRAIN=1 SEEDS_PER_BLOCK=3 JOBS=2

FAKE_FAIL_SEED=402 bash tools/run_lab7_loop.sh m0 > "$T/run1.log" 2>&1 && { echo "FAIL: รันแรกต้อง fail"; fails=$((fails+1)); }
partial=$(ls "$WORK"/runs/m0/*_402_features.csv 2>/dev/null | head -1)
[[ -n "$partial" && ! -f "${partial%_features.csv}_summary.csv" ]] || { echo "FAIL: ต้องมีไฟล์ครึ่งๆ ของ seed 402"; fails=$((fails+1)); }

bash tools/run_lab7_loop.sh m0 > "$T/run2.log" 2>&1 || { echo "FAIL: รันซ้ำต้องสำเร็จ"; cat "$T/run2.log"; fails=$((fails+1)); }
rows=$(($(wc -l < "$WORK/data/m0.csv") - 1))
# 7 scenario × 3 seed × 2 แถวต่อรัน = 42 แถว ถ้าไฟล์ครึ่งๆ ไม่ถูกลบจะได้ 43
[[ "$rows" == "42" ]] || { echo "FAIL: merge ได้ $rows แถว (ต้องเป็น 42)"; fails=$((fails+1)); }
[[ $(grep -c '^scenario' "$WORK/data/m0.csv") == "1" ]] || { echo "FAIL: header ซ้ำใน merge"; fails=$((fails+1)); }

bash tools/run_lab7_loop.sh m0 > "$T/run3.log" 2>&1
grep -q "ข้าม 21 รัน" "$T/run3.log" || { echo "FAIL: RESUME ต้องข้ามทั้ง 21 รัน"; cat "$T/run3.log"; fails=$((fails+1)); }

# (a) เปลี่ยน flag แล้ว resume ต้องถูกปฏิเสธ และชื่อ label ที่ค้างต้องอยู่ในข้อความ
SIMTIME=59 bash tools/run_lab7_loop.sh m0 > "$T/stale.log" 2>&1 && { echo "FAIL: flag เปลี่ยนต้อง fail"; fails=$((fails+1)); }
grep -q "clean" "$T/stale.log" || { echo "FAIL: ข้อความต้องระบุ label ที่ค้าง"; cat "$T/stale.log"; fails=$((fails+1)); }
bash tools/run_lab7_loop.sh m0 > "$T/run4.log" 2>&1
grep -q "ข้าม 21 รัน" "$T/run4.log" || { echo "FAIL: env เดิมต้องข้าม 21 รัน"; cat "$T/run4.log"; fails=$((fails+1)); }

# (b) เนื้อ model เปลี่ยนแล้ว resume ต้องถูกปฏิเสธ
W2="$T/work2"
mkdir -p "$W2/models"; echo "model-v1" > "$W2/models/m0.txt"
WORK="$W2" bash tools/run_lab7_loop.sh round 1 naive > "$T/b1.log" 2>&1 || { echo "FAIL: round 1 naive แรกต้องสำเร็จ"; cat "$T/b1.log"; fails=$((fails+1)); }
echo "model-v2" > "$W2/models/m0.txt"
WORK="$W2" bash tools/run_lab7_loop.sh round 1 naive > "$T/b2.log" 2>&1 && { echo "FAIL: model เปลี่ยนต้อง fail"; fails=$((fails+1)); }

# (c) merge ที่ไม่มีรันเลยต้อง fail
WORK="$T/work3" SEEDS_PER_BLOCK=0 bash tools/run_lab7_loop.sh round 1 oracle > "$T/c.log" 2>&1 && { echo "FAIL: merge ศูนย์รันต้อง fail"; fails=$((fails+1)); }

rm -rf "$T"
[[ "$fails" -eq 0 ]] && { echo "[test_loop] PASS"; exit 0; } || { echo "[test_loop] FAIL $fails"; exit 1; }
