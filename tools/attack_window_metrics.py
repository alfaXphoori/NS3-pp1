#!/usr/bin/env python3
"""
attack_window_metrics.py - เมตริกเฉพาะช่วงโจมตี (attack window) ต่อหนึ่งรัน จาก timeseries CSV

ที่มา: เมตริกระดับรันใน summary CSV เฉลี่ยทั้ง 40 s (throughput = bytes*8/38 s, delay = เฉลี่ยทุกแพ็กเก็ต)
ซึ่งเจือจางผลช่วงโจมตี [10, 18] s ราว 5 เท่า ไฟล์นี้คำนวณเมตริกเฉพาะช่วงนั้น

นิยาม (ยืนยันจาก labs/lab7_closed_loop_ids.cc, SampleMetrics()):
  - แถว timeseries หนึ่งแถวที่เวลา t = ค่าของช่วง (t - 0.5, t] เพราะ legit_mbps/attack_mbps คิดจาก
    ผลต่างไบต์ที่รับได้นับจากการสุ่มครั้งก่อน หารด้วยคาบสุ่ม (0.5 s)
  - legit_delay_ms = delay เฉลี่ยของแพ็กเก็ต legit ที่ "รับได้ในช่วงนั้น" (0.0 ถ้าไม่มีแพ็กเก็ตเลย)
  - ช่วงโจมตี [10, 18] s => เลือกตัวอย่างที่ 10.0 < time_s <= 18.0 (16 ตัวอย่าง: 10.5, 11.0, ..., 18.0)
    ตัวอย่างที่ 10.0 ถูกตัดออก เพราะครอบช่วง (9.5, 10.0] ซึ่งก่อนโจมตี
  - aw_legit_mbps  = mean(legit_mbps) บนตัวอย่างในช่วง
  - aw_attack_mbps = mean(attack_mbps) บนตัวอย่างในช่วง
  - aw_legit_delay_ms = mean(legit_delay_ms) เฉพาะตัวอย่างที่ legit_mbps > 0 (ตัวอย่างที่ไม่มีแพ็กเก็ตมี
    delay=0 ที่เป็นค่าหลอก ไม่ใช่ delay จริง) ถ้าไม่มีตัวอย่างเลย ค่าว่าง
    หมายเหตุ: เป็นค่าเฉลี่ยของ "ค่าเฉลี่ยต่อช่วง" (ไม่ถ่วงน้ำหนักด้วยจำนวนแพ็กเก็ต) ต่างจาก delay ระดับรัน
    คงไว้เหมือนเดิมเพื่อความเข้ากันได้ย้อนหลัง (ความหมายของคอลัมน์นี้ไม่เปลี่ยน)
  - aw_legit_delay_bw_ms = ค่าเฉลี่ยของ legit_delay_ms ถ่วงน้ำหนักด้วยทราฟฟิก: sum(w_i * delay_i) / sum(w_i)
    โดย w_i = legit_mbps ของตัวอย่างที่ i (ตัวอย่างที่ legit_mbps = 0 ได้น้ำหนัก 0) ค่าว่างถ้า sum(w_i) = 0
    ทำไมต้องถ่วง: ค่าเฉลี่ยแบบไม่ถ่วงให้ทุกช่วง 0.5 s หนักเท่ากัน ทั้งที่ช่วงที่ถูกบีบจนแทบไม่มีทราฟฟิกผ่าน
    (แพ็กเก็ตน้อย) มี delay ของแพ็กเก็ตไม่กี่ตัวเป็นตัวแทนทั้งช่วง ซึ่งไม่ตรงกับ delay ที่ผู้ใช้ส่วนใหญ่เจอ
    ข้อจำกัด: timeseries ไม่ได้บันทึกจำนวนแพ็กเก็ตต่อช่วง (แพ็กเก็ตที่ถ่วงได้ตรงที่สุดคือ rxPackets) มีแต่
    legit_mbps จึงใช้ "ไบต์" เป็นน้ำหนัก ซึ่งเท่ากับถ่วงด้วยจำนวนแพ็กเก็ตก็ต่อเมื่อขนาดแพ็กเก็ต legit คงที่

ใช้งาน:
    python3 tools/attack_window_metrics.py results/p1/lab7_rq5confirm_timeseries.csv \
        --out results/p1/lab7_rq5confirm_attackwindow.csv
    (ส่งได้หลายไฟล์ - จะต่อกันเป็นหนึ่ง CSV)

ใช้เฉพาะ standard library
"""
import argparse
import csv
import os
import statistics
import sys

WIN_LO = 10.0   # เปิด (ไม่รวม)
WIN_HI = 18.0   # ปิด (รวม)
EPS = 1e-9

OUT_COLS = ["scenario", "seed", "n_samples", "n_delay_samples",
            "aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_delay_bw_ms"]


def in_window(t, lo=WIN_LO, hi=WIN_HI):
    return lo + EPS < t <= hi + EPS


def compute(paths, lo=WIN_LO, hi=WIN_HI):
    """คืนรายการ dict หนึ่งแถวต่อ (scenario, seed) เรียงตามลำดับที่พบในไฟล์"""
    acc = {}
    for path in paths:
        with open(path, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                t = float(r["time_s"])
                if not in_window(t, lo, hi):
                    continue
                key = (r["scenario"], int(r["seed"]))
                a = acc.setdefault(key, {"lm": [], "am": [], "d": [], "wd": 0.0})
                lm = float(r["legit_mbps"])
                a["lm"].append(lm)
                a["am"].append(float(r["attack_mbps"]))
                if lm > 0:
                    d = float(r["legit_delay_ms"])
                    a["d"].append(d)
                    a["wd"] += lm * d
    out = []
    for (scn, seed), a in acc.items():
        out.append({
            "scenario": scn, "seed": seed,
            "n_samples": len(a["lm"]), "n_delay_samples": len(a["d"]),
            "aw_legit_mbps": statistics.fmean(a["lm"]),
            "aw_attack_mbps": statistics.fmean(a["am"]),
            "aw_legit_delay_ms": statistics.fmean(a["d"]) if a["d"] else "",
            # น้ำหนัก = legit_mbps (ตัวอย่างที่ lm = 0 ไม่เข้า a["d"] อยู่แล้ว จึงมีน้ำหนัก 0)
            "aw_legit_delay_bw_ms": (a["wd"] / sum(x for x in a["lm"] if x > 0)) if a["d"] else "",
        })
    return out


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=OUT_COLS)
        w.writeheader()
        w.writerows(rows)
    print(f"[attack_window] เขียนแล้ว: {path} ({len(rows)} รัน)")


def main():
    ap = argparse.ArgumentParser(description="เมตริกช่วงโจมตี (10, 18] s ต่อรัน จาก timeseries CSV")
    ap.add_argument("timeseries", nargs="+", help="ไฟล์ timeseries CSV (ต่อกันตามลำดับ)")
    ap.add_argument("--out", required=True, help="CSV ผลลัพธ์ (หนึ่งแถวต่อ scenario,seed)")
    ap.add_argument("--win-hi", type=float, default=WIN_HI,
                    help="ขอบบนของช่วง (ปิด) เป็นวินาที (default 18.0; รอบ 8 ใช้ 40 / 70 สำหรับ attackStop 40 / 70)")
    args = ap.parse_args()
    rows = compute(args.timeseries, hi=args.win_hi)
    if not rows:
        raise SystemExit("[attack_window] ไม่พบตัวอย่างในช่วงโจมตีเลย - ตรวจไฟล์นำเข้า")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    write_csv(rows, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
