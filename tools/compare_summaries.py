#!/usr/bin/env python3
"""
compare_summaries.py - เทียบไฟล์ summary ที่รันซ้ำกับไฟล์ที่ commit ไว้ ทีละคู่ (scenario, seed)

ใช้ตอบคำถามเดียว: การรันซ้ำบนเครื่องนี้ได้ตัวเลขเดียวกับที่เปเปอร์ใช้หรือไม่
เทียบเป็นข้อความทุกคอลัมน์ (ไม่ใช่ทศนิยมใกล้เคียง) เพราะการจำลองเป็น deterministic ต่อ seed
ถ้าต่างแม้หลักเดียวแปลว่าโค้ด ไบนารี หรือเวอร์ชัน ns-3 ไม่ตรงกับที่ใช้ผลิตผล

เทียบเฉพาะแถวที่มีในไฟล์รันซ้ำ จึงใช้ตรวจแบบสุ่มบาง seed ได้ (เช่น SEEDS=1) โดยไม่ต้อง
รันแคมเปญเต็ม ใช้ standard library ล้วน

ใช้งาน:
    python3 tools/compare_summaries.py /tmp/repro/camp_r_summary.csv \
        results/p1/lab7_rq5confirm_summary.csv
"""
import argparse
import csv
import sys


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = {}
        for r in reader:
            rows[(r["scenario"], r["seed"])] = r
        return reader.fieldnames, rows


def main():
    ap = argparse.ArgumentParser(description="เทียบ summary ที่รันซ้ำกับที่ commit ไว้")
    ap.add_argument("reproduced")
    ap.add_argument("committed")
    ap.add_argument("--show", type=int, default=10, help="จำนวนแถวที่ต่างที่จะพิมพ์")
    args = ap.parse_args()

    cols_r, rep = load(args.reproduced)
    cols_c, com = load(args.committed)
    # lab7_summary.csv (Stage B) ถูกเก็บก่อนมีคอลัมน์ evade_* ไบนารีปัจจุบันจึงเขียนคอลัมน์
    # เกินมาท้ายตาราง เทียบเฉพาะคอลัมน์ที่มีทั้งสองฝั่ง และบอกคอลัมน์เกินให้เห็น ไม่ซ่อน
    # แต่ถ้าไฟล์ที่ commit มีคอลัมน์ที่การรันซ้ำไม่มี ถือว่าเทียบไม่ได้
    missing_cols = [k for k in cols_c if k not in cols_r]
    if missing_cols:
        print(f"[compare] การรันซ้ำไม่มีคอลัมน์ที่ไฟล์ commit มี: {missing_cols}")
        sys.exit(1)
    extra = [k for k in cols_r if k not in cols_c]
    if extra:
        print(f"[compare] คอลัมน์ที่มีเฉพาะในการรันซ้ำ (ไม่ถูกเทียบ): {extra}")
    cols_r = [k for k in cols_r if k in cols_c]

    missing, differ, same = [], [], 0
    for key, r in rep.items():
        c = com.get(key)
        if c is None:
            missing.append(key)
            continue
        bad = [k for k in cols_r if r[k] != c[k]]
        if bad:
            differ.append((key, bad, r, c))
        else:
            same += 1

    print(f"[compare] {args.reproduced} vs {args.committed}")
    print(f"[compare] ตรงทุกคอลัมน์ {same} / {len(rep)} แถว, ต่าง {len(differ)}, "
          f"ไม่มีในไฟล์ที่ commit {len(missing)}")
    for key, bad, r, c in differ[:args.show]:
        print(f"  {key[0]} seed={key[1]}:")
        for k in bad:
            print(f"      {k}: reproduced={r[k]} committed={c[k]}")
    for key in missing[:args.show]:
        print(f"  ไม่มีในไฟล์ที่ commit: {key[0]} seed={key[1]}")
    sys.exit(0 if not differ and not missing else 1)


if __name__ == "__main__":
    main()
