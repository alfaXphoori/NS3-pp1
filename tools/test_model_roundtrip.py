#!/usr/bin/env python3
"""
test_model_roundtrip.py - ด่านทดสอบ round-trip ระหว่างสเปกโมเดลที่ export ออกมากับ
predict_proba ของ sklearn เอง (เอกสารออกแบบ §7) นี่คือด่านที่จับบั๊ก export ซึ่งเป็นบั๊ก
เงียบที่อันตรายที่สุดในงานนี้: ถ้า C++ inference คำนวณผิดไปจากที่เทรนไว้ โมเดลจะทำงาน
"ผิดเงียบๆ" โดยไม่มีข้อความ error ใดๆ

รันไบนารี ids_score_tool บนชุด golden (feature + sklearn_score จาก train_ids_model.py)
แล้วเทียบคะแนนทีละแถว ถ้าค่าต่างเกิน --tol (ค่าเริ่มต้น 1e-6) แม้แถวเดียวถือว่าล้มเหลว

เป็นด่าน (gate) ไม่ใช่รายงาน จึง exit ไม่ศูนย์เมื่อพบความต่างเกินเกณฑ์ และใช้ standard
library ล้วน เพื่อให้ยังทำงานได้แม้ในสภาพแวดล้อมที่ไม่มี scikit-learn ติดตั้ง

ใช้งาน:
    python3 tools/test_model_roundtrip.py --model results/p1/ids_model.txt \
        --golden results/p1/ids_model_golden.csv \
        --scorer ./build/scratch/labs/ns3-dev-ids_score_tool-default
"""
import argparse
import csv
import math
import os
import subprocess
import sys
import tempfile


def main():
    ap = argparse.ArgumentParser(
        description="เทียบคะแนนของ ids_score_tool (C++) กับ sklearn_score ในชุด golden "
        "ทีละแถว - exit ไม่ศูนย์เมื่อต่างกันเกิน --tol แม้แถวเดียว")
    ap.add_argument("--model", default="results/p1/ids_model.txt", help="พาธไฟล์สเปกโมเดล")
    ap.add_argument("--golden", default="results/p1/ids_model_golden.csv",
                    help="พาธไฟล์ golden (feature + sklearn_score)")
    ap.add_argument("--scorer", default="./build/scratch/labs/ns3-dev-ids_score_tool-default",
                    help="พาธไบนารี ids_score_tool")
    ap.add_argument("--tol", type=float, default=1e-6, help="เกณฑ์ความต่างสูงสุดที่ยอมรับได้")
    args = ap.parse_args()

    with open(args.golden, newline="", encoding="utf-8") as f:
        golden_rows = list(csv.DictReader(f))

    if not golden_rows:
        print("[error] ไฟล์ golden ว่างเปล่า:", args.golden)
        return 1
    if "sklearn_score" not in golden_rows[0]:
        print("[error] ไฟล์ golden ไม่มีคอลัมน์ sklearn_score:", args.golden)
        return 1

    fd, out_path = tempfile.mkstemp(suffix=".csv", prefix="ids_roundtrip_")
    os.close(fd)
    try:
        proc = subprocess.run(
            [args.scorer, f"--model={args.model}", f"--in={args.golden}", f"--out={out_path}"],
            capture_output=True, text=True)
        if proc.returncode != 0:
            print("[error] ids_score_tool exit ด้วยรหัส", proc.returncode)
            print(proc.stdout, end="")
            print(proc.stderr, end="", file=sys.stderr)
            return 1

        with open(out_path, newline="", encoding="utf-8") as f:
            cpp_rows = list(csv.DictReader(f))

        if len(cpp_rows) != len(golden_rows):
            print(f"[error] จำนวนแถวไม่ตรงกัน: golden มี {len(golden_rows)} แถว "
                  f"แต่ ids_score_tool ให้คะแนนมา {len(cpp_rows)} แถว")
            return 1

        n_bad = 0
        for i, (g, c) in enumerate(zip(golden_rows, cpp_rows)):
            if "row" not in c or str(c["row"]) != str(i):
                print(f"[error] row index mismatch at {i}: got {c.get('row')!r}")
                return 1
            sklearn_score = float(g["sklearn_score"])
            cpp_score = float(c["score"])
            diff = abs(sklearn_score - cpp_score)
            if not (math.isfinite(diff) and diff <= args.tol):
                n_bad += 1
                print(f"[mismatch] row {i}: sklearn={sklearn_score!r} cpp={cpp_score!r} "
                      f"diff={diff!r} (เกิน tol={args.tol!r})")

        if n_bad:
            print(f"\nล้มเหลว: {n_bad}/{len(golden_rows)} แถวต่างกันเกิน {args.tol}")
            return 1

        print(f"ผ่าน: {len(golden_rows)}/{len(golden_rows)} แถวตรงกันภายใน {args.tol}")
        return 0
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


if __name__ == "__main__":
    sys.exit(main())
