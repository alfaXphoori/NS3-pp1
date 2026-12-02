#!/usr/bin/env python3
"""
make_report.py - ประกอบรายงาน HTML ไฟล์เดียวจบจากรูปและตารางที่ผลิตไว้แล้ว

ฝังรูป PNG เป็น data URI ทั้งหมด ไฟล์ผลลัพธ์จึงเปิดได้โดยไม่ต้องมีโฟลเดอร์ results/
อยู่ข้างๆ ส่งต่อทางอีเมลหรือย้ายเครื่องได้เลย

ต้องรันสคริปต์รูปให้ครบก่อน:
    python tools/plot_fig1.py ... plot_fig6.py
    python tools/make_tables.py
    python tools/make_report.py

ใช้เฉพาะ standard library
"""
import argparse
import base64
import csv
import datetime
import html
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

FIGURES = {
    "FIG1": "fig1_legit_timeseries.png",
    "FIG2": "fig2_esr_vs_rate.png",
    "FIG3": "fig3_dr_vs_fpr.png",
    "FIG4": "fig4_cdr_vs_lambda.png",
    "FIG5": "fig5_evasion_ablation.png",
    "FIG6": "fig6_esr_vs_collateral.png",
}


def data_uri(path):
    with open(path, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode("ascii")


def table2_rows(path):
    """แปลง table2_feature_usage.csv เป็นแถว <tr>

    แถวที่ split เป็นศูนย์ทั้งสองโมเดลได้คลาส zero - CSS เติมคำว่า 'never used'
    ต่อท้ายชื่อ feature ให้เอง เพราะนั่นคือประเด็นทั้งหมดของตารางนี้
    """
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            zero = (float(r["ids_model_split"]) == 0
                    and float(r["ids_model_adv_split"]) == 0)
            cells = [
                f'<code>{html.escape(r["feature"])}</code>',
                r["ids_model_split"],
                f'{float(r["ids_model_share_pct"]):.1f}%',
                r["ids_model_root"],
                r["ids_model_adv_split"],
                f'{float(r["ids_model_adv_share_pct"]):.1f}%',
                r["ids_model_adv_root"],
            ]
            tds = "".join(f"<td>{c}</td>" for c in cells)
            out.append(f'<tr class="zero">{tds}</tr>' if zero else f"<tr>{tds}</tr>")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results/p1")
    ap.add_argument("--template", default=os.path.join(HERE, "report_template.html"))
    ap.add_argument("--out", default="results/p1/report.html")
    args = ap.parse_args()

    with open(args.template, encoding="utf-8") as f:
        doc = f.read()

    missing = []
    for key, name in FIGURES.items():
        p = os.path.join(args.results, name)
        if not os.path.exists(p):
            missing.append(p)
            continue
        doc = doc.replace("{{" + key + "}}", data_uri(p))

    t2 = os.path.join(args.results, "table2_feature_usage.csv")
    if not os.path.exists(t2):
        missing.append(t2)
    else:
        doc = doc.replace("{{TABLE2}}", table2_rows(t2))

    if missing:
        print("[report] ขาดไฟล์ต้นทาง - รันสคริปต์รูป/ตารางให้ครบก่อน:", file=sys.stderr)
        for m in missing:
            print(f"           {m}", file=sys.stderr)
        return 1

    doc = doc.replace("{{DATE}}", datetime.date.today().isoformat())

    # กันพลาด: ถ้ายังเหลือ placeholder แปลว่า template กับสคริปต์ไม่ตรงกัน
    if "{{" in doc:
        leftover = doc[doc.index("{{"):doc.index("{{") + 40]
        print(f"[report] ยังเหลือ placeholder ที่ไม่ถูกแทนที่: {leftover!r}", file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"[report] เขียนแล้ว: {args.out} ({len(doc) / 1024:.0f} KB, ฝังรูปครบ 6 รูป)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
