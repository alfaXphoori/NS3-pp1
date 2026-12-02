#!/usr/bin/env python3
"""
plot_fig3.py - Fig. 3: อัตราตรวจจับเทียบอัตราแจ้งเตือนเท็จ ต่อ source กับรวม (RQ4a, RQ4b)

ข้อโต้แย้งของรูปนี้: ตัวตรวจจับระดับต่อ source (B1) กับตัวตรวจจับระดับรวม (B1-agg)
สวิงเกณฑ์คนละแบบและพังคนละจุด - B1 "ดูแม่นแต่ตาบอด" (FPR ต่ำ แต่พอ threshold สูงพอ
DR ร่วงลงศูนย์ทันที ไม่มีจุดกึ่งกลาง) ส่วน B1-agg ยิง alert รัวเมื่อเจอ flash crowd
ที่ไม่มีผู้โจมตีเลยแม้แต่คนเดียว - ความต่างนี้มองไม่เห็นถ้าไม่แยกสอง detector ออก
จากกัน (RQ4a) และมองไม่เห็นความเสียหายจริงถ้าไม่แปลง FPR เป็นแพ็กเก็ตที่ถูกทิ้ง (RQ4b)

เบี่ยงเบนจากแผนทดลอง (บันทึกไว้โดยตั้งใจ): แผนทดลอง หมวด 4 นิยาม DR/FPR เป็นจำนวน
Alert ดิบหารด้วยจำนวนหน้าต่างเวลา (ids_alerts/8 สำหรับรันที่มีการโจมตี และ
ids_alerts/floor(sim_time) สำหรับรันสะอาด) แต่สคริปต์นี้ใช้ตัวนับ classification
ต่อหน้าต่าง tp/fp/tn/fn แทน เพราะเป็นปริมาณ ROC มาตรฐานและตัวจำลองสร้างให้ต่อรันอยู่แล้ว
ตารางที่พิมพ์ด้านล่างแสดงทั้งสองนิยามควบคู่กัน เพื่อให้เทียบกันได้ตรงๆ

ข้อมูล: results/p1/lab7_summary.csv
  per-source: th_<T>_attack / th_<T>_clean, T in {100,150,200,250,400,700,1000,1300,1600,2000}
  aggregate:  agg_<T>_attack / agg_<T>_clean / agg_<T>_flash, T in {500,1000,2000,3000,4000,6000}

DR = tp/(tp+fn) จาก *_attack, FPR = fp/(fp+tn) จาก *_clean - คำนวณ **ต่อรัน** ก่อน
แล้วค่อยเฉลี่ย+CI ข้าม 30 seed ทีหลัง (ตามธรรมเนียมของ tools/aggregate_lab6.py ซึ่งเฉลี่ย
อัตราต่อรัน ไม่ใช่รวม count ทั้งกลุ่มก่อนหาร เพราะเปเปอร์ต้องรายงานความแปรผันระหว่างรัน)

ใช้งาน:
    python tools/plot_fig3.py
    python tools/plot_fig3.py --summary results/p1/lab7_summary.csv --outdir results/p1
"""
import argparse
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

PS_THRESHOLDS = [100, 150, 200, 250, 400, 700, 1000, 1300, 1600, 2000]
AGG_THRESHOLDS = [500, 1000, 2000, 3000, 4000, 6000]

# ป้ายที่เลือกแปะบนเส้น: จุดปลายทั้งสองข้างบวก "หน้าผา" ที่พฤติกรรมพลิกกลับ - แปะทุกจุด
# จะทับกันเละเพราะหลายจุดนั่งพิกัดเดียวกันเป๊ะ (ดูหมายเหตุใน build_family)
# ค่า tuple = (dx, dy พิกเซล, ha) ให้ ax.annotate
# จุดส่วนใหญ่ของทั้งสองตระกูลนั่งที่ FPR = 0 พอดี ป้ายจึงกองกันที่ขอบซ้าย
# แปะเฉพาะจุดที่เล่าเรื่อง: ปลายสองข้างของแต่ละเส้น กับจุดที่พฤติกรรมพลิก
PS_ANNOTATE = {
    100:  (0, 15, "center"),    # จุดเดียวที่ FPR ไม่ใช่ศูนย์
    # ทั้งสองจุดนี้อยู่ที่ FPR = 0 ซึ่งชนขอบซ้ายของแกนพอดี ป้ายต้องกางเข้าด้านใน
    # ไม่งั้นถูกขอบรูปตัด (กางออกซ้ายแล้วหลุดกรอบจริง ทดสอบแล้ว)
    1000: (14, 16, "left"),     # threshold สูงสุดที่ยังจับได้ครบ (DR=1)
    1300: (16, -2, "left"),      # threshold ต่ำสุดที่ตาบอดสนิท (DR=0)
}
AGG_ANNOTATE = {
    500:  (16, -14, "left"),
    4000: (30, 6, "left"),      # x ถูกบีบใกล้ 500 บนสเกล symlog จึงต้องกางไปขวา
    6000: (30, -17, "left"),
}
# แผงล่างมีแค่สี่จุดและกางได้กว้างกว่า แต่ 500 อยู่ริมขวาสุด ป้ายต้องหันเข้าใน
DMG_ANNOTATE = {
    500:  (-14, 12, "right"),
    3000: (-14, -16, "right"),
    4000: (-10, 18, "right"),
    6000: (16, 14, "left"),
}


def dr_list(rows):
    """DR ต่อรัน = tp/(tp+fn) ข้ามรันที่ตัวหารเป็นศูนย์แทนที่จะใส่ NaN เข้าค่าเฉลี่ย"""
    out = []
    for r in rows:
        tp, fn = float(r["tp"]), float(r["fn"])
        if tp + fn == 0:
            continue
        out.append(tp / (tp + fn))
    return out


def fpr_list(rows):
    """FPR ต่อรัน = fp/(fp+tn) ข้ามรันที่ตัวหารเป็นศูนย์"""
    out = []
    for r in rows:
        fp, tn = float(r["fp"]), float(r["tn"])
        if fp + tn == 0:
            continue
        out.append(fp / (fp + tn))
    return out


def plan_alert_rate(rows, divisor):
    """นิยามของแผนทดลอง หมวด 4: alert ดิบ / จำนวนหน้าต่างเวลา (ไม่ใช่ classification
    ต่อแพ็กเก็ตแบบที่สคริปต์นี้ใช้จริง) divisor รับแถวหนึ่งแล้วคืนจำนวนหน้าต่างของรันนั้น"""
    out = []
    for r in rows:
        d = divisor(r)
        if d == 0:
            continue
        out.append(float(r["ids_alerts"]) / d)
    return out


def need(sc, name):
    """ดึงกลุ่มสถานการณ์ตามชื่อ หยุดทันทีถ้าไม่พบ เพราะแถวที่หายไปหนึ่งค่าจะทำให้เส้น
    ขาดหายอย่างเงียบๆ โดยไม่มีใครสังเกต"""
    rows = sc.get(name)
    if not rows:
        raise SystemExit(f"[fig3] ไม่พบสถานการณ์ {name!r} ใน summary - "
                          f"ตรวจ results/p1/lab7_summary.csv")
    return rows


def build_family(sc, thresholds, prefix, has_flash):
    """คืนรายการจุดของหนึ่งตระกูล detector เรียงตาม threshold จากน้อยไปมาก
    หลายจุดของ per-source นั่งพิกัดเดียวกันเป๊ะ (FPR=0, DR=1 หรือ FPR=0, DR=0) เพราะ
    ตัวตรวจจับนี้เป็น all-or-nothing รอบ threshold เดียว - นี่คือข้อมูลจริง ไม่ใช่บั๊ก"""
    points = []
    for t in thresholds:
        atk = need(sc, f"{prefix}_{t}_attack")
        cln = need(sc, f"{prefix}_{t}_clean")
        dr_m, dr_ci = fs.mean_ci(dr_list(atk))
        fpr_m, fpr_ci = fs.mean_ci(fpr_list(cln))
        plan_dr_m, _ = fs.mean_ci(plan_alert_rate(atk, lambda r: 8))
        plan_fpr_m, _ = fs.mean_ci(
            plan_alert_rate(cln, lambda r: math.floor(float(r["sim_time"]))))
        p = {"t": t, "dr": dr_m, "dr_ci": dr_ci, "fpr": fpr_m, "fpr_ci": fpr_ci,
             "plan_dr": plan_dr_m, "plan_fpr": plan_fpr_m}
        if has_flash:
            # flash crowd ไม่มีผู้โจมตีเลย - DR ไม่มีความหมายที่นี่ (ดูใน render())
            # ใช้ตรงนี้เฉพาะ FPR (ความถี่ของ false alarm) กับความเสียหายที่ตามมา
            fl = need(sc, f"{prefix}_{t}_flash")
            ffpr_m, ffpr_ci = fs.mean_ci(fpr_list(fl))
            drops_m, drops_ci = fs.mean_ci(fs.col(fl, "legit_drops_by_mitigation"))
            p.update({"flash_fpr": ffpr_m, "flash_fpr_ci": ffpr_ci,
                      "drops": drops_m, "drops_ci": drops_ci})
        points.append(p)
    return points


def print_table(ps, agg):
    print(f"{'family':<10}{'th':>7}{'DR':>8}{'+-CI':>8}{'FPR':>9}{'+-CI':>8}"
          f"{'planDR':>9}{'planFPR':>9}{'flashFPR':>10}{'legit_drops':>14}")
    for p in ps:
        print(f"{'per-src':<10}{p['t']:>7}{p['dr']:>8.3f}{p['dr_ci']:>8.3f}"
              f"{p['fpr']:>9.4f}{p['fpr_ci']:>8.4f}{p['plan_dr']:>9.3f}"
              f"{p['plan_fpr']:>9.4f}{'n/a':>10}{'n/a':>14}")
    for p in agg:
        print(f"{'agg':<10}{p['t']:>7}{p['dr']:>8.3f}{p['dr_ci']:>8.3f}"
              f"{p['fpr']:>9.4f}{p['fpr_ci']:>8.4f}{p['plan_dr']:>9.3f}"
              f"{p['plan_fpr']:>9.4f}{p['flash_fpr']:>10.3f}{p['drops']:>14.1f}")


def _annotate(ax, points, key_x, key_y, anno):
    """แปะป้าย threshold ตามตำแหน่งใน anno เท่านั้น (ไม่ใช่ทุกจุด) พร้อมเส้นชี้บางๆ
    เพื่อไม่ให้ป้ายทับกันเวลาหลายจุดนั่งพิกัดเดียวกัน"""
    for p in points:
        if p["t"] not in anno:
            continue
        dx, dy, ha = anno[p["t"]]
        ax.annotate(str(p["t"]), (p[key_x], p[key_y]),
                    textcoords="offset points", xytext=(dx, dy),
                    ha=ha, fontsize=6.5, color=fs.INK,
                    arrowprops=dict(arrowstyle="-", color=fs.MUTED, linewidth=0.6,
                                    shrinkA=0, shrinkB=4))


def render(ps, agg, outdir, formats):
    import matplotlib.pyplot as plt

    # สองแผงเรียงซ้อน ใช้แกน x ร่วมกันจริง แม้ว่าความหมายของ FPR แต่ละแผงจะมาจาก
    # การจำลองคนละแบบ (แผงบน = จราจรสะอาดปกติ, แผงล่าง = flash crowd) - ตั้งใจให้
    # ผู้อ่านเห็นว่า "ดูแม่น" บนแผงบน (FPR ~0) นอนอยู่บนความเสียหายมหาศาลบนแผงล่าง
    fig, (ax_roc, ax_dmg) = plt.subplots(
        2, 1, figsize=(fs.IEEE_COL_W, 4.4), sharex=True,
        gridspec_kw={"height_ratios": [1.7, 1.0], "hspace": 0.12})

    for ax in (ax_roc, ax_dmg):
        fs.style_axis(ax)
        # symlog เพราะ FPR ส่วนใหญ่เกาะศูนย์แน่น (per-source, agg-clean) ในขณะที่
        # FPR ของ flash crowd กระจายไปถึงเกือบ 1.0 - สเกลเชิงเส้นจะบีบทุกจุดข้างบน
        # ให้แบนติดขอบซ้ายจนอ่านไม่ออก
        ax.set_xscale("symlog", linthresh=0.01, linscale=0.6)
    ax_roc.set_xlim(-0.003, 1.3)

    families = [
        (ps, "threshold", "fpr", "dr", "fpr_ci", "dr_ci", PS_ANNOTATE),
        (agg, "aggregate", "fpr", "dr", "fpr_ci", "dr_ci", AGG_ANNOTATE),
    ]
    for points, key, xk, yk, xcik, ycik, anno in families:
        color = fs.DEFENSE_COLOR[key]
        marker = fs.DEFENSE_MARKER[key]
        label = fs.DEFENSE_LABEL[key]
        xs = [p[xk] for p in points]
        ys = [p[yk] for p in points]
        # เส้นเชื่อมบางๆ ตามลำดับ threshold จากน้อยไปมาก ให้เห็นทิศทางของการสวิงเกณฑ์
        ax_roc.plot(xs, ys, "-", color=color, linewidth=0.9, alpha=0.6, zorder=1)
        ax_roc.errorbar(xs, ys, xerr=[p[xcik] for p in points],
                        yerr=[p[ycik] for p in points], fmt="none", ecolor=color,
                        elinewidth=0.9, capsize=1.8, capthick=0.9, alpha=0.85, zorder=2)
        ax_roc.plot(xs, ys, marker, color=color, label=label, markersize=5.5,
                    markeredgecolor="white", markeredgewidth=0.6, zorder=3)
        _annotate(ax_roc, points, xk, yk, anno)

    ax_roc.set_ylabel("Detection rate (DR)", color=fs.INK)
    ax_roc.set_ylim(-0.06, 1.12)
    ax_roc.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
    ax_roc.legend(loc="center right", ncol=1)
    ax_roc.text(0.02, 0.06, "FPR: clean traffic, no attacker", transform=ax_roc.transAxes,
                ha="left", va="bottom", fontsize=6.5, color=fs.MUTED, style="italic")

    # ---- แผงล่าง: FPR ของ flash crowd -> ความเสียหายจริง (RQ4b) --------------
    # เฉพาะตระกูล aggregate มี flash crowd scenario - per-source ไม่มีให้พล็อต
    color = fs.DEFENSE_COLOR["aggregate"]
    marker = fs.DEFENSE_MARKER["aggregate"]
    xs = [p["flash_fpr"] for p in agg]
    ys = [p["drops"] for p in agg]
    # ไม่ลากเส้นเชื่อม: threshold รวมเป็นจุดแยกกัน เส้นจะชวนให้เข้าใจว่าเป็นความต่อเนื่อง
    ax_dmg.errorbar(xs, ys, xerr=[p["flash_fpr_ci"] for p in agg],
                    yerr=[p["drops_ci"] for p in agg], fmt="none", ecolor=color,
                    elinewidth=0.9, capsize=1.8, capthick=0.9, alpha=0.85, zorder=2)
    ax_dmg.plot(xs, ys, marker, color=color, markersize=5.5,
                markeredgecolor="white", markeredgewidth=0.6, zorder=3)
    # แผงล่างมีชุด offset ของตัวเอง - จุดกางตัวกว้างกว่าบน ROC และ 500 อยู่ริมขวาสุด
    _annotate(ax_dmg, agg, "flash_fpr", "drops", DMG_ANNOTATE)

    ax_dmg.set_yscale("log")
    ax_dmg.set_ylabel("Legit packets dropped", color=fs.INK)
    ax_dmg.set_xlabel("False-positive rate (FPR)", color=fs.INK)
    ax_dmg.text(0.02, 0.06, "FPR: flash crowd, zero attackers", transform=ax_dmg.transAxes,
                ha="left", va="bottom", fontsize=6.5, color=fs.MUTED, style="italic")

    fig.align_ylabels([ax_roc, ax_dmg])
    written = fs.save(fig, outdir, "fig3_dr_vs_fpr", formats)
    plt.close(fig)
    return written


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/lab7_summary.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    fs.setup()
    sc = fs.by_scenario(fs.load(args.summary))
    ps = build_family(sc, PS_THRESHOLDS, "th", has_flash=False)
    agg = build_family(sc, AGG_THRESHOLDS, "agg", has_flash=True)

    print_table(ps, agg)

    for p in render(ps, agg, args.outdir,
                    [f.strip() for f in args.formats.split(",") if f.strip()]):
        print(f"[fig3] เขียนแล้ว: {p}")


if __name__ == "__main__":
    main()
