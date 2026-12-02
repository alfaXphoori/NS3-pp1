#!/usr/bin/env python3
"""
plot_fig4.py - Fig. 4: อัตราส่วนความเสียหายข้างเคียงเทียบกับความดุดันของมาตรการ λ (RQ1)

λ คือปุ่มความดุดันของตัวกระทำมาตรการ (mitigation actuator) กวาดจาก 0 (ไม่ทำอะไรเลย)
ถึง 1.0 (ทิ้งทุกแพ็กเก็ตจากต้นทางที่ถูกตั้งธง) ข้อโต้แย้งของ RQ1 คือ: มาตรการที่ดุดัน
เกินไปทำร้ายผู้ใช้สุจริตมากกว่าที่การโจมตีเองทำร้าย รูปนี้ต้องชี้ให้เห็นว่าปุ่มเริ่ม
ทำร้ายคนที่มันควรปกป้องตั้งแต่ค่าไหน

นิยาม Collateral Damage Ratio ตามแผนการทดลอง:
    CDR = (R_base - R_observed) / R_base
โดย R คือ throughput เฉลี่ยของผู้ใช้สุจริต (legit_throughput_mbps) และ R_base คือฉาก
"ไม่มีการโจมตี ไม่มีการป้องกัน" (noattack_none) คำนวณ CDR **ต่อการรัน** เทียบกับ
R_base เฉลี่ย แล้วค่อยเฉลี่ยทั้ง 30 เมล็ดพร้อม 95% CI ด้วย fs.mean_ci - ถ้าคำนวณจาก
ค่าเฉลี่ยของกลุ่มอย่างเดียวจะทิ้งความแปรปรวนระหว่างเมล็ดที่เปเปอร์ต้องรายงาน

**สองแผงซ้อนกันแชร์แกน x เพราะ CDR กับจำนวนแพ็กเก็ตที่ถูกทิ้งคนละสเกลกัน** ห้ามเอามา
ขึ้นแกน y เดียวกันแบบ dual-axis เด็ดขาด - นั่นคือความผิดพลาดที่แย่ที่สุดของรูปแนวนี้

ข้อมูล: results/p1/lab7_summary.csv (ฉาก lam_000_ml ... lam_100_ml, ddos3_none, noattack_none)

ใช้งาน:
    python tools/plot_fig4.py
    python tools/plot_fig4.py --summary results/p1/lab7_summary.csv --outdir results/p1
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

# ---------------------------------------------------------------------------
# ฉากของ λ sweep เรียงตามลำดับตายตัว - ชื่อฉากผูกกับค่า λ ที่ต้องตรงกับคอลัมน์
# lambda_init เป๊ะ มิฉะนั้นแสดงว่าไฟล์สรุปกับชื่อฉากไม่ตรงกันและรูปจะโกหก
# ---------------------------------------------------------------------------
LAMBDA_SCENARIOS = [
    ("lam_000_ml", 0.00),
    ("lam_025_ml", 0.25),
    ("lam_050_ml", 0.50),
    ("lam_075_ml", 0.75),
    ("lam_100_ml", 1.00),
]
BASELINE_SCENARIO = "noattack_none"
NO_DEFENSE_SCENARIO = "ddos3_none"


def check_lambda(scenario, expect, rows):
    """ตรวจว่า lambda_init ในทุกแถวของฉากตรงกับค่าที่เข้ารหัสไว้ในชื่อฉาก"""
    for r in rows:
        got = float(r["lambda_init"])
        if abs(got - expect) > 1e-9:
            raise SystemExit(
                f"[fig4] ฉาก {scenario} คาด lambda_init={expect} แต่พบ {got} "
                f"(seed {r.get('seed')}) - หยุดก่อนพล็อตรูปที่อ่านค่า λ ผิด"
            )


def build(sc):
    """คืน (baseline_mbps, no_defense_cdr, points) โดย points คือลิสต์ dict ต่อ λ"""
    base_rows = sc.get(BASELINE_SCENARIO)
    if not base_rows:
        raise SystemExit(f"[fig4] ไม่พบฉากพื้นฐาน {BASELINE_SCENARIO} ในไฟล์สรุป")
    base_throughput = fs.col(base_rows, "legit_throughput_mbps")
    r_base = sum(base_throughput) / len(base_throughput)

    def cdr_list(rows):
        return [(r_base - r) / r_base for r in fs.col(rows, "legit_throughput_mbps")]

    nd_rows = sc.get(NO_DEFENSE_SCENARIO)
    if not nd_rows:
        raise SystemExit(f"[fig4] ไม่พบฉากอ้างอิง {NO_DEFENSE_SCENARIO} ในไฟล์สรุป")
    no_defense_cdr, no_defense_cdr_ci = fs.mean_ci(cdr_list(nd_rows))

    points = []
    for scenario, lam in LAMBDA_SCENARIOS:
        rows = sc.get(scenario)
        if not rows:
            raise SystemExit(f"[fig4] ไม่พบฉาก {scenario} ในไฟล์สรุป - "
                             "หยุดก่อนวาดรูปที่ขาดข้อมูล")
        check_lambda(scenario, lam, rows)

        thr, thr_ci = fs.mean_ci(fs.col(rows, "legit_throughput_mbps"))
        cdr, cdr_ci = fs.mean_ci(cdr_list(rows))
        drops, drops_ci = fs.mean_ci(fs.col(rows, "legit_drops_by_mitigation"))
        points.append({
            "scenario": scenario, "lam": lam, "n": len(rows),
            "thr": thr, "thr_ci": thr_ci,
            "cdr": cdr, "cdr_ci": cdr_ci,
            "drops": drops, "drops_ci": drops_ci,
        })
    return r_base, (no_defense_cdr, no_defense_cdr_ci), points


# สภาพการโจมตีที่ใช้ในแผง (b) - ชื่อที่แสดงกับ prefix ของฉากในไฟล์สรุป
DROP_CONDITIONS = [("ddos3", "DDoS\n3 x 10 Mbps"),
                   ("ddos6", "DDoS\n6 x 10 Mbps"),
                   ("flash20", "Flash crowd\n20 users")]
DROP_DEFENSES = ["none", "threshold", "ml", "closedloop", "twolevel",
                 "twolevel_cl", "aggregate"]


def build_drop_comparison(sc):
    """แพ็กเก็ตสุจริตที่ถูกมาตรการทิ้ง แยกตามตัวป้องกัน ในสามสภาพการโจมตี

    แผง (b) เดิมพล็อตค่านี้เทียบ λ ซึ่งเป็นศูนย์ทุกจุดจึงไม่บอกอะไรเลย หลักฐาน
    ของ RQ1 ไม่ได้อยู่ที่ปุ่ม λ แต่อยู่ที่ **ความละเอียดของตัวตรวจจับ** ตัวเดียว
    ที่ทิ้งแพ็กเก็ตสุจริตคือตัวที่ตัดสินระดับรวม
    """
    out = {}
    for prefix, _ in DROP_CONDITIONS:
        for d in DROP_DEFENSES:
            rows = sc.get(f"{prefix}_{d}")
            if not rows:
                raise SystemExit(f"[fig4] ไม่พบฉาก {prefix}_{d} ในไฟล์สรุป")
            out[(prefix, d)] = fs.mean_ci(
                fs.col(rows, "legit_drops_by_mitigation"))
    return out


def render(points, no_defense_cdr, drops, outdir, fmt_list):
    import matplotlib.pyplot as plt

    fs.setup()
    colors = fs.ramp(len(points))

    # สองแผงนี้ใช้แกน x คนละอย่างโดยตั้งใจ: (a) คือปุ่มที่ปรับได้ (b) คือทางเลือก
    # เชิงออกแบบ การวางคู่กันคือข้อโต้แย้ง - ปุ่มไม่ขยับอะไร แต่การออกแบบขยับทุกอย่าง
    fig, (ax_a, ax_b) = plt.subplots(2, 1, figsize=(fs.IEEE_COL_W, 4.4),
                                     gridspec_kw={"height_ratios": [1, 0.95],
                                                  "hspace": 0.55})

    xs = [p["lam"] for p in points]

    # ---- แผง (a): Collateral Damage Ratio -----------------------------------
    # เส้นเชื่อมบางสีเทาแสดงว่าเป็นการกวาดค่าต่อเนื่อง ไม่ใช่ตัวตนแยกกัน
    ax_a.plot(xs, [p["cdr"] for p in points], "-", color=fs.MUTED,
              linewidth=0.9, zorder=1)
    for p, c in zip(points, colors):
        ax_a.errorbar(p["lam"], p["cdr"], yerr=p["cdr_ci"], fmt="none",
                      ecolor=c, elinewidth=1.0, capsize=2.2, capthick=1.0,
                      zorder=2)
        ax_a.plot(p["lam"], p["cdr"], "o", markersize=6, color=c,
                  markeredgecolor="white", markeredgewidth=0.8, zorder=3)
    # เส้นอ้างอิง: CDR ของการโจมตีที่ไม่มีการป้องกันเลย - ถ้า λ ไหนอยู่เหนือเส้นนี้
    # แปลว่ายาแพงกว่าโรค
    ax_a.axhline(no_defense_cdr, color=fs.REFERENCE, linestyle="--",
                linewidth=1.0, zorder=1)
    ax_a.text(0.02, no_defense_cdr, "no defense at all",
             transform=ax_a.get_yaxis_transform(), ha="left",
             va="bottom" if no_defense_cdr >= 0 else "top",
             fontsize=6.5, color=fs.MUTED)
    ax_a.set_ylabel("Collateral damage ratio", color=fs.INK)
    ax_a.set_xlabel("Mitigation aggressiveness λ", color=fs.INK, labelpad=2)
    ax_a.set_xticks([lam for _, lam in LAMBDA_SCENARIOS])
    ax_a.set_xlim(-0.06, 1.06)
    ax_a.set_title("(a) Turning the aggressiveness knob", loc="left",
                   color=fs.INK, pad=4)

    # ---- แผง (b): ใครเป็นคนทิ้งแพ็กเก็ตสุจริตจริงๆ --------------------------
    # เหลือแค่ B1-agg เป็นแท่ง เพราะตัวอื่นทิ้ง 0.0 พอดีทั้ง 30 seed ทุกสภาพ
    # การวาดแท่งสูงศูนย์ห้าแท่งต่อกลุ่มไม่ได้เพิ่มข้อมูล มีแต่บังข้อความ
    xb = list(range(len(DROP_CONDITIONS)))
    vals = [drops[(p, "aggregate")][0] for p, _ in DROP_CONDITIONS]
    errs = [drops[(p, "aggregate")][1] for p, _ in DROP_CONDITIONS]
    ax_b.bar(xb, vals, width=0.5, color=fs.DEFENSE_COLOR["aggregate"],
             edgecolor="white", linewidth=0.6, zorder=2)
    ax_b.errorbar(xb, vals, yerr=errs, fmt="none", ecolor=fs.INK,
                  elinewidth=0.8, capsize=2.2, capthick=0.8, zorder=3)
    for x, v in zip(xb, vals):
        ax_b.annotate(f"{v:,.0f}", (x, v), textcoords="offset points",
                      xytext=(0, 4), ha="center", fontsize=6.5, color=fs.INK)
    ax_b.set_yscale("log")
    ax_b.set_ylim(50, 4e5)
    ax_b.set_xticks(xb)
    ax_b.set_xticklabels([lbl for _, lbl in DROP_CONDITIONS], fontsize=6.5)
    ax_b.set_ylabel("Legit packets dropped", color=fs.INK)
    ax_b.set_title("(b) Only the aggregate detector drops anything",
                   loc="left", color=fs.INK, pad=4)
    # ตัดสองบรรทัด มิฉะนั้นข้อความจะดันความกว้างของรูปเกินคอลัมน์ IEEE (3.5 นิ้ว)
    ax_b.text(0.5, -0.42, "Flag-all only. Every other defense (None, Per-source pps,\n"
              "Forest, Forest+loop, Two-level, Two-level+loop) drops exactly 0.0 (n = 30)",
              transform=ax_b.transAxes, ha="center", va="top",
              fontsize=6, color=fs.MUTED, linespacing=1.4)

    for ax in (ax_a, ax_b):
        fs.style_axis(ax)

    fig.subplots_adjust(left=0.20, right=0.97, top=0.93, bottom=0.16)
    written = fs.save(fig, outdir, "fig4_cdr_vs_lambda", fmt_list)
    plt.close(fig)
    return written


def print_table(r_base, no_defense, points):
    no_defense_cdr, no_defense_ci = no_defense
    print(f"[fig4] baseline (noattack_none) legit throughput เฉลี่ย = "
          f"{r_base:.4f} Mbps")
    print(f"[fig4] CDR ของ {NO_DEFENSE_SCENARIO} (ไม่มีการป้องกันเลย) = "
          f"{no_defense_cdr:.4f} +/- {no_defense_ci:.4f}")
    print(f"{'lambda':>8}{'legit Mbps':>14}{'+/-CI':>10}"
          f"{'CDR':>10}{'+/-CI':>10}{'drops':>12}{'+/-CI':>10}{'n':>5}")
    for p in points:
        print(f"{p['lam']:>8.2f}{p['thr']:>14.4f}{p['thr_ci']:>10.4f}"
              f"{p['cdr']:>10.4f}{p['cdr_ci']:>10.4f}"
              f"{p['drops']:>12.2f}{p['drops_ci']:>10.2f}{p['n']:>5}")

    exceed = [p for p in points if p["cdr"] > no_defense_cdr]
    if exceed:
        names = ", ".join(f"λ={p['lam']:.2f}" for p in exceed)
        print(f"[fig4] พบ λ ที่ CDR สูงกว่าเส้นอ้างอิง 'ไม่มีการป้องกันเลย': "
              f"{names} - มาตรการที่ระดับนี้แพงกว่าโรคที่มันควรรักษา")
    else:
        print("[fig4] ไม่มี λ ใดใน sweep ที่ CDR สูงกว่าเส้นอ้างอิง "
              "'ไม่มีการป้องกันเลย'")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/lab7_summary.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    sc = fs.by_scenario(fs.load(args.summary))
    r_base, no_defense, points = build(sc)
    drops = build_drop_comparison(sc)

    print_table(r_base, no_defense, points)

    print("\n[fig4] แพ็กเก็ตสุจริตที่ถูกทิ้ง แยกตามตัวป้องกัน (หลักฐานจริงของ RQ1)")
    print(f"  {'condition':<12}" + "".join(f"{d:>14}" for d in DROP_DEFENSES))
    for prefix, _ in DROP_CONDITIONS:
        cells = "".join(f"{drops[(prefix, d)][0]:>14,.1f}" for d in DROP_DEFENSES)
        print(f"  {prefix:<12}{cells}")

    for p in render(points, no_defense[0], drops, args.outdir,
                    [f.strip() for f in args.formats.split(",") if f.strip()]):
        print(f"[fig4] เขียนแล้ว: {p}")


if __name__ == "__main__":
    main()
