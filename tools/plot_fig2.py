#!/usr/bin/env python3
"""
plot_fig2.py - Fig. 2: ESR เทียบกับอัตราโจมตีต่อเครื่อง (RQ3a)

ข้อโต้แย้งของรูปนี้: ผู้โจมตีที่กระจายกำลังรวมเท่าเดิมไปยังเครื่องมากขึ้น ลดอัตรา
ต่อเครื่องให้ต่ำกว่าที่ตัวตรวจจับระดับต่อ source มองเห็น แล้วหลบได้ "ฟรี" เพราะตัวที่
จำกัดกำลังโจมตีรวมคือคอขวดของเครือข่าย ไม่ใช่อัตราต่อเครื่อง - หน้าผาการหลบ (evasion
cliff) จึงต้องปรากฏชัดในรูป พร้อมกับตัวป้องกันที่ปิดหน้าผานั้นได้

ข้อมูล: results/p1/lab7_evasion_summary.csv สถานการณ์ชื่อ distA_n<N>_<RATE>_<suffix>
บันไดการกระจาย (n, per-source rate) คงกำลังโจมตีรวมไว้เกือบเท่าเดิม:
  (6, 10Mbps) (10, 6Mbps) (12, 5Mbps) (15, 4Mbps) (20, 3Mbps) (30, 2Mbps)

**ตัวตนของแต่ละเส้นมาจาก suffix ของชื่อสถานการณ์ ไม่ใช่คอลัมน์ defense**
เพราะ distA_..._ml และ distA_..._mladv ต่างกันแค่โมเดลที่โหลด แต่คอลัมน์ defense
เป็น "ml" เหมือนกันทั้งคู่ - ถ้ายึดคอลัมน์ defense สองระบบจะถูกรวมเป็นเส้นเดียวอย่างเงียบๆ

ใช้งาน:
    python tools/plot_fig2.py
    python tools/plot_fig2.py --summary results/p1/lab7_evasion_summary.csv --outdir results/p1
"""
import argparse
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

# บันไดการกระจาย: (จำนวนผู้โจมตี, อัตราต่อเครื่อง Mbps) เรียงจากอัตราสูง (เครื่องน้อย)
# ไปอัตราต่ำ (เครื่องเยอะ) - ใช้ตรวจว่าข้อมูลครบทุกขั้น ไม่ใช่แค่กรองด้วย regex เฉยๆ
LADDER = [(6, 10), (10, 6), (12, 5), (15, 4), (20, 3), (30, 2)]

# ลำดับ suffix ที่จะพล็อต ห้ามรวม "none" เพราะ ESR ไม่มีความหมายเมื่อไม่มีตัวตรวจจับให้หลบ
SERIES = [
    ("threshold",  "Per-source pps",     "threshold"),
    ("aggregate",  "Flag-all",               "aggregate"),
    ("ml",         "Forest",   "ml"),
    ("mladv",      "Forest (retrained)",    "closedloop"),
    ("twolevelcl", "Two-level+loop", "twolevel_cl"),
]

MIN_SEEDS = 30

_SCEN_RE = re.compile(r"^distA_n(\d+)_(\d+)Mbps_(.+)$")


def parse_scenario(name):
    """แยกชื่อ distA_n<N>_<RATE>Mbps_<suffix> คืน (n, rate, suffix) หรือ None"""
    m = _SCEN_RE.match(name)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), m.group(3)


def build(rows):
    """จัดแถวตาม (suffix, rung) แล้วคำนวณ ESR ต่อจุด ตรวจความครบก่อนคืนค่า"""
    by_key = defaultdict(list)
    for r in rows:
        if not r["scenario"].startswith("distA_"):
            continue
        parsed = parse_scenario(r["scenario"])
        if parsed is None:
            continue
        n, rate, suffix = parsed
        by_key[(suffix, n, rate)].append(r)

    series_points = {}
    for suffix, label, color_key in SERIES:
        points = []
        for n, rate in LADDER:
            key = (suffix, n, rate)
            cell = by_key.get(key)
            if not cell:
                raise SystemExit(
                    f"[fig2] ไม่พบข้อมูลของ suffix={suffix!r} ที่ n={n} rate={rate}Mbps "
                    f"- ตรวจ results/p1/lab7_evasion_summary.csv")
            e, lo, hi, n_used = fs.esr(cell)
            if n_used < MIN_SEEDS:
                raise SystemExit(
                    f"[fig2] suffix={suffix!r} n={n} rate={rate}Mbps มีแค่ {n_used} "
                    f"seed หลัง filter ของ esr() ต้องการอย่างน้อย {MIN_SEEDS}")
            points.append({"n": n, "rate": rate, "esr": e, "lo": lo, "hi": hi,
                            "n_seeds": n_used})
        series_points[suffix] = {"label": label, "color_key": color_key,
                                  "points": points}

    # หลักฐานว่ากำลังโจมตีรวมคงที่ตลอดบันได - ใช้สถานการณ์ suffix "none" (ไม่มีตัวป้องกัน)
    # เพราะที่นั่นไม่มีการ mitigation มาบังคับให้ throughput ลดลงเอง
    none_power = []
    for n, rate in LADDER:
        cell = by_key.get(("none", n, rate))
        if not cell:
            raise SystemExit(f"[fig2] ไม่พบ suffix='none' ที่ n={n} rate={rate}Mbps")
        vals = fs.col(cell, "attack_throughput_mbps")
        if len(vals) < MIN_SEEDS:
            raise SystemExit(
                f"[fig2] suffix='none' n={n} rate={rate}Mbps มีแค่ {len(vals)} แถว "
                f"ที่มี attack_throughput_mbps ต้องการอย่างน้อย {MIN_SEEDS}")
        mean_power = sum(vals) / len(vals)
        none_power.append({"n": n, "rate": rate, "mean_mbps": mean_power})

    return series_points, none_power


def print_table(series_points, none_power):
    print(f"{'suffix':<12}{'rate(Mbps)':>11}{'attackers':>10}"
          f"{'ESR':>8}{'95% Wilson':>18}{'n':>5}")
    for suffix, _, _ in SERIES:
        for p in series_points[suffix]["points"]:
            print(f"{suffix:<12}{p['rate']:>11}{p['n']:>10}"
                  f"{p['esr']:>8.2f}   [{p['lo']:.2f}, {p['hi']:.2f}]{p['n_seeds']:>8}")

    print()
    print("หลักฐาน RQ3a: กำลังโจมตีรวม (suffix='none', ไม่มีตัวป้องกัน) ตลอดบันได")
    print(f"{'attackers':>10}{'rate(Mbps)':>11}{'mean attack_throughput_mbps':>30}")
    for p in none_power:
        print(f"{p['n']:>10}{p['rate']:>11}{p['mean_mbps']:>30.3f}")


def render(series_points, outdir, formats):
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(fs.IEEE_COL_W, 2.9))
    fs.style_axis(ax)

    # B1-agg, B2 (adv. trained) และ P อยู่ที่ ESR = 0.00 ทับกันสนิททั้งบันได
    # วาดตัวแรกเป็น marker ใหญ่กลวง ไล่เล็กลงและทึบขึ้นตามลำดับ ทุกเส้นจึงมองเห็นได้
    # โดยไม่ต้องขยับตำแหน่งข้อมูลแม้แต่นิดเดียว (วิธีเดียวกับ Fig. 6)
    sizes = [9.5, 8.0, 6.5, 5.2, 4.0]
    for i, (suffix, label, color_key) in enumerate(SERIES):
        d = series_points[suffix]
        color = fs.DEFENSE_COLOR[color_key]
        marker = fs.DEFENSE_MARKER[color_key]
        xs = [p["rate"] for p in d["points"]]
        ys = [p["esr"] for p in d["points"]]
        ylo = [p["esr"] - p["lo"] for p in d["points"]]
        yhi = [p["hi"] - p["esr"] for p in d["points"]]
        size = sizes[i] if i < len(sizes) else 4.0
        hollow = i < 2   # สองเส้นนอกสุดกลวง ให้เห็นเส้นที่ซ้อนอยู่ข้างใน
        # เส้นบางๆ เชื่อมจุดในเส้นเดียวกัน เพื่อให้ "หน้าผา" อ่านออกเป็นการเปลี่ยนสถานะ
        # ไม่ใช่จุดกระจัดกระจาย
        ax.plot(xs, ys, "-", color=color, linewidth=0.9, alpha=0.7, zorder=1)
        ax.errorbar(xs, ys, yerr=[ylo, yhi], fmt="none", ecolor=color,
                    elinewidth=0.9, capsize=1.8, capthick=0.9, alpha=0.85, zorder=2)
        ax.plot(xs, ys, marker, label=label, markersize=size,
                markerfacecolor="none" if hollow else color,
                markeredgecolor=color, markeredgewidth=1.2, zorder=3 + i)

    ax.set_xlabel("Per-source attack rate (Mbps)")
    ax.set_ylabel("Evasion success rate")
    ax.set_ylim(-0.05, 1.05)
    ax.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])

    rates = [rate for _, rate in LADDER]
    ax.set_xticks(rates)
    ax.set_xlim(min(rates) - 0.6, max(rates) + 0.6)

    # แถวป้ายที่สองใต้แกน x บอกจำนวนผู้โจมตีที่สอดคล้องกับแต่ละอัตรา เพื่อให้ผู้อ่าน
    # เห็นว่าอัตราต่ำกว่าหมายถึงเครื่องมากกว่า ไม่ใช่กำลังโจมตีที่น้อยลง
    n_by_rate = {rate: n for n, rate in LADDER}
    for rate in rates:
        ax.annotate(f"n={n_by_rate[rate]}", (rate, 0), xycoords=("data", "axes fraction"),
                    textcoords="offset points", xytext=(0, -22),
                    ha="center", va="top", fontsize=6, color=fs.MUTED)
    ax.tick_params(axis="x", pad=14)

    # legend ต้องออกไปอยู่นอกกรอบ - วางในกรอบตรงไหนก็ทับเส้นที่ ESR = 1.00 หรือ 0.00
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.34), ncol=2,
              handlelength=1.8, columnspacing=1.1, borderaxespad=0.0)

    fig.tight_layout()
    written = fs.save(fig, outdir, "fig2_esr_vs_rate", formats)
    plt.close(fig)
    return written


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/lab7_evasion_summary.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    fs.setup()

    rows = fs.load(args.summary)
    series_points, none_power = build(rows)
    print_table(series_points, none_power)

    for p in render(series_points, args.outdir,
                     [f.strip() for f in args.formats.split(",") if f.strip()]):
        print(f"[fig2] เขียนแล้ว: {p}")


if __name__ == "__main__":
    main()
