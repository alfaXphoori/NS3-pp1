#!/usr/bin/env python3
"""
plot_fig1.py - Fig. 1: ผู้ใช้สุจริตเจออะไรเมื่อ DDoS มา และแต่ละแนวป้องกันเปลี่ยนมันแค่ไหน

รูปปฐมบทของเปเปอร์ ก่อนจะพูดถึงตัวชี้วัดสรุปใดๆ ต้องให้ผู้อ่านเห็นเส้นทางเวลาจริง
ก่อนว่า throughput และ delay ของผู้ใช้สุจริตเป็นอย่างไรระหว่างถูกโจมตี และการป้องกัน
แต่ละแบบ (ไม่มี / per-source threshold / aggregate / offline ML / closed loop) ดึงมัน
กลับมาได้มากน้อยเพียงใด

สถานการณ์: ddos6_{none,threshold,aggregate,ml,closedloop,twolevel_cl} - เงื่อนไข
โจมตีหนักที่สุด (ผู้โจมตี 6 เครื่อง) หนึ่งสถานการณ์ต่อหนึ่งแนวป้องกัน

**หมายเหตุเรื่องเส้น P**: แคมเปญ Stage B รอบแรกเก็บก่อนที่ตัวตรวจจับสองระดับจะมีอยู่
รูปนี้จึงเคยไม่มีเส้นของ P เซลล์ twolevel/twolevel_cl ถูกเติมภายหลังด้วยการรัน
`run_lab7_sweep.sh` ซ้ำโดยเปิด RESUME=1 ซึ่งข้ามคู่ (scenario, seed) เดิมทั้งหมด
ตัวเลขของห้าเส้นแรกจึงเป็นชุดเดียวกับที่เผยแพร่ไว้แล้วทุกหลัก

ทุกเส้นในรูปนี้ใช้โมเดล Stage B (results/p1/ids_model.txt) ตัวเดียวกัน รวมทั้ง P ด้วย
เพื่อให้ตัวแปรที่ต่างกันเหลือแค่ "สถาปัตยกรรมตัวตรวจจับ" ตัวเดียว - ไม่ใช่โมเดลที่
เทรนต้านทานอย่างที่แคมเปญ Stage C/D ใช้ ซึ่งไม่เกี่ยวในกลุ่มนี้เพราะไม่มีการหลบ

ข้อมูล: results/p1/lab7_timeseries.csv (หนึ่งแถวต่อหนึ่ง sample เวลาต่อหนึ่ง seed, n=30 seed
ต่อสถานการณ์)

ใช้งาน:
    python tools/plot_fig1.py
    python tools/plot_fig1.py --timeseries results/p1/lab7_timeseries.csv --outdir results/p1
"""
import argparse
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

# ลำดับตายตัวตามที่กำหนดไว้ในแผนการทดลอง - none ก่อนเสมอเพราะเป็นเส้นฐาน
SCENARIOS = {
    "ddos6_none": "none",
    "ddos6_threshold": "threshold",
    "ddos6_aggregate": "aggregate",
    "ddos6_ml": "ml",
    "ddos6_closedloop": "closedloop",
    "ddos6_twolevel_cl": "twolevel_cl",
}

# ช่วงเวลาที่ผู้โจมตี 6 เครื่องยิงจริงตามสคริปต์แคมเปญ ddos6_*
ATTACK_START, ATTACK_END = 10.0, 18.0


def load_series(path, scenario):
    """คืน dict: time_s -> {legit_mbps: [...], legit_delay_ms: [...]} ของสถานการณ์เดียว
    อ่านทีละแถวแทนที่จะโหลดทั้งไฟล์เป็น list ของ dict เพราะไฟล์นี้มี ~177k แถว"""
    by_time = defaultdict(lambda: {"legit_mbps": [], "legit_delay_ms": []})
    import csv
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["scenario"] != scenario:
                continue
            t = float(r["time_s"])
            by_time[t]["legit_mbps"].append(float(r["legit_mbps"]))
            by_time[t]["legit_delay_ms"].append(float(r["legit_delay_ms"]))
    return by_time


def build(path):
    """คืน dict: defense_key -> {times, mbps_mean, mbps_ci, delay_mean, delay_ci, n_seeds}"""
    out = {}
    for scenario, defense in SCENARIOS.items():
        by_time = load_series(path, scenario)
        if not by_time:
            raise SystemExit(f"[fig1] ไม่พบข้อมูลของสถานการณ์ {scenario} ใน {path}")
        times = sorted(by_time)
        mbps_mean, mbps_ci, delay_mean, delay_ci, n_seeds = [], [], [], [], 0
        for t in times:
            m, ci = fs.mean_ci(by_time[t]["legit_mbps"])
            mbps_mean.append(m)
            mbps_ci.append(ci)
            dm, dci = fs.mean_ci(by_time[t]["legit_delay_ms"])
            delay_mean.append(dm)
            delay_ci.append(dci)
            n_seeds = max(n_seeds, len(by_time[t]["legit_mbps"]))
        out[defense] = {"times": times, "mbps_mean": mbps_mean, "mbps_ci": mbps_ci,
                        "delay_mean": delay_mean, "delay_ci": delay_ci, "n_seeds": n_seeds}
    return out


def render(data, outdir, fmt_list):
    fs.setup()
    import matplotlib.pyplot as plt

    fig, (ax_a, ax_b) = plt.subplots(2, 1, figsize=(fs.IEEE_COL_W, 4.6), sharex=True,
                                     gridspec_kw={"hspace": 0.12})

    for ax in (ax_a, ax_b):
        fs.style_axis(ax)
        # แรเงาช่วงที่ผู้โจมตียิงจริง วางไว้หลังสุด (zorder=0) ไม่ให้บังเส้นข้อมูล
        ax.axvspan(ATTACK_START, ATTACK_END, color="#808080", alpha=0.08,
                   zorder=0, linewidth=0)

    # P (twolevel_cl) ให้ผลตรงกับ B3-cl (closedloop) แบบ bit-for-bit ทุก seed ทุกคอลัมน์
    # ในทุกสถานการณ์ของแคมเปญนี้ - ไม่มีการหลบ โมเดลรายต้นทางจึงเห็นผู้โจมตีอยู่แล้ว
    # และตัวจุดชนวนระดับรวมไม่เปลี่ยนอะไร เส้นสองเส้นนี้จึงทับกันสนิท
    #
    # วาดทั้งคู่แต่เหลื่อมตำแหน่ง marker กัน (offset ครึ่งช่วง) ทั้งสองเส้นจึงอ่านออก
    # โดยไม่ต้องขยับข้อมูล และไม่หลอกว่าเป็นสองวิถีที่ต่างกัน
    MARKER_OFFSET = {"twolevel_cl": 0.5}

    for defense in SCENARIOS.values():
        d = data[defense]
        color = fs.DEFENSE_COLOR[defense]
        marker = fs.DEFENSE_MARKER[defense]
        label = fs.DEFENSE_LABEL[defense]
        # markevery ~ 9 ทำให้ได้ราว 8-10 จุด markerต่อเส้นจาก 81 sample จุด - ถี่กว่านี้
        # marker จะทับกันจนอ่านไม่ออก โดยเฉพาะตอนซ้อนหลายเส้นในแผงเดียว
        step = max(1, round(len(d["times"]) / 9))
        off = int(step * MARKER_OFFSET.get(defense, 0))
        markevery = (off, step)
        # B0 ทับกับเส้นอื่นจนมองไม่เห็น: วาดเป็นเส้นประและวางสูงกว่า (zorder) เส้นที่ทับกัน
        ls, z = ("--", 4) if defense == "none" else ("-", 2)

        mbps_lo = [m - c for m, c in zip(d["mbps_mean"], d["mbps_ci"])]
        mbps_hi = [m + c for m, c in zip(d["mbps_mean"], d["mbps_ci"])]
        ax_a.fill_between(d["times"], mbps_lo, mbps_hi, color=color, alpha=0.15,
                          linewidth=0, zorder=1)
        ax_a.plot(d["times"], d["mbps_mean"], ls, marker=marker, markevery=markevery,
                  color=color, label=label, zorder=z)

        delay_lo = [m - c for m, c in zip(d["delay_mean"], d["delay_ci"])]
        delay_hi = [m + c for m, c in zip(d["delay_mean"], d["delay_ci"])]
        ax_b.fill_between(d["times"], delay_lo, delay_hi, color=color, alpha=0.15,
                          linewidth=0, zorder=1)
        ax_b.plot(d["times"], d["delay_mean"], ls, marker=marker, markevery=markevery,
                  color=color, label=label, zorder=z)

    ax_a.set_ylabel("Legitimate throughput (Mbps)", color=fs.INK)
    ax_b.set_ylabel("Legitimate mean delay (ms)", color=fs.INK)
    ax_b.set_xlabel("Time (s)", color=fs.INK)

    # ข้อเท็จจริงที่รูปเองบอกไม่ได้: สองเส้นนี้ไม่ได้แค่ใกล้กัน แต่เท่ากันทุกหลักทุก seed
    # ถ้าไม่เขียนไว้ ผู้อ่านจะนึกว่าเส้นหนึ่งถูกอีกเส้นบัง
    ax_b.text(0.5, -0.32, "Two-level+loop lies on Forest+loop: the original model has no $\\tau_{\\mathrm{low}}$,\n"
              "so the two-level trigger cannot change anything in this campaign.",
              transform=ax_b.transAxes, ha="center", va="top",
              fontsize=6, color=fs.MUTED, linespacing=1.4)

    # ป้าย "attack" ติดแค่แผงบน แผงล่างมีแรเงาเดียวกันอยู่แล้วผู้อ่านเชื่อมเองได้
    ax_a.text((ATTACK_START + ATTACK_END) / 2, 0.97, "attack",
              transform=ax_a.get_xaxis_transform(), ha="center", va="top",
              fontsize=6.5, color=fs.MUTED)

    # legend เดียวของทั้งรูป วางบนสุดเพื่อไม่ให้บังเส้นข้อมูลทั้งสองแผง
    # ยึดกับ ax_a ไม่ใช่กับ figure เพราะ bbox ของ figure ทำให้เกิดช่องว่างกว้าง
    # ระหว่าง legend กับกรอบกราฟเมื่อเซฟด้วย bbox_inches='tight'
    handles, labels = ax_a.get_legend_handles_labels()
    ax_a.legend(handles, labels, loc="lower center",
                bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=False,
                fontsize=6.5, columnspacing=1.2, handletextpad=0.5,
                borderaxespad=0.0)

    fs.save(fig, outdir, "fig1_legit_timeseries", fmt_list)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeseries", default="results/p1/lab7_timeseries.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    # ระบุให้ชัดว่าเส้นไหนใช้เกณฑ์สเกลไหน มิฉะนั้นคนอ่านจะเทียบ threshold ข้ามสเกลกัน
    print("[fig1] ทุกเส้นใช้โมเดล Stage B ตัวเดียวกัน · เกณฑ์รายต้นทาง 1000 pps "
          "ยกเว้น twolevel_cl ที่ระดับ 1 ตัดสินจากอัตรารวมจึงใช้ 3000 pps")

    data = build(args.timeseries)

    fmt_list = [f.strip() for f in args.formats.split(",") if f.strip()]
    render(data, args.outdir, fmt_list)

    print(f"\n{'scenario':<20}{'defense':<12}{'final Mbps':>12}"
          f"{'peak delay (ms)':>18}{'n seeds':>10}")
    for scenario, defense in SCENARIOS.items():
        d = data[defense]
        final_mbps = d["mbps_mean"][-1]
        peak_delay = max(d["delay_mean"])
        print(f"{scenario:<20}{defense:<12}{final_mbps:>12.3f}"
              f"{peak_delay:>18.3f}{d['n_seeds']:>10}")

    for ext in fmt_list:
        print(f"[fig1] เขียนแล้ว: {args.outdir}/fig1_legit_timeseries.{ext}")


if __name__ == "__main__":
    main()
