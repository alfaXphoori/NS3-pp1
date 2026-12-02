#!/usr/bin/env python3
"""
plot_fig5.py - Fig. 5: ablation ของธงหลบเลี่ยงสามตัว (RQ3b)

ผู้โจมตีมีสวิตช์หลบเลี่ยงอิสระสามตัว - ปลอมขนาดแพ็กเก็ต (evade_size), กระจายพอร์ต
ปลายทาง (evade_port), และปั้นรูปแบบ on/off ให้เหมือนผู้ใช้จริง (evade_shape) - แคมเปญ
รัน 2^3 = 8 ชุดครบ สิ่งที่รูปนี้ต้องทำให้เห็นชัดคือ: มีแค่บาง *ชุดรวม* เท่านั้นที่หลบได้จริง
การปลอมขนาดแพ็กเก็ตกลับ "แพ้ทาง" (ยิ่งใช้ยิ่งถูกจับง่ายขึ้น), และตัวตรวจจับสองระดับปิดช่อง
ที่ชนะทุกระบบอื่นได้

ทุกฉากอยู่ที่ผู้โจมตี 6 เครื่อง x 10 Mbps คงที่ เพื่อแยกผลของ "การปั้นรูปแบบ" ออกจาก
ผลของ "การกระจายตัว" (จำนวนเครื่อง/อัตรา) ซึ่งเป็นเรื่องคนละเรื่องกัน

**รูปนี้กว้างเต็มสองคอลัมน์ (fs.IEEE_FULL_W) ไม่ใช่คอลัมน์เดียว** เพราะมี 8 กลุ่ม x 6
ชุดข้อมูล ถ้าบีบลงคอลัมน์เดียวแท่งจะบางจนอ่านไม่ออกและป้าย tick จะทับกัน

ข้อมูล: results/p1/lab7_evasion_summary.csv (ฉาก shapeB_s<S>p<P>h<H>_<suffix>)

**ตัวตนของแต่ละเส้นผูกกับ suffix ของชื่อฉาก ไม่ใช่คอลัมน์ defense** เพราะ
..._ml และ ..._mladv ทั้งคู่มี defense == "ml" เหมือนกัน (โมเดลคนละตัวที่โหลดเข้ามา)
ถ้า key ด้วยคอลัมน์ defense จะเอาสองระบบที่ต่างกันมารวมกันอย่างเงียบๆ

ใช้งาน:
    python tools/plot_fig5.py
    python tools/plot_fig5.py --summary results/p1/lab7_evasion_summary.csv --outdir results/p1
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

# ---------------------------------------------------------------------------
# ตัวตนของแต่ละเส้น: ผูกกับ suffix ของชื่อฉาก ตามลำดับตายตัวของ fs.CATEGORICAL
# ---------------------------------------------------------------------------
SUFFIXES = ["ml", "mladv", "cladv", "aggregate", "twolevel", "twolevelcl"]
LABEL = {
    "ml":         "Forest (original)",
    "mladv":      "Forest (retrained)",
    "cladv":      "Forest+loop",
    "aggregate":  "Flag-all",
    "twolevel":   "Two-level",
    "twolevelcl": "Two-level+loop",
}
COLOR = dict(zip(SUFFIXES, fs.CATEGORICAL))
# ลาย hatch คนละแบบต่อเส้น เพราะสีอย่างเดียวไม่พอสำหรับพิมพ์ขาวดำ
HATCH = dict(zip(SUFFIXES, ["//", "\\\\", "xx", "..", "++", "OO"]))

# ลำดับ 8 กลุ่ม: เรียงตามจำนวนธงที่เปิด แล้วตาม (size, port, shape)
COMBOS = [
    (0, 0, 0), (0, 0, 1), (0, 1, 0), (1, 0, 0),
    (0, 1, 1), (1, 0, 1), (1, 1, 0), (1, 1, 1),
]
# ชุดที่เปเปอร์ชี้เฉพาะ: port + shape เปิด, size ปิด (s0 p1 h1) = "-PH"
HIGHLIGHT_COMBO = (0, 1, 1)
MIN_N = 30


def tick_label(combo):
    """ป้าย tick สามตัวอักษรกะทัดรัด: S/P/H = เปิด, '-' = ปิด"""
    s, p, h = combo
    return ("S" if s else "-") + ("P" if p else "-") + ("H" if h else "-")


def scenario_name(combo, suffix):
    s, p, h = combo
    return f"shapeB_s{s}p{p}h{h}_{suffix}"


def build(sc):
    """คืนตาราง cell[(combo, suffix)] = dict(esr, lo, hi, n, atk_mbps)
    พร้อมตรวจว่าครบทุกช่องและมี n >= MIN_N มิฉะนั้นหยุดทันที"""
    cells = {}
    for combo in COMBOS:
        for suffix in SUFFIXES:
            name = scenario_name(combo, suffix)
            rows = sc.get(name)
            if not rows:
                raise SystemExit(f"[fig5] ไม่พบฉาก {name} ในไฟล์สรุป - "
                                 "หยุดก่อนวาดรูปที่ขาดข้อมูล")
            e, lo, hi, n = fs.esr(rows)
            if n < MIN_N:
                raise SystemExit(f"[fig5] ฉาก {name} มี n={n} < {MIN_N} เมล็ด - "
                                 "ไม่พอสำหรับช่วงเชื่อมั่นที่เชื่อถือได้")
            atk_tp = fs.col(rows, "attack_throughput_mbps")
            atk_mean = sum(atk_tp) / len(atk_tp) if atk_tp else float("nan")
            cells[(combo, suffix)] = {
                "esr": e, "lo": lo, "hi": hi, "n": n, "atk_mbps": atk_mean,
            }
    return cells


# ป้ายสั้นสำหรับแกนของ heatmap - ป้ายเต็มยาวเกินไปสำหรับคอลัมน์เดียว
SHORT_LABEL = {
    "ml":         "Forest (original)",
    "mladv":      "Forest (retrained)",
    "cladv":      "Forest+loop",
    "aggregate":  "Flag-all",
    "twolevel":   "Two-level",
    "twolevelcl": "Two-level+loop",
}


def render(cells, outdir, fmt_list):
    """วาดเป็น heatmap ไม่ใช่กราฟแท่งกลุ่ม

    เหตุผล: 6 ใน 8 ชุดธงให้ ESR = 0.00 ทุกตัวป้องกัน กราฟแท่งจึงกลายเป็นกลุ่มว่าง
    หกกลุ่มที่มองไม่เห็นอะไรเลย (แท่งสูงศูนย์ไม่มีพื้นที่ให้เห็นสีหรือลาย) และยัง
    กินพื้นที่เต็มสองคอลัมน์เพื่อแสดงความว่าง heatmap แสดงเมทริกซ์ที่เบาบางแบบนี้
    ได้ครบในคอลัมน์เดียว โดยตัวเลขในทุกช่องทำให้ไม่ต้องพึ่งสีในการอ่านค่า
    """
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap
    from matplotlib.patches import Rectangle

    fs.setup()
    # ESR เป็น "ปริมาณ" จึงต้องใช้ ramp เฉดเดียวไล่อ่อนไปเข้ม ไม่ใช่ชุดสี categorical
    cmap = LinearSegmentedColormap.from_list("esr", ["#ffffff"] + fs.SEQUENTIAL)

    fig, ax = plt.subplots(figsize=(fs.IEEE_COL_W, 2.45))

    nrow, ncol = len(SUFFIXES), len(COMBOS)
    for ri, suffix in enumerate(SUFFIXES):
        for ci, combo in enumerate(COMBOS):
            c = cells[(combo, suffix)]
            v = c["esr"]
            ax.add_patch(Rectangle((ci, nrow - 1 - ri), 1, 1,
                                   facecolor=cmap(v), edgecolor="white",
                                   linewidth=0.8, zorder=1))
            # ตัวเลขในทุกช่อง: สีขาวบนพื้นเข้ม สีหมึกบนพื้นอ่อน
            ax.text(ci + 0.5, nrow - 1 - ri + 0.5, f"{v:.2f}",
                    ha="center", va="center", fontsize=5.6, zorder=2,
                    color="white" if v > 0.55 else fs.INK)

    # กรอบเน้นคอลัมน์ที่เปเปอร์ชี้เฉพาะ - วาดทับเส้นกริดของช่อง จึงต้อง zorder สูงสุด
    hi = COMBOS.index(HIGHLIGHT_COMBO)
    ax.add_patch(Rectangle((hi, 0), 1, nrow, facecolor="none",
                           edgecolor=fs.CATEGORICAL[1], linewidth=1.4, zorder=3))

    ax.set_xlim(0, ncol)
    ax.set_ylim(0, nrow)
    ax.set_xticks([i + 0.5 for i in range(ncol)])
    ax.set_xticklabels([tick_label(c) for c in COMBOS], fontsize=6.5)
    ax.set_yticks([nrow - 1 - i + 0.5 for i in range(nrow)])
    ax.set_yticklabels([SHORT_LABEL[s] for s in SUFFIXES], fontsize=6.5)
    ax.tick_params(length=0, colors=fs.MUTED)
    for lbl in ax.get_xticklabels() + ax.get_yticklabels():
        lbl.set_color(fs.INK)
    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_visible(False)
    ax.set_xlabel("Evasion flag combination", color=fs.INK, labelpad=2)

    # annotation_clip=False จำเป็น เพราะข้อความอยู่เหนือขอบบนของ axes
    ax.annotate("port + shape, no size spoof", (hi + 0.5, nrow + 0.14),
                ha="center", va="bottom", fontsize=6, style="italic",
                color=fs.CATEGORICAL[1], annotation_clip=False)
    ax.text(0.5, -0.30, "cell = evasion success rate (n = 30)  ·  "
            "S = size, P = port, H = shape",
            transform=ax.transAxes, ha="center", va="top", fontsize=6,
            color=fs.MUTED)

    written = fs.save(fig, outdir, "fig5_evasion_ablation", fmt_list)
    plt.close(fig)
    return written


def print_table(cells):
    print(f"{'combo':<6}{'suffix':<12}{'S':>2}{'P':>2}{'H':>2}"
          f"{'ESR':>8}{'95% Wilson':>18}{'n':>5}{'atk Mbps':>10}")
    for combo in COMBOS:
        s, p, h = combo
        for suffix in SUFFIXES:
            c = cells[(combo, suffix)]
            print(f"{tick_label(combo):<6}{suffix:<12}{s:>2}{p:>2}{h:>2}"
                  f"{c['esr']:>8.2f}   [{c['lo']:.2f}, {c['hi']:.2f}]{c['n']:>5}"
                  f"{c['atk_mbps']:>10.2f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/lab7_evasion_summary.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    sc = fs.by_scenario(fs.load(args.summary))
    cells = build(sc)

    print_table(cells)

    for p in render(cells, args.outdir,
                    [f.strip() for f in args.formats.split(",") if f.strip()]):
        print(f"[fig5] เขียนแล้ว: {p}")


if __name__ == "__main__":
    main()
