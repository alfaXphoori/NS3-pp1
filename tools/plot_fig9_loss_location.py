#!/usr/bin/env python3
"""
plot_fig9_loss_location.py - Fig. 9: ตำแหน่งที่ None ทำให้แพ็กเก็ตสุจริตหาย กับขนาดของความต่าง CDR (R7-7)

แผง (a) = แท่งซ้อน 100% ต่อหนึ่งสถานการณ์: สัดส่วนแพ็กเก็ตสุจริตที่ None ทำหาย ที่ core queue เทียบกับ downstream (victim link)
แผง (b) = แกน x = สัดส่วน downstream ของการสูญเสียของ None (%)
          แกน y = ผลต่าง CDR แบบ paired ของ R7-7 (Two-level บน core ลบ FQ-host บนทั้งสองลิงก์) พร้อม whisker 95% CI
          เส้นศูนย์ + แถบ parity -0.02..+0.02  ค่าลบ = Two-level มี CDR ต่ำกว่า (ดีกว่า)
          มีเพียงสามสถานการณ์ จึงเป็นการดูแนวโน้มเชิงสมมติฐาน ไม่ fit เส้น

ข้อมูล: results/p1/p1_round7_r77.txt (parse ด้วย regex ไม่ hardcode ตัวเลข)

ใช้งาน:
    PYTHONPATH=tools PYTHONIOENCODING=utf-8 python tools/plot_fig9_loss_location.py
    python tools/plot_fig9_loss_location.py --r77 results/p1/p1_round7_r77.txt --outdir papers/paper1/figs
"""
import argparse
import os
import re

import figstyle as fs

# (scenario ใน r77.txt, ชื่อเต็มบนแกน, ชื่อสั้นใน (b)) ลำดับบนลงล่างใน (a)
SCENARIOS = [
    ("evade", "Evasion 6×10", "Evasion"),
    ("split15", "Split+mimicry 15×4", "Split+mimicry"),
    ("finplain", "Attack in crowd 3×10", "Crowd"),
]
PARITY = 0.02   # แถบ parity ±0.02 ของ CDR

LOSS_RE = re.compile(r"r7v_(\w+?)_none:\s*lost\s+([\d.]+)\s+pkts/run,\s*at core queue\s+([\d.]+)\s*\(([\d.]+)%\),"
                     r"\s*downstream\s+([\d.]+)%")
DIFF_RE = re.compile(r"^\s*(\w+)\s+([+-][\d.]+)\s+\[([+-][\d.]+),\s*([+-][\d.]+)\]")


def parse(path):
    if not os.path.exists(path):
        raise SystemExit(f"[fig9] ไม่พบไฟล์ {path}")
    loss, diff = {}, {}
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for m in LOSS_RE.finditer(text):
        loss[m.group(1)] = dict(lost=float(m.group(2)), core=float(m.group(4)), down=float(m.group(5)))
    in_r77 = False
    for line in text.splitlines():
        if line.startswith("== "):
            in_r77 = line.startswith("== R7-7: paired CDR difference")
            continue
        m = DIFF_RE.match(line) if in_r77 else None
        if m:
            diff[m.group(1)] = (float(m.group(2)), float(m.group(3)), float(m.group(4)))
    rows = []
    for scen, name, short in SCENARIOS:
        if scen not in loss:
            raise SystemExit(f"[fig9] ไม่พบบรรทัด 'where None loses' ของ {scen!r} ใน {path}")
        if scen not in diff:
            raise SystemExit(f"[fig9] ไม่พบบรรทัด R7-7 paired difference ของ {scen!r} ใน {path}")
        rows.append(dict(scen=scen, name=name, short=short, **loss[scen],
                         d=diff[scen][0], lo=diff[scen][1], hi=diff[scen][2]))
    return rows


def render(rows, outdir):
    import matplotlib.pyplot as plt
    fs.setup(8)
    fig = plt.figure(figsize=(fs.IEEE_COL_W, 2.3))
    axa = fig.add_axes([0.235, 0.36, 0.285, 0.58])
    axb = fig.add_axes([0.745, 0.36, 0.245, 0.58])
    for ax in (axa, axb):
        fs.style_axis(ax)
        ax.tick_params(labelsize=6.5)

    # (a) แท่งซ้อน 100%
    ys = list(range(len(rows)))[::-1]
    for y, r in zip(ys, rows):
        axa.barh(y, r["core"], height=0.58, color=fs.SEQUENTIAL[3], edgecolor="white", linewidth=0.6,
                 label="Core queue")
        axa.barh(y, r["down"], left=r["core"], height=0.58, color=fs.SEQUENTIAL[0], edgecolor=fs.SEQUENTIAL[4],
                 hatch="////", linewidth=0.6, label="Downstream (victim link)")
        # ป้ายกำกับ: เปอร์เซ็นต์ในส่วนที่กว้างพอ ส่วนแคบ (<10%) วางเหนือแท่ง
        if r["core"] >= 25:
            axa.text(r["core"] / 2, y, f"{r['core']:.1f}%", ha="center", va="center", fontsize=6.2, color="white")
        if r["down"] >= 25:
            axa.text(r["core"] + r["down"] / 2, y, f"{r['down']:.1f}%", ha="center", va="center", fontsize=6.2,
                     color=fs.INK, bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none", alpha=0.85))
        else:
            axa.text(100, y + 0.40, f"{r['down']:.1f}%", ha="right", va="bottom", fontsize=6.2, color=fs.INK)
    axa.set_yticks(ys)
    axa.set_yticklabels([r["name"].replace(" ", "\n", 1) for r in rows], fontsize=6.5, color=fs.INK)
    axa.set_xlim(0, 100)
    axa.set_ylim(-0.6, len(rows) - 0.25)
    axa.set_xlabel("Share of None's lost\nlegit. packets (%)", fontsize=7, color=fs.INK)
    axa.xaxis.set_major_locator(plt.MultipleLocator(25))
    axa.grid(False, axis="y")
    h, l = axa.get_legend_handles_labels()
    fig.legend(h[:2], l[:2], loc="lower center", bbox_to_anchor=(0.5, -0.02), ncol=2, fontsize=6.2,
               handlelength=1.4, columnspacing=1.2)

    # (b) scatter
    axb.axhspan(-PARITY, PARITY, color=fs.GRID, alpha=0.7, lw=0, zorder=1)
    axb.axhline(0, color=fs.MUTED, lw=0.8, zorder=2)
    offs = {"evade": (5, -2, "left", "center"), "split15": (0, -14, "center", "top"),
            "finplain": (0, -14, "center", "top")}
    for r in rows:
        axb.errorbar(r["down"], r["d"], yerr=[[r["d"] - r["lo"]], [r["hi"] - r["d"]]], fmt="o", ms=4.5,
                     color=fs.CATEGORICAL[0], ecolor=fs.CATEGORICAL[0], elinewidth=0.9, capsize=2, capthick=0.9,
                     zorder=3)
        dx, dy, ha, va = offs[r["scen"]]
        axb.annotate(r["short"].replace("+", "+\n"), (r["down"], r["d"]), xytext=(dx, dy),
                     textcoords="offset points", ha=ha, va=va, fontsize=6.2, color=fs.INK, zorder=4,
                     bbox=dict(boxstyle="square,pad=0.08", fc="white", ec="none", alpha=0.85) if r["scen"] == "evade" else None)
    axb.text(98, PARITY + 0.004, "parity ±0.02", ha="right", va="bottom", fontsize=6.2, color=fs.MUTED)
    axb.set_xlim(-8, 100)
    axb.set_ylim(-0.105, 0.045)
    axb.set_xlabel("Downstream share\nof None's loss (%)", fontsize=7, color=fs.INK)
    axb.set_ylabel("Paired CDR diff.\n(Two-level − FQ-host)", fontsize=7, color=fs.INK)
    axb.xaxis.set_major_locator(plt.MultipleLocator(25))

    # panel labels at the top-left of each panel (above the axes, left of the tick labels)
    fig.text(0.005, 0.985, "(a)", ha="left", va="top", fontsize=7.5, fontweight="bold", color=fs.INK)
    fig.text(0.575, 0.985, "(b)", ha="left", va="top", fontsize=7.5, fontweight="bold", color=fs.INK)

    fs.save(fig, outdir, "fig9_loss_location", formats=("pdf",))
    fig.savefig(f"{outdir}/fig9_loss_location.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--r77", default="results/p1/p1_round7_r77.txt")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    rows = parse(args.r77)
    for r in rows:
        print(f"{r['name'].replace('×', 'x'):<24} lost={r['lost']:9.1f} pkts/run  core={r['core']:.1f}%  "
              f"down={r['down']:.1f}%  dCDR={r['d']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}]")
    render(rows, args.outdir)
    print(f"[fig9] เขียนแล้ว: {args.outdir}/fig9_loss_location.pdf")


if __name__ == "__main__":
    main()
