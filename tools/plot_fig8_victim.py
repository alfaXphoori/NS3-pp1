#!/usr/bin/env python3
"""
plot_fig8_victim.py - Fig. 8: ผลต่าง CDR แบบ paired ของ Two-level (บน core) เทียบกับ FQ ที่ตำแหน่งต่างๆ (forest plot)

แต่ละกลุ่ม = หนึ่งสถานการณ์ผู้โจมตี  แต่ละแถว = หนึ่งการเปรียบเทียบ X (สี/marker คงที่ต่อการเปรียบเทียบ)
แกน x = ผลต่าง CDR แบบ paired "Two-level - X" (ลบ = Two-level ให้บริการผู้ใช้ดีกว่า)
จุด = mean, เส้น = 95% CI (n = 30 seeds, victim link 10 Mb/s)  แถบเทา = parity margin +-0.02
ค่าของแถว R7-7 พิมพ์กำกับข้างจุด เพราะเล็กจนอ่านจากแกนไม่ได้

ข้อมูล (parse ด้วย regex ไม่ฮาร์ดโค้ด):
  results/p1/p1_round7_rules.txt  บล็อก "== R7-3 victim capacity"  (FQ-CoDel, FQ-host บน core)
  results/p1/p1_round7_r76.txt    pablip-sfqhost (FQ-host บน victim link)
  results/p1/p1_round7_r77.txt    FQ-host บนทั้งสอง link

ใช้งาน:
    PYTHONPATH=tools PYTHONIOENCODING=utf-8 python tools/plot_fig8_victim.py
    python tools/plot_fig8_victim.py --outdir scratch/figs
"""
import argparse
import os
import re
from decimal import ROUND_HALF_UP, Decimal

import figstyle as fs

SCENARIOS = [("evade", "Evasion 6×10"), ("split15", "Split+mimicry 15×4"), ("finplain", "Attack in crowd 3×10")]
# (key, legend label, marker) ลำดับตายตัว สี = Queueing family (ochre) ทั้งหมด
COMPARISONS = [
    ("r73_fq", "FQ-CoDel on core (R7-3)", "D"),
    ("r73_fqhost", "FQ-host on core (R7-3)", "o"),
    ("r76", "FQ-host on victim link (R7-6)", "s"),
    ("r77", "FQ-host on both links (R7-7)", "^"),
]
PARITY = 0.02
OCHRE = fs.FAMILY_STYLE["Queueing"][0]   # all four comparators are Queueing-family; filled = R7-3, hollow = R7-6/R7-7
NUM = r"([+-]\d+\.\d+) \[([+-]\d+\.\d+), ([+-]\d+\.\d+)\]"


def _read(path):
    if not os.path.exists(path):
        raise SystemExit(f"[fig8] ไม่พบไฟล์ข้อมูล {path}")
    with open(path, encoding="utf-8") as f:
        return f.read()


def _triple(m, i):
    return tuple(float(m.group(k)) for k in (i, i + 1, i + 2))


def parse(rules, r76, r77):
    data = {}
    txt = _read(rules)
    head = txt.find("== R7-3 victim capacity")
    if head < 0:
        raise SystemExit(f"[fig8] ไม่พบบล็อก R7-3 ใน {rules}")
    block = txt[head:].split("\n\n")[0]
    for scen, _ in SCENARIOS:
        m = re.search(rf"^\s*{scen}\s+pablip-fq {NUM} \| pablip-fqhost {NUM}", block, re.M)
        if not m:
            raise SystemExit(f"[fig8] ไม่พบแถว R7-3 ของ {scen} ใน {rules}")
        data[(scen, "r73_fq")] = _triple(m, 1)
        data[(scen, "r73_fqhost")] = _triple(m, 4)
    t76, t77 = _read(r76), _read(r77)
    for scen, _ in SCENARIOS:
        m = re.search(rf"^\s*{scen}\s+pablip-sfqhost\s+{NUM}", t76, re.M)
        if not m:
            raise SystemExit(f"[fig8] ไม่พบแถว pablip-sfqhost ของ {scen} ใน {r76}")
        data[(scen, "r76")] = _triple(m, 1)
        m = re.search(rf"^\s*{scen}\s+{NUM}", t77, re.M)
        if not m:
            raise SystemExit(f"[fig8] ไม่พบแถวของ {scen} ใน {r77}")
        data[(scen, "r77")] = _triple(m, 1)
    return data


def fmt3(v):
    """3 ทศนิยมแบบปัดครึ่งขึ้น (ค่าในไฟล์มี 4 ตำแหน่ง float ปัด -0.0545 เป็น -0.054 ซึ่งผิดความคาดหมาย)"""
    return f"{Decimal(f'{v:.4f}').quantize(Decimal('0.001'), rounding=ROUND_HALF_UP):+}"


def render(data, outdir):
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    fs.setup(8)
    fig, ax = plt.subplots(figsize=(2.82, 2.85))
    fig.subplots_adjust(left=0.20, right=0.985, top=0.99, bottom=0.39)
    fs.style_axis(ax)
    ax.grid(False, axis="y")
    ax.tick_params(labelsize=7)

    GAP = 0.7
    ytick, ylab, y = [], [], 0.0
    for gi, (scen, name) in enumerate(SCENARIOS):
        ys = []
        for ci, (key, label, mk) in enumerate(COMPARISONS):
            m, lo, hi = data[(scen, key)]
            col = OCHRE
            fill = col if key.startswith("r73") else "white"
            ax.plot([lo, hi], [y, y], color=col, lw=1.0, solid_capstyle="butt", zorder=3)
            ax.plot([lo, lo, hi, hi], [y - .12, y + .12, y + .12, y - .12], alpha=0)  # keep limits honest
            ax.plot(m, y, marker=mk, ms=4.6, color=col, mfc=fill, mec=col, mew=1.0, ls="none", zorder=4)
            if key == "r77":
                if hi > 0:
                    ax.annotate(fmt3(m), (hi, y), xytext=(3, 0), textcoords="offset points",
                                ha="left", va="center", fontsize=7, color=fs.INK)
                else:
                    ax.annotate(fmt3(m).replace("-", "−"), (lo, y), xytext=(-3, 0), textcoords="offset points",
                                ha="right", va="center", fontsize=7, color=fs.INK)
            print(f"{name.replace('×', 'x'):<24} {label:<32} {m:+.4f} [{lo:+.4f}, {hi:+.4f}]")
            ys.append(y)
            y += 1.0
        ytick.append(sum(ys) / len(ys))
        ylab.append(name)
        if gi < len(SCENARIOS) - 1:
            ax.axhline(y - 0.5 + GAP / 2, color=fs.GRID, lw=0.6, zorder=1)
        y += GAP
    ax.set_ylim(y - GAP + 0.5, -0.7)
    ax.set_yticks(ytick)
    ax.set_yticklabels(ylab, fontsize=7, color=fs.INK)
    ax.tick_params(axis="y", length=0)

    ax.axvspan(-PARITY, PARITY, color=fs.GRID, alpha=0.6, lw=0, zorder=0)
    ax.axvline(0, color=fs.INK, lw=0.9, zorder=2)
    ax.set_xlim(-0.42, 0.075)
    ax.set_xlabel("Paired CDR difference, Two-level − X", fontsize=7, color=fs.INK)

    handles = [Line2D([], [], marker=mk, ms=4.6, color=OCHRE, mfc=OCHRE if key.startswith("r73") else "white",
                      mew=1.0, lw=1.0, label=lab)
               for key, lab, mk in COMPARISONS]
    handles.append(Patch(facecolor=fs.GRID, alpha=0.6, label=f"parity margin (±{PARITY:.2f})"))
    fig.legend(handles=handles, loc="lower center", ncol=1, fontsize=7, bbox_to_anchor=(0.55, -0.01),
               handletextpad=0.5, labelspacing=0.25)
    fs.save(fig, outdir, "fig8_victim_contrasts", formats=("pdf",))
    fig.savefig(f"{outdir}/fig8_victim_contrasts.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", default="results/p1/p1_round7_rules.txt")
    ap.add_argument("--r76", default="results/p1/p1_round7_r76.txt")
    ap.add_argument("--r77", default="results/p1/p1_round7_r77.txt")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    data = parse(args.rules, args.r76, args.r77)
    render(data, args.outdir)
    print(f"[fig8] เขียนแล้ว: {args.outdir}/fig8_victim_contrasts.pdf")


if __name__ == "__main__":
    main()
