#!/usr/bin/env python3
"""
plot_fig12_ood.py - Fig. 12: heatmap ของสถานการณ์นอก grid (ood1-ood10) จากเซลล์ของรอบ 7

สองแผงใช้แกนสถานการณ์ร่วมกัน (x = ood1 ... ood10, จำนวนผู้โจมตี x อัตราอยู่ใน caption)
(a) ESR (สัดส่วนการรันที่ไม่มี alert เลย) ของ design ใน OOD_ESR  สี 0-1
(b) ทราฟฟิกโจมตีที่ผ่านไปถึงปลายทางเทียบกับ None ของ design ใน OOD_RATIO  สี 0-RATIO_CLIP
    ค่าที่เกิน RATIO_CLIP ถูกตัดสีที่ขอบบน (ตัวเลขในช่องยังเป็นค่าจริง)  † = evaded == 1
ค่าและรายชื่อ design/คำอธิบายสถานการณ์ import จาก make_round7_tables.py ให้ตรงกับตาราง tab:ood
(ESR จากคอลัมน์ esr, attack ratio จากคอลัมน์ attack_ratio_mean) ชื่อ design จาก figstyle.DESIGN_LABEL

ข้อมูล: results/p1/p1_round7_cells.csv (เขียนโดย p1_round7_analysis.py) เฉพาะ variant == main

ใช้งาน:
    PYTHONPATH=tools python tools/plot_fig12_ood.py
    PYTHONPATH=tools python tools/plot_fig12_ood.py --cells scratch/r7_pilot/p1_round7_cells.csv --outdir scratch/r7_pilot/figs
"""
import argparse
import os

import figstyle as fs
from make_round7_tables import OOD_DESC, OOD_ESR, OOD_RATIO

SCENARIOS = [f"ood{i}" for i in range(1, 11)]
RATIO_CLIP = 1.05  # ช่วงสีของ (b) = 0..1.05 (ค่าสูงสุดจริง 1.02 จึงไม่มีการตัดสี)
DARK_FRAC = 0.55   # สัดส่วนสีที่มืดพอจะเปลี่ยนตัวอักษรเป็นสีขาว


def num(s):
    s = (s or "").strip()
    return None if s == "" or s.lower() == "nan" else float(s)


def short_desc(s):
    """'25$\\times$2.4 plain' -> '25×2.4' (ตัวนับผู้โจมตี x อัตรา)"""
    w = OOD_DESC[s].split(" ")
    return w[0].replace("$\\times$", "×"), ("m" if any(x.startswith("mimicry") for x in w[1:]) else "c" if "constant" in w else "")


def build(rows):
    idx = {(r["variant"], r["scenario"], r["design"]): r for r in rows}
    esr, ratio = {}, {}
    for d in OOD_ESR:
        for s in SCENARIOS:
            r = idx.get(("main", s, d))
            esr[(d, s)] = (num(r["esr"]), r.get("evaded", "") not in ("", "0", "0.0")) if r else (None, False)
    for d in OOD_RATIO:
        for s in SCENARIOS:
            r = idx.get(("main", s, d))
            ratio[(d, s)] = (num(r["attack_ratio_mean"]), r.get("evaded", "") not in ("", "0", "0.0")) if r else (None, False)
    for name, cells in (("ESR", esr), ("attack ratio", ratio)):
        if all(v[0] is None for v in cells.values()):
            raise SystemExit(f"[fig12] ไม่พบค่า {name} ของ ood1-ood10 ใน CSV")
    return esr, ratio


def render(esr, ratio, outdir):
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.colors import LinearSegmentedColormap
    fs.setup(8)
    cmap = LinearSegmentedColormap.from_list("seq", fs.SEQUENTIAL)
    fig, axes = plt.subplots(1, 2, figsize=(fs.IEEE_FULL_W, 1.85), gridspec_kw={"wspace": 0.42})
    fig.subplots_adjust(left=0.105, right=0.985, top=0.97, bottom=0.30)
    # tick = oodN / attackers× / rate + m (mimicry) or c (constant) suffix
    xl = [s + chr(10) + short_desc(s)[0].split("×")[0] + "×" + chr(10) + short_desc(s)[0].split("×")[1] + short_desc(s)[1] for s in SCENARIOS]
    panels = [("(a)", esr, OOD_ESR, 1.0, "ESR", "{:.0f}"),
              ("(b)", ratio, OOD_RATIO, RATIO_CLIP, "Attack delivered relative to None", "{:.1f}")]
    for ax, (tag, cells, designs, vmax, cblabel, _) in zip(axes, panels):
        mat = np.array([[np.nan if cells[(d, s)][0] is None else cells[(d, s)][0] for s in SCENARIOS]
                        for d in designs])
        im = ax.imshow(np.clip(mat, 0, vmax), cmap=cmap, vmin=0, vmax=vmax, aspect="auto")
        for i, d in enumerate(designs):
            for j, s in enumerate(SCENARIOS):
                v, ev = cells[(d, s)]
                if v is None:
                    continue
                dark = min(v, vmax) / vmax > DARK_FRAC
                txt = f"{v:.2f}" + ("†" if tag == "(b)" and ev else "")
                ax.text(j, i, txt, ha="center", va="center", fontsize=6, color="white" if dark else fs.INK,
                        fontweight="normal")
        ax.set_xticks(range(len(SCENARIOS)), xl, fontsize=6)
        ax.set_yticks(range(len(designs)), [fs.DESIGN_LABEL[d] for d in designs], fontsize=6.5)
        ax.set_xticks(np.arange(-0.5, len(SCENARIOS), 1), minor=True)
        ax.set_yticks(np.arange(-0.5, len(designs), 1), minor=True)
        ax.grid(which="minor", color="white", linewidth=0.8)
        ax.tick_params(which="both", length=0)
        ax.tick_params(axis="y", pad=2)
        ax.tick_params(axis="x", pad=2)
        for sp in ax.spines.values():
            sp.set_visible(False)
        ax.text(-0.02, 1.0, tag, transform=ax.transAxes, ha="right", va="bottom", fontsize=7, fontweight="bold",
                color=fs.INK)
        cb = fig.colorbar(im, ax=ax, orientation="horizontal", fraction=0.06, pad=0.28, aspect=40)
        cb.set_label(cblabel, fontsize=6.5,
                     color=fs.INK, labelpad=1)
        cb.ax.tick_params(labelsize=6, length=2, width=0.5)
        cb.outline.set_visible(False)
    fs.save(fig, outdir, "fig12_ood_heatmap", formats=("pdf",))
    fig.savefig(f"{outdir}/fig12_ood_heatmap.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cells", default="results/p1/p1_round7_cells.csv")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    esr, ratio = build(fs.load(args.cells))
    for name, cells, designs in (("(a) ESR", esr, OOD_ESR), ("(b) attack ratio vs None", ratio, OOD_RATIO)):
        print(name)
        print("    " + f"{'':<18}" + " ".join(f"{s:>6}" for s in SCENARIOS))
        for d in designs:
            vals = " ".join("    --" if cells[(d, s)][0] is None else
                            f"{cells[(d, s)][0]:6.2f}" + ("*" if cells[(d, s)][1] else " ") for s in SCENARIOS)
            print(f"    {fs.DESIGN_LABEL[d]:<18}" + vals)
    print("    (* = evaded == 1)")
    print("[ticks] " + "; ".join(f"{s}={short_desc(s)[0]}{short_desc(s)[1]}" for s in SCENARIOS))
    t7 = ratio[("pablip", "ood7")]
    print(f"[sanity] Two-level ood7: ESR={esr[('pablip', 'ood7')][0]:.2f}, attack ratio={t7[0]:.2f}")
    print("[sanity] ood8 ESR (primary, rs2, rs10) = "
          + ", ".join(f"{esr[(d, 'ood8')][0]:.2f}" for d in ("b2ip", "pablip_rs2", "pablip_rs10")))
    for d in ("b2ip", "pablip_rs2", "pablip_rs10"):
        hi = [s for s in SCENARIOS if esr[(d, s)][0] is not None and esr[(d, s)][0] >= 0.5]
        print(f"[sanity] {fs.DESIGN_LABEL[d]}: ESR >= 0.5 on {hi}")
    render(esr, ratio, args.outdir)
    print(f"[fig12] เขียนแล้ว: {args.outdir}/fig12_ood_heatmap.pdf")


if __name__ == "__main__":
    main()
