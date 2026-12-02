#!/usr/bin/env python3
"""
plot_fig11_crowd.py - Fig. 11: สถานการณ์ crowd (flash crowd ของผู้ใช้สุจริต) จากเซลล์ของรอบ 7

สองแผงข้างกัน แกน x ร่วมกัน = 6 cell แบ่งเป็นสองบล็อก
  "20 users x 8 Mb/s": flash / finplain / finevade     "80 users x 2 Mb/s": flash80 / finplain80 / finevade80
แต่ละ cell มี design ทั้งหมดเรียงชิดกันตามแนวนอน (dodge) ชื่อจาก figstyle.DESIGN_LABEL
(a) CDR ในช่วงโจมตี (จุด + ครึ่งความกว้าง 95% CI)  (ไม่มี cell ใดถูก evade จึงไม่ใช้ marker กลวง)
(b) แพ็กเก็ตสุจริตที่ mitigation ทิ้งต่อหนึ่ง run (legit_drops_mit_mean) แกน y แบบ symlog (linthresh 10)
    ค่า 0 อยู่บนเส้นฐาน 0 ของแกน symlog จึงยังมองเห็น
pablipns มีเฉพาะ cell *80 (ข้ามเมื่อไม่มีใน cell นั้น)

ข้อมูล: results/p1/p1_round7_cells.csv (เขียนโดย p1_round7_analysis.py) เฉพาะ variant == main

ใช้งาน:
    PYTHONPATH=tools python tools/plot_fig11_crowd.py
    PYTHONPATH=tools python tools/plot_fig11_crowd.py --cells scratch/r7_pilot/p1_round7_cells.csv --outdir scratch/r7_pilot/figs
"""
import argparse
import os

import figstyle as fs

# (scenario ใน CSV, ชื่อ cell) แบ่งเป็นสองบล็อก
BLOCKS = [
    ("20 users × 8 Mb/s", [("flash", "Crowd only"), ("finplain", "Plain attack"), ("finevade", "Evading attack")]),
    ("80 users × 2 Mb/s", [("flash80", "Crowd only"), ("finplain80", "Plain attack"),
                           ("finevade80", "Evading attack")]),
]
DESIGNS = ["none", "fq", "fqhost", "hl1", "b2ip", "pablip", "pip", "pablipns"]
MSIZE = 4.5
EDGE_W = 1.1
CELL_W = 0.96          # ความกว้างรวมของ design ทั้งกลุ่มใน 1 cell (หน่วย = ระยะระหว่าง cell)
BLOCK_GAP = 0.3        # ช่องว่างเพิ่มระหว่างสองบล็อก
LINTHRESH = 10


def family_of(design):
    for fam, members in fs.DESIGN_FAMILY:
        if design in members:
            return fam
    raise SystemExit(f"[fig11] design {design!r} ไม่อยู่ใน DESIGN_FAMILY")


def style_of(design):
    color, fam_marker = fs.FAMILY_STYLE[family_of(design)]
    return color, fs.DESIGN_MARKER.get(design, fam_marker)


def marker_kw(design, evaded):
    color, mk = style_of(design)
    filled = mk not in ("x", "+", "X")
    return dict(marker=mk, markersize=MSIZE if mk not in ("x", "+") else MSIZE - 0.5,
                color=color, markerfacecolor=color if filled else "white",
                markeredgecolor=color, markeredgewidth=EDGE_W, linestyle="none")


def fnum(s):
    return float(s) if s not in ("", None) else None


def build(rows):
    data = {}
    for r in rows:
        if r["variant"] != "main" or r["design"] not in DESIGNS:
            continue
        data[(r["scenario"], r["design"])] = (
            fnum(r["cdr_mean"]), fnum(r["cdr_ci"]) or 0.0,
            fnum(r["legit_drops_mit_mean"]), fnum(r["legit_drops_mit_ci"]) or 0.0,
            r.get("evaded", "") not in ("", "0", "0.0"))
    for scen in [s for _, cells in BLOCKS for s, _ in cells]:
        if not any((scen, d) in data for d in DESIGNS):
            raise SystemExit(f"[fig11] ไม่พบ cell ของสถานการณ์ {scen!r} ใน CSV")
    return data


def positions():
    """{scenario: x กลาง cell}, และ x กลางของแต่ละบล็อก"""
    pos, centres, x = {}, [], 0.0
    for bi, (_, cells) in enumerate(BLOCKS):
        if bi:
            x += BLOCK_GAP
        first = x
        for scen, _ in cells:
            pos[scen] = x
            x += 1.0
        centres.append((first + x - 1.0) / 2)
    return pos, centres


def render(data, outdir):
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    fs.setup(8)
    fig, axes = plt.subplots(1, 2, figsize=(fs.IEEE_FULL_W, 2.45), gridspec_kw={"wspace": 0.16})
    fig.subplots_adjust(left=0.075, right=0.995, top=0.95, bottom=0.34)
    pos, centres = positions()
    step = CELL_W / (len(DESIGNS) - 1)
    for pi, ax in enumerate(axes):
        fs.style_axis(ax)
        for scen, cx in pos.items():
            for k, d in enumerate(DESIGNS):
                if (scen, d) not in data:
                    continue
                cdr, cci, dr, dci, ev = data[(scen, d)]
                x = cx + (k - (len(DESIGNS) - 1) / 2) * step
                kw = marker_kw(d, ev)
                if pi == 0:
                    ax.errorbar(x, cdr, yerr=cci, fmt="none", ecolor=kw["color"], elinewidth=0.7,
                                capsize=1.0, capthick=0.7, alpha=0.8, zorder=2)
                    ax.plot(x, cdr, zorder=4 if ev else 3, clip_on=False, **kw)
                else:
                    ax.plot(x, dr, zorder=4 if ev else 3, clip_on=False, **kw)
        ax.set_xticks(list(pos.values()))
        ax.set_xticklabels([lab.replace(" ", chr(10)) for _, cells in BLOCKS for _, lab in cells], fontsize=6.3, color=fs.INK)
        ax.tick_params(axis="x", length=0, pad=2)
        ax.tick_params(axis="y", labelsize=6.5)
        ax.set_xlim(-0.52, max(pos.values()) + 0.52)
        # แยกบล็อกด้วยเส้นประ + ชื่อบล็อกใต้ tick label
        sep = (pos[BLOCKS[0][1][-1][0]] + pos[BLOCKS[1][1][0][0]]) / 2
        ax.axvline(sep, color=fs.MUTED, lw=0.6, ls=(0, (3, 2)), zorder=1)
        for (title, _), c in zip(BLOCKS, centres):
            ax.annotate(title, xy=(c, 0), xycoords=("data", "axes fraction"), xytext=(0, -22),
                        textcoords="offset points", ha="center", va="top", fontsize=6.8, color=fs.INK)
        ax.text(0.0, 1.0, "(a)" if pi == 0 else "(b)", transform=ax.transAxes, ha="left", va="bottom",
                fontsize=8, fontweight="bold", color=fs.INK)
    axes[0].set_ylabel("Attack-window CDR", color=fs.INK, fontsize=7)
    axes[0].set_ylim(-0.03, 0.9)
    axes[1].set_ylabel("Legit. drops by mitigation / run", color=fs.INK, fontsize=7)
    axes[1].set_yscale("symlog", linthresh=LINTHRESH, linscale=0.6)
    axes[1].set_ylim(-4, 2e5)
    axes[1].set_yticks([0, 10, 100, 1000, 10000, 100000])
    axes[1].set_yticklabels(["0", "10", "10²", "10³", "10⁴", "10⁵"])
    axes[1].yaxis.set_minor_locator(plt.NullLocator())

    handles = [Line2D([], [], label=fs.DESIGN_LABEL[d], **marker_kw(d, False)) for d in DESIGNS]
    fig.legend(handles=handles, loc="lower center", ncol=len(handles), fontsize=6.2,
               bbox_to_anchor=(0.5, -0.02), columnspacing=0.9, handletextpad=0.2)
    fs.save(fig, outdir, "fig11_crowd", formats=("pdf",))
    fig.savefig(f"{outdir}/fig11_crowd.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cells", default="results/p1/p1_round7_cells.csv")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    data = build(fs.load(args.cells))
    for blk, cells in BLOCKS:
        for scen, lab in cells:
            print(f"{blk.replace('×', 'x')} / {lab} ({scen})")
            for d in DESIGNS:
                if (scen, d) in data:
                    cdr, cci, dr, dci, ev = data[(scen, d)]
                    print(f"    {d:<9} cdr={cdr:.3f} (ci={cci:.3f})  legit_drops={dr:10.1f}"
                          f"{'  evaded' if ev else ''}")
    print("[sanity] finplain:", {d: round(data[("finplain", d)][0], 3) for d in ("pablip", "b2ip", "hl1", "none")})
    render(data, args.outdir)
    print(f"[fig11] เขียนแล้ว: {args.outdir}/fig11_crowd.pdf")


if __name__ == "__main__":
    main()
