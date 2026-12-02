#!/usr/bin/env python3
"""
plot_fig7.py - Fig. 7: "แผนที่ granularity" จากเซลล์ของรอบ 7

แต่ละแผง = หนึ่งสถานการณ์ผู้โจมตี  แต่ละจุด = หนึ่ง design (ชื่อจาก figstyle.DESIGN_LABEL)
แกน x = ทราฟฟิกโจมตีที่ผ่านไปถึงปลายทางในช่วงโจมตี (Mbps)  ยิ่งซ้ายยิ่งดี
แกน y = CDR ในช่วงโจมตี (สัดส่วนทราฟฟิกสุจริตที่เสียหาย)   ยิ่งล่างยิ่งดี
Error bar = ครึ่งความกว้าง 95% CI จาก CSV ทั้งสองแกน
สี/marker ตามตระกูล (FAMILY_STYLE) และ DESIGN_MARKER  marker กลวง = evaded == 1

Overlapping markers (caption-facing note): in a panel, markers whose (x, y) lie within a small radius of each other
(OVERLAP_PT points on screen) are spread horizontally by a fixed, deterministic step (OFFSET_PT points,
DESIGNS order, centred on the cluster); the distances are measured in points, not in data units. The offsets are cosmetic: the marker and its CI bars are shifted together (bar length is true), the
printed values stay at the true x, and the x axis ticks are for the unshifted values.

Near-zero cluster labels: in (a) and (c) the designs with CDR close to 0 sit on top of each other, so they are named
directly with a short text and a leader line that ends at the (shifted) marker (NEAR_ZERO_LABELS, axes fractions).

ข้อมูล: results/p1/p1_round7_cells.csv (เขียนโดย p1_round7_analysis.py) เฉพาะ variant == main

ใช้งาน:
    python tools/plot_fig7.py
    python tools/plot_fig7.py --cells scratch/r7_pilot/p1_round7_cells.csv --outdir scratch/r7_pilot/figs
"""
import argparse
import os

import figstyle as fs

# (scenario ใน CSV, ชื่อแผง) ซ้ายไปขวา
PANELS = [
    ("evade", "(a) Evasion 6×10"),
    ("dist", "(b) Split 30×2"),
    ("split15", "(c) Split+mimicry 15×4"),
    ("finplain", "(d) Attack in crowd 3×10"),
    ("finevade", "(e) Evading in crowd 6×10"),
]
# design ที่แสดง (ชุดตัวแทน) ลำดับนี้คือลำดับใน legend - แก้ได้ที่นี่ที่เดียว
DESIGNS = ["none", "fq", "fqhost", "aggrl", "aggsig", "hl1", "b2ip", "pablip", "pip", "fqpablip"]
MSIZE = 5.0
OVERLAP_PT = 1.0 * MSIZE   # display distance (points, per axis) below which two markers count as overlapping
OFFSET_PT = 1.15 * MSIZE    # horizontal step (points) between markers of one overlap cluster
EDGE_W = 1.3               # marker edge width (hollow markers need a visible edge)


# direct labels for designs piled up near CDR = 0: {scenario: {design: (text x, text y, ha[, text])}} in axes fractions
# (a): FQ-CoDel and FQ-host sit on the same point, so one label names both
NEAR_ZERO_LABELS = {
    "evade": {"fqpablip": (0.20, 0.60, "left"), "pablip": (0.20, 0.47, "left"), "hl1": (0.20, 0.34, "left"),
              "fqhost": (0.40, 0.26, "left", "FQ-CoDel, FQ-host")},
    "split15": {"fqpablip": (0.18, 0.56, "left"), "pablip": (0.18, 0.46, "left"),
                "hl1": (0.42, 0.30, "left"), "fqhost": (0.97, 0.22, "right")},
}


def family_of(design):
    for fam, members in fs.DESIGN_FAMILY:
        if design in members:
            return fam
    raise SystemExit(f"[fig7] design {design!r} ไม่อยู่ใน DESIGN_FAMILY")


def style_of(design):
    color, fam_marker = fs.FAMILY_STYLE[family_of(design)]
    return color, fs.DESIGN_MARKER.get(design, fam_marker)


def build(rows):
    panels = []
    for scen, title in PANELS:
        pts = {}
        for r in rows:
            if r["variant"] != "main" or r["scenario"] != scen or r["design"] not in DESIGNS:
                continue
            if r["aw_attack_mean"] == "" or r["cdr_mean"] == "":
                continue
            pts[r["design"]] = (float(r["aw_attack_mean"]), float(r["aw_attack_ci"] or 0),
                                float(r["cdr_mean"]), float(r["cdr_ci"] or 0),
                                r.get("evaded", "") not in ("", "0", "0.0"))
        if not pts:
            raise SystemExit(f"[fig7] ไม่พบ cell ของสถานการณ์ {scen!r} ใน CSV")
        panels.append((title, pts))
    return panels


def marker_offsets(pts, xpt, ypt):
    """{design: dx_pt} cosmetic horizontal offsets in points for clusters of overlapping markers (deterministic).
    xpt / ypt = points per data unit on x / y."""
    ds = [d for d in DESIGNS if d in pts]
    parent = {d: d for d in ds}

    def find(a):
        while parent[a] != a:
            a = parent[a]
        return a
    for i, a in enumerate(ds):
        for b in ds[i + 1:]:
            if (abs(pts[a][0] - pts[b][0]) * xpt < OVERLAP_PT and abs(pts[a][2] - pts[b][2]) * ypt < OVERLAP_PT):
                parent[find(b)] = find(a)
    groups = {}
    for d in ds:
        groups.setdefault(find(d), []).append(d)
    off = {d: 0.0 for d in ds}
    for g in groups.values():
        for k, d in enumerate(g):
            off[d] = (k - (len(g) - 1) / 2) * OFFSET_PT
    return off


def marker_kw(design, evaded):
    color, mk = style_of(design)
    filled = not evaded and mk not in ("x", "+", "X")   # marker เส้นล้วนไม่มีไส้ให้กลวง
    return dict(marker=mk, markersize=MSIZE if mk not in ("x", "+") else MSIZE - 0.5,
                color=color, markerfacecolor=color if filled else "white",
                markeredgecolor=color, markeredgewidth=EDGE_W, linestyle="none")


def render(panels, outdir):
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from matplotlib.transforms import ScaledTranslation
    fs.setup(8)
    fig, axes = plt.subplots(1, 5, figsize=(fs.IEEE_FULL_W, 2.6), gridspec_kw={"wspace": 0.55})
    fig.subplots_adjust(left=0.065, right=0.995, top=0.88, bottom=0.30)
    for i, (ax, (title, pts)) in enumerate(zip(axes, panels)):
        fs.style_axis(ax)
        ax.tick_params(labelsize=6.5)
        ymax, xlo, xhi = 0.0, 1e9, -1e9
        for d in DESIGNS:
            if d in pts:
                x, xci, y, yci, ev = pts[d]
                ymax = max(ymax, y + yci)
                xlo, xhi = min(xlo, x - xci), max(xhi, x + xci)
        xspan = max(xhi - xlo, 1e-6)
        pad = 0.10 * xspan
        ax.set_xlim(xlo - pad, xhi + pad)
        ax.set_ylim(-0.04 * ymax - 0.005, ymax * 1.08 + 0.01)
        bb = ax.get_position()
        wpt, hpt = bb.width * fig.get_figwidth() * 72, bb.height * fig.get_figheight() * 72
        xl, yl = ax.get_xlim(), ax.get_ylim()
        off = marker_offsets(pts, wpt / (xl[1] - xl[0]), hpt / (yl[1] - yl[0]))
        for d in DESIGNS:
            if d not in pts:
                continue
            x, xci, y, yci, ev = pts[d]
            kw = marker_kw(d, ev)
            # cosmetic offset in points, applied to the marker AND its CI bars (bars left at the true x showed their
            # caps as a ghost hollow marker beside the shifted marker). Hollow markers sit above the bars.
            tr = ax.transData + ScaledTranslation(off[d] / 72, 0, fig.dpi_scale_trans)
            eb = ax.errorbar(x, y, xerr=xci, yerr=yci, fmt="none", ecolor=kw["color"],
                             elinewidth=0.7, capsize=1.2, capthick=0.7, alpha=0.8, zorder=2)
            for art in [*eb[1], *eb[2]]:
                art.set_transform(tr)
            ax.plot(x, y, transform=tr, zorder=4 if ev else 3, clip_on=False, **kw)
            lab = NEAR_ZERO_LABELS.get(PANELS[i][0], {}).get(d)
            if lab:
                ax.annotate(lab[3] if len(lab) > 3 else fs.DESIGN_LABEL[d], xy=(x, y), xycoords=tr, xytext=(lab[0], lab[1]),
                            textcoords="axes fraction", ha=lab[2], va="center", fontsize=6.2, color=fs.INK,
                            arrowprops=dict(arrowstyle="-", lw=0.5, color=fs.INK, shrinkA=1, shrinkB=2.5,
                                                relpos=(0, 0.5) if lab[2] == "left" else (0.5, 0)),
                            zorder=5)
        # room for the shifted markers at the panel edges
        m = (max(abs(v) for v in off.values()) + MSIZE / 2) / wpt * (xl[1] - xl[0])
        ax.set_xlim(xl[0] - m, xl[1] + m)
        ax.set_title(title, loc="left", fontsize=6.5, color=fs.INK, pad=3)
        if i == 0:
            ax.set_ylabel("Attack-window CDR", color=fs.INK, fontsize=7)
        ax.xaxis.set_major_locator(plt.MaxNLocator(4))
    fig.supxlabel("Attack traffic delivered (Mbps)  –  lower-left is best", fontsize=7, color=fs.INK, y=0.15)

    handles = [Line2D([], [], label=fs.DESIGN_LABEL[d], **marker_kw(d, False)) for d in DESIGNS]
    handles.append(Line2D([], [], label="hollow = evaded", **dict(
        marker="o", markersize=MSIZE, color=fs.MUTED, markerfacecolor="white",
        markeredgecolor=fs.MUTED, markeredgewidth=EDGE_W, linestyle="none")))
    fig.legend(handles=handles, loc="lower center", ncol=6, fontsize=6.5,
               bbox_to_anchor=(0.5, -0.02), columnspacing=1.2, handletextpad=0.3)
    fs.save(fig, outdir, "fig7_granularity_map", formats=("pdf",))
    fig.savefig(f"{outdir}/fig7_granularity_map.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cells", default="results/p1/p1_round7_cells.csv")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    panels = build(fs.load(args.cells))
    for title, pts in panels:
        print(title.replace("×", "x"))
        for d in DESIGNS:
            if d in pts:
                x, xci, y, yci, ev = pts[d]
                print(f"    {d:<10} x={x:8.3f}  y={y:.3f}  (xci={xci:.3f}, yci={yci:.3f})"
                      f"{'  evaded' if ev else ''}")
    render(panels, args.outdir)
    print(f"[fig7] เขียนแล้ว: {args.outdir}/fig7_granularity_map.pdf")


if __name__ == "__main__":
    main()
