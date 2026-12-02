#!/usr/bin/env python3
"""
plot_fig10_timeseries.py - Fig. 10: อนุกรมเวลาของ throughput ผู้ใช้สุจริตและทราฟฟิกโจมตีที่ถึงปลายทาง

กริด 2x2: คอลัมน์ = สถานการณ์ (Evasion 6x10, Split+mimicry 15x4)  แถวบน = legit throughput (Mb/s)
แถวล่าง = attack traffic delivered (Mb/s)  แกน x = เวลา 0-40 s  แถบเทา = ช่วงโจมตี 10-18 s
เส้น = ค่าเฉลี่ยข้าม seed ต่อ time_s  แถบจาง = 95% CI (t) เฉพาะแถวล่าง  ชื่อ design มาจาก figstyle.DESIGN_LABEL เท่านั้น
สี/marker ตามตระกูล (FAMILY_STYLE) + DESIGN_MARKER  ชนิดเส้นต่างกันเพื่ออ่านได้ในภาพขาวดำ

ข้อมูล: results/p1/lab7_round7_*_timeseries.csv (ไม่ commit - ใหญ่/gitignore; ตัดไฟล์ victim/w/x/profile/tcp ออก) เลือกแถวด้วย cell id
        r7_<scenario>_<design>  ตรวจความถูกต้องเทียบ results/p1/p1_round7_cells.csv (variant main)
        คอลัมน์ aw_legit_mean / aw_attack_mean  (ช่วงโจมตี 10 < t <= 18)

        ถ้ามี raw จะคำนวณแล้วเขียน results/p1/fig10_timeseries_reduced.csv (commit ด้วย git add -f) ให้ด้วย
        ถ้าไม่มี raw จะอ่านจาก reduced CSV แทน (หรือบังคับด้วย --from-reduced)  ได้ภาพเหมือนกัน
        Two-level (pablip) วาดทีหลังสุดและหนากว่า เพราะเป็น design หลักของบทความ

ใช้งาน:
    PYTHONPATH=tools python tools/plot_fig10_timeseries.py
    PYTHONPATH=tools python tools/plot_fig10_timeseries.py --outdir scratch/figs
"""
import argparse
import glob
import os

import figstyle as fs

SCENARIOS = [("evade", "Evasion 6×10"), ("split15", "Split+mimicry 15×4")]
DESIGNS = ["none", "fq", "fqhost", "b2ip", "pablip", "fqpablip"]
LINESTYLE = {"none": (0, (4, 2)), "fq": "-", "fqhost": (0, (1, 1)), "b2ip": "-", "pablip": "-.", "fqpablip": "-"}
ROWS = [("legit", "Legit throughput (Mb/s)"), ("attack", "Attack delivered (Mb/s)")]
REDUCED_COLS = ["cell", "scenario", "design", "time_s", "n_seeds", "legit_mean", "legit_ci",
                "attack_mean", "attack_ci", "aw_legit_mean", "aw_attack_mean"]
ATTACK = (10.0, 18.0)
HEADLINE = "pablip"
SKIP = ("victim", "profile", "tcp")   # ไฟล์ตัวแปรอื่น (w/x ไม่มีอยู่จริงในโฟลเดอร์ แต่กันไว้ตามสเปก)
EXCLUDE = tuple(f"lab7_round7_{k}_" for k in SKIP) + ("lab7_round7_w", "lab7_round7_x")


def family_of(design):
    for fam, members in fs.DESIGN_FAMILY:
        if design in members:
            return fam
    raise SystemExit(f"[fig10] design {design!r} ไม่อยู่ใน DESIGN_FAMILY")


def style_of(design):
    color, fam_marker = fs.FAMILY_STYLE[family_of(design)]
    return color, fs.DESIGN_MARKER.get(design, fam_marker)


def load_series(tsdir):
    """{cell: DataFrame(seed,time_s,legit_mbps,attack_mbps)} เฉพาะ cell ที่ต้องใช้"""
    import pandas as pd
    want = {f"r7_{s}_{d}" for s, _ in SCENARIOS for d in DESIGNS}
    files = sorted(p for p in glob.glob(os.path.join(tsdir, "lab7_round7_*_timeseries.csv"))
                   if not os.path.basename(p).startswith(EXCLUDE))
    if not files:
        raise SystemExit(f"[fig10] ไม่พบ lab7_round7_*_timeseries.csv ใน {tsdir}")
    parts = []
    for p in files:
        df = pd.read_csv(p, usecols=["scenario", "seed", "time_s", "legit_mbps", "attack_mbps"])
        df = df[df["scenario"].isin(want)]
        if len(df):
            parts.append(df)
    if not parts:
        raise SystemExit("[fig10] ไม่พบ cell ที่ต้องการในไฟล์ใด ๆ")
    alldf = pd.concat(parts)
    return {c: g for c, g in alldf.groupby("scenario")}


def summarise(g, col):
    """(t, mean, ci) ต่อ time_s ข้าม seed"""
    import numpy as np
    piv = g.pivot_table(index="time_s", columns="seed", values=col)
    t = piv.index.to_numpy(dtype=float)
    v = piv.to_numpy(dtype=float)
    n = v.shape[1]
    mean = np.nanmean(v, axis=1)
    ci = fs.t95(n - 1) * np.nanstd(v, axis=1, ddof=1) / np.sqrt(n) if n > 1 else np.zeros_like(mean)
    return t, mean, ci, n


def aw_mean(g, col):
    """ค่าเฉลี่ยในช่วง 10 < t <= 18 (เฉลี่ยต่อ seed ก่อน แล้วเฉลี่ยข้าม seed)"""
    w = g[(g["time_s"] > ATTACK[0]) & (g["time_s"] <= ATTACK[1])]
    return float(w.groupby("seed")[col].mean().mean())


def build_reduced(raw):
    """raw {cell: DataFrame} -> DataFrame ลดรูป (หนึ่งแถวต่อ cell x time_s) ตามคอลัมน์ REDUCED_COLS"""
    import pandas as pd
    rows = []
    for scen, _ in SCENARIOS:
        for d in DESIGNS:
            cell = f"r7_{scen}_{d}"
            g = raw.get(cell)
            if g is None:
                continue
            t, lm, lc, n = summarise(g, "legit_mbps")
            _, am, ac, _ = summarise(g, "attack_mbps")
            awl, awa = aw_mean(g, "legit_mbps"), aw_mean(g, "attack_mbps")
            for i in range(len(t)):
                rows.append((cell, scen, d, t[i], n, lm[i], lc[i], am[i], ac[i], awl, awa))
    return pd.DataFrame(rows, columns=REDUCED_COLS)


def load_reduced(path):
    import pandas as pd
    if not os.path.exists(path):
        raise SystemExit(f"[fig10] ไม่พบทั้ง raw timeseries และ reduced CSV ({path})")
    return pd.read_csv(path)


def render(data, outdir):
    import matplotlib.pyplot as plt
    fs.setup(8)
    fig, axes = plt.subplots(2, 2, figsize=(fs.IEEE_FULL_W, 2.6), sharex=True,
                             gridspec_kw={"hspace": 0.12, "wspace": 0.2})
    fig.subplots_adjust(left=0.085, right=0.995, top=0.97, bottom=0.2)
    letters = iter("abcd")
    for r, (col, ylab) in enumerate(ROWS):
        for c, (scen, sname) in enumerate(SCENARIOS):
            ax = axes[r, c]
            fs.style_axis(ax)
            ax.tick_params(labelsize=6.5)
            ax.axvspan(*ATTACK, color="#000000", alpha=0.07, lw=0, zorder=0)
            for k, d in enumerate(DESIGNS):
                g = data.get(f"r7_{scen}_{d}")
                if g is None:
                    continue
                t, m, ci = (g[x].to_numpy(dtype=float) for x in ("time_s", f"{col}_mean", f"{col}_ci"))
                color, mk = style_of(d)
                head = d == HEADLINE   # วาดทีหลังสุด หนาขึ้น เพื่อไม่ให้ถูก FQ+Two-level บัง
                if r == 1:   # CI เฉพาะแถวล่าง: แถวบนแถบทับกันจนอ่านไม่ออก
                    ax.fill_between(t, m - ci, m + ci, color=color, alpha=0.10, lw=0, zorder=1)
                ax.plot(t, m, color=color, ls=LINESTYLE[d], lw=1.6 if head else 1.1, marker=mk, markersize=3.0,
                        markevery=(3 * k, 18), markerfacecolor=color if mk not in ("x", "+") else color,
                        markeredgewidth=0.7, zorder=4 if head else 3, label=fs.DESIGN_LABEL[d])
            ax.set_xlim(0, 40)
            ax.set_ylim(bottom=0)
            if c == 0:
                ax.set_ylabel(ylab, fontsize=6.5, color=fs.INK, labelpad=2)
            if r == 0:
                ax.set_title(sname, fontsize=7, color=fs.INK, pad=3)
            if r == 1:
                ax.set_xlabel("Time (s)", fontsize=7, color=fs.INK)
            ax.text(0.015, 0.95, f"({next(letters)})", transform=ax.transAxes, fontsize=7,
                    fontweight="bold", va="top", color=fs.INK)
    axes[0, 0].text(14, 1.0, "attack\n10–18 s", transform=axes[0, 0].get_xaxis_transform(), fontsize=6,
                    ha="center", va="top", color=fs.MUTED)
    h, l = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=6, fontsize=6.5, bbox_to_anchor=(0.5, -0.01),
               columnspacing=1.2, handletextpad=0.4, handlelength=2.6)
    fs.save(fig, outdir, "fig10_attack_timeseries", formats=("pdf",))
    fig.savefig(f"{outdir}/fig10_attack_timeseries.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tsdir", default="results/p1")
    ap.add_argument("--cells", default="results/p1/p1_round7_cells.csv")
    ap.add_argument("--reduced", default="results/p1/fig10_timeseries_reduced.csv")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    ap.add_argument("--from-reduced", action="store_true", help="บังคับอ่านจาก reduced CSV แม้มี raw")
    ap.add_argument("--no-write-reduced", action="store_true", help="ไม่เขียน reduced CSV ใหม่เมื่อใช้ raw")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    have_raw = bool(glob.glob(os.path.join(args.tsdir, "lab7_round7_*_timeseries.csv")))
    if have_raw and not args.from_reduced:
        red = build_reduced(load_series(args.tsdir))
        if not args.no_write_reduced:
            red.to_csv(args.reduced, index=False, lineterminator=chr(10))
            print(f"[fig10] เขียน reduced: {args.reduced} ({os.path.getsize(args.reduced) / 1024:.1f} KB)")
    else:
        red = load_reduced(args.reduced)
        print(f"[fig10] อ่านจาก reduced: {args.reduced}")
    data = {c: g for c, g in red.groupby("cell")}
    cells = {r["cell"]: r for r in fs.load(args.cells) if r["variant"] == "main"}
    worst = 0.0
    print("sanity: attack-window (10<t<=18) mean vs p1_round7_cells.csv")
    print(f"{'cell':<22}{'legit':>8}{'ref':>8}{'diff%':>7}{'attack':>9}{'ref':>9}{'diff%':>7}  n_seeds")
    for scen, _ in SCENARIOS:
        for d in DESIGNS:
            cell = f"r7_{scen}_{d}"
            if cell not in data:
                print(f"{cell:<22}MISSING in timeseries data - skipped")
                continue
            g = data[cell]
            rl, ra = float(cells[cell]["aw_legit_mean"]), float(cells[cell]["aw_attack_mean"])
            ml, ma = float(g["aw_legit_mean"].iloc[0]), float(g["aw_attack_mean"].iloc[0])
            dl = 100 * (ml - rl) / rl if rl else 0.0
            da = 100 * (ma - ra) / ra if ra else 0.0
            worst = max(worst, abs(dl), abs(da))
            print(f"{cell:<22}{ml:8.3f}{rl:8.3f}{dl:7.2f}{ma:9.3f}{ra:9.3f}{da:7.2f}  {int(g['n_seeds'].max())}")
    if worst > 5:
        raise SystemExit(f"[fig10] ความต่างสูงสุด {worst:.1f}% > 5% - เลือกแถวผิด")
    render(data, args.outdir)
    print(f"[fig10] เขียนแล้ว: {args.outdir}/fig10_attack_timeseries.pdf (max diff {worst:.2f}%)")


if __name__ == "__main__":
    main()
