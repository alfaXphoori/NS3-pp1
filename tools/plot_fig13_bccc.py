#!/usr/bin/env python3
"""
plot_fig13_bccc.py - Fig. 13: ป่าที่เทรนในซิมูเลชันเมื่อใช้กับ trace จริง BCCC-cPacket-Cloud-DDoS-2024

(a) สัดส่วนหน้าต่างที่ถูก flag แยกตามวัน (Monday, Tuesday, Both) และคลาส (attack / benign)
    แท่งทึบ = tau (0.5)  แท่งลายขีดสีจาง = tau_low (0.04)  เส้น error = Wilson 95% CI จาก k = round(frac x n)
(b) ฟีเจอร์เลื่อนไปเท่าไร (เฉพาะ 6 ฟีเจอร์ที่ forest split; ตัด std_pkt_size, iat_cv, dst_port_entropy): แท่งช่วง p5-p95 + จุด median ของ training (simulation) เทียบ real trace
    แกน x เป็น log; endpoint <=0 หรือ <1e-3 ของ median วาด marker '<' ที่ขอบซ้าย; ป้ายขวา = KS statistic

ข้อมูล: results/p1/bccc_t1_summary.csv (model == adv เท่านั้น) และ results/p1/bccc_t1_features.csv

ใช้งาน:
    PYTHONPATH=tools python tools/plot_fig13_bccc.py
    PYTHONPATH=tools python tools/plot_fig13_bccc.py --outdir scratch/figs
"""
import argparse
import os

import figstyle as fs

DAYS = [("monday", "Monday"), ("tuesday", "Tuesday"), ("both_days", "Both")]
FLOOR = 5e-5   # ขอบซ้ายของแกน (b): endpoint ที่ <= 0 หรือ < 1e-3 ของ median วาง marker "<" ที่นี่
# ฟีเจอร์ที่ forest ไม่เคย split (p5 หรือทั้งช่วงเป็น 0) ตัดออกจาก (b)
DROP = {"std_pkt_size", "iat_cv", "dst_port_entropy"}
# หน่วยของแต่ละฟีเจอร์ (ตาม Table 9-feature vector ใน 03_system_model.tex)
UNITS = {"pkt_rate": "pkt/s", "byte_rate": "B/s", "mean_pkt_size": "B", "iat_mean": "s",
         "burstiness": "ratio", "share_of_total": "fraction"}


def build_flags(rows):
    out = {}
    for day, _ in DAYS:
        r = next((r for r in rows if r["day"] == day and r["model"] == "adv"), None)
        if r is None:
            raise SystemExit(f"[fig13] ไม่พบแถว day={day!r} model='adv' ใน summary CSV")
        for cls in ("attack", "benign"):
            n = int(float(r[f"{cls}_windows"]))
            for key, col in (("tau", f"{cls}_windows_frac_flag_tau"), ("low", f"{cls}_windows_frac_flag_tau_low")):
                frac = float(r[col])
                k = round(frac * n)
                lo, hi = fs.wilson(k, n)
                out[(day, cls, key)] = (frac, lo, hi, n, k)
    return out


def build_features(rows):
    if not rows:
        raise SystemExit("[fig13] features CSV ว่าง")
    return [(r["feature"], *(float(r[c]) for c in ("train_p5", "train_median", "train_p95",
                                                    "real_p5", "real_median", "real_p95", "ks_stat")))
            for r in rows]


def render(flags, feats, outdir):
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from matplotlib.lines import Line2D
    fs.setup(8)
    feats = [f for f in feats if f[0] not in DROP]
    fig, (axa, axb) = plt.subplots(2, 1, figsize=(fs.IEEE_COL_W, 2.6),
                                   gridspec_kw={"height_ratios": [1.0, 1.5], "hspace": 0.62})
    fig.subplots_adjust(left=0.38, right=0.89, top=0.90, bottom=0.17)
    col = {"attack": fs.CATEGORICAL[1], "benign": fs.CATEGORICAL[0]}
    lab = {"attack": "Attack windows", "benign": "Benign windows"}

    # ---- (a) ----
    fs.style_axis(axa)
    w = 0.19
    offs = {("attack", "tau"): -1.5, ("attack", "low"): -0.5, ("benign", "tau"): 0.5, ("benign", "low"): 1.5}
    for i, (day, _) in enumerate(DAYS):
        for (cls, key), o in offs.items():
            frac, lo, hi, n, k = flags[(day, cls, key)]
            x = i + o * w
            if key == "tau":
                axa.bar(x, frac * 100, w, color=col[cls], edgecolor=col[cls], linewidth=0.6, zorder=3)
            else:
                axa.bar(x, frac * 100, w, color="white", edgecolor=col[cls], hatch="////", linewidth=0.6, zorder=3)
            axa.errorbar(x, frac * 100, yerr=[[frac * 100 - lo * 100], [hi * 100 - frac * 100]], fmt="none",
                         ecolor=fs.INK, elinewidth=0.6, capsize=1.0, capthick=0.6, zorder=4)
            print(f"  (a) {day:<9} {cls:<6} {key:<3} frac={frac * 100:6.3f}%  CI=[{lo * 100:.3f},{hi * 100:.3f}]%  "
                  f"k={k} n={n}")
    axa.set_xticks(range(len(DAYS)))
    axa.set_xticklabels([d for _, d in DAYS])
    axa.set_ylim(0, 29)
    axa.set_yticks([0, 10, 20])
    axa.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0f}%"))
    axa.set_ylabel("Flagged", color=fs.INK, fontsize=7)
    axa.grid(False, axis="x")
    handles = [Patch(facecolor=col["attack"], edgecolor=col["attack"], label=r"Attack, $\tau$=0.5"),
               Patch(facecolor="white", edgecolor=col["attack"], hatch="////", label=r"Attack, $\tau_{low}$=0.04"),
               Patch(facecolor=col["benign"], edgecolor=col["benign"], label=r"Benign, $\tau$=0.5"),
               Patch(facecolor="white", edgecolor=col["benign"], hatch="////", label=r"Benign, $\tau_{low}$=0.04")]
    axa.legend(handles=handles, loc="lower center", ncol=2, fontsize=6, handlelength=1.4, columnspacing=0.8,
               handletextpad=0.4, bbox_to_anchor=(0.45, 1.0), labelspacing=0.25)
    axa.text(-0.30, 1.38, "(a)", transform=axa.transAxes, fontsize=8, fontweight="bold", color=fs.INK, va="top")

    # ---- (b) ----
    fs.style_axis(axb)
    axb.set_xscale("log")
    axb.set_xlim(FLOOR, 1e6)
    axb.grid(False, axis="y")
    n = len(feats)
    dy = 0.17
    sty = {"train": (fs.REFERENCE, "s", "Training (sim.)"), "real": (fs.CATEGORICAL[2], "o", "Real trace")}
    for j, (name, tp5, tmd, tp95, rp5, rmd, rp95, ks) in enumerate(feats):
        y = n - 1 - j
        for which, (a, m, b), off in (("train", (tp5, tmd, tp95), dy), ("real", (rp5, rmd, rp95), -dy)):
            c, mk, _ = sty[which]
            lo_cut = 1e-3 * m
            ends = []
            for tag, v in (("p5", a), ("p95", b)):
                if v <= 0 or v < lo_cut:
                    ends.append(tag)
            a_ = FLOOR if "p5" in ends else a
            b_ = FLOOR if "p95" in ends else b
            m_ = max(m, FLOOR)
            if "p5" not in ends or "p95" not in ends:
                axb.plot([a_, b_], [y + off, y + off], color=c, linewidth=2.2,
                         solid_capstyle="butt", alpha=0.45 if which == "train" else 0.55, zorder=3)
            for tag in ends:
                axb.plot(FLOOR, y + off, marker="<", color=c, markersize=3.2, linestyle="none", zorder=4,
                         clip_on=False)
                print(f"  (b) AFFECTED {name} {which} {tag} -> '<' marker at floor")
            axb.plot(m_, y + off, marker=mk, color=c, markersize=3.2, markeredgecolor="white" if which == "real" else c,
                     markerfacecolor=c if which == "real" else "white", markeredgewidth=0.7 if which == "train" else 0.5,
                     linestyle="none", zorder=4)
            print(f"  (b) {name:<17} {which:<5} p5={a:.4g} med={m:.4g} p95={b:.4g}")
        axb.text(1.02, y, f"{ks:.2f}", transform=axb.get_yaxis_transform(), ha="left", va="center",
                 fontsize=6, color=fs.INK)
        print(f"  (b) {name:<17} KS={ks}")
    axb.text(1.02, n - 0.35, "KS", transform=axb.get_yaxis_transform(), ha="left", va="bottom", fontsize=6,
             color=fs.INK)
    axb.set_yticks(range(n))
    axb.set_yticklabels([f"{f[0]} ({UNITS[f[0]]})" for f in feats][::-1], fontsize=6)
    axb.set_ylim(-0.6, n - 0.35)
    axb.set_xticks([1e-4, 1e-2, 1, 1e2, 1e4, 1e6])
    print(f"  (b) rows kept: {[f[0] for f in feats]}; dropped: {sorted(DROP)}")
    axb.tick_params(axis="x", labelsize=7.5)
    axb.set_xlabel("Value (in each row's units), log scale;\nbar p5–p95, dot median", color=fs.INK, fontsize=6, labelpad=1)
    hb = [Line2D([], [], color=sty[k][0], linewidth=2.2, alpha=0.6, marker=sty[k][1], markersize=3.2,
                 markerfacecolor=sty[k][0] if k == "real" else "white", markeredgecolor=sty[k][0],
                 label=sty[k][2]) for k in ("train", "real")]
    axb.legend(handles=hb, loc="lower center", ncol=2, fontsize=6, bbox_to_anchor=(0.45, 1.0), columnspacing=1.0,
               handlelength=1.6, handletextpad=0.4)
    axb.text(-0.30, 1.16, "(b)", transform=axb.transAxes, fontsize=8, fontweight="bold", color=fs.INK, va="top")

    fs.save(fig, outdir, "fig13_bccc", formats=("pdf",))
    fig.savefig(f"{outdir}/fig13_bccc.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/bccc_t1_summary.csv")
    ap.add_argument("--features", default="results/p1/bccc_t1_features.csv")
    ap.add_argument("--outdir", default="papers/paper1/figs")
    args = ap.parse_args()
    for p in (args.summary, args.features):
        if not os.path.exists(p):
            raise SystemExit(f"[fig13] ไม่พบไฟล์ข้อมูล {p}")
    os.makedirs(args.outdir, exist_ok=True)
    flags = build_flags(fs.load(args.summary))
    feats = build_features(fs.load(args.features))
    render(flags, feats, args.outdir)
    print(f"[fig13] เขียนแล้ว: {args.outdir}/fig13_bccc.pdf")


if __name__ == "__main__":
    main()
