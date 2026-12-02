#!/usr/bin/env python3
"""
plot_fig6.py - Fig. 6: "หลบไม่ได้" เทียบ "ไม่ทำร้ายผู้ใช้"

รูปที่แบกข้อโต้แย้งหลักของเปเปอร์ (RQ5) จุดแข็งสองอย่างที่ควรอยู่คนละมุมของแผนภาพ
แต่ตัวตรวจจับสองระดับไปนั่งอยู่มุมที่ควรจะว่าง

แกน x = แพ็กเก็ตสุจริตที่ถูกมาตรการทิ้งตอน Flash crowd (ไม่มีผู้โจมตีเลยแม้แต่คนเดียว)
แกน y = สัดส่วนการรันที่ไม่มี Alert เลยทั้งที่ถูกโจมตีจริง (ESR / miss rate)
มุมล่างซ้าย = ทั้งจับได้และไม่ทำร้ายใคร

**สองแผงแยกกันเพราะโมเดลผู้โจมตีคนละตัว - เอา ESR มาขึ้นแกนเดียวกันไม่ได้**
  แผง (a) เกณฑ์ระดับรวมสามค่า  ผู้โจมตี 3 เครื่อง @10Mbps ไม่หลบ (evade = 0,0,0)
  แผง (b) เทียบข้ามสถาปัตยกรรม ผู้โจมตี 6 เครื่อง @10Mbps หลบด้วย port + shape

ข้อมูล: results/p1/lab7_rq5confirm_summary.csv (บล็อก seed 301-330, confirmatory)

ใช้งาน:
    python tools/plot_fig6.py
    python tools/plot_fig6.py --summary results/p1/lab7_rq5confirm_summary.csv --outdir results/p1
"""
import argparse
import csv
import math
import statistics
from collections import defaultdict

# ---------------------------------------------------------------------------
# palette: ผ่าน scripts/validate_palette.js ของ skill dataviz ครบทุกข้อในโหมด light
#   CVD separation worst adjacent ΔE 9.5 (deutan) · normal-vision 23.7 · contrast ทุกสี >= 3:1
# ทุกจุดมีป้ายชื่อกำกับและรูปทรง Marker ต่างกัน สีจึงไม่ใช่ตัวบอกตัวตนเพียงอย่างเดียว
# (จำเป็นสำหรับการพิมพ์ขาวดำ ซึ่งวารสาร IEEE หลายฉบับยังใช้)
# ---------------------------------------------------------------------------
CAT = {
    "aggregate":   "#C0392B",
    "ml":          "#1F5FA9",
    "closedloop":  "#7D3C98",
    "twolevel":    "#8A6100",
    "twolevel_cl": "#0F7B5F",
}
# ramp ไล่อ่อน -> เข้ม สำหรับแผง (a) เพราะ threshold เป็น "ปริมาณ" ไม่ใช่ "ตัวตน"
SEQ = ["#A8C8E4", "#4C86BC", "#12457F"]

INK, MUTED, GRID = "#1a1a1a", "#5c5c5c", "#d8d8d8"

MARKER = {
    "aggregate":   "s",
    "ml":          "^",
    "closedloop":  "D",
    "twolevel":    "v",
    "twolevel_cl": "o",
}
LABEL = {
    "aggregate":   "Flag-all",
    "ml":          "Forest",
    "closedloop":  "Forest+loop",
    "twolevel":    "Two-level",
    "twolevel_cl": "Two-level+loop",
}

_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
        8: 2.306, 9: 2.262, 10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086,
        25: 2.060, 29: 2.045, 30: 2.042, 40: 2.021, 60: 2.000, 120: 1.980}


def t95(df):
    if df <= 0:
        return float("nan")
    for k in sorted(_T95):
        if df <= k:
            return _T95[k]
    return 1.96


def mean_ci(values):
    n = len(values)
    if n == 0:
        return float("nan"), float("nan")
    m = statistics.fmean(values)
    if n == 1:
        return m, 0.0
    return m, t95(n - 1) * statistics.stdev(values) / math.sqrt(n)


def wilson(k, n, z=1.96):
    """ช่วงเชื่อมั่น Wilson ของสัดส่วน - ใช้แทน normal approximation เพราะ ESR
    เกาะขอบ 0 และ 1 ซึ่งเป็นจุดที่ normal approximation ให้ช่วงกว้างศูนย์อย่างผิดๆ"""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def by_scenario(rows):
    out = defaultdict(list)
    for r in rows:
        out[r["scenario"]].append(r)
    return out


def esr_stats(rows):
    """คืน (esr, lo, hi, n) ตามนิยามใน aggregate_lab6.py: การรันที่ไม่มี Alert
    ทั้งที่มีผู้โจมตีจริงและมีตัวตรวจจับทำงานอยู่"""
    flags = [1 if float(r["ids_alerts"]) == 0 else 0 for r in rows
             if int(float(r["num_attackers"])) > 0 and r["defense"] != "none"]
    if not flags:
        return float("nan"), float("nan"), float("nan"), 0
    n, k = len(flags), sum(flags)
    lo, hi = wilson(k, n)
    return k / n, lo, hi, n


def drops_stats(rows):
    return mean_ci([float(r["legit_drops_by_mitigation"]) for r in rows
                    if r.get("legit_drops_by_mitigation") not in (None, "")])


def build(sc):
    """คืนข้อมูลของทั้งสองแผง พร้อมตรวจว่าเกณฑ์ของสถานการณ์ที่จับคู่กันตรงกันจริง"""
    panel_a, panel_b = [], []

    for i, th in enumerate((1000, 3000, 6000)):
        atk, fl = sc[f"rq5_agg{th}_attack"], sc[f"rq5_agg{th}_flash"]
        e, lo, hi, n = esr_stats(atk)
        x, xci = drops_stats(fl)
        panel_a.append({"label": f"{th} pps", "color": SEQ[i],
                        "x": x, "xci": xci, "y": e, "ylo": lo, "yhi": hi, "n": n})

    for dfn in ("ml", "closedloop", "aggregate", "twolevel", "twolevel_cl"):
        key = {"ml": "mladv", "closedloop": "cladv"}.get(dfn, dfn.replace("_", ""))
        ev, fl = sc[f"rq5_evade_{key}"], sc[f"rq5_flash_{key}"]
        # เกณฑ์ต้องตรงกัน มิฉะนั้นแกน x กับ y มาจากคนละการตั้งค่าและรูปจะโกหก
        th_ev, th_fl = ev[0]["threshold"], fl[0]["threshold"]
        if th_ev != th_fl:
            raise SystemExit(f"[fig6] เกณฑ์ไม่ตรงกันสำหรับ {dfn}: "
                             f"evade={th_ev} flash={th_fl} - หยุดก่อนจะพล็อตรูปที่อ่านผิด")
        e, lo, hi, n = esr_stats(ev)
        x, xci = drops_stats(fl)
        panel_b.append({"defense": dfn, "label": LABEL[dfn], "color": CAT[dfn],
                        "marker": MARKER[dfn], "x": x, "xci": xci,
                        "y": e, "ylo": lo, "yhi": hi, "n": n})
    return panel_a, panel_b


def xerr_clamped(d):
    """แถบ CI ของแกน x ต้องไม่ลากเลยศูนย์ไปทางลบ เพราะ "จำนวนแพ็กเก็ตที่ถูกทิ้ง"
    ติดลบไม่ได้ ที่ 6000 pps ครึ่งความกว้าง CI (176) มากกว่าค่าเฉลี่ย (86) จริง
    จึงต้องตัดข้างล่างแทนที่จะปล่อยให้รูปแสดงค่าที่เป็นไปไม่ได้"""
    return [[min(d["xci"], d["x"])], [d["xci"]]]


def style_axis(ax):
    ax.set_axisbelow(True)
    ax.grid(True, which="major", color=GRID, linewidth=0.5, alpha=0.9)
    ax.grid(True, which="minor", color=GRID, linewidth=0.3, alpha=0.5)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(MUTED)
        ax.spines[side].set_linewidth(0.7)
    ax.tick_params(colors=MUTED, labelsize=7, width=0.7, length=3)
    for lbl in ax.get_xticklabels() + ax.get_yticklabels():
        lbl.set_color(INK)


def render(panel_a, panel_b, outdir, fmt_list):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FuncFormatter

    # fonttype 42 = ฝัง TrueType จริง ไม่ใช่ Type 3 ซึ่งสำนักพิมพ์หลายเจ้าปฏิเสธ
    matplotlib.rcParams.update({
        "pdf.fonttype": 42, "ps.fonttype": 42,
        "font.family": "sans-serif", "font.size": 8,
        "axes.titlesize": 8, "axes.labelsize": 8,
        "figure.dpi": 200, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
    })

    # กว้าง 3.5 นิ้ว = คอลัมน์เดียวของ IEEE ซ้อนสองแผงแทนวางข้างกัน
    # เพื่อให้ตัวอักษรยังอ่านออกที่ขนาดพิมพ์จริงโดยไม่ต้องย่อ
    fig, (ax_a, ax_b) = plt.subplots(2, 1, figsize=(3.5, 5.4), sharex=True,
                                     gridspec_kw={"height_ratios": [1, 1.1],
                                                  "hspace": 0.30})

    for ax in (ax_a, ax_b):
        style_axis(ax)
        ax.set_xscale("symlog", linthresh=10, linscale=0.45)
        ax.set_xlim(-0.6, 2.2e5)
        ax.set_ylim(-0.09, 1.13)
        ax.set_yticks([0.0, 0.25, 0.5, 0.75, 1.0])
        ax.set_ylabel("Miss rate (ESR)", color=INK)

    # ---- แผง (a): เกณฑ์ระดับรวม - ไล่จากไวไปทื่อ -------------------------
    # เส้นประ เพื่อให้อ่านเป็น "เส้นแลกเปลี่ยนของตระกูลเดียวกัน" ไม่ใช่ข้อมูลต่อเนื่อง
    ax_a.plot([d["x"] for d in panel_a], [d["y"] for d in panel_a],
              "--", color=MUTED, linewidth=0.9, alpha=0.5, zorder=1)
    # 1000 กับ 3000 pps อยู่ที่ ESR เดียวกันและ x ห่างกันไม่ถึงเท่าตัวบนแกน log
    # ป้ายจึงต้องกางคนละข้าง ปล่อยอัตโนมัติแล้วทับกันเป็นคำเดียว
    # 1000 pps ห้ามกางไปทางขวา จะพ้นขอบรูป จึงส่งขึ้นบนแทน ส่วน 3000 pps ไปทางซ้าย
    anno_a = {"1000 pps": (2, 30, "center"),
              "3000 pps": (-18, 12, "right"),
              "6000 pps": (0, 13, "center")}
    for d in panel_a:
        ax_a.errorbar(d["x"], d["y"], xerr=xerr_clamped(d),
                      yerr=[[d["y"] - d["ylo"]], [d["yhi"] - d["y"]]],
                      fmt="none", ecolor=d["color"], elinewidth=0.9,
                      capsize=1.8, capthick=0.9, alpha=0.85, zorder=2)
        ax_a.plot(d["x"], d["y"], "o", markersize=6.5, color=d["color"],
                  markeredgecolor="white", markeredgewidth=0.9, zorder=3)
        dx, dy, ha = anno_a[d["label"]]
        ax_a.annotate(d["label"], (d["x"], d["y"]),
                      textcoords="offset points", xytext=(dx, dy),
                      ha=ha, fontsize=7, color=INK,
                      arrowprops=dict(arrowstyle="-", color=MUTED, linewidth=0.6,
                                      shrinkA=0, shrinkB=5) if dx else None)
    ax_a.set_title("(a) Aggregate detector, one threshold at a time",
                   loc="left", color=INK, pad=6)
    ax_a.text(0.975, 0.90, "non-evading attacker\n3 × 10 Mbps",
              transform=ax_a.transAxes, ha="right", va="top",
              fontsize=6.5, color=MUTED, linespacing=1.35)

    # ---- แผง (b): เทียบข้ามสถาปัตยกรรมภายใต้ผู้โจมตีที่หลบสำเร็จ ----------
    # จุดที่ทับกันสนิทสองคู่ (B2/B3-cl ที่ y≈0.97 และ P/P w-o-loop ที่ y=0)
    # วาดตัวนอกเป็น Marker กลวงขนาดใหญ่กว่า ตัวในทึบเล็กกว่า ทั้งคู่จึงมองเห็นได้
    # โดยไม่ต้องขยับตำแหน่งข้อมูลแม้แต่นิดเดียว
    coincide = {"ml": "outer", "closedloop": "inner",
                "twolevel": "outer", "twolevel_cl": "inner"}
    for d in panel_b:
        role = coincide.get(d["defense"])
        size = 10.0 if role == "outer" else (6.0 if role == "inner" else 7.5)
        face = "none" if role == "outer" else d["color"]
        ax_b.errorbar(d["x"], d["y"], xerr=xerr_clamped(d),
                      yerr=[[d["y"] - d["ylo"]], [d["yhi"] - d["y"]]],
                      fmt="none", ecolor=d["color"], elinewidth=0.9,
                      capsize=1.8, capthick=0.9, alpha=0.85, zorder=2)
        ax_b.plot(d["x"], d["y"], d["marker"], markersize=size,
                  markerfacecolor=face, markeredgecolor=d["color"],
                  markeredgewidth=1.3, zorder=3)

    # ป้ายชื่อวางมือเพราะจุดทับกันเป็นคู่ ปล่อยให้อัตโนมัติแล้วชนกันแน่นอน
    # ทุกจุดยกเว้น B1-agg เกาะอยู่ที่ x = 0 พอดี ป้ายจึงต้องกางไปทางขวาทั้งหมด
    # และคู่ที่ทับกันสนิทต้องแยกคนละระดับความสูง พร้อมเส้นชี้ไปยังจุดจริง
    anno = {
        "ml":          (30, 16),
        "closedloop":  (30, -13),
        "aggregate":   (0, 17),
        "twolevel":    (30, 30),
        "twolevel_cl": (30, 7),
    }
    for d in panel_b:
        dx, dy = anno[d["defense"]]
        ax_b.annotate(d["label"], (d["x"], d["y"]),
                      textcoords="offset points", xytext=(dx, dy),
                      ha="left" if dx else "center", fontsize=7, color=INK,
                      arrowprops=dict(arrowstyle="-", color=MUTED,
                                      linewidth=0.6, shrinkA=0, shrinkB=5)
                      if dx else None)
    ax_b.set_title("(b) Across architectures, under a successful evasion",
                   loc="left", color=INK, pad=6)
    ax_b.text(0.975, 0.90, "evading attacker\n6 × 10 Mbps, port + shape",
              transform=ax_b.transAxes, ha="right", va="top",
              fontsize=6.5, color=MUTED, linespacing=1.35)
    ax_b.set_xlabel("Legitimate packets dropped by mitigation\n"
                    "during a flash crowd (no attacker present)", color=INK)

    def kfmt(v, _):
        if v <= 0:
            return "0"
        if v >= 1000:
            return f"{v / 1000:g}k"
        return f"{v:g}"
    # กำหนด tick เอง เพราะ symlog เลือกให้เองแล้วข้าม 100 ไปซึ่งเป็นหลักที่จุด
    # 6000 pps (86.1 แพ็กเก็ต) ยืนอยู่พอดี
    ax_b.set_xticks([0, 10, 100, 1000, 10000, 100000])
    ax_b.xaxis.set_major_formatter(FuncFormatter(kfmt))

    written = []
    for ext in fmt_list:
        p = f"{outdir}/fig6_esr_vs_collateral.{ext}"
        fig.savefig(p)
        written.append(p)
    plt.close(fig)
    return written


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="results/p1/lab7_rq5confirm_summary.csv")
    ap.add_argument("--outdir", default="results/p1")
    ap.add_argument("--formats", default="pdf,png")
    args = ap.parse_args()

    sc = by_scenario(load(args.summary))
    panel_a, panel_b = build(sc)

    print(f"{'panel':<8}{'series':<16}{'x (drops)':>14}{'±CI':>10}"
          f"{'ESR':>8}{'95% Wilson':>18}{'n':>5}")
    for name, panel in (("a", panel_a), ("b", panel_b)):
        for d in panel:
            print(f"{name:<8}{d['label']:<16}{d['x']:>14.1f}{d['xci']:>10.1f}"
                  f"{d['y']:>8.2f}   [{d['ylo']:.2f}, {d['yhi']:.2f}]{d['n']:>8}")

    for p in render(panel_a, panel_b, args.outdir,
                    [f.strip() for f in args.formats.split(",") if f.strip()]):
        print(f"[fig6] เขียนแล้ว: {p}")


if __name__ == "__main__":
    main()
