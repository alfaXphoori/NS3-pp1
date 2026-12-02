#!/usr/bin/env python3
"""
figstyle.py - สไตล์และสถิติร่วมของรูปทุกรูปในเปเปอร์ Option 4

มีไว้เพื่อให้ Fig. 1-6 และตารางทุกใบใช้ palette, ตาราง t, และหน้าตาแกนชุดเดียวกัน
ถ้าแต่ละสคริปต์นิยามสีเอง รูปในเปเปอร์เดียวกันจะไม่เป็นระบบเดียวกัน ซึ่ง Reviewer เห็น

palette ผ่าน scripts/validate_palette.js ของ skill dataviz ครบทั้งหกข้อในโหมด light:
  lightness band · chroma floor · CVD separation (worst adjacent ΔE 9.5 deutan)
  · normal-vision floor (18.2) · contrast vs surface (ทุกสี >= 3:1)

**สีไม่ใช่ตัวบอกตัวตนตัวเดียว** ทุกรูปต้องมี marker คนละทรงหรือป้ายชื่อกำกับด้วย
เพราะวารสาร IEEE หลายฉบับยังพิมพ์ขาวดำ
"""
import csv
import math
import statistics
from collections import defaultdict

# ---------------------------------------------------------------------------
# สี
# ---------------------------------------------------------------------------
# ลำดับตายตัว ห้ามวนซ้ำ ห้ามสลับ - สีผูกกับ "ตัวตน" ไม่ใช่กับลำดับที่ถูกพล็อต
CATEGORICAL = ["#1F5FA9", "#C0392B", "#0F7B5F", "#7D3C98", "#8A6100", "#B03A6E"]

# เทาสงวนไว้ให้เส้นอ้างอิง "ไม่มีการป้องกัน" โดยเฉพาะ ไม่ใช่ช่องสีที่ 7
REFERENCE = "#6b6b6b"

DEFENSE_COLOR = {
    "none":        REFERENCE,
    "ml":          CATEGORICAL[0],
    "aggregate":   CATEGORICAL[1],
    "twolevel_cl": CATEGORICAL[2],
    "closedloop":  CATEGORICAL[3],
    "twolevel":    CATEGORICAL[4],
    "threshold":   CATEGORICAL[5],
}
DEFENSE_MARKER = {
    "none": "x", "ml": "^", "aggregate": "s", "twolevel_cl": "o",
    "closedloop": "D", "twolevel": "v", "threshold": "P",
}
# ชื่อที่ใช้ในเปเปอร์ ไม่ใช่ชื่อธงในโค้ด
DEFENSE_LABEL = {
    "none": "None", "threshold": "Per-source pps", "aggregate": "Flag-all",
    "ml": "Forest", "closedloop": "Forest+loop",
    "twolevel": "Two-level", "twolevel_cl": "Two-level+loop",
    "fq": "FQ-CoDel", "aggregate_rl": "Policer", "twolevel_thr": "Two-level-pps",
}

# round 7: ชื่อ design ที่บอกความหมาย (docs/plans/2026-10-22-p1-round7.md §5) คีย์ = design id ใน label ของ
# run_p1_round7.sh ทุกตาราง/รูปของรอบ 7 ต้องเอาชื่อจาก dict นี้ ห้ามพิมพ์ชื่อเองในสคริปต์
DESIGN_LABEL = {
    "none": "None", "fq": "FQ-CoDel", "fqhost": "FQ-host", "fqnoaqm": "FQ (no AQM)", "codel": "CoDel",
    "fifo10k": "None (10240p)",
    "agg05": "Flag-all", "agg1": "Blackhole", "aggrl": "Policer", "aggsig": "Policer-sig",
    "hl1": "Hashlimit-1M", "hl4": "Hashlimit-4M", "hl1t": "Hashlimit-1M (trig.)",
    "b2ip": "Forest", "pablip": "Two-level", "pablport": "Two-level (IP,port)", "pip": "Two-level+loop",
    "pablipns": "Two-level (no share)", "pablip_rs2": "Two-level (rs2)", "pablip_rs10": "Two-level (rs10)",
    "pablip1k": "Two-level @1000", "thrbytesip": "Two-level-bytes", "thrbytes": "Two-level-bytes (IP,port)",
    "fqb2ip": "FQ+Forest", "fqpablip": "FQ+Two-level", "fqpip": "FQ+Two-level+loop",
}
# ตระกูลของ design ใช้จัดกลุ่มแถวตารางและเลือกสี/marker ในรูป (ลำดับ = ลำดับแถว)
DESIGN_FAMILY = [
    ("Reference", ["none", "fifo10k"]),
    ("Queueing", ["fq", "fqhost", "fqnoaqm", "codel"]),
    ("Aggregate", ["agg05", "agg1", "aggrl", "aggsig"]),
    ("Per-source rate", ["hl1", "hl4", "hl1t", "thrbytesip", "thrbytes"]),
    ("Per-source forest", ["b2ip", "pablip", "pablport", "pip", "pablipns", "pablip1k", "pablip_rs2",
                           "pablip_rs10"]),
    ("FQ + forest", ["fqb2ip", "fqpablip", "fqpip"]),
]

# สี/marker ของตระกูล design ในรูป round 7 (ชื่อตระกูลต้องตรงกับ DESIGN_FAMILY) สีตามลำดับ CATEGORICAL
FAMILY_STYLE = {
    "Reference": (REFERENCE, "x"),
    "Queueing": (CATEGORICAL[4], "D"),
    "Aggregate": (CATEGORICAL[1], "s"),
    "Per-source rate": (CATEGORICAL[5], "P"),
    "Per-source forest": (CATEGORICAL[0], "o"),
    "FQ + forest": (CATEGORICAL[2], "^"),
}
# marker ต่อ design: ตระกูลเดียวกันต้องแยกกันได้ในภาพขาวดำ จึงใช้ทรงต่างกัน (ทึบ/กลวงเก็บไว้บอก evaded)
DESIGN_MARKER = {
    "none": "x", "fifo10k": "+",
    "fq": "D", "fqhost": "d", "fqnoaqm": "X", "codel": "p",
    "agg05": "s", "agg1": "h", "aggrl": "8", "aggsig": "*",
    "hl1": "P", "hl4": "H", "hl1t": "<", "thrbytesip": "v", "thrbytes": ">",
    "b2ip": "o", "pablip": "v", "pablport": "^", "pip": "<", "pablipns": ">", "pablip1k": "p",
    "pablip_rs2": "h", "pablip_rs10": "H",
    "fqb2ip": "d", "fqpablip": "^", "fqpip": "s",
}

# ramp สำหรับ "ปริมาณที่มีลำดับ" เช่น threshold หรือ lambda - หนึ่งเฉด ไล่อ่อนไปเข้ม
# ห้ามใช้ CATEGORICAL กับปัจจัยที่มีลำดับ เพราะสีจะบอกลำดับไม่ได้
SEQUENTIAL = ["#BFD5EA", "#87AFD3", "#4C86BC", "#26629C", "#0D3F73"]

INK, MUTED, GRID = "#1a1a1a", "#5c5c5c", "#d8d8d8"


def ramp(n):
    """คืน n สีจาก SEQUENTIAL โดยกระจายให้ทั่วช่วง (n <= 5)"""
    if n <= 1:
        return [SEQUENTIAL[-1]]
    if n > len(SEQUENTIAL):
        raise ValueError(f"ramp รองรับได้ถึง {len(SEQUENTIAL)} ระดับ ขอมา {n} - "
                         "ปัจจัยที่มีระดับเยอะกว่านี้ควรใช้แกนตำแหน่ง ไม่ใช่สี")
    idx = [round(i * (len(SEQUENTIAL) - 1) / (n - 1)) for i in range(n)]
    return [SEQUENTIAL[i] for i in idx]


def _luminance(hex_color):
    r, g, b = (int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5))
    f = lambda c: c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def verify_ramp_monotonic():
    """ramp ต้องไล่ความสว่างทางเดียวจริง มิฉะนั้นมันสื่อ 'ปริมาณ' ไม่ได้
    (เกณฑ์ของ ramp คือ monotonicity ไม่ใช่ชุดเช็คของ categorical)"""
    lums = [_luminance(c) for c in SEQUENTIAL]
    assert all(a > b for a, b in zip(lums, lums[1:])), \
        f"SEQUENTIAL ไม่ได้ไล่จากสว่างไปมืดทางเดียว: {lums}"
    return lums


# ---------------------------------------------------------------------------
# สถิติ - ใช้นิยามเดียวกับ stats_tests.py (t95 ทั้งสองไฟล์ใช้ scipy ที่แม่นเมื่อมี scipy;
# aggregate_lab6.py ยังใช้ตารางขั้นบันได ค่า CI จึงต่างได้เล็กน้อย)
# ---------------------------------------------------------------------------
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
        8: 2.306, 9: 2.262, 10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086,
        25: 2.060, 29: 2.045, 30: 2.042, 40: 2.021, 60: 2.000, 120: 1.980}


def t95_table(df):
    """ค่าวิกฤต t สองหาง 95% จากตารางแบบขั้นบันได (ใช้เมื่อไม่มี scipy)"""
    if df <= 0:
        return float("nan")
    for k in sorted(_T95):
        if df <= k:
            return _T95[k]
    return 1.96


_SPS_T = False   # False = ยังไม่ลอง import; None = ไม่มี scipy


def t95(df):
    """ค่าวิกฤต t สองหาง 95% ที่ df: ใช้ scipy.stats.t.ppf(0.975, df) แบบแม่นเมื่อ import scipy ได้
    ไม่เช่นนั้นถอยกลับไปใช้ตาราง _T95 (t95_table) ซึ่งให้ CI กว้างกว่าเล็กน้อยที่ df ระหว่างจุดตาราง"""
    global _SPS_T
    if df <= 0:
        return float("nan")
    if _SPS_T is False:
        try:
            from scipy.stats import t as _sps_t
            _SPS_T = _sps_t
        except ImportError:
            _SPS_T = None
    if _SPS_T is not None:
        return float(_SPS_T.ppf(0.975, df))
    return t95_table(df)


def mean_ci(values):
    """คืน (mean, ครึ่งความกว้างของ 95% CI)"""
    n = len(values)
    if n == 0:
        return float("nan"), float("nan")
    m = statistics.fmean(values)
    if n == 1:
        return m, 0.0
    return m, t95(n - 1) * statistics.stdev(values) / math.sqrt(n)


def wilson(k, n, z=1.96):
    """ช่วงเชื่อมั่นของสัดส่วน - ใช้ Wilson ไม่ใช่ normal approximation เพราะ
    ตัวชี้วัดอย่าง ESR เกาะขอบ 0 และ 1 ซึ่ง normal approximation ให้ช่วงกว้างศูนย์อย่างผิดๆ"""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def esr(rows):
    """Evasion Success Rate ตามนิยามใน aggregate_lab6.py: สัดส่วนการรันที่ไม่เกิด
    Alert เลยทั้งที่ 1) มีผู้โจมตีจริง และ 2) มีตัวตรวจจับทำงานอยู่
    คืน (esr, lo, hi, n)"""
    flags = [1 if float(r["ids_alerts"]) == 0 else 0 for r in rows
             if int(float(r["num_attackers"])) > 0 and r.get("defense", "none") != "none"]
    if not flags:
        return float("nan"), float("nan"), float("nan"), 0
    n, k = len(flags), sum(flags)
    lo, hi = wilson(k, n)
    return k / n, lo, hi, n


# ---------------------------------------------------------------------------
# การอ่านข้อมูล
# ---------------------------------------------------------------------------
def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def by_scenario(rows):
    out = defaultdict(list)
    for r in rows:
        out[r["scenario"]].append(r)
    return out


def col(rows, name):
    """ดึงคอลัมน์เป็น float ข้ามช่องว่าง"""
    return [float(r[name]) for r in rows if r.get(name) not in (None, "")]


# ---------------------------------------------------------------------------
# matplotlib
# ---------------------------------------------------------------------------
IEEE_COL_W = 3.5     # นิ้ว - คอลัมน์เดียวของ IEEE
IEEE_FULL_W = 7.16   # นิ้ว - เต็มหน้าสองคอลัมน์


def setup(size=8):
    """ตั้ง rcParams ให้ทุกรูปเหมือนกัน - เรียกก่อนสร้าง figure เสมอ"""
    import matplotlib
    matplotlib.use("Agg")
    matplotlib.rcParams.update({
        # fonttype 42 = ฝัง TrueType จริง ไม่ใช่ Type 3 ซึ่งสำนักพิมพ์หลายเจ้าปฏิเสธ
        "pdf.fonttype": 42, "ps.fonttype": 42,
        "font.family": "sans-serif", "font.size": size,
        "axes.titlesize": size, "axes.labelsize": size,
        "legend.fontsize": size - 1, "legend.frameon": False,
        "xtick.labelsize": size - 1, "ytick.labelsize": size - 1,
        "figure.dpi": 200, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
        "lines.linewidth": 1.4, "lines.markersize": 5,
    })
    return matplotlib


def style_axis(ax):
    """แกนแบบสงบ - เส้นกริดจาง ไม่มีกรอบบน/ขวา"""
    ax.set_axisbelow(True)
    ax.grid(True, which="major", color=GRID, linewidth=0.5, alpha=0.9)
    ax.grid(True, which="minor", color=GRID, linewidth=0.3, alpha=0.5)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(MUTED)
        ax.spines[side].set_linewidth(0.7)
    ax.tick_params(colors=MUTED, width=0.7, length=3)
    for lbl in ax.get_xticklabels() + ax.get_yticklabels():
        lbl.set_color(INK)
    return ax


def save(fig, outdir, stem, formats=("pdf", "png")):
    """เซฟเป็นเวกเตอร์ก่อนเสมอ คืนรายชื่อไฟล์ที่เขียน"""
    written = []
    for ext in formats:
        p = f"{outdir}/{stem}.{ext}"
        fig.savefig(p)
        written.append(p)
    return written


verify_ramp_monotonic()
