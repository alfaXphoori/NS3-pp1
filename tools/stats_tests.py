#!/usr/bin/env python3
"""
stats_tests.py - เปรียบเทียบวิธีที่เสนอกับ Baseline ด้วย Welch's t-test + Cohen's d

เติมช่องว่างของ aggregate_lab6.py ซึ่งให้แค่ค่าเฉลี่ย ± 95% CI แต่แผนการทดลอง §7
กำหนดว่าทุกการเทียบ P กับ Baseline ต้องมีค่า p และ Effect size กำกับ

ใช้งาน:
    python tools/stats_tests.py results/p1/lab7_rq5confirm_summary.csv \
        --proposed rq5_evade_twolevelcl \
        --baselines rq5_evade_mladv,rq5_evade_cladv,rq5_evade_aggregate \
        --out results/p1/lab7_stats_evade.csv

    # ตรวจว่าสูตรที่เขียนเองตรงกับ scipy (ถ้าเครื่องมี scipy)
    python tools/stats_tests.py --selftest

    # เพิ่มคอลัมน์ tost_equivalent (margin = 10% ของ |mean ของ baseline|)
    python tools/stats_tests.py results/p1/lab7_round3_refs_summary.csv         --proposed r3_evade_twolevelcl --baselines r3_evade_twolevelthr --tost-margin-frac 0.10

คอลัมน์ผลลัพธ์ (คอลัมน์ใหม่อยู่ท้ายแถวเสมอ ลำดับและความหมายของคอลัมน์เดิมไม่เปลี่ยน):
  ... note, diff_ci95_lo, diff_ci95_hi[, tost_equivalent]
  - กรณีกลุ่มเดียวเป็นศูนย์ทุกรัน (round 3; จำนวนแบบ zero-inflated): note = "degenerate:one-sided",
    cohens_d = nan และ p_value = Fisher exact test บนตาราง 2x2
    [[รันที่ค่า != 0, รันที่ค่า == 0] ของ proposed, [..] ของ baseline] (scipy.stats.fisher_exact)
    เพราะ Cohen's d ไม่มีความหมายเมื่อกลุ่มหนึ่งเป็นศูนย์ทุกรัน; กลุ่มที่คงที่ที่ค่าไม่ใช่ศูนย์ใช้ Welch ตามปกติ
  - diff_ci95_lo/hi = Welch 95% CI ของ mean(proposed) - mean(baseline) (df แบบ Welch-Satterthwaite);
    nan เมื่อทั้งสองกลุ่มความแปรปรวนเป็นศูนย์ หรือกลุ่มใดมี n < 2
  - tost_equivalent (เมื่อใช้ --tost-margin-frac F) = ทดสอบ Welch ทางเดียวสองครั้งที่ alpha 0.05
    กับ margin = F*|mean_baseline| ผ่านทั้งคู่ (ถ้า margin = 0 เป็น False เว้นแต่ทั้งสองกลุ่มเป็นค่าคงที่เดียวกัน)

Paired (--paired; รอบ 4):
    python3 tools/stats_tests.py results/p1/lab7_round3_refs_summary.csv results/p1/lab7_round3_agg_summary.csv \
        --paired --proposed r3_evade_twolevelcl --baselines r3_evade_fq \
        --metric-source results/p1/lab7_round3_attackwindow.csv --metrics aw_attack_mbps,aw_legit_mbps
  ทุกเซลล์ใน seed block เดียวกันใช้ seed และสาย RNG ต่อบทบาทชุดเดียวกัน (common random numbers) จึงจับคู่ตาม seed ได้
  - แถวถูกจับคู่ด้วยคอลัมน์ seed (เฉพาะ seed ที่มีในทั้งสองเซลล์; ค่าที่ว่างของตัวชี้วัดนั้นถูกข้ามก่อนจับคู่)
  - คอลัมน์ผลลัพธ์ (ชุดแยกจากแบบ unpaired): metric, proposed, baseline, n_pairs, mean_proposed, mean_baseline,
    mean_diff (= mean ของ proposed - baseline ต่อ seed), sd_diff, diff_ci95_lo, diff_ci95_hi (t ที่ n-1 df),
    t_stat, df, p_value (paired t-test สองหาง), cohens_dz (= mean_diff / sd_diff), magnitude, note
  - ผลต่างต่อ seed คงที่ทุกคู่ (sd_diff = 0): note = "degenerate:identical" (ผลต่าง 0) หรือ "degenerate:separated"
    (ผลต่างคงที่ไม่ใช่ศูนย์) p_value และ cohens_dz เป็น nan (CI คือ [mean_diff, mean_diff]); n_pairs < 2: note = "n<2"
--metric-source CSV (ใช้ซ้ำได้): CSV attack-window จาก attack_window_metrics.py ผูกคอลัมน์ aw_* เข้ากับแถว summary
  ด้วยคีย์ (scenario, seed) เพื่อให้ใช้ aw_* ใน --metrics ได้ (ทั้ง paired และ unpaired); summary_csv ระบุได้หลายไฟล์
  (ต่อกัน) เพื่อเทียบข้ามไฟล์ ค่า aw_legit_delay_bw_ms ว่างได้ (ไม่มีตัวอย่างที่มี legit_mbps > 0)

ค่า p และการทดสอบทางเดียวใช้ scipy.stats.t.sf เมื่อ import scipy ได้ ไม่เช่นนั้นใช้ฟังก์ชันที่เขียนเอง (incomplete beta);
ค่าวิกฤต t ของ CI ใช้ scipy.stats.t.ppf(0.975, df) เมื่อมี scipy ไม่เช่นนั้นใช้ตาราง t95_table
(รอบ 4: เปลี่ยนจากตารางขั้นบันไดเป็นค่าแม่น CI จึงแคบลงเล็กน้อยที่ df ที่ไม่ตรงจุดตาราง เช่น df = 28);
scipy ยังใช้กับ Fisher exact และ --selftest
"""
import argparse
import csv
import math
import statistics
import sys
from collections import defaultdict

# ค่า t สองหางที่ 95% - ตาราง fallback (ตารางเดียวกับ aggregate_lab6.py); ปกติใช้ scipy ผ่าน t95()
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
        8: 2.306, 9: 2.262, 10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086,
        25: 2.060, 29: 2.045, 30: 2.042, 40: 2.021, 60: 2.000, 120: 1.980}


def t95_table(df):
    """ค่าวิกฤต t สองหาง 95% จากตารางขั้นบันได (ใช้เมื่อไม่มี scipy)"""
    if df <= 0:
        return float("nan")
    for k in sorted(_T95):
        if df <= k:
            return _T95[k]
    return 1.96


try:
    from scipy.stats import t as _sps_t
except ImportError:
    _sps_t = None


def t95(df):
    """ค่าวิกฤต t สองหาง 95% ที่ df (ไม่จำเป็นต้องเป็นจำนวนเต็ม): scipy.stats.t.ppf(0.975, df) ถ้ามี scipy
    ไม่เช่นนั้นตาราง _T95"""
    if df <= 0:
        return float("nan")
    if _sps_t is not None:
        return float(_sps_t.ppf(0.975, df))
    return t95_table(df)


def mean_ci(values):
    """คืน (mean, half width ของ 95% CI) - นิยามเดียวกับ aggregate_lab6.py"""
    n = len(values)
    if n == 0:
        return float("nan"), float("nan")
    m = statistics.fmean(values)
    if n == 1:
        return m, 0.0
    sd = statistics.stdev(values)
    return m, t95(n - 1) * sd / math.sqrt(n)


# ---------------------------------------------------------------------------
# การแจกแจง t: ต้องมี regularized incomplete beta เพื่อคำนวณค่า p
#
# ตาราง t แบบที่ aggregate_lab6.py ใช้พอสำหรับ CI (ต้องการค่าเดียวที่ 95%) แต่ค่า p
# ต้องการค่าที่จุดใดก็ได้ จึงต้องมีฟังก์ชันจริง ใช้ continued fraction ของ Lentz
# ซึ่งเป็นวิธีมาตรฐานใน Numerical Recipes §6.4
# ---------------------------------------------------------------------------
_MAXIT = 300
_EPS = 3.0e-16
_FPMIN = 1.0e-300


def _betacf(a, b, x):
    """Continued fraction ของ incomplete beta (Lentz's method)"""
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _FPMIN:
        d = _FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, _MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            return h
    raise RuntimeError("betacf ไม่ลู่เข้า - a, b ใหญ่เกินไป")


def betai(a, b, x):
    """Regularized incomplete beta I_x(a, b)"""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
             + a * math.log(x) + b * math.log1p(-x))
    front = math.exp(lbeta)
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def t_pvalue_two_tailed_pure(t, df):
    """ค่า p สองหางของสถิติ t ที่ df ด้วย incomplete beta ที่เขียนเอง (ไม่ใช้ scipy; selftest ใช้ตัวนี้เทียบกับ scipy)"""
    if df <= 0 or t != t:
        return float("nan")
    return betai(0.5 * df, 0.5, df / (df + t * t))


def t_pvalue_two_tailed(t, df):
    """ค่า p สองหางของสถิติ t ที่ degrees of freedom = df: scipy.stats.t.sf ถ้ามี scipy ไม่เช่นนั้น fallback แบบเขียนเอง"""
    if df <= 0 or t != t:
        return float("nan")
    if _sps_t is not None:
        return float(2.0 * _sps_t.sf(abs(t), df))
    return t_pvalue_two_tailed_pure(t, df)


# ---------------------------------------------------------------------------
# การทดสอบและ Effect size
# ---------------------------------------------------------------------------
# ผลหลายตัวในแคมเปญนี้คงที่ทุก seed (เช่น legit_drops_by_mitigation = 0.0 ทั้ง 30 รัน
# ของทุกวิธีที่ไม่ใช่ระดับรวม) ความแปรปรวนเป็นศูนย์ทำให้ t และ d หารด้วยศูนย์
# ต้องรายงานสถานะให้ตรงแทนที่จะปล่อยเป็น inf/nan ลอยๆ ซึ่งอ่านเป็น "ทดสอบไม่ผ่าน" ได้
DEGENERATE_IDENTICAL = "degenerate:identical"     # ทั้งสองกลุ่มคงที่และเท่ากัน
DEGENERATE_SEPARATED = "degenerate:separated"     # ทั้งสองกลุ่มคงที่แต่ไม่เท่ากัน


def welch_ttest(a, b):
    """คืน (t, df, p, note) ตาม Welch (ไม่สมมติความแปรปรวนเท่ากัน)"""
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return float("nan"), float("nan"), float("nan"), "n<2"
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    if va == 0.0 and vb == 0.0:
        # ไม่มีความแปรผันให้ทดสอบ การรายงาน p ที่นี่ไม่มีความหมายทางสถิติ
        note = DEGENERATE_IDENTICAL if ma == mb else DEGENERATE_SEPARATED
        return float("nan"), float("nan"), float("nan"), note
    se2 = va / na + vb / nb
    t = (ma - mb) / math.sqrt(se2)
    # Welch-Satterthwaite
    df = se2 ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    return t, df, t_pvalue_two_tailed(t, df), ""


DEGENERATE_ONE_SIDED = "degenerate:one-sided"     # กลุ่มเดียวคงที่ อีกกลุ่มมีความแปรผัน


def one_sided_degenerate(a, b):
    """True เมื่อมีกลุ่มเดียวที่เป็นศูนย์ทุกรัน (จำนวนแบบ zero-inflated เช่น legit drops) และ n >= 2

    กลุ่มที่คงที่ที่ค่าไม่ใช่ศูนย์ (เช่น alerts = 8 ทุกรัน) ไม่เข้ากรณีนี้: Fisher บน
    ตาราง ศูนย์/ไม่ใช่ศูนย์ จะให้ p = 1 ทั้งที่การแจกแจงแยกกันชัด จึงปล่อยให้ Welch ทำงาน
    ตามปกติ (Welch นิยามได้เมื่อกลุ่มเดียวมีความแปรปรวนเป็นศูนย์)"""
    if len(a) < 2 or len(b) < 2:
        return False
    za, zb = statistics.variance(a) == 0.0, statistics.variance(b) == 0.0
    if za == zb:
        return False
    const = a if za else b
    return const[0] == 0.0


def fisher_p(a, b):
    """Fisher exact test บนตาราง [[nonzero, zero] ของ a], [[nonzero, zero] ของ b]"""
    try:
        from scipy.stats import fisher_exact
    except ImportError:
        return float("nan")
    za, zb = sum(1 for v in a if v == 0), sum(1 for v in b if v == 0)
    return float(fisher_exact([[len(a) - za, za], [len(b) - zb, zb]])[1])


def _t_crit(df):
    """ค่าวิกฤต t สองหาง 95% ที่ df (ไม่จำเป็นต้องเป็นจำนวนเต็ม)"""
    return t95(df)


def welch_diff_ci(a, b):
    """Welch 95% CI ของ mean(a) - mean(b) -> (lo, hi); nan ถ้า n<2 หรือทั้งสองกลุ่มไม่มีความแปรปรวน"""
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return float("nan"), float("nan")
    va, vb = statistics.variance(a), statistics.variance(b)
    if va == 0.0 and vb == 0.0:
        return float("nan"), float("nan")
    diff = statistics.fmean(a) - statistics.fmean(b)
    se2 = va / na + vb / nb
    df = se2 ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    half = _t_crit(df) * math.sqrt(se2)
    return diff - half, diff + half


def _t_sf(t, df):
    """P(T > t) ของการแจกแจง t"""
    p2 = t_pvalue_two_tailed(t, df)
    return p2 / 2 if t >= 0 else 1 - p2 / 2


def tost_equivalent(a, b, margin, alpha=0.05):
    """TOST แบบ Welch: |mean(a)-mean(b)| < margin ที่ alpha (ทั้งสองการทดสอบทางเดียวต้องผ่าน)"""
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return False
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    diff = ma - mb
    if va == 0.0 and vb == 0.0:
        return diff == 0.0 if margin <= 0 else abs(diff) < margin
    if margin <= 0:
        return False
    se2 = va / na + vb / nb
    df = se2 ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1))
    se = math.sqrt(se2)
    p_lower = _t_sf((diff + margin) / se, df)        # H0: diff <= -margin
    p_upper = _t_sf(-(diff - margin) / se, df)       # H0: diff >= +margin
    return max(p_lower, p_upper) < alpha


def cohens_d(a, b):
    """Effect size แบบ pooled SD - คืน (d, note)"""
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return float("nan"), "n<2"
    ma, mb = statistics.fmean(a), statistics.fmean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    sp2 = ((na - 1) * va + (nb - 1) * vb) / (na + nb - 2)
    if sp2 == 0.0:
        note = DEGENERATE_IDENTICAL if ma == mb else DEGENERATE_SEPARATED
        return float("nan"), note
    return (ma - mb) / math.sqrt(sp2), ""


def magnitude(d):
    """ป้ายกำกับตามเกณฑ์ของ Cohen (1988) - ไว้อ่านเร็ว ไม่ใช้แทนตัวเลขในเปเปอร์"""
    if d != d:
        return "-"
    ad = abs(d)
    if ad < 0.2:
        return "negligible"
    if ad < 0.5:
        return "small"
    if ad < 0.8:
        return "medium"
    return "large"


# ---------------------------------------------------------------------------
# Paired (จับคู่ตาม seed; common random numbers)
# ---------------------------------------------------------------------------
def paired_test(a, b):
    """a, b = ค่าที่จัดแถวตามลำดับ seed เดียวกัน -> dict ของสถิติ paired
    mean_diff = mean(a - b); CI = t ที่ n-1 df; p = paired t-test สองหาง; dz = mean_diff / sd_diff
    sd_diff = 0 -> degenerate (ไม่มี p, ไม่มี dz)"""
    n = len(a)
    nan = float("nan")
    out = {"n_pairs": n, "mean_diff": nan, "sd_diff": nan, "diff_ci95_lo": nan, "diff_ci95_hi": nan,
           "t_stat": nan, "df": nan, "p_value": nan, "cohens_dz": nan, "note": ""}
    if n == 0:
        out["note"] = "n<2"
        return out
    diffs = [x - y for x, y in zip(a, b)]
    md = statistics.fmean(diffs)
    out["mean_diff"] = md
    if n < 2:
        out["note"] = "n<2"
        return out
    sd = statistics.stdev(diffs)
    out["sd_diff"] = sd
    out["df"] = n - 1
    if sd == 0.0:
        out["diff_ci95_lo"] = out["diff_ci95_hi"] = md
        out["note"] = DEGENERATE_IDENTICAL if md == 0.0 else DEGENERATE_SEPARATED
        return out
    se = sd / math.sqrt(n)
    half = t95(n - 1) * se
    out["diff_ci95_lo"], out["diff_ci95_hi"] = md - half, md + half
    out["t_stat"] = md / se
    out["p_value"] = t_pvalue_two_tailed(out["t_stat"], n - 1)
    out["cohens_dz"] = md / sd
    return out


# ---------------------------------------------------------------------------
# การอ่านข้อมูลและการเทียบ
# ---------------------------------------------------------------------------
DEFAULT_METRICS = [
    "legit_throughput_mbps", "legit_mean_delay_ms", "legit_loss_pct",
    "attack_throughput_mbps", "legit_drops_by_mitigation", "ids_alerts",
]


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def collect(rows, key_col, metrics):
    """จัดกลุ่มค่าตัวชี้วัดตาม key_col -> {key: {metric: [values]}}"""
    out = defaultdict(lambda: defaultdict(list))
    for r in rows:
        key = r.get(key_col, "")
        for mcol in metrics:
            v = r.get(mcol)
            if v not in (None, ""):
                try:
                    out[key][mcol].append(float(v))
                except ValueError:
                    pass
    return out


def collect_seeded(rows, key_col, metrics):
    """จัดกลุ่มตาม key_col -> {key: {metric: {seed: value}}} (ใช้กับ --paired; ข้ามค่าว่าง)"""
    out = defaultdict(lambda: defaultdict(dict))
    for r in rows:
        key = r.get(key_col, "")
        seed = r.get("seed", "")
        if seed in (None, ""):
            raise SystemExit("[stats] --paired ต้องการคอลัมน์ seed ในไฟล์ข้อมูล")
        for mcol in metrics:
            v = r.get(mcol)
            if v not in (None, ""):
                try:
                    out[key][mcol][int(float(seed))] = float(v)
                except ValueError:
                    pass
    return out


def attach_metric_sources(rows, paths):
    """ผูกคอลัมน์ aw_* จาก CSV attack-window เข้ากับแถว summary ด้วยคีย์ (scenario, seed)
    แถวที่ไม่มีคู่ใน CSV จะไม่มีคอลัมน์ aw_* (ถูกข้ามเมื่อรวมค่า)"""
    extra = {}
    for path in paths:
        for r in load(path):
            extra[(r["scenario"], int(float(r["seed"])))] = r
    for r in rows:
        seed = r.get("seed")
        if seed in (None, ""):
            continue
        aw = extra.get((r.get("scenario"), int(float(seed))))
        if aw is not None:
            for k, v in aw.items():
                if k not in ("scenario", "seed") and k not in r:
                    r[k] = v
    return rows


def compare_paired(groups, proposed, baselines, metrics):
    """เทียบแบบจับคู่ตาม seed: groups จาก collect_seeded -> รายการ dict"""
    if proposed not in groups:
        raise SystemExit(f"[stats] ไม่พบกลุ่มที่เสนอ: {proposed}\n"
                         f"        กลุ่มที่มี: {', '.join(sorted(groups))}")
    results = []
    for base in baselines:
        if base not in groups:
            raise SystemExit(f"[stats] ไม่พบ baseline: {base}\n"
                             f"        กลุ่มที่มี: {', '.join(sorted(groups))}")
        for mcol in metrics:
            da = groups[proposed].get(mcol, {})
            db = groups[base].get(mcol, {})
            seeds = sorted(set(da) & set(db))
            if not seeds:
                continue
            a = [da[sd] for sd in seeds]
            b = [db[sd] for sd in seeds]
            res = paired_test(a, b)
            row = {"metric": mcol, "proposed": proposed, "baseline": base,
                   "n_pairs": res["n_pairs"], "mean_proposed": statistics.fmean(a),
                   "mean_baseline": statistics.fmean(b)}
            row.update({k: res[k] for k in ("mean_diff", "sd_diff", "diff_ci95_lo", "diff_ci95_hi",
                                            "t_stat", "df", "p_value", "cohens_dz")})
            row["magnitude"] = magnitude(res["cohens_dz"])
            row["note"] = res["note"]
            results.append(row)
    return results


def compare(groups, proposed, baselines, metrics, tost_margin_frac=None):
    """คืนรายการผลการเทียบ proposed กับแต่ละ baseline ทุกตัวชี้วัด"""
    if proposed not in groups:
        raise SystemExit(f"[stats] ไม่พบกลุ่มที่เสนอ: {proposed}\n"
                         f"        กลุ่มที่มี: {', '.join(sorted(groups))}")
    results = []
    for base in baselines:
        if base not in groups:
            raise SystemExit(f"[stats] ไม่พบ baseline: {base}\n"
                             f"        กลุ่มที่มี: {', '.join(sorted(groups))}")
        for mcol in metrics:
            a = groups[proposed].get(mcol, [])
            b = groups[base].get(mcol, [])
            if not a or not b:
                continue
            ma, cia = mean_ci(a)
            mb, cib = mean_ci(b)
            t, df, p, note_t = welch_ttest(a, b)
            d, note_d = cohens_d(a, b)
            note = note_t or note_d
            if one_sided_degenerate(a, b):
                note = DEGENERATE_ONE_SIDED
                d = float("nan")
                p = fisher_p(a, b)
            lo, hi = welch_diff_ci(a, b)
            results.append({
                "metric": mcol,
                "proposed": proposed, "baseline": base,
                "n_proposed": len(a), "n_baseline": len(b),
                "mean_proposed": ma, "ci95_proposed": cia,
                "mean_baseline": mb, "ci95_baseline": cib,
                "diff": ma - mb,
                "welch_t": t, "df": df, "p_value": p,
                "cohens_d": d, "magnitude": magnitude(d),
                "note": note,
                "diff_ci95_lo": lo, "diff_ci95_hi": hi,
            })
            if tost_margin_frac is not None:
                results[-1]["tost_equivalent"] = tost_equivalent(a, b, tost_margin_frac * abs(mb))
    return results


def fmt(x, nd=4):
    if x is None or x != x:
        return "-"
    if isinstance(x, float) and abs(x) >= 1e5:
        return f"{x:.4g}"
    return f"{x:.{nd}f}"


def print_table(results, alpha):
    width = 118
    print("=" * width)
    print(f"{'metric':<26}{'baseline':<24}{'proposed':>13}{'baseline':>13}"
          f"{'diff':>12}{'p':>11}{'d':>9}{'':>6}")
    print("-" * width)
    last_base = None
    for r in results:
        if r["baseline"] != last_base:
            if last_base is not None:
                print("-" * width)
            last_base = r["baseline"]
        if r["note"]:
            mark = "  " + r["note"].split(":")[1]
        elif r["p_value"] == r["p_value"] and r["p_value"] < alpha:
            mark = "  *"
        else:
            mark = "   "
        pv = r["p_value"]
        pstr = "-" if pv != pv else ("<1e-12" if pv < 1e-12 else f"{pv:.3e}")
        print(f"{r['metric']:<26}{r['baseline']:<24}"
              f"{fmt(r['mean_proposed'], 3):>13}{fmt(r['mean_baseline'], 3):>13}"
              f"{fmt(r['diff'], 3):>12}{pstr:>11}{fmt(r['cohens_d'], 2):>9}{mark:<6}")
    print("=" * width)
    print(f"* = p < {alpha} (Welch's t-test สองหาง) · d = Cohen's d แบบ pooled SD")
    print("degenerate:identical = ทั้งสองกลุ่มคงที่ทุก seed และเท่ากัน - ไม่มีอะไรให้ทดสอบ")
    print("degenerate:one-sided = กลุ่มเดียวคงที่ - p คือ Fisher exact (ศูนย์/ไม่ศูนย์ ต่อกลุ่ม) ไม่ใช่ Welch, d ไม่นิยาม")
    print("degenerate:separated = ทั้งสองกลุ่มคงที่ทุก seed แต่คนละค่า - ต่างกันแน่นอน "
          "โดยไม่ต้องใช้สถิติ ให้รายงานเป็นค่าคงที่ ไม่ใช่ค่า p")


def print_paired_table(results, alpha):
    width = 132
    print("=" * width)
    print(f"{'metric':<26}{'baseline':<24}{'n':>4}{'mean_diff':>12}{'CI95 lo':>12}{'CI95 hi':>12}"
          f"{'p':>11}{'d_z':>9}{'':>6}")
    print("-" * width)
    for r in results:
        if r["note"] and r["note"] != "n<2":
            mark = "  " + r["note"].split(":")[1]
        elif r["p_value"] == r["p_value"] and r["p_value"] < alpha:
            mark = "  *"
        else:
            mark = "   "
        pv = r["p_value"]
        pstr = "-" if pv != pv else ("<1e-12" if pv < 1e-12 else f"{pv:.3e}")
        print(f"{r['metric']:<26}{r['baseline']:<24}{r['n_pairs']:>4}{fmt(r['mean_diff'], 4):>12}"
              f"{fmt(r['diff_ci95_lo'], 4):>12}{fmt(r['diff_ci95_hi'], 4):>12}{pstr:>11}"
              f"{fmt(r['cohens_dz'], 2):>9}{mark:<6}")
    print("=" * width)
    print(f"* = p < {alpha} (paired t-test สองหาง, df = n_pairs - 1) · mean_diff = proposed - baseline ต่อ seed · "
          "d_z = mean_diff / sd_diff")
    print("degenerate:identical/separated = ผลต่างต่อ seed คงที่ทุกคู่ (เป็นศูนย์ / ไม่ใช่ศูนย์) - ไม่รายงาน p และ d_z")


def write_csv(results, path):
    if not results:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(results)
    print(f"[stats] เขียนแล้ว: {path} ({len(results)} แถว)")


# ---------------------------------------------------------------------------
def selftest():
    """ตรวจว่าสูตรที่เขียนเองตรงกับ scipy - ประตูเดียวกับ test_model_roundtrip.py"""
    try:
        from scipy import stats as sps
    except ImportError:
        print("[selftest] ไม่มี scipy บนเครื่องนี้ -> ข้ามการเทียบ")
        print("[selftest] (ไม่กระทบการใช้งานจริง สคริปต์นี้ไม่ต้องใช้ scipy)")
        return 0

    import random
    random.seed(20260908)
    worst_p = worst_d = 0.0
    cases = 0
    for _ in range(400):
        na = random.randint(5, 40)
        nb = random.randint(5, 40)
        a = [random.gauss(random.uniform(-5, 5), random.uniform(0.1, 4)) for _ in range(na)]
        b = [random.gauss(random.uniform(-5, 5), random.uniform(0.1, 4)) for _ in range(nb)]
        t, df, p, note = welch_ttest(a, b)
        if note:
            continue
        ref = sps.ttest_ind(a, b, equal_var=False)
        p = t_pvalue_two_tailed_pure(t, df)   # เทียบ incomplete beta ที่เขียนเอง ไม่ใช่ทางลัด scipy
        worst_p = max(worst_p, abs(p - float(ref.pvalue)))
        worst_d = max(worst_d, abs(t - float(ref.statistic)))
        cases += 1
    print(f"[selftest] เทียบกับ scipy.stats.ttest_ind(equal_var=False) จำนวน {cases} เคส")
    print(f"[selftest]   ความต่างสูงสุดของสถิติ t : {worst_d:.3e}")
    print(f"[selftest]   ความต่างสูงสุดของค่า p   : {worst_p:.3e}")
    ok = worst_p < 1e-12 and worst_d < 1e-12
    print("[selftest] ผ่าน" if ok else "[selftest] ไม่ผ่าน - ค่าคลาดเกินเกณฑ์ 1e-12")

    # กรณีความแปรปรวนเป็นศูนย์ ซึ่งเกิดจริงในแคมเปญนี้
    z1, z2 = [0.0] * 30, [0.0] * 30
    assert welch_ttest(z1, z2)[3] == DEGENERATE_IDENTICAL
    assert welch_ttest(z1, [5.0] * 30)[3] == DEGENERATE_SEPARATED
    assert cohens_d(z1, z2)[1] == DEGENERATE_IDENTICAL
    assert one_sided_degenerate(z1, [0.0] * 29 + [3.0]) and not one_sided_degenerate(z1, z2)
    assert math.isnan(welch_diff_ci(z1, z2)[0])
    assert tost_equivalent(z1, z1[:], 0.0) and not tost_equivalent(z1, [1.0] * 30, 0.0)
    a = [random.gauss(0, 1) for _ in range(30)]
    b = [random.gauss(0, 1) for _ in range(30)]
    lo, hi = welch_diff_ci(a, b)
    ref = sps.ttest_ind(a, b, equal_var=False).confidence_interval(0.95)
    assert abs(lo - ref.low) < 1e-9 and abs(hi - ref.high) < 1e-9
    print("[selftest] กรณีความแปรปรวนเป็นศูนย์: รายงานสถานะถูกต้อง ไม่ crash และไม่คืน inf")

    # t quantile แม่น: t95 ต้องตรง scipy ที่ df ใดๆ (รวม df=28 ที่ตารางขั้นบันไดให้ 2.045 แทน 2.048)
    for df in (1, 5, 17, 28, 29, 45.7, 300):
        assert abs(t95(df) - float(sps.t.ppf(0.975, df))) < 1e-12, df
    assert abs(t95_table(28) - 2.045) < 1e-12      # fallback ยังเป็นตารางเดิม
    # paired เทียบ scipy.stats.ttest_rel + CI
    worst_pp = worst_pt = 0.0
    for _ in range(200):
        n = random.randint(5, 40)
        a = [random.gauss(random.uniform(-5, 5), random.uniform(0.1, 4)) for _ in range(n)]
        b = [x + random.gauss(random.uniform(-1, 1), random.uniform(0.1, 2)) for x in a]
        res = paired_test(a, b)
        ref = sps.ttest_rel(a, b)
        worst_pp = max(worst_pp, abs(res["p_value"] - float(ref.pvalue)))
        worst_pt = max(worst_pt, abs(res["t_stat"] - float(ref.statistic)))
        ci = ref.confidence_interval(0.95)
        assert abs(res["diff_ci95_lo"] - ci.low) < 1e-9 and abs(res["diff_ci95_hi"] - ci.high) < 1e-9
        dd = [x - y for x, y in zip(a, b)]
        assert abs(res["cohens_dz"] - statistics.fmean(dd) / statistics.stdev(dd)) < 1e-12
    print(f"[selftest] paired เทียบกับ scipy.stats.ttest_rel 200 เคส: ต่าง t สูงสุด {worst_pt:.3e}, p สูงสุด {worst_pp:.3e}")
    ok = ok and worst_pp < 1e-12 and worst_pt < 1e-12
    z = paired_test([1.0, 2.0, 3.0], [1.0, 2.0, 3.0])
    assert z["note"] == DEGENERATE_IDENTICAL and math.isnan(z["p_value"]) and math.isnan(z["cohens_dz"])
    z = paired_test([2.0, 3.0, 4.0], [1.0, 2.0, 3.0])
    assert z["note"] == DEGENERATE_SEPARATED and z["mean_diff"] == 1.0 and math.isnan(z["p_value"])
    assert paired_test([1.0], [2.0])["note"] == "n<2"
    print("[selftest] paired: กรณี degenerate / n<2 รายงานสถานะถูกต้อง")
    print("[selftest] ผ่านทั้งหมด" if ok else "[selftest] ไม่ผ่าน (paired)")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        description="Welch's t-test + Cohen's d สำหรับเทียบวิธีที่เสนอกับ Baseline")
    ap.add_argument("summary_csv", nargs="*",
                    help="ไฟล์ summary CSV (ระบุหลายไฟล์ได้ - ต่อกัน)")
    ap.add_argument("--group-by", default="scenario",
                    help="คอลัมน์ที่ใช้แยกกลุ่มที่จะเทียบกัน (ค่าเริ่มต้น: scenario)")
    ap.add_argument("--proposed", help="ชื่อกลุ่มของวิธีที่เสนอ")
    ap.add_argument("--baselines", help="ชื่อกลุ่ม Baseline คั่นด้วยจุลภาค")
    ap.add_argument("--metrics", default=",".join(DEFAULT_METRICS),
                    help="ตัวชี้วัดที่จะเทียบ คั่นด้วยจุลภาค")
    ap.add_argument("--alpha", type=float, default=0.05)
    ap.add_argument("--tost-margin-frac", type=float, default=None,
                    help="เพิ่มคอลัมน์ tost_equivalent ด้วย margin = F*|mean ของ baseline|")
    ap.add_argument("--paired", action="store_true",
                    help="จับคู่แถวตาม seed (เฉพาะ seed ที่มีทั้งสองเซลล์): paired t-test, CI ผลต่าง, d_z")
    ap.add_argument("--metric-source", action="append", default=[],
                    help="CSV attack-window (aw_*) ที่ผูกเข้ากับแถว summary ด้วย (scenario, seed); ใช้ซ้ำได้")
    ap.add_argument("--out", help="ไฟล์ CSV ผลลัพธ์")
    ap.add_argument("--list-groups", action="store_true",
                    help="แสดงชื่อกลุ่มทั้งหมดในไฟล์แล้วออก")
    ap.add_argument("--selftest", action="store_true",
                    help="ตรวจสูตรกับ scipy แล้วออก (ไม่ต้องใช้ไฟล์ข้อมูล)")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.summary_csv:
        ap.error("ต้องระบุไฟล์ summary CSV (หรือใช้ --selftest)")

    rows = []
    for path in args.summary_csv:
        rows += load(path)
    if args.metric_source:
        attach_metric_sources(rows, args.metric_source)
    metrics = [m.strip() for m in args.metrics.split(",") if m.strip()]
    if args.paired and args.tost_margin_frac is not None:
        ap.error("--tost-margin-frac ใช้กับโหมด unpaired เท่านั้น")
    groups = collect_seeded(rows, args.group_by, metrics) if args.paired else collect(rows, args.group_by, metrics)

    if args.list_groups:
        for k in sorted(groups):
            got = [m for m in metrics if groups[k].get(m)]
            n = max((len(groups[k][m]) for m in got), default=0)
            print(f"  {k:<32} n={n:<4} metrics={len(got)}")
        return 0

    if not args.proposed or not args.baselines:
        ap.error("ต้องระบุทั้ง --proposed และ --baselines (ดูชื่อกลุ่มด้วย --list-groups)")

    baselines = [b.strip() for b in args.baselines.split(",") if b.strip()]
    if args.paired:
        results = compare_paired(groups, args.proposed, baselines, metrics)
        print_paired_table(results, args.alpha)
    else:
        results = compare(groups, args.proposed, baselines, metrics, args.tost_margin_frac)
        print_table(results, args.alpha)
    if args.out:
        write_csv(results, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
