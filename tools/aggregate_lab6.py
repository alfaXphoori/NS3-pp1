#!/usr/bin/env python3
"""
aggregate_lab6.py - รวมผลการทดลอง Lab 6 หลาย Seed เป็นค่าเฉลี่ยพร้อม 95% Confidence Interval
และคำนวณตัวชี้วัดระดับเปเปอร์ (Collateral Damage Ratio, Detection Rate, False Positive Rate)

ใช้งาน:
    python tools/aggregate_lab6.py results/p1/lab6_summary.csv
    python tools/aggregate_lab6.py results/p1/lab6_summary.csv --timeseries results/p1/lab6_timeseries.csv --plot

ใช้เฉพาะ standard library (matplotlib จำเป็นเฉพาะเมื่อสั่ง --plot)
"""
import argparse
import csv
import math
import statistics
from collections import defaultdict

# ค่า t สองหาง ที่ระดับความเชื่อมั่น 95% แยกตาม degrees of freedom (n-1)
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
        8: 2.306, 9: 2.262, 10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086,
        25: 2.060, 29: 2.045, 30: 2.042, 40: 2.021, 60: 2.000, 120: 1.980}


def t95(df):
    """คืนค่า t ที่ 95% CI สำหรับ degrees of freedom ที่กำหนด (ประมาณจากตารางใกล้เคียง)"""
    if df <= 0:
        return float("nan")
    for k in sorted(_T95):
        if df <= k:
            return _T95[k]
    return 1.96


def mean_ci(values):
    """คืน (mean, half_width_of_95%_CI) - half width = t * s / sqrt(n)"""
    n = len(values)
    if n == 0:
        return float("nan"), float("nan")
    m = statistics.fmean(values)
    if n == 1:
        return m, 0.0
    sd = statistics.stdev(values)
    return m, t95(n - 1) * sd / math.sqrt(n)


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


NUMERIC = ["legit_throughput_mbps", "legit_mean_delay_ms", "legit_loss_pct",
           "attack_throughput_mbps", "ids_alerts"]

# ค่าที่ต้องตรงกับสถานการณ์ฐาน มิฉะนั้นการเทียบ CDR ไม่มีความหมาย
LOAD_KEYS = ["num_clients", "legit_rate"]

# คอลัมน์สำหรับตาราง classification (precision/recall/F1) - เป็นตัวเลือก มีเฉพาะ Stage B
CLASSIF_KEYS = ["tp", "fp", "tn", "fn"]


def group_key(row, group_cols):
    """สร้างคีย์การจัดกลุ่มจากค่าหลายคอลัมน์ (Stage B: scenario,defense,lambda_init)

    ถ้าไฟล์เก่า (Stage A) ไม่มีคอลัมน์ที่ระบุ (เช่น defense) ให้ใช้ค่าว่างแทนแทนที่จะ
    raise เพื่อให้ยังอ่านผล Stage A เดิมได้โดยไม่ต้องแก้ไฟล์ผลลัพธ์เก่า
    """
    return tuple(row.get(c, "") or "" for c in group_cols)


def key_label(key):
    """ป้ายชื่อที่พิมพ์/บันทึกออก คือค่าคอลัมน์ต่างๆ คั่นด้วย '|' (scenario เดิมกรณี group_by เดียว)"""
    return "|".join(key)


def aggregate(rows, group_cols):
    by_group = defaultdict(lambda: defaultdict(list))
    for r in rows:
        key = group_key(r, group_cols)
        for col in NUMERIC:
            if r.get(col) not in (None, ""):
                by_group[key][col].append(float(r[col]))
        by_group[key]["_load"] = [tuple(r.get(k, "") for k in LOAD_KEYS)]
        # เก็บ scenario จริงของแถวไว้ด้วย เพื่อใช้จับคู่ --baseline และแยก th_* ทีหลัง
        # (เมื่อ group_by มีมากกว่า scenario คีย์รวมจะยาวกว่าชื่อ scenario เฉยๆ)
        by_group[key]["_scenario"] = [r.get("scenario", "")]
        # Evasion Success Rate (แผน §4 ข้อ 4): สัดส่วนการรันที่ "ไม่เกิด Alert เลยทั้งที่มี
        # การโจมตี" ต้องมีเงื่อนไขสองข้อพร้อมกันจึงจะมีความหมาย:
        #   1) มีผู้โจมตีจริง - ถ้า num_attackers = 0 การไม่มี Alert คือความถูกต้อง ไม่ใช่การหลบ
        #   2) มีตัวตรวจจับอยู่ - ถ้า defense = none ก็ไม่มีอะไรให้หลบตั้งแต่ต้น การรายงาน
        #      ESR = 1.00 ให้เงื่อนไขฐานจึงเป็นตัวเลขที่อ่านผิดได้ง่ายที่สุดในตาราง
        if (r.get("num_attackers") not in (None, "")
                and r.get("ids_alerts") not in (None, "")
                and r.get("defense", "none") != "none"
                and int(float(r["num_attackers"])) > 0):
            by_group[key]["_esr"].append(1.0 if float(r["ids_alerts"]) == 0 else 0.0)
        # precision/recall/F1 คำนวณ "ต่อรัน" แล้วค่อยเฉลี่ย+CI ข้าม seed ทีหลัง
        # (ไม่ใช่คำนวณจากผลรวม tp/fp/fn ของทั้งกลุ่ม เพราะเปเปอร์ต้องรายงานความแปรผันระหว่างรัน)
        if all(r.get(c) not in (None, "") for c in CLASSIF_KEYS):
            tp, fp, tn, fn = (float(r[c]) for c in CLASSIF_KEYS)
            precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
            recall = tp / (tp + fn) if (tp + fn) > 0 else float("nan")
            f1 = (2 * precision * recall / (precision + recall)
                  if (precision + recall) > 0 and precision == precision and recall == recall
                  else float("nan"))
            if precision == precision:
                by_group[key]["precision"].append(precision)
            if recall == recall:
                by_group[key]["recall"].append(recall)
            if f1 == f1:
                by_group[key]["f1"].append(f1)
    return by_group


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("summary_csv")
    ap.add_argument("--timeseries")
    ap.add_argument("--baseline", default="baseline_noattack",
                    help="ชื่อสถานการณ์ที่ใช้เป็นฐานสำหรับคำนวณ Collateral Damage Ratio")
    ap.add_argument("--out", default="results/p1/lab6_aggregated.csv")
    ap.add_argument("--group-by", default="scenario",
                    help="คอลัมน์ที่ใช้จัดกลุ่ม คั่นด้วยจุลภาค (ค่าเริ่มต้น 'scenario' เพื่อความเข้ากันได้ย้อนหลัง "
                         "กับ Stage A; Stage B ใช้ 'scenario,defense,lambda_init')")
    ap.add_argument("--plot", action="store_true")
    ap.add_argument("--plot-scenarios",
                    default="baseline_noattack,dos_1attacker,ddos_3attackers,ddos_6attackers",
                    help="รายชื่อสถานการณ์ที่จะพล็อต คั่นด้วยจุลภาค (ค่าเริ่มต้นคือชุดความรุนแรงการโจมตี) "
                         "ใส่ all เพื่อพล็อตทุกสถานการณ์")
    args = ap.parse_args()

    group_cols = [c.strip() for c in args.group_by.split(",")]

    rows = load(args.summary_csv)
    agg = aggregate(rows, group_cols)

    # จับคู่ --baseline (ชื่อสถานการณ์เดี่ยวเสมอ) กับกลุ่มที่มี "component" scenario ตรงกัน
    # ถ้ามีหลายกลุ่มตรงกัน (เช่น scenario เดียวกันแต่หลาย defense) ให้เลือก defense == "none"
    # เพราะรันที่ไม่มีการป้องกันคือฐานที่ถูกต้องสำหรับเทียบ Collateral Damage
    defense_idx = group_cols.index("defense") if "defense" in group_cols else None
    baseline_candidates = sorted(k for k, d in agg.items() if d["_scenario"][0] == args.baseline)
    if defense_idx is not None:
        preferred = [k for k in baseline_candidates if k[defense_idx] == "none"]
        if preferred:
            baseline_candidates = preferred
    baseline_key = baseline_candidates[0] if baseline_candidates else None

    baseline_tput = None
    baseline_load = None
    if baseline_key is not None and agg[baseline_key]["legit_throughput_mbps"]:
        baseline_tput = statistics.fmean(agg[baseline_key]["legit_throughput_mbps"])
        baseline_load = agg[baseline_key]["_load"][0]

    labels = {key: key_label(key) for key in agg}
    print("n ต่อสถานการณ์ =", {labels[k]: len(v["legit_throughput_mbps"]) for k, v in agg.items()})
    if baseline_tput is None:
        print("[warn] ไม่พบสถานการณ์ฐาน '%s' -> ข้ามการคำนวณ CDR" % args.baseline)

    out_rows = []
    # scenario ล้วนๆ ของแต่ละแถวผลลัพธ์ (ไม่ใช่ label รวม) ไว้ใช้แยกตาราง th_* ด้านล่าง
    scenario_of_label = {}
    # ความกว้างคอลัมน์แรกยืดตามป้ายที่ยาวที่สุด แต่ไม่แคบกว่าค่าเดิม 22 ตัวอักษร
    # (Stage A ใช้ scenario เดี่ยวซึ่งสั้นกว่า 22 เสมอ ผลลัพธ์จึงยังกว้าง 22 เท่าเดิม)
    label_width = max(22, max((len(v) for v in labels.values()), default=22) + 1)
    header = "%-*s %22s %20s %18s %10s %8s %7s" % (
        label_width, "scenario", "legit_tput_mbps(95%CI)", "delay_ms(95%CI)", "loss%(95%CI)",
        "alerts", "CDR", "ESR")
    print("\n" + header)
    print("-" * len(header))

    for key in sorted(agg, key=lambda k: labels[k]):
        d = agg[key]
        label = labels[key]
        scenario_of_label[label] = d["_scenario"][0]
        tm, tci = mean_ci(d["legit_throughput_mbps"])
        dm, dci = mean_ci(d["legit_mean_delay_ms"])
        lm, lci = mean_ci(d["legit_loss_pct"])
        am, _ = mean_ci(d["ids_alerts"])
        # Collateral Damage Ratio: สัดส่วน Throughput ของผู้ใช้สุจริตที่หายไปเทียบกับกรณีฐาน
        # คำนวณได้เฉพาะเมื่อโหลดสุจริตเท่ากับสถานการณ์ฐาน มิฉะนั้นเป็นการเทียบคนละโจทย์
        # (เช่น flash crowd ที่มีผู้ใช้ 10-20 คน จะได้ CDR ติดลบซึ่งไม่มีความหมาย)
        same_load = baseline_load is not None and d["_load"][0] == baseline_load
        cdr = (baseline_tput - tm) / baseline_tput if (baseline_tput and same_load) else float("nan")
        cdr_txt = "     n/a" if cdr != cdr else "%8.3f" % cdr
        # ESR: n/a เมื่อกลุ่มนี้ไม่มีผู้โจมตี (การไม่มี Alert ที่นั่นคือความถูกต้อง)
        esr_vals = d["_esr"]
        esr_txt = "    n/a" if not esr_vals else "%7.2f" % statistics.fmean(esr_vals)
        print("%-*s %10.3f +/- %-7.3f %8.3f +/- %-7.3f %7.2f +/- %-6.2f %10.1f %s %s"
              % (label_width, label, tm, tci, dm, dci, lm, lci, am, cdr_txt, esr_txt))
        out_rows.append({"scenario": label, "n": len(d["legit_throughput_mbps"]),
                         "legit_tput_mbps": tm, "legit_tput_ci95": tci,
                         "delay_ms": dm, "delay_ci95": dci,
                         "loss_pct": lm, "loss_ci95": lci,
                         "ids_alerts": am, "cdr": cdr,
                         "esr": statistics.fmean(esr_vals) if esr_vals else float("nan")})

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)
    print("\nเขียนผลรวมลง:", args.out)

    # ---- Detection Rate / False Positive Rate จากการกวาดค่า threshold ----
    # แยกด้วย scenario "component" เดี่ยวๆ (scenario_of_label) ไม่ใช่ label รวมที่มี defense/lambda
    # ต่อท้าย มิฉะนั้น "th_500_attack|none|0.5".startswith("th_") จะเจอ แต่ split("_",2) จะพัง
    # และถ้าต่อท้ายด้วยตัวอื่นที่ไม่ใช่ th_ การจับคู่ยิ่งไม่ทำงานเงียบๆ
    th_rows = [r for r in out_rows if scenario_of_label[r["scenario"]].startswith("th_")]
    if th_rows:
        print("\nthreshold  detection(alerts/attack-run)  false_positive(alerts/clean-run)")
        pairs = defaultdict(dict)
        for r in th_rows:
            _, th, kind = scenario_of_label[r["scenario"]].split("_", 2)
            pairs[int(th)][kind] = r["ids_alerts"]
        for th in sorted(pairs):
            print("%9d %28.2f %32.2f" % (th, pairs[th].get("attack", float("nan")),
                                         pairs[th].get("clean", float("nan"))))

    # ---- Precision/Recall/F1 ต่อกลุ่ม (เฉพาะเมื่อมีคอลัมน์ tp/fp/tn/fn ในไฟล์ต้นทาง เช่น Stage B) ----
    has_classif = bool(rows) and all(c in rows[0] for c in CLASSIF_KEYS)
    if has_classif:
        classif_header = "%-*s %18s %18s %18s" % (
            label_width, "scenario", "precision(95%CI)", "recall(95%CI)", "f1(95%CI)")
        print("\n" + classif_header)
        print("-" * len(classif_header))
        for key in sorted(agg, key=lambda k: labels[k]):
            d = agg[key]
            if not d["precision"] and not d["recall"] and not d["f1"]:
                continue
            pm, pci = mean_ci(d["precision"])
            rm, rci = mean_ci(d["recall"])
            fm, fci = mean_ci(d["f1"])
            print("%-*s %7.3f +/- %-6.3f %7.3f +/- %-6.3f %7.3f +/- %-6.3f"
                  % (label_width, labels[key], pm, pci, rm, rci, fm, fci))

    if args.plot and args.timeseries:
        plot_timeseries(args.timeseries, args.plot_scenarios, group_cols)


def plot_timeseries(path, wanted="all", group_cols=("scenario",)):
    """รูปที่ 1: Throughput และ Delay ของผู้ใช้สุจริตเทียบเวลา (เห็นช่วงก่อน-ระหว่าง-หลังการโจมตี)

    พล็อตเฉพาะสถานการณ์ที่ระบุ เพราะการพล็อตทั้ง 22 สถานการณ์ทำให้เส้นทับกันจนอ่านไม่ได้
    และชุด th_* ทุกค่าคือการรันเดียวกันต่างกันแค่เกณฑ์ IDS ซึ่งไม่กระทบทราฟฟิกเลย

    --plot-scenarios รับได้ทั้งชื่อ scenario เดี่ยวๆ (ตามที่ Stage A เคยใช้ ให้ยังพล็อตได้เหมือนเดิม)
    และ label รวม (scenario|defense|lambda_init แบบ Stage B) เพื่อแยกเส้นตาม defense/lambda ด้วย
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[warn] ไม่มี matplotlib -> ข้ามการพล็อต (pip install matplotlib)")
        return

    rows = load(path)
    has_delay = rows and "legit_delay_ms" in rows[0]

    keep = None if wanted.strip() == "all" else set(x.strip() for x in wanted.split(","))
    tput = defaultdict(lambda: defaultdict(list))
    delay = defaultdict(lambda: defaultdict(list))
    for r in rows:
        sc = r.get("scenario", "")
        # ใช้เฉพาะคอลัมน์ที่ "มีอยู่จริง" ในไฟล์ Time-series: ไฟล์นี้มี scenario แต่ไม่มี
        # defense/lambda_init (สองตัวนั้นอยู่ในไฟล์ summary) ถ้าไม่กรอง label จะกลายเป็น
        # "ddos3_ml||" มีขีดค้างท้ายไปโผล่ใน legend ของรูปที่ใช้ในเปเปอร์
        ts_cols = [c for c in group_cols if c in r]
        label = key_label(group_key(r, ts_cols)) if ts_cols else sc
        # --plot-scenarios ยอมรับทั้งชื่อ scenario เดี่ยว (จับคู่ sc) และ label รวม (จับคู่ label)
        # เพื่อให้คำสั่งพล็อต Stage A เดิม (ระบุแค่ scenario) ยังได้รูปเดิมทุกประการ
        if keep is not None and sc not in keep and label not in keep:
            continue
        t = round(float(r["time_s"]), 3)
        tput[label][t].append(float(r["legit_mbps"]))
        if has_delay:
            delay[label][t].append(float(r["legit_delay_ms"]))

    if not tput:
        print("[warn] ไม่พบสถานการณ์ที่ระบุใน --plot-scenarios -> ข้ามการพล็อต")
        return

    panels = 2 if has_delay else 1
    fig, axes = plt.subplots(panels, 1, figsize=(9, 4.2 * panels), sharex=True)
    if panels == 1:
        axes = [axes]

    def draw(ax, data, ylabel):
        for sc in sorted(data):
            times = sorted(data[sc])
            means = [statistics.fmean(data[sc][t]) for t in times]
            cis = [mean_ci(data[sc][t])[1] for t in times]
            ax.plot(times, means, linewidth=1.8, label=sc)
            ax.fill_between(times,
                            [m - c for m, c in zip(means, cis)],
                            [m + c for m, c in zip(means, cis)], alpha=0.18)
        ax.set_ylabel(ylabel)
        ax.grid(True, linestyle="--", alpha=0.5)

    draw(axes[0], tput, "Legitimate throughput (Mbps)")
    axes[0].legend(fontsize=8, loc="lower right")
    if has_delay:
        draw(axes[1], delay, "Legitimate delay (ms)")
    axes[-1].set_xlabel("Simulation time (s)")
    axes[0].set_title("Legitimate traffic during the attack window (mean, 95% CI)")

    # แรเงาช่วงที่มีการโจมตี (10-18 วินาที ตามที่ตั้งไว้ใน lab 6)
    for ax in axes:
        ax.axvspan(10.0, 18.0, color="crimson", alpha=0.07)

    fig.tight_layout()
    fig.savefig("results/p1/fig1_legit_traffic.png", dpi=300)
    print("บันทึกรูป: results/p1/fig1_legit_traffic.png")


if __name__ == "__main__":
    main()
