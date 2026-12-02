#!/usr/bin/env python3
"""
make_tables.py - สร้าง Table I (สรุปตัวชี้วัดพร้อม 95% CI) และ Table II (การใช้ feature ของโมเดล)
สำหรับเปเปอร์ Option 4

Table I (จัดกลุ่มตาม scenario ป้าย defense ตามเปเปอร์ มี recall/TTD/delay ช่วงโจมตี/CDR)
มาจาก results/p1/lab7_rq5confirm_summary.csv บล็อก seed ยืนยัน (301-330) เฉพาะสามกลุ่มที่
เป็นข้อสรุปหลักของเปเปอร์: rq5_evade_* (หลบเลี่ยงด้วย port+shape), rq5_flash_* (flash crowd
ไม่มีผู้โจมตี) และ rq5_dist_* (กระจายผู้โจมตีไป 30 เครื่อง)
Legit tput / Attack tput ในตารางเป็นค่าเฉลี่ยเฉพาะช่วงโจมตี (10, 18] s (aw_legit_mbps / aw_attack_mbps จาก
attack_window_metrics.py) เพราะค่าเฉลี่ยทั้งรัน 40 s เจือจางผลช่วงโจมตีราว 5 เท่า
คอลัมน์ Delay (aw) = ค่าเฉลี่ยข้ามรันของ aw_legit_delay_bw_ms (delay ถ่วงน้ำหนักด้วย legit_mbps ของแต่ละ
ตัวอย่าง 0.5 s ไม่ใช่เฉลี่ยทุกช่วงเท่ากัน; รอบ 4 เปลี่ยนจาก aw_legit_delay_ms) CSV เก็บค่าแบบไม่ถ่วงเดิมไว้ที่
delay_aw_unw_ms_mean ส่วนคอลัมน์ delay_aw_ms_* ใน CSV ตอนนี้หมายถึงค่าที่ถ่วงน้ำหนัก
คอลัมน์ CDR = ค่าเฉลี่ยข้าม seed ของ CDR_s = 1 - aw_legit_mbps(เซลล์, s) / aw_legit_mbps(อ้างอิง, s) จับคู่ตาม seed
(common random numbers) พิมพ์เป็น "mean ± CI" (t, n-1 df); scenario อ้างอิง = rq5_base; กลุ่ม flash ใช้
rq5_flash_none (รอบ 4 เปลี่ยนจากอัตราส่วนของค่าเฉลี่ย; CSV: cdr = mean, cdr_ci95 = ครึ่งความกว้าง CI);
Loss (%) ยังเป็นค่าระดับรัน และอยู่ติดคอลัมน์ delay ช่วงโจมตี
CSV เก็บค่าระดับรันเดิมไว้ด้วย (legit_tput_mbps_*, attack_tput_mbps_*, cdr_run_avg) ไม่พิมพ์ delay ระดับรัน
กติกาทุกตาราง: คอลัมน์ Legit drops / Alerts ที่ไม่ใช่ศูนย์ในรันน้อยกว่าครึ่งพิมพ์เป็น "mean (k/n)"
แทน mean ± CI (ศูนย์ทุกรันพิมพ์ "0"); แถวในกลุ่มเดียวกันที่ทุกเซลล์ (ยกเว้นป้าย) เหมือนกันจะถูกรวมเป็นแถวเดียว

Table II แจงว่าแต่ละ feature ทั้ง 9 ตัวถูกใช้ split จริงกี่ครั้งในโมเดล tree ensemble สองตัว
(ปกติ vs adversarial-hardened) และกี่ครั้งที่เป็น root ของต้นไม้ - นี่คือหลักฐานของข้อจำกัดที่
เปเปอร์ต้องยอมรับตรงๆ ว่าโมเดลจับได้แค่ "อัตรา" ไม่เคยเรียนรู้ "รูปทรง" ของทราฟฟิกเลย

ใช้งาน:
    python tools/make_tables.py
    python tools/make_tables.py --table 2
    python tools/make_tables.py --outdir results/p1

ใช้เฉพาะ standard library
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs

# ---------------------------------------------------------------------------
# Table I
# ---------------------------------------------------------------------------
# (prefix ของ scenario, หัวกลุ่มในตาราง)
GROUPS = [
    ("rq5_evade_", "Evasion channel (6 hosts, port+shape)"),
    ("rq5_flash_", "Flash crowd (20 users, no attacker)"),
    ("rq5_dist_", "30-host splitting (2 Mbps each)"),
]

# suffix ของ scenario -> ป้ายของ defense ในเปเปอร์ (เรียงตามลำดับที่พิมพ์)
DEFENSE_ORDER = [
    ("none", "B0"), ("mladv", "B2"), ("cladv", "B3-cl"),
    ("aggregate", "B1-agg"), ("twolevel", "P-abl"), ("twolevelcl", "P"),
]

ATTACK_START = 10.0   # วินาทีที่การโจมตีเริ่ม (ใช้คิด TTD)

METRIC_COLS = [
    ("legit_throughput_mbps", "legit_tput_mbps", 2),
    ("legit_mean_delay_ms", "legit_delay_ms", 1),
    ("legit_loss_pct", "legit_loss_pct", 2),
    ("attack_throughput_mbps", "attack_tput_mbps", 2),
    ("legit_drops_by_mitigation", "legit_drops_by_mitig", 0),
    ("ids_alerts", "ids_alerts", 1),
]

DASH = "--"


def _fmt_mean_ci(values, nd=3):
    """คืนสตริง 'mean ± half_width' ตาม fs.mean_ci - '--' ถ้าไม่มีข้อมูล"""
    if not values:
        return DASH, float("nan"), float("nan")
    m, ci = fs.mean_ci(values)
    return f"{m:.{nd}f} ± {ci:.{nd}f}", m, ci


def fmt_count(values, nd=1):
    """จัดรูปคอลัมน์จำนวนแบบ zero-inflated: ศูนย์ทุกรัน -> '0'; รันที่ไม่ใช่ศูนย์น้อยกว่าครึ่ง ->
    'mean (k/n)'; นอกนั้น 'mean ± CI' ทั้งสองแบบใช้ทศนิยม nd ตำแหน่ง
    (ถ้าปัด mean เป็น 0 ตำแหน่ง ค่าอย่าง 0.37 จะกลายเป็น '0 (9/30)' ซึ่งชวนเข้าใจผิด)"""
    if not values:
        return DASH
    n = len(values)
    k = sum(1 for v in values if v != 0)
    if k == 0:
        return "0"
    if 2 * k < n:
        return f"{sum(values) / n:.{nd}f} ({k}/{n})"
    return _fmt_mean_ci(values, nd)[0]


def load_attackwindow(path, timeseries_path=None):
    """คืน {scenario: [dict แถว attack-window]} จาก CSV ของ attack_window_metrics.py
    ถ้าไม่มีไฟล์และให้ timeseries_path มา จะคำนวณสดจาก timeseries"""
    import attack_window_metrics as aw
    if os.path.exists(path):
        rows = fs.load(path)
    elif timeseries_path:
        rows = aw.compute([timeseries_path])
    else:
        raise SystemExit(f"[make_tables] ไม่พบ {path} - รัน tools/attack_window_metrics.py ก่อน")
    out = {}
    for r in rows:
        out.setdefault(r["scenario"], []).append(r)
    return out


def aw_cdr_seeds(aw_by_scn, scn, ref):
    """CDR ช่วงโจมตีต่อ seed: CDR_s = 1 - aw_legit_mbps(scn, s) / aw_legit_mbps(ref, s) จับคู่ตาม seed
    (ทุกเซลล์ใน seed block เดียวกันใช้ seed ชุดเดียวกัน = common random numbers)
    คืนรายการ CDR_s เรียงตาม seed; หยุดถ้า scn มี seed ที่ ref ไม่มี หรือค่าอ้างอิงเป็นศูนย์"""
    def by_seed(name):
        return {int(r["seed"]): float(r["aw_legit_mbps"]) for r in aw_by_scn.get(name, [])
                if r.get("aw_legit_mbps") not in ("", None)}
    a, b = by_seed(scn), by_seed(ref)
    if not a or not b:
        raise SystemExit(f"[make_tables] ไม่มีข้อมูล attack-window ของ '{scn}' หรือ '{ref}' สำหรับ CDR")
    missing = sorted(set(a) - set(b))
    if missing:
        raise SystemExit(f"[make_tables] CDR ของ '{scn}': ไม่พบ seed {missing[:5]}... ในเซลล์อ้างอิง '{ref}' "
                         "- จับคู่ตาม seed ไม่ได้")
    out = []
    for sd in sorted(a):
        if b[sd] <= 0:
            raise SystemExit(f"[make_tables] aw_legit_mbps ของ '{ref}' seed {sd} เป็นศูนย์ - คำนวณ CDR ไม่ได้")
        out.append(1.0 - a[sd] / b[sd])
    return out


def aw_cdr(aw_by_scn, scn, ref):
    """CDR ช่วงโจมตี = ค่าเฉลี่ยข้าม seed ของ CDR_s ที่จับคู่ตาม seed (ดู aw_cdr_seeds)"""
    v = aw_cdr_seeds(aw_by_scn, scn, ref)
    return sum(v) / len(v)


def aw_cdr_fields(aw_by_scn, scn, ref):
    """dict ฟิลด์ CDR ของแถวตาราง: cdr (ข้อความ 'mean ± CI'), cdr_raw (mean), cdr_ci95 (ครึ่งความกว้าง), cdr_n"""
    v = aw_cdr_seeds(aw_by_scn, scn, ref)
    txt, m, ci = _fmt_mean_ci(v, 2)
    return {"cdr": txt, "cdr_raw": m, "cdr_ci95": ci, "cdr_n": len(v)}


def summarize(scn_rows, aw_rows):
    """สรุป scenario หนึ่งเป็น dict (ข้อความที่จัดรูปแล้ว + ค่าดิบ)
    scn_rows = แถว summary CSV, aw_rows = แถว attack-window ของ scenario เดียวกัน"""
    n_runs = len(scn_rows)
    has_attacker = any(int(float(r["num_attackers"])) > 0 for r in scn_rows)
    defense = scn_rows[0].get("defense", "")
    out = {"defense": defense, "n": n_runs}
    for src_col, out_col, nd in METRIC_COLS:
        vals = fs.col(scn_rows, src_col)
        txt, m, ci = _fmt_mean_ci(vals, nd)
        out[out_col] = txt
        out[out_col + "_mean"] = m
        out[out_col + "_ci95"] = ci
    out["delay_run"] = out["legit_delay_ms"]
    out["legit_drops_by_mitig"] = fmt_count(fs.col(scn_rows, "legit_drops_by_mitigation"), 0)
    out["ids_alerts"] = fmt_count(fs.col(scn_rows, "ids_alerts"), 1)
    # ช่วงโจมตี: delay ถ่วงน้ำหนักด้วย legit_mbps ของแต่ละตัวอย่าง 0.5 s (aw_legit_delay_bw_ms; ว่างถ้าไม่มี
    # ตัวอย่างที่ legit throughput > 0) แล้วเฉลี่ยข้ามรัน; ค่าแบบไม่ถ่วงเก็บไว้เทียบใน delay_aw_unw_ms_mean
    if aw_rows and "aw_legit_delay_bw_ms" not in aw_rows[0]:
        raise SystemExit("[make_tables] attack-window CSV ไม่มีคอลัมน์ aw_legit_delay_bw_ms - "
                         "รัน tools/attack_window_metrics.py ใหม่")
    d_aw = [float(r["aw_legit_delay_bw_ms"]) for r in aw_rows if r["aw_legit_delay_bw_ms"] not in ("", None)]
    txt, m, ci = _fmt_mean_ci(d_aw, 1)
    out["delay_aw_ms"], out["delay_aw_ms_mean"], out["delay_aw_ms_ci95"] = txt, m, ci
    out["delay_aw_n_runs"] = len(d_aw)
    d_unw = [float(r["aw_legit_delay_ms"]) for r in aw_rows if r["aw_legit_delay_ms"] not in ("", None)]
    out["delay_aw_unw_ms_mean"] = sum(d_unw) / len(d_unw) if d_unw else float("nan")
    # throughput เฉพาะช่วงโจมตี (ต่อรัน: ค่าเฉลี่ยของตัวอย่าง 0.5 s ในช่วง (10, 18])
    for src, dst in (("aw_legit_mbps", "legit_tput_aw_mbps"), ("aw_attack_mbps", "attack_tput_aw_mbps")):
        v = [float(r[src]) for r in aw_rows if r.get(src) not in ("", None)]
        txt, m, ci = _fmt_mean_ci(v, 2)
        out[dst], out[dst + "_mean"], out[dst + "_ci95"] = txt, m, ci
    # recall: ไม่นิยามเมื่อไม่มีผู้โจมตี หรือไม่มีตัวตรวจจับ (defense none)
    if has_attacker and defense != "none":
        rec = fs.col(scn_rows, "recall")
        out["recall_mean"] = sum(rec) / len(rec)
        out["recall"] = f"{out['recall_mean']:.3f}"
    else:
        out["recall_mean"] = float("nan")
        out["recall"] = DASH
    # TTD = first_detect_time - 10.0 เฉพาะรันที่ตรวจจับได้ (first_detect_time >= 0)
    det_ok = [(float(r["first_detect_time"]), float(r["first_mitigate_time"])) for r in scn_rows
              if float(r["first_detect_time"]) >= 0]
    out["ttd_n"] = len(det_ok)
    if det_ok:
        out["ttd_mean"] = sum(t - ATTACK_START for t, _ in det_ok) / len(det_ok)
        txt = f"{out['ttd_mean']:.1f}"
        if len(det_ok) < n_runs:
            txt += f" ({len(det_ok)})"
        out["ttd"] = txt
        mit = [m_ - t for t, m_ in det_ok if m_ >= 0]
        out["det_to_mit_s_mean"] = sum(mit) / len(mit) if mit else float("nan")
    else:
        out["ttd_mean"] = float("nan")
        out["ttd"] = DASH
        out["det_to_mit_s_mean"] = float("nan")
    e, lo, hi, n_esr = fs.esr(scn_rows)
    if n_esr == 0:
        out["esr"] = DASH
        out["esr_val"] = out["esr_lo"] = out["esr_hi"] = float("nan")
    else:
        out["esr"] = f"{e:.2f} [{lo:.2f}, {hi:.2f}]"
        out["esr_val"], out["esr_lo"], out["esr_hi"] = e, lo, hi
    return out


def build_table1(rows, aw_by_scn):
    """คืนรายการ (หัวกลุ่ม, [แถว dict]) ตามลำดับกลุ่ม/defense ที่กำหนด"""
    by_scn = fs.by_scenario(rows)
    groups = []
    for prefix, title in GROUPS:
        if not any(s.startswith(prefix) for s in by_scn):
            raise SystemExit(f"[make_tables] ไม่พบ scenario ที่ขึ้นต้นด้วย '{prefix}' ใน CSV "
                             "- ตรวจว่าไฟล์ยังเป็นบล็อก seed ยืนยัน (301-330) หรือไม่")
        ref = "rq5_flash_none" if prefix == "rq5_flash_" else "rq5_base"
        if ref not in by_scn:
            raise SystemExit(f"[make_tables] ไม่พบ scenario อ้างอิง CDR '{ref}' ใน CSV")
        ref_tput = fs.mean_ci(fs.col(by_scn[ref], "legit_throughput_mbps"))[0]
        grows = []
        for suffix, label in DEFENSE_ORDER:
            scn = prefix + suffix
            if scn not in by_scn:
                continue
            r = summarize(by_scn[scn], aw_by_scn.get(scn, []))
            r.update({"group": title, "scenario": scn, "label": label, "defense_label": label,
                      "cdr_run_avg": 1.0 - r["legit_tput_mbps_mean"] / ref_tput})
            r.update(aw_cdr_fields(aw_by_scn, scn, ref))
            grows.append(r)
        groups.append((title, grows))
    return groups


TABLE1_COLS = ["legit_tput_aw_mbps", "delay_aw_ms", "legit_loss_pct", "cdr", "attack_tput_aw_mbps",
               "legit_drops_by_mitig", "ids_alerts", "recall", "ttd", "esr"]
TABLE1_HEADERS = ["Defense", "Legit tput, attack window (Mbps)", "Delay, attack window (ms)",
                  "Loss (\\%)", "CDR (attack window)", "Attack tput, attack window (Mbps)",
                  "Legit drops", "Alerts", "Recall", "TTD (s)", "ESR [95\\% CI]"]

TABLE1_CSV_COLS = [
    "group", "scenario", "defense_label", "defense", "n",
    "legit_tput_mbps_mean", "legit_tput_mbps_ci95",
    "legit_delay_ms_mean", "legit_delay_ms_ci95",
    "delay_aw_ms_mean", "delay_aw_ms_ci95", "delay_aw_n_runs", "delay_aw_unw_ms_mean",
    "legit_tput_aw_mbps_mean", "legit_tput_aw_mbps_ci95",
    "legit_loss_pct_mean", "legit_loss_pct_ci95", "cdr", "cdr_ci95", "cdr_run_avg",
    "attack_tput_mbps_mean", "attack_tput_mbps_ci95",
    "attack_tput_aw_mbps_mean", "attack_tput_aw_mbps_ci95",
    "legit_drops_by_mitig_mean", "legit_drops_by_mitig_ci95",
    "ids_alerts_mean", "ids_alerts_ci95",
    "recall_mean", "ttd_mean", "ttd_n", "det_to_mit_s_mean",
    "esr_val", "esr_lo", "esr_hi",
]


def print_table1(groups):
    print("=" * 100)
    print("Table I - สรุปตัวชี้วัด บล็อกยืนยัน seed 301-330 (evade / flash / dist)")
    print("  columns: Defense | " + " | ".join(TABLE1_COLS))
    for title, grows in groups:
        print("-" * 100)
        print(title)
        for r in grows:
            print("  " + " | ".join([r["label"]] + [str(r[c]) for c in TABLE1_COLS]))
    print("=" * 100)


def write_csv_rows(rows, cols, path, tag="make_tables"):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in cols})
    print(f"[{tag}] เขียนแล้ว: {path} ({len(rows)} แถว)")


def write_table1_csv(groups, path):
    rows = []
    for _, grows in groups:
        for r in grows:
            rr = dict(r)
            rr["cdr"] = rr["cdr_raw"]
            rows.append(rr)
    write_csv_rows(rows, TABLE1_CSV_COLS, path)


def _tex_escape(s):
    return str(s).replace("_", "\\_")


def join_labels(labels):
    return ", ".join(labels)


def collapse_rows(grows, cols):
    """รวมแถวในกลุ่มที่เซลล์ (ทุกคอลัมน์ใน cols) เหมือนกันทุกตัวเป็นแถวเดียว (ตำแหน่งตามแถวแรกที่พบ)
    -> [(รายการป้าย, tuple เซลล์)]; ไม่ได้จำกัดเฉพาะแถวติดกัน เพราะ B1-agg มักคั่นกลางระหว่างแถวที่เหมือนกัน"""
    merged = {}
    for r in grows:
        key = tuple(str(r[c]) for c in cols)
        merged.setdefault(key, []).append(r["label"])
    return [(labels, key) for key, labels in merged.items()]


def write_grouped_tex(path, comment, headers, cols, groups, tag="make_tables", label_join=join_labels):
    """เขียน tabular แบบมีแถวหัวกลุ่ม (\\multicolumn) - แต่ละแถวเป็น dict ที่มี 'label' และค่าข้อความตาม cols
    คอลัมน์แรก = label (ชิดซ้าย) ที่เหลือชิดขวา"""
    ncol = len(cols) + 1
    lines = [comment, "\\begin{tabular}{%s}" % ("l" + "r" * len(cols)), "\\toprule",
             " & ".join(headers) + " \\\\"]
    for title, grows in groups:
        lines.append("\\midrule")
        lines.append("\\multicolumn{%d}{l}{\\textit{%s}} \\\\" % (ncol, _tex_escape(title)))
        for labels, key in collapse_rows(grows, cols):
            cells = [_tex_escape(label_join(labels))]
            for v in key:
                cells.append(_tex_escape(v.replace("±", "$\\pm$")))
            lines.append(" & ".join(cells) + " \\\\")
    lines.append("\\bottomrule")
    lines.append("\\end{tabular}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[{tag}] เขียนแล้ว: {path}")


def write_table1_tex(groups, path):
    write_grouped_tex(path, "% ตาราง I: สรุปตัวชี้วัด บล็อกยืนยัน seed 301-330 (evade / flash / dist)",
                      TABLE1_HEADERS, TABLE1_COLS, groups)


# ---------------------------------------------------------------------------
# Table II
# ---------------------------------------------------------------------------
def parse_model(path):
    """แกะไฟล์ spec โมเดล tree ensemble ตามไวยากรณ์ที่กำหนด

    คืน (features, split_count, root_count):
      features    - รายชื่อ feature ตามลำดับในบรรทัด 'features:'
      split_count - {feature_index: จำนวน split ทั้งหมดที่ใช้ feature นี้}
      root_count  - {feature_index: จำนวน split ที่เป็น node 0 (root) ของต้นไม้}

    ไม่ข้ามบรรทัดที่ผิดรูปแบบเงียบๆ - นับผิดหนึ่งครั้งกลายเป็นข้อสรุปเท็จในเปเปอร์
    """
    features = None
    split_count = {}
    root_count = {}
    n_features = 0
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            if line.startswith("features:"):
                features = [x.strip() for x in line.split(":", 1)[1].split(",")]
                n_features = len(features)
                for i in range(n_features):
                    split_count[i] = 0
                    root_count[i] = 0
                continue
            if line.startswith(("version:", "type:", "threshold:", "threshold_low:", "ntrees:")):
                continue
            if line.startswith("tree "):
                continue
            if line.startswith("node "):
                if features is None:
                    raise SystemExit(f"[make_tables] {path}:{lineno}: พบบรรทัด 'node' ก่อนบรรทัด "
                                     "'features:' - ไม่รู้ว่า feature_index ใดหมายถึงอะไร")
                toks = line.split()
                if len(toks) == 7 and toks[2] == "split":
                    node_id = toks[1]
                    feat_idx = int(toks[3])
                    if feat_idx < 0 or feat_idx >= n_features:
                        raise SystemExit(f"[make_tables] {path}:{lineno}: feature_index {feat_idx} "
                                         f"อยู่นอกช่วง [0,{n_features-1}]: '{line}'")
                    split_count[feat_idx] += 1
                    if node_id == "0":
                        root_count[feat_idx] += 1
                elif len(toks) == 4 and toks[2] == "leaf":
                    pass
                else:
                    raise SystemExit(f"[make_tables] {path}:{lineno}: บรรทัด 'node' ไม่ตรงไวยากรณ์ "
                                     f"ที่คาดไว้ (split: 7 token, leaf: 4 token): '{line}'")
                continue
            raise SystemExit(f"[make_tables] {path}:{lineno}: บรรทัดไม่รู้จัก - ไม่ใช่ header, "
                             f"'tree', หรือ 'node': '{line}'")
    if features is None:
        raise SystemExit(f"[make_tables] {path}: ไม่พบบรรทัด 'features:'")
    return features, split_count, root_count


def build_table2(path_a, path_b, label_a="ids_model", label_b="ids_model_adv"):
    feats_a, split_a, root_a = parse_model(path_a)
    feats_b, split_b, root_b = parse_model(path_b)
    if feats_a != feats_b:
        raise SystemExit("[make_tables] สอง model spec ประกาศ feature list ไม่ตรงกัน:\n"
                         f"  {path_a}: {feats_a}\n  {path_b}: {feats_b}")
    features = feats_a
    total_a = sum(split_a.values())
    total_b = sum(split_b.values())
    rows = []
    for i, feat in enumerate(features):
        rows.append({
            "feature": feat,
            "split_a": split_a[i], "root_a": root_a[i],
            "share_a_pct": (100.0 * split_a[i] / total_a) if total_a else 0.0,
            "split_b": split_b[i], "root_b": root_b[i],
            "share_b_pct": (100.0 * split_b[i] / total_b) if total_b else 0.0,
        })
    rows.sort(key=lambda r: (r["split_a"] + r["split_b"]), reverse=True)
    zero_features = [r["feature"] for r in rows if r["split_a"] == 0 and r["split_b"] == 0]
    return rows, total_a, total_b, zero_features, label_a, label_b


def print_table2(rows, total_a, total_b, zero_features, label_a, label_b):
    width = 104
    print("=" * width)
    print(f"Table II - การใช้ feature ของ tree ensemble ({label_a} vs {label_b})")
    print(f"รวม split ทั้งหมด: {label_a}={total_a}  {label_b}={total_b}")
    print("-" * width)
    header = (f"{'feature':<20}"
              f"{label_a+' split':>14}{label_a+' %':>9}{label_a+' root':>13} |"
              f"{label_b+' split':>14}{label_b+' %':>9}{label_b+' root':>13}")
    print(header)
    print("-" * width)
    for r in rows:
        print(f"{r['feature']:<20}"
              f"{r['split_a']:>14}{r['share_a_pct']:>9.2f}{r['root_a']:>13} |"
              f"{r['split_b']:>14}{r['share_b_pct']:>9.2f}{r['root_b']:>13}")
    print("=" * width)
    print("\nข้อค้นพบ - feature ที่ได้ split เป็นศูนย์ในโมเดลทั้งสองตัว:")
    if zero_features:
        for f in zero_features:
            print(f"  - {f}: 0 splits ใน {label_a} และ 0 splits ใน {label_b}")
    else:
        print("  (ไม่มี - ทุก feature ถูกใช้อย่างน้อยหนึ่งครั้งในอย่างน้อยหนึ่งโมเดล)")


def write_table2_csv(rows, path, label_a, label_b):
    fieldnames = ["feature", f"{label_a}_split", f"{label_a}_share_pct", f"{label_a}_root",
                  f"{label_b}_split", f"{label_b}_share_pct", f"{label_b}_root"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({
                "feature": r["feature"],
                f"{label_a}_split": r["split_a"], f"{label_a}_share_pct": f"{r['share_a_pct']:.4f}",
                f"{label_a}_root": r["root_a"],
                f"{label_b}_split": r["split_b"], f"{label_b}_share_pct": f"{r['share_b_pct']:.4f}",
                f"{label_b}_root": r["root_b"],
            })
    print(f"[make_tables] เขียนแล้ว: {path} ({len(rows)} แถว)")


def write_table2_tex(rows, path, label_a, label_b):
    lines = []
    lines.append(f"% ตาราง II: การใช้ feature ของ tree ensemble ({label_a} vs {label_b})")
    lines.append("\\begin{tabular}{lrrrrrr}")
    lines.append("\\toprule")
    lines.append(f" & \\multicolumn{{3}}{{c}}{{{_tex_escape(label_a)}}} & "
                 f"\\multicolumn{{3}}{{c}}{{{_tex_escape(label_b)}}} \\\\")
    lines.append("Feature & Splits & \\% & Root & Splits & \\% & Root \\\\")
    lines.append("\\midrule")
    for r in rows:
        lines.append(
            f"{_tex_escape(r['feature'])} & {r['split_a']} & {r['share_a_pct']:.2f} & {r['root_a']} & "
            f"{r['split_b']} & {r['share_b_pct']:.2f} & {r['root_b']} \\\\"
        )
    lines.append("\\bottomrule")
    lines.append("\\end{tabular}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[make_tables] เขียนแล้ว: {path}")


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="สร้าง Table I (สรุปตัวชี้วัด+95% CI) และ Table II (การใช้ feature ของโมเดล)")
    ap.add_argument("--table", choices=["1", "2", "all"], default="all")
    ap.add_argument("--summary-csv", default="results/p1/lab7_rq5confirm_summary.csv",
                    help="ไฟล์ summary สำหรับ Table I (ค่าเริ่มต้น: บล็อกยืนยัน seed 301-330)")
    ap.add_argument("--attackwindow-csv", default="results/p1/lab7_rq5confirm_attackwindow.csv",
                    help="เมตริกช่วงโจมตีต่อรัน (จาก attack_window_metrics.py)")
    ap.add_argument("--timeseries-csv", default="results/p1/lab7_rq5confirm_timeseries.csv",
                    help="ใช้คำนวณ attack-window สดถ้าไม่มี --attackwindow-csv")
    ap.add_argument("--model", default="results/p1/ids_model.txt",
                    help="model spec ปกติ สำหรับ Table II")
    ap.add_argument("--model-adv", default="results/p1/ids_model_adv.txt",
                    help="model spec adversarial-hardened สำหรับ Table II")
    ap.add_argument("--outdir", default="results/p1")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    if args.table in ("1", "all"):
        rows = fs.load(args.summary_csv)
        aw_by_scn = load_attackwindow(args.attackwindow_csv, args.timeseries_csv)
        table1 = build_table1(rows, aw_by_scn)
        print_table1(table1)
        write_table1_csv(table1, os.path.join(args.outdir, "table1_summary.csv"))
        write_table1_tex(table1, os.path.join(args.outdir, "table1_summary.tex"))

    if args.table in ("2", "all"):
        rows2, total_a, total_b, zero_features, label_a, label_b = build_table2(
            args.model, args.model_adv)
        print()
        print_table2(rows2, total_a, total_b, zero_features, label_a, label_b)
        write_table2_csv(rows2, os.path.join(args.outdir, "table2_feature_usage.csv"),
                         label_a, label_b)
        write_table2_tex(rows2, os.path.join(args.outdir, "table2_feature_usage.tex"),
                         label_a, label_b)

    return 0


if __name__ == "__main__":
    sys.exit(main())
