#!/usr/bin/env python3
"""
make_revision_tables.py - Table III (กวาดเกณฑ์จุดชนวนของ P) และ Table IV (การโจมตีใหม่)
จากแคมเปญแก้ไขตามคำวิจารณ์ของ Reviewer (seed 1101-1130)

Table III มี 4 กลุ่ม: evade / flash / dist + "Clean traffic (3 users, no attacker)" (rev_trig{T}_clean_twolevelcl,
ref B0 = rev_base) และคอลัมน์ "Trigger windows" = ids_alerts เฉลี่ยของ rev_trig{T}_clean_aggregate (B1-agg ที่ T
เดียวกันนับหน้าต่างที่ aggregate >= T ซึ่งคือหน้าต่างที่ trigger ของ P ทำงานพอดี) ที่กลุ่มอื่นเป็น "--"
Legit tput / Attack tput / CDR ในทั้งสองตารางเป็นค่าช่วงโจมตี (10, 18] s (CDR = ค่าเฉลี่ยข้าม seed ของ
1 - aw_legit_mbps(เซลล์, s) / aw_legit_mbps(อ้างอิง, s) จับคู่ตาม seed พิมพ์ "mean ± CI"; Delay = delay ช่วงโจมตี
ถ่วงน้ำหนักด้วย legit_mbps ต่อตัวอย่าง ดู make_tables.py); CSV เก็บค่าระดับรันเดิมไว้ด้วย
Table IV เพิ่มคอลัมน์ TTD (s) (นิยามเดียวกับ Table I) และกลุ่ม "Constant rate under the trigger" 4 กลุ่ม
(rev_bytes_{R}k_*, 6 โฮสต์ x R Mbps, R = 2.0/2.5/3.0/3.5; แถว B0, B2, B1-agg, P; CDR อ้าง rev_base)
กติกาจัดรูป Legit drops / Alerts แบบ zero-inflated และการรวมแถวที่เหมือนกันในกลุ่มเดียวกัน อยู่ใน make_tables.py

อินพุต:
  results/p1/lab7_revision_{base,trig,split,under,fin,clean,bytes}_summary.csv   (อ่านคอลัมน์ตามชื่อหัว)
  results/p1/lab7_revision_attackwindow.csv                          (จาก attack_window_metrics.py)
เอาต์พุต (ใน --outdir):
  table3_trigger_sweep.{csv,tex}, table4_new_attacks.{csv,tex}
  CSV เก็บค่าดิบไม่ปัดเศษ; .tex ใช้รูปแบบเดียวกับ Table I (mean ± 95% CI, ESR เป็น Wilson CI)

ใช้งาน:
    python3 tools/make_revision_tables.py --outdir results/p1

ใช้เฉพาะ standard library (reuse ฟังก์ชันสรุปจาก make_tables.py)
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs
import make_tables as mt

GROUP_IDS = ["base", "trig", "split", "under", "fin", "clean", "bytes"]   # bytestrig ไม่อยู่ในตารางนี้
TRIGGERS = [500, 1000, 2000, 3000, 4000, 6000]

# Table III: (ชื่อกลุ่มใน scenario, หัวกลุ่ม, scenario ของ B0)
T3_GROUPS = [
    ("evade", "Evasion channel (6 hosts, port+shape)", "rev_evade_none"),
    ("flash", "Flash crowd (20 users, no attacker)", "rev_flashbase"),
    ("dist", "30-host splitting (2 Mbps each)", "rev_dist_none"),
]
CLEAN_TITLE = "Clean traffic (3 users, no attacker)"
CLEAN_B0 = "rev_base"

# Table IV: (prefix, หัวกลุ่ม, scenario อ้างอิงสำหรับ CDR, รายการ defense)
T4_DEFENSES = [("none", "B0"), ("mladv", "B2"), ("cladv", "B3-cl"),
               ("aggregate", "B1-agg"), ("twolevelcl", "P")]
T4_DEFENSES_BYTES = [("none", "B0"), ("mladv", "B2"), ("aggregate", "B1-agg"), ("twolevelcl", "P")]
BYTES_RATES_KBPS = [2000, 2500, 3000, 3500]
T4_GROUPS = [
    ("rev_split_n15_", "Split + mimicry, 15$\\times$4 Mbps", "rev_base", T4_DEFENSES),
    ("rev_split_n30_", "Split + mimicry, 30$\\times$2 Mbps", "rev_base", T4_DEFENSES),
    ("rev_under_2M_", "Low-rate mimicry, 6$\\times$2 Mbps", "rev_base", T4_DEFENSES),
    ("rev_under_4M_", "Low-rate mimicry, 6$\\times$4 Mbps", "rev_base", T4_DEFENSES),
] + [
    (f"rev_bytes_{k}k_", f"Constant rate under the trigger, 6$\\times${k / 1000:.1f} Mbps", "rev_base",
     T4_DEFENSES_BYTES) for k in BYTES_RATES_KBPS
] + [
    ("rev_fin_plain_", "Attack in flash crowd, 3$\\times$10 Mbps", "rev_flashbase", T4_DEFENSES),
    ("rev_fin_evade_", "Evading attack in flash crowd, 6$\\times$10 Mbps port+shape", "rev_flashbase",
     T4_DEFENSES),
]

T3_COLS = ["esr", "recall", "attack_tput_aw_mbps", "delay_aw_ms", "legit_drops_by_mitig", "trig_windows"]
T3_HEADERS = ["Trigger (pps)", "ESR [95\\% CI]", "Recall", "Attack tput, attack window (Mbps)",
              "Delay, attack window (ms)", "Legit drops", "Trigger windows"]
T4_COLS = ["legit_tput_aw_mbps", "delay_aw_ms", "attack_tput_aw_mbps", "legit_drops_by_mitig",
           "ids_alerts", "recall", "ttd", "esr", "cdr"]
T4_HEADERS = ["Defense", "Legit tput, attack window (Mbps)", "Delay, attack window (ms)",
              "Attack tput, attack window (Mbps)", "Legit drops", "Alerts", "Recall", "TTD (s)",
              "ESR [95\\% CI]", "CDR (attack window)"]

T3_CSV_COLS = ["group", "scenario", "label", "trigger_pps", "esr_val", "esr_lo", "esr_hi",
               "recall_mean", "attack_tput_aw_mbps_mean", "attack_tput_aw_mbps_ci95",
               "attack_tput_mbps_mean", "attack_tput_mbps_ci95",
               "delay_aw_ms_mean", "delay_aw_ms_ci95", "delay_aw_unw_ms_mean", "legit_drops_by_mitig_mean",
               "legit_drops_by_mitig_ci95", "trigger_windows_mean", "n"]
T4_CSV_COLS = ["group", "scenario", "label", "n", "legit_tput_aw_mbps_mean", "legit_tput_aw_mbps_ci95",
               "legit_tput_mbps_mean", "legit_tput_mbps_ci95",
               "delay_aw_ms_mean", "delay_aw_ms_ci95", "delay_aw_unw_ms_mean",
               "attack_tput_aw_mbps_mean", "attack_tput_aw_mbps_ci95", "attack_tput_mbps_mean", "attack_tput_mbps_ci95",
               "legit_drops_by_mitig_mean", "legit_drops_by_mitig_ci95", "ids_alerts_mean",
               "ids_alerts_ci95", "recall_mean", "ttd_mean", "ttd_n", "esr_val", "esr_lo", "esr_hi", "cdr",
               "cdr_ci95", "cdr_run_avg"]


def need(by_scn, scn):
    if scn not in by_scn:
        raise SystemExit(f"[make_revision_tables] ไม่พบ scenario '{scn}' ในไฟล์ summary - "
                         "ตรวจว่าแคมเปญแก้ไขรันครบทุกกลุ่ม")
    return by_scn[scn]


def build_table3(by_scn, aw):
    groups = []
    for grp, title, b0 in T3_GROUPS:
        refs = [(b0, "B0", ""), (f"rev_{grp}_mladv", "B2", ""),
                (f"rev_{grp}_aggregate", "B1-agg @ 3000", "3000")]
        trows = [(f"rev_trig{t}_{grp}_twolevelcl", str(t), str(t)) for t in TRIGGERS]
        rows = []
        for scn, label, trig in refs + trows:
            r = mt.summarize(need(by_scn, scn), aw.get(scn, []))
            r.update({"group": title, "scenario": scn, "trigger_pps": trig, "label": label})
            rows.append(r)
        groups.append((title, rows))
    # กลุ่ม clean: B0 = rev_base, แถวต่อ T จาก clean_twolevelcl, Trigger windows จาก clean_aggregate
    rows = []
    r = mt.summarize(need(by_scn, CLEAN_B0), aw.get(CLEAN_B0, []))
    r.update({"group": CLEAN_TITLE, "scenario": CLEAN_B0, "trigger_pps": "", "label": "B0",
              "trig_windows": mt.DASH, "trigger_windows_mean": ""})
    rows.append(r)
    for t in TRIGGERS:
        scn = f"rev_trig{t}_clean_twolevelcl"
        agg = f"rev_trig{t}_clean_aggregate"
        r = mt.summarize(need(by_scn, scn), aw.get(scn, []))
        tw = fs.col(need(by_scn, agg), "ids_alerts")
        r.update({"group": CLEAN_TITLE, "scenario": scn, "trigger_pps": str(t), "label": str(t),
                  "trig_windows": mt.fmt_count(tw, 1), "trigger_windows_mean": sum(tw) / len(tw)})
        rows.append(r)
    groups.append((CLEAN_TITLE, rows))
    for _, rws in groups[:-1]:
        for r in rws:
            r.setdefault("trig_windows", mt.DASH)
    return groups


def join_trigger_labels(labels):
    """ป้ายตัวเลขล้วนที่รวมครบหกค่า -> ช่วง 'lo--hi'; ไม่ครบ -> คั่นด้วย ', '"""
    if len(labels) == len(TRIGGERS) and all(l.isdigit() for l in labels):
        return f"{labels[0]}--{labels[-1]}"
    return ", ".join(labels)


def build_table4(by_scn, aw):
    groups = []
    for prefix, title, ref, defenses in T4_GROUPS:
        ref_tput = mt.fs.mean_ci(fs.col(need(by_scn, ref), "legit_throughput_mbps"))[0]
        if ref not in aw:
            raise SystemExit(f"[make_revision_tables] ไม่พบ '{ref}' ใน attack-window CSV")
        rows = []
        for suffix, label in defenses:
            scn = prefix + suffix
            r = mt.summarize(need(by_scn, scn), aw.get(scn, []))
            r.update({"group": title, "scenario": scn, "label": label,
                      "cdr_run_avg": 1.0 - r["legit_tput_mbps_mean"] / ref_tput})
            r.update(mt.aw_cdr_fields(aw, scn, ref))
            rows.append(r)
        groups.append((title, rows))
    return groups


def flatten(groups, csv_cols):
    out = []
    for _, rows in groups:
        for r in rows:
            rr = dict(r)
            if "cdr_raw" in rr:
                rr["cdr"] = rr["cdr_raw"]
            out.append(rr)
    return out


def main():
    ap = argparse.ArgumentParser(description="สร้าง Table III (trigger sweep) และ Table IV (new attacks)")
    ap.add_argument("--summary-prefix", default="results/p1/lab7_revision",
                    help="ใช้ {prefix}_{base,trig,split,under,fin}_summary.csv")
    ap.add_argument("--attackwindow-csv", default="results/p1/lab7_revision_attackwindow.csv")
    ap.add_argument("--outdir", default="results/p1")
    args = ap.parse_args()

    rows = []
    for g in GROUP_IDS:
        rows += fs.load(f"{args.summary_prefix}_{g}_summary.csv")
    by_scn = fs.by_scenario(rows)
    aw = mt.load_attackwindow(args.attackwindow_csv)
    os.makedirs(args.outdir, exist_ok=True)
    tag = "make_revision_tables"

    t3 = build_table3(by_scn, aw)
    mt.write_csv_rows(flatten(t3, T3_CSV_COLS), T3_CSV_COLS,
                      os.path.join(args.outdir, "table3_trigger_sweep.csv"), tag)
    mt.write_grouped_tex(os.path.join(args.outdir, "table3_trigger_sweep.tex"),
                         "% ตาราง III: กวาดเกณฑ์จุดชนวนของ P (seed 1101-1130)",
                         T3_HEADERS, T3_COLS, t3, tag, label_join=join_trigger_labels)

    t4 = build_table4(by_scn, aw)
    mt.write_csv_rows(flatten(t4, T4_CSV_COLS), T4_CSV_COLS,
                      os.path.join(args.outdir, "table4_new_attacks.csv"), tag)
    mt.write_grouped_tex(os.path.join(args.outdir, "table4_new_attacks.tex"),
                         "% ตาราง IV: การโจมตีใหม่ (seed 1101-1130)",
                         T4_HEADERS, T4_COLS, t4, tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
