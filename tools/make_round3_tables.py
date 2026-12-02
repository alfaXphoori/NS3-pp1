#!/usr/bin/env python3
"""
make_round3_tables.py - Table V (head-to-head), Table VI (ablations) และตารางภาคผนวก S1 (legit เป็น TCP),
S2 (โหลดปกติ 10 ผู้ใช้) จากแคมเปญรอบแก้ไขที่ 3 ของ paper 1 (seed 1201-1230) ต่อด้วยเซลล์รอบ 4 (seed ชุดเดียวกัน)

ทุกตารางใช้ค่าช่วงโจมตี (10, 18] s จาก attack_window_metrics.py (ค่าเฉลี่ยทั้งรัน 40 s เจือจางผลราว 5 เท่า):
  Legit tput (aw), Attack tput (aw), Delay (aw) และ aw CDR
  - Delay (aw) = aw_legit_delay_bw_ms: delay ถ่วงน้ำหนักด้วย legit_mbps ของแต่ละตัวอย่าง 0.5 s (รอบ 4 เปลี่ยนจาก
    ค่าเฉลี่ยไม่ถ่วง aw_legit_delay_ms; ค่าไม่ถ่วงยังอยู่ใน CSV ที่ delay_aw_unw_ms_mean)
  - aw CDR = ค่าเฉลี่ยข้าม seed ของ CDR_s = 1 - aw_legit_mbps(เซลล์, s) / aw_legit_mbps(อ้างอิง, s) จับคู่ตาม seed
    (common random numbers) พิมพ์ "mean ± CI" (CSV: cdr = mean, cdr_ci95 = ครึ่งความกว้าง CI) เซลล์อ้างอิง: r3_base;
    กลุ่ม flash, finplain, finevade ใช้ r3_flash_none; ชุด TCP ใช้ r3t_base / r3t_flash_none (เซลล์รอบ 4 ใช้อ้างอิง
    รอบ 3 ตัวเดียวกัน เพราะ seed 1201-1230 ชุดเดียวกัน) Loss (%) ยังเป็นค่าระดับรันและอยู่ติดคอลัมน์ delay
แถว FQ (ไม่มีตัวตรวจจับ) แสดง Recall/ESR เป็น "--" เพราะไม่นิยาม
กติกาจัดรูป (zero-inflated "m (k/n)", รวมแถวที่เหมือนกัน, ESR เป็น Wilson CI) ใช้ฟังก์ชันของ
make_tables.py / make_revision_tables.py ผ่านการ import

เซลล์รอบ 4 (lab7_round4_{noshare,size,fill}; scenario ขึ้นต้น r4ns_, r4nst_, r4sz_, r4f_):
  - Table V: B2 (λ=1, IP key) และ B2/P-abl (λ=1) ของ split15 จาก r4f_*; กลุ่ม "Split + mimicry + size spoofing"
    (15x4 และ 30x2 Mbps) จาก r4sz_*; กลุ่ม "30-host split + mimicry, 30x2" รวมเซลล์คีย์ IP ของรอบ 3 (r3_split30_*_ip)
    กับเซลล์คีย์ port ของรอบ 4 (r4f_split30_*) (ไม่มีแถว B0/FQ/B1-agg-RL ของ split30 ที่ไม่ปลอมขนาด เพราะไม่ได้รันในรอบใด)
  - Table VI: P / P-abl (λ=1) / B2 (λ=1, IP key) แบบ "(no share)" (โมเดลที่เทรนโดยไม่ใช้ share_of_total) จาก r4ns_*
    และ P-abl (λ=1, IP key) จาก r4f_*_twolevel_ip_l1
  - S1: P และ P-abl (λ=1) แบบ "(no share)" บน TCP crowd จาก r4nst_*
  --no-round4 สร้างตารางเฉพาะเซลล์รอบ 3 (แบบก่อนรอบ 4)

อินพุต:
  results/p1/lab7_round3_{refs,agg,key,lam,thr,trig1000}_summary.csv   (Table V, VI)
  results/p1/lab7_round3_{tcp,clean10}_summary.csv                      (S1, S2)
  results/p1/lab7_round4_{noshare,size,fill}_summary.csv                (รอบ 4)
  results/p1/lab7_round3_attackwindow.csv, results/p1/lab7_round4_attackwindow.csv
เอาต์พุต (ใน --outdir): table5_head_to_head.{csv,tex}, table6_ablations.{csv,tex},
  tableS1_tcp.{csv,tex}, tableS2_clean10.{csv,tex}   CSV เก็บค่าดิบไม่ปัดเศษ; .tex เป็น tabular (booktabs)
สคริปต์ตรวจว่าทุกเซลล์ที่ใช้มีครบ --seeds รัน (ค่าเริ่มต้น 30) ไม่เช่นนั้นหยุดพร้อมข้อความ

ใช้งาน:
    python3 tools/make_round3_tables.py --tables main
    python3 tools/make_round3_tables.py --tables supp      # S1 + S2 (หรือ s1 / s2 แยก) หลังกลุ่ม tcp, clean10 รันครบ

ใช้เฉพาะ standard library
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import figstyle as fs
import make_tables as mt

MAIN_GROUPS = ["refs", "agg", "key", "lam", "thr", "trig1000"]
R4_GROUPS = ["noshare", "size", "fill"]
R5_GROUPS = ["cells"]

TITLES = {
    "evade": "Evasion channel (6 hosts, port+shape)",
    "dist": "30-host splitting (2 Mbps each)",
    "split15": "Split + mimicry, 15$\\times$4 Mbps",
    "split30": "Split + mimicry, 30$\\times$2 Mbps",
    "flash": "Flash crowd (20 users, no attacker)",
    "finplain": "Attack in flash crowd, 3$\\times$10 Mbps",
    "finevade": "Evading attack in flash crowd, 6$\\times$10 Mbps port+shape",
}
TITLE_SZ15 = "Split + mimicry + size spoofing, 15$\\times$4 Mbps"
TITLE_SZ30 = "Split + mimicry + size spoofing, 30$\\times$2 Mbps"
TITLE_SPLIT30_KEYS = "30-host split + mimicry, 30$\\times$2"
CROWD = ("flash", "finplain", "finevade")

# suffix ของ scenario -> ป้ายของ defense ในเปเปอร์ (เซลล์รอบ 3; ข้ามถ้าไม่มีในไฟล์)
V_DEFENSES = [("none", "B0"), ("mladv", "B2"), ("cladv", "B3-cl"), ("aggregate", "B1-agg"),
              ("aggrl", "B1-agg-RL"), ("fq", "FQ"), ("twolevelcl", "P"),
              ("mladv_l1", "B2 ($\\lambda$=1)"), ("twolevel_l1", "P-abl ($\\lambda$=1)")]
S1_DEFENSES = [("none", "B0"), ("mladv", "B2"), ("cladv", "B3-cl"), ("aggregate", "B1-agg"),
               ("aggrl", "B1-agg-RL"), ("fq", "FQ"), ("twolevelcl", "P")]
VI_DEFENSES = [("mladv", "B2"), ("cladv", "B3-cl"), ("twolevelcl", "P"),
               ("mladv_ip", "B2 (IP key)"), ("cladv_ip", "B3-cl (IP key)"), ("twolevelcl_ip", "P (IP key)"),
               ("twolevelthr", "B1-2L"), ("twolevelcl_t1000", "P @1000"),
               ("aggrl_t1000", "B1-agg-RL @1000")]
S2_ROWS = [("r3c10_none", "B0"), ("r3c10_twolevelcl_t1000", "P @1000"),
           ("r3c10_twolevelcl_t3000", "P @3000"), ("r3c10_aggregate_t1000", "B1-agg @1000"),
           ("r3c10_aggrl_t1000", "B1-agg-RL @1000")]

# ป้ายของ suffix ทุกแบบที่ใช้ในทั้งสองรอบ (ใช้กับเซลล์รอบ 4 ผ่าน label_for)
SUFFIX_LABEL = dict(V_DEFENSES + S1_DEFENSES + VI_DEFENSES)
SUFFIX_LABEL.update({"mladv_ip_l1": "B2 ($\\lambda$=1, IP key)",
                     "twolevel_ip_l1": "P-abl ($\\lambda$=1, IP key)",
                     "twolevelcl_ip": "P (IP key)"})
NO_SHARE_PREFIXES = ("r4ns", "r4nst")

V_STEMS = ["evade", "dist", "split15", "flash", "finplain", "finevade"]
VI_STEMS = ["evade", "split15", "flash", "finplain", "finevade"]
S1_STEMS = ["evade", "dist", "flash", "finplain"]
NS_STEMS = ["evade", "split15", "flash", "finplain", "finevade"]     # สถานการณ์ของ r4ns_*
NST_STEMS = ["flash", "finplain"]                                   # สถานการณ์ของ r4nst_*

V_COLS = ["legit_tput_aw_mbps", "delay_aw_ms", "legit_loss_pct", "attack_tput_aw_mbps", "cdr",
          "legit_drops_by_mitig", "bg_drops", "recall", "esr"]
V_HEADERS = ["Defense", "Legit tput (aw, Mbps)", "Delay (aw, ms)", "Loss (\\%)", "Attack tput (aw, Mbps)",
             "aw CDR", "Legit drops", "Bg drops", "Recall", "ESR [95\\% CI]"]
VI_COLS = ["recall", "esr", "attack_tput_aw_mbps", "delay_aw_ms", "cdr", "legit_drops_by_mitig"]
VI_HEADERS = ["Defense", "Recall", "ESR [95\\% CI]", "Attack tput (aw, Mbps)", "Delay (aw, ms)",
              "aw CDR", "Legit drops"]
S2_COLS = ["legit_tput_aw_mbps", "delay_aw_ms", "legit_loss_pct", "legit_drops_by_mitig", "ids_alerts"]
S2_HEADERS = ["Defense", "Legit tput (aw, Mbps)", "Delay (aw, ms)", "Loss (\\%)", "Legit drops", "Alerts"]

CSV_COLS = ["group", "scenario", "label", "n",
            "legit_tput_aw_mbps_mean", "legit_tput_aw_mbps_ci95", "delay_aw_ms_mean", "delay_aw_ms_ci95",
            "delay_aw_n_runs", "delay_aw_unw_ms_mean", "legit_loss_pct_mean", "legit_loss_pct_ci95",
            "attack_tput_aw_mbps_mean", "attack_tput_aw_mbps_ci95", "cdr", "cdr_ci95",
            "legit_drops_by_mitig_mean", "legit_drops_by_mitig_ci95", "bg_drops_mean", "bg_drops_ci95",
            "ids_alerts_mean", "ids_alerts_ci95", "recall_mean", "esr_val", "esr_lo", "esr_hi",
            "legit_tput_mbps_mean", "attack_tput_mbps_mean", "legit_mean_delay_run_ms"]


def need(by_scn, scn, seeds):
    if scn not in by_scn:
        raise SystemExit(f"[make_round3_tables] ไม่พบ scenario '{scn}' ในไฟล์ summary")
    if len(by_scn[scn]) != seeds:
        raise SystemExit(f"[make_round3_tables] '{scn}' มี {len(by_scn[scn])} รัน (ต้องการ {seeds}) "
                         "- แคมเปญยังรันไม่ครบ")
    return by_scn[scn]


def add_no_share(label):
    """'P' -> 'P (no share)'; 'P-abl ($\\lambda$=1)' -> 'P-abl ($\\lambda$=1, no share)'"""
    return label[:-1] + ", no share)" if label.endswith(")") else label + " (no share)"


def label_for(scn):
    """ป้ายในเปเปอร์ของ scenario แบบ {prefix}_{stem}_{suffix}: suffix _ns หรือ prefix r4ns/r4nst -> '(no share)'"""
    prefix, _, suffix = scn.split("_", 2)
    no_share = prefix in NO_SHARE_PREFIXES
    if suffix.endswith("_ns"):
        suffix, no_share = suffix[:-3], True
    if suffix not in SUFFIX_LABEL:
        raise SystemExit(f"[make_round3_tables] ไม่มีป้ายสำหรับ scenario '{scn}' (suffix '{suffix}')")
    label = SUFFIX_LABEL[suffix]
    return add_no_share(label) if no_share else label


def summarize_row(by_scn, aw, scn, seeds, ref=None):
    rows = need(by_scn, scn, seeds)
    r = mt.summarize(rows, aw.get(scn, []))
    bg = fs.col(rows, "bg_drops_by_mitigation")
    if r["defense"] == "fq":
        # FQ-CoDel ไม่มีตัวตรวจจับ: recall/ESR ไม่นิยาม (ไม่ใช่ 0 / 1.00)
        r["recall"], r["recall_mean"] = mt.DASH, float("nan")
        r["esr"] = mt.DASH
        r["esr_val"] = r["esr_lo"] = r["esr_hi"] = float("nan")
    r["bg_drops"] = mt.fmt_count(bg, 0)
    r["bg_drops_mean"], r["bg_drops_ci95"] = fs.mean_ci(bg)
    r["legit_mean_delay_run_ms"] = r["legit_delay_ms_mean"]
    if ref is not None:
        if ref not in aw or scn not in aw:
            raise SystemExit(f"[make_round3_tables] ไม่พบ '{scn}' หรือ '{ref}' ใน attack-window CSV")
        r.update(mt.aw_cdr_fields(aw, scn, ref))
    return r


def r3_items(prefix, stem, defenses):
    """เซลล์รอบ 3: [(scenario, label, optional=True)] - ข้ามถ้าไม่มีในไฟล์ (เหมือนเดิม)"""
    return [(f"{prefix}_{stem}_{suffix}", label, True) for suffix, label in defenses]


def r4_items(scns):
    """เซลล์รอบ 4: [(scenario, label_for(scenario), optional=False)] - ต้องมีครบ ไม่เช่นนั้นหยุด"""
    return [(scn, label_for(scn), False) for scn in scns]


def build_groups(by_scn, aw, specs, seeds):
    """specs = [(หัวกลุ่ม, scenario อ้างอิง CDR, [(scenario, label, optional)])] -> [(หัวกลุ่ม, [แถว])]"""
    groups = []
    for title, ref, items in specs:
        grows = []
        for scn, label, optional in items:
            if optional and scn not in by_scn:
                continue
            r = summarize_row(by_scn, aw, scn, seeds, ref)
            r.update({"group": title, "scenario": scn, "label": label})
            grows.append(r)
        groups.append((title, grows))
    return groups


def ref_for(stem, prefix, ref_base):
    return f"{prefix}_flash_none" if stem in CROWD else ref_base


def v_specs(round4):
    """Table V: กลุ่มรอบ 3 (+ แถวรอบ 4 ที่เติม) และกลุ่มรอบ 4 ใหม่"""
    specs = []
    for stem in V_STEMS:
        items = r3_items("r3", stem, V_DEFENSES)
        if round4 and stem == "evade":
            items += r4_items(["r4f_evade_mladv_ip_l1"])
        if round4 and stem == "split15":
            items += r4_items(["r4f_split15_mladv_l1", "r4f_split15_twolevel_l1", "r4f_split15_mladv_ip_l1"])
        specs.append((TITLES[stem], ref_for(stem, "r3", "r3_base"), items))
    if round4:
        sz = ["none", "aggrl", "fq", "mladv_l1", "mladv_ip_l1", "twolevelcl", "twolevelcl_ip",
              "twolevel_l1", "twolevelthr", "twolevelcl_ns"]
        for stem, title in (("split15", TITLE_SZ15), ("split30", TITLE_SZ30)):
            specs.append((title, "r3_base", r4_items([f"r4sz_{stem}_{s}" for s in sz])))
        items = (r4_items(["r5_split30_none", "r5_split30_fq", "r5_split30_aggrl"])
                 + r4_items(["r4f_split30_mladv", "r4f_split30_cladv", "r4f_split30_twolevelcl"])
                 + r4_items(["r3_split30_mladv_ip", "r3_split30_cladv_ip", "r3_split30_twolevelcl_ip"])
                 + r4_items(["r4f_split30_mladv_l1", "r4f_split30_twolevel_l1", "r4f_split30_mladv_ip_l1",
                             "r4f_split30_twolevel_ip_l1"])
                 + r4_items(["r5_split30_twolevelthr"]))
        specs.append((TITLE_SPLIT30_KEYS, "r3_base", items))
    return specs


def vi_specs(round4):
    specs = []
    for stem in VI_STEMS:
        items = r3_items("r3", stem, VI_DEFENSES)
        if round4:
            if stem in ("evade", "split15"):
                items += r4_items([f"r4f_{stem}_twolevel_ip_l1"])
            if stem in NS_STEMS:
                items += r4_items([f"r4ns_{stem}_{s}" for s in ("twolevelcl", "twolevel_l1", "mladv_ip_l1")])
            if stem == "split15":
                items += r4_items(["r5_split15_twolevelcl_ip_ns", "r5_split15_twolevel_ip_l1_ns"])
        specs.append((TITLES[stem], ref_for(stem, "r3", "r3_base"), items))
    return specs


def s1_specs(round4):
    specs = []
    for stem in S1_STEMS:
        items = r3_items("r3t", stem, S1_DEFENSES)
        if round4 and stem in NST_STEMS:
            items += r4_items([f"r4nst_{stem}_{s}" for s in ("twolevelcl", "twolevel_l1")])
        if round4 and stem == "flash":
            items += r4_items(["r5t_flash_mladv_l1"])
        if round4 and stem == "finplain":
            items += r4_items(["r5t_finplain_mladv_l1"])
        specs.append((TITLES[stem], ref_for(stem, "r3t", "r3t_base"), items))
    return specs


def flatten(groups):
    out = []
    for _, rows in groups:
        for r in rows:
            rr = dict(r)
            if "cdr_raw" in rr:
                rr["cdr"] = rr["cdr_raw"]
            out.append(rr)
    return out


def write_pair(groups, cols, headers, path_base, comment, tag):
    mt.write_csv_rows(flatten(groups), CSV_COLS, path_base + ".csv", tag)
    mt.write_grouped_tex(path_base + ".tex", comment, headers, cols, groups, tag)


def load_by_scn(prefix, ids):
    rows = []
    for g in ids:
        rows += fs.load(f"{prefix}_{g}_summary.csv")
    return fs.by_scenario(rows)


def main():
    ap = argparse.ArgumentParser(description="สร้าง Table V, VI และ S1, S2 ของรอบแก้ไขที่ 3 (+ เซลล์รอบ 4)")
    ap.add_argument("--tables", choices=["main", "supp", "s1", "s2", "all"], default="all")
    ap.add_argument("--summary-prefix", default="results/p1/lab7_round3",
                    help="ใช้ {prefix}_{group}_summary.csv")
    ap.add_argument("--summary-prefix-r4", default="results/p1/lab7_round4",
                    help="ใช้ {prefix}_{noshare,size,fill}_summary.csv")
    ap.add_argument("--summary-prefix-r5", default="results/p1/lab7_round5",
                    help="ใช้ {prefix}_{cells}_summary.csv")
    ap.add_argument("--attackwindow-csv", default="results/p1/lab7_round3_attackwindow.csv")
    ap.add_argument("--attackwindow-csv-r4", default="results/p1/lab7_round4_attackwindow.csv")
    ap.add_argument("--attackwindow-csv-r5", default="results/p1/lab7_round5_attackwindow.csv")
    ap.add_argument("--no-round4", action="store_true", help="ไม่ใส่เซลล์รอบ 4 (ตารางแบบก่อนรอบ 4)")
    ap.add_argument("--seeds", type=int, default=30, help="จำนวนรันที่ต้องมีต่อเซลล์")
    ap.add_argument("--outdir", default="results/p1")
    args = ap.parse_args()
    round4 = not args.no_round4

    aw = mt.load_attackwindow(args.attackwindow_csv)
    if round4:
        aw.update(mt.load_attackwindow(args.attackwindow_csv_r4))
        aw.update(mt.load_attackwindow(args.attackwindow_csv_r5))
    os.makedirs(args.outdir, exist_ok=True)
    tag = "make_round3_tables"
    out = lambda name: os.path.join(args.outdir, name)

    if args.tables in ("main", "all"):
        by_scn = load_by_scn(args.summary_prefix, MAIN_GROUPS)
        if round4:
            by_scn.update(load_by_scn(args.summary_prefix_r4, R4_GROUPS))
            by_scn.update(load_by_scn(args.summary_prefix_r5, R5_GROUPS))
        t5 = build_groups(by_scn, aw, v_specs(round4), args.seeds)
        write_pair(t5, V_COLS, V_HEADERS, out("table5_head_to_head"),
                   "% ตาราง V: เทียบหัวต่อหัว (seed 1201-1230, ค่าช่วงโจมตี aw)", tag)
        t6 = build_groups(by_scn, aw, vi_specs(round4), args.seeds)
        write_pair(t6, VI_COLS, VI_HEADERS, out("table6_ablations"),
                   "% ตาราง VI: การตัดทอนองค์ประกอบ (seed 1201-1230, ค่าช่วงโจมตี aw)", tag)
    if args.tables in ("supp", "s1", "all"):
        by_scn = load_by_scn(args.summary_prefix, ["tcp"])
        if round4:
            by_scn.update(load_by_scn(args.summary_prefix_r4, ["noshare"]))
            by_scn.update(load_by_scn(args.summary_prefix_r5, R5_GROUPS))
        s1 = build_groups(by_scn, aw, s1_specs(round4), args.seeds)
        write_pair(s1, V_COLS, V_HEADERS, out("tableS1_tcp"),
                   "% ตาราง S1: legit เป็น TCP (seed 1201-1230, ค่าช่วงโจมตี aw)", tag)
    if args.tables in ("supp", "s2", "all"):
        by_scn = load_by_scn(args.summary_prefix, ["clean10"])
        title = "10 users, no attacker"
        rows = []
        for scn, label in S2_ROWS:
            r = summarize_row(by_scn, aw, scn, args.seeds)
            r.update({"group": title, "scenario": scn, "label": label})
            rows.append(r)
        write_pair([(title, rows)], S2_COLS, S2_HEADERS, out("tableS2_clean10"),
                   "% ตาราง S2: โหลดปกติ 10 ผู้ใช้ ไม่มีผู้โจมตี (seed 1201-1230)", tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
