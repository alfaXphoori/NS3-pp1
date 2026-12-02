#!/usr/bin/env python3
"""
make_round3_tables.py - Table V (head-to-head), Table VI (ablations), and supplementary tables S1 (TCP legit)
and S2 (10-user clean load) from round 3 (seeds 1201-1230) plus round-4/5 cells (same seed block).

All tables use attack-window metrics over (10, 18] s from attack_window_metrics.py (40 s whole-run averages
dilute the 8 s attack by ~5x): Legit tput (aw), Attack tput (aw), Delay (aw), and aw CDR.
  - Delay (aw) = aw_legit_delay_bw_ms weighted by legit_mbps per 0.5 s sample (unweighted mean kept in
    delay_aw_unw_ms_mean in the CSVs).
  - aw CDR = cross-seed mean of CDR_s = 1 - aw_legit_mbps(cell, s) / aw_legit_mbps(ref, s) paired by seed
    (common random numbers), printed as "mean ± CI". References: r3_base (r3_flash_none for flash/finplain/
    finevade; r3t_base / r3t_flash_none for TCP). Loss (%) remains whole-run beside Delay (aw).
FQ rows (no detector) display "--" for Recall and ESR.
Zero-inflated formatting ("m (k/n)"), row merging, and Wilson CI for ESR reuse make_tables.py.

Round-4 cells (lab7_round4_{noshare,size,fill}; prefixes r4ns_, r4nst_, r4sz_, r4f_):
  - Table V: B2 (λ=1, IP key) and B2/P-abl (λ=1) on split15 from r4f_*; "Split + mimicry + size spoofing"
    groups (15x4 and 30x2 Mbps) from r4sz_*; "30-host split + mimicry, 30x2" combining round-3 IP-key cells
    (r3_split30_*_ip) and round-4 port-key cells (r4f_split30_*).
  - Table VI: P / P-abl (λ=1) / B2 (λ=1, IP key) "(no share)" models (trained without share_of_total) from
    r4ns_* plus P-abl (λ=1, IP key) from r4f_*_twolevel_ip_l1.
  - S1: "(no share)" P and P-abl (λ=1) on the TCP crowd from r4nst_*.
  --no-round4 builds tables from round-3 cells only.

Input:
  results/p1/lab7_round3_{refs,agg,key,lam,thr,trig1000}_summary.csv   (Tables V, VI)
  results/p1/lab7_round3_{tcp,clean10}_summary.csv                      (S1, S2)
  results/p1/lab7_round4_{noshare,size,fill}_summary.csv                (round 4)
  results/p1/lab7_round3_attackwindow.csv, results/p1/lab7_round4_attackwindow.csv
Output (in --outdir): table5_head_to_head.{csv,tex}, table6_ablations.{csv,tex},
  tableS1_tcp.{csv,tex}, tableS2_clean10.{csv,tex}   CSVs store unrounded values; .tex uses booktabs tabular.
Stops with an error if any required cell has fewer than --seeds runs (default 30).

Usage:
    python3 tools/make_round3_tables.py --tables main
    python3 tools/make_round3_tables.py --tables supp

Standard library only.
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

# scenario suffix -> paper defense label (round-3 cells; skip if absent)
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

# suffix labels shared across rounds (resolved via label_for for round-4 cells)
SUFFIX_LABEL = dict(V_DEFENSES + S1_DEFENSES + VI_DEFENSES)
SUFFIX_LABEL.update({"mladv_ip_l1": "B2 ($\\lambda$=1, IP key)",
                     "twolevel_ip_l1": "P-abl ($\\lambda$=1, IP key)",
                     "twolevelcl_ip": "P (IP key)"})
NO_SHARE_PREFIXES = ("r4ns", "r4nst")

V_STEMS = ["evade", "dist", "split15", "flash", "finplain", "finevade"]
VI_STEMS = ["evade", "split15", "flash", "finplain", "finevade"]
S1_STEMS = ["evade", "dist", "flash", "finplain"]
NS_STEMS = ["evade", "split15", "flash", "finplain", "finevade"]     # scenarios under r4ns_*
NST_STEMS = ["flash", "finplain"]                                   # scenarios under r4nst_*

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
        raise SystemExit(f"[make_round3_tables] scenario '{scn}' not found in summary CSVs")
    if len(by_scn[scn]) != seeds:
        raise SystemExit(f"[make_round3_tables] '{scn}' has {len(by_scn[scn])} runs (need {seeds}) "
                         "- campaign incomplete")
    return by_scn[scn]


def add_no_share(label):
    """'P' -> 'P (no share)'; 'P-abl ($\\lambda$=1)' -> 'P-abl ($\\lambda$=1, no share)'"""
    return label[:-1] + ", no share)" if label.endswith(")") else label + " (no share)"


def label_for(scn):
    """Paper label for {prefix}_{stem}_{suffix}: _ns suffix or r4ns/r4nst prefix -> '(no share)'."""
    prefix, _, suffix = scn.split("_", 2)
    no_share = prefix in NO_SHARE_PREFIXES
    if suffix.endswith("_ns"):
        suffix, no_share = suffix[:-3], True
    if suffix not in SUFFIX_LABEL:
        raise SystemExit(f"[make_round3_tables] no label for scenario '{scn}' (suffix '{suffix}')")
    label = SUFFIX_LABEL[suffix]
    return add_no_share(label) if no_share else label


def summarize_row(by_scn, aw, scn, seeds, ref=None):
    rows = need(by_scn, scn, seeds)
    r = mt.summarize(rows, aw.get(scn, []))
    bg = fs.col(rows, "bg_drops_by_mitigation")
    if r["defense"] == "fq":
        # FQ-CoDel has no detector: recall and ESR are undefined (not 0 / 1.00)
        r["recall"], r["recall_mean"] = mt.DASH, float("nan")
        r["esr"] = mt.DASH
        r["esr_val"] = r["esr_lo"] = r["esr_hi"] = float("nan")
    r["bg_drops"] = mt.fmt_count(bg, 0)
    r["bg_drops_mean"], r["bg_drops_ci95"] = fs.mean_ci(bg)
    r["legit_mean_delay_run_ms"] = r["legit_delay_ms_mean"]
    if ref is not None:
        if ref not in aw or scn not in aw:
            raise SystemExit(f"[make_round3_tables] missing '{scn}' or '{ref}' in attack-window CSV")
        r.update(mt.aw_cdr_fields(aw, scn, ref))
    return r


def r3_items(prefix, stem, defenses):
    """Round-3 cells: [(scenario, label, optional=True)] - skip if absent."""
    return [(f"{prefix}_{stem}_{suffix}", label, True) for suffix, label in defenses]


def r4_items(scns):
    """Round-4 cells: [(scenario, label_for(scenario), optional=False)] - fail if missing."""
    return [(scn, label_for(scn), False) for scn in scns]


def build_groups(by_scn, aw, specs, seeds):
    """specs = [(group_title, cdr_ref_scenario, [(scenario, label, optional)])] -> [(group_title, [rows])]."""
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
    """Table V: round-3 groups (plus appended round-4 rows) and round-4 groups."""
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
    ap = argparse.ArgumentParser(description="Build Tables V, VI, S1, and S2 from round 3 (+ round 4/5)")
    ap.add_argument("--tables", choices=["main", "supp", "s1", "s2", "all"], default="all")
    ap.add_argument("--summary-prefix", default="results/p1/lab7_round3",
                    help="Use {prefix}_{group}_summary.csv")
    ap.add_argument("--summary-prefix-r4", default="results/p1/lab7_round4",
                    help="Use {prefix}_{noshare,size,fill}_summary.csv")
    ap.add_argument("--summary-prefix-r5", default="results/p1/lab7_round5",
                    help="Use {prefix}_{cells}_summary.csv")
    ap.add_argument("--attackwindow-csv", default="results/p1/lab7_round3_attackwindow.csv")
    ap.add_argument("--attackwindow-csv-r4", default="results/p1/lab7_round4_attackwindow.csv")
    ap.add_argument("--attackwindow-csv-r5", default="results/p1/lab7_round5_attackwindow.csv")
    ap.add_argument("--no-round4", action="store_true", help="Omit round-4 cells (pre-round-4 tables)")
    ap.add_argument("--seeds", type=int, default=30, help="Required runs per cell")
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
                   "% Table V: Head-to-head comparison (seeds 1201-1230, attack-window values)", tag)
        t6 = build_groups(by_scn, aw, vi_specs(round4), args.seeds)
        write_pair(t6, VI_COLS, VI_HEADERS, out("table6_ablations"),
                   "% Table VI: Component ablations (seeds 1201-1230, attack-window values)", tag)
    if args.tables in ("supp", "s1", "all"):
        by_scn = load_by_scn(args.summary_prefix, ["tcp"])
        if round4:
            by_scn.update(load_by_scn(args.summary_prefix_r4, ["noshare"]))
            by_scn.update(load_by_scn(args.summary_prefix_r5, R5_GROUPS))
        s1 = build_groups(by_scn, aw, s1_specs(round4), args.seeds)
        write_pair(s1, V_COLS, V_HEADERS, out("tableS1_tcp"),
                   "% Table S1: TCP legitimate users (seeds 1201-1230, attack-window values)", tag)
    if args.tables in ("supp", "s2", "all"):
        by_scn = load_by_scn(args.summary_prefix, ["clean10"])
        title = "10 users, no attacker"
        rows = []
        for scn, label in S2_ROWS:
            r = summarize_row(by_scn, aw, scn, args.seeds)
            r.update({"group": title, "scenario": scn, "label": label})
            rows.append(r)
        write_pair([(title, rows)], S2_COLS, S2_HEADERS, out("tableS2_clean10"),
                   "% Table S2: Clean 10-user load, no attacker (seeds 1201-1230)", tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
