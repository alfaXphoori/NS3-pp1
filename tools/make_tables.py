#!/usr/bin/env python3
"""
make_tables.py - Build Table I (summary metrics with 95% CI) and Table II (model feature usage)
for Paper 1 (Option 4).

Table I (grouped by scenario, paper defense labels, with recall/TTD/attack-window delay/CDR)
reads results/p1/lab7_rq5confirm_summary.csv from the confirmatory seed block (301-330) across
three core scenarios: rq5_evade_* (port+shape evasion), rq5_flash_* (flash crowd without
attacker), and rq5_dist_* (30-host splitting).
Legit tput / Attack tput in the table are attack-window means over (10, 18] s (aw_legit_mbps /
aw_attack_mbps from attack_window_metrics.py), because 40 s whole-run averages dilute an 8 s
attack by ~5x.
Delay (aw) is the cross-run mean of aw_legit_delay_bw_ms (byte-weighted by legit_mbps per 0.5 s
sample rather than unweighted across samples; updated from aw_legit_delay_ms in round 4). The
CSV preserves the unweighted mean as delay_aw_unw_ms_mean while delay_aw_ms_* holds the weighted mean.
CDR is the cross-seed mean of CDR_s = 1 - aw_legit_mbps(cell, s) / aw_legit_mbps(ref, s), paired
by seed (common random numbers) and formatted as "mean ± CI" (t, n-1 df); reference scenario =
rq5_base (rq5_flash_none for the flash group; CSV keeps cdr = mean, cdr_ci95 = half-width).
Loss (%) remains whole-run and sits adjacent to attack-window delay.
The CSV preserves whole-run metrics (legit_tput_mbps_*, attack_tput_mbps_*, cdr_run_avg).
Formatting rules: Legit drops / Alerts nonzero in fewer than half of runs print as "mean (k/n)"
instead of mean ± CI (all zeros print "0"); rows within the same group with identical cells
(excluding label) are merged into a single row.

Table II counts splits and root splits per feature across the two tree-ensemble models
(baseline vs adversarial-hardened), documenting that the trees split on rate rather than shape.

Usage:
    python tools/make_tables.py
    python tools/make_tables.py --table 2
    python tools/make_tables.py --outdir results/p1

Standard library only.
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
# (scenario prefix, table group title)
GROUPS = [
    ("rq5_evade_", "Evasion channel (6 hosts, port+shape)"),
    ("rq5_flash_", "Flash crowd (20 users, no attacker)"),
    ("rq5_dist_", "30-host splitting (2 Mbps each)"),
]

# scenario suffix -> paper defense label (in output order)
DEFENSE_ORDER = [
    ("none", "B0"), ("mladv", "B2"), ("cladv", "B3-cl"),
    ("aggregate", "B1-agg"), ("twolevel", "P-abl"), ("twolevelcl", "P"),
]

ATTACK_START = 10.0   # Attack start time in seconds (used for TTD)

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
    """Return 'mean ± half_width' using fs.mean_ci, or '--' if empty."""
    if not values:
        return DASH, float("nan"), float("nan")
    m, ci = fs.mean_ci(values)
    return f"{m:.{nd}f} ± {ci:.{nd}f}", m, ci


def fmt_count(values, nd=1):
    """Format zero-inflated counts: all zeros -> '0'; nonzero in < half of runs ->
    'mean (k/n)'; otherwise 'mean ± CI'. Both formats use nd decimals so small nonzero
    means like 0.37 do not collapse to '0 (9/30)'."""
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
    """Return {scenario: [attack-window row dicts]} from attack_window_metrics.py CSV,
    or compute from timeseries_path if path is absent."""
    import attack_window_metrics as aw
    if os.path.exists(path):
        rows = fs.load(path)
    elif timeseries_path:
        rows = aw.compute([timeseries_path])
    else:
        raise SystemExit(f"[make_tables] missing {path} - run tools/attack_window_metrics.py first")
    out = {}
    for r in rows:
        out.setdefault(r["scenario"], []).append(r)
    return out


def aw_cdr_seeds(aw_by_scn, scn, ref):
    """Per-seed attack-window CDR: CDR_s = 1 - aw_legit_mbps(scn, s) / aw_legit_mbps(ref, s), paired by seed
    (all cells in a seed block share common random numbers).
    Return list of CDR_s sorted by seed; fail if seeds differ or ref throughput is zero."""
    def by_seed(name):
        return {int(r["seed"]): float(r["aw_legit_mbps"]) for r in aw_by_scn.get(name, [])
                if r.get("aw_legit_mbps") not in ("", None)}
    a, b = by_seed(scn), by_seed(ref)
    if not a or not b:
        raise SystemExit(f"[make_tables] missing attack-window data for '{scn}' or '{ref}' (needed for CDR)")
    missing = sorted(set(a) - set(b))
    if missing:
        raise SystemExit(f"[make_tables] CDR for '{scn}': missing seeds {missing[:5]}... in reference '{ref}' "
                         "- cannot pair by seed")
    out = []
    for sd in sorted(a):
        if b[sd] <= 0:
            raise SystemExit(f"[make_tables] aw_legit_mbps of '{ref}' seed {sd} is zero - cannot compute CDR")
        out.append(1.0 - a[sd] / b[sd])
    return out


def aw_cdr(aw_by_scn, scn, ref):
    """Attack-window CDR = mean across seeds of paired CDR_s (see aw_cdr_seeds)."""
    v = aw_cdr_seeds(aw_by_scn, scn, ref)
    return sum(v) / len(v)


def aw_cdr_fields(aw_by_scn, scn, ref):
    """Return CDR fields dict: cdr ('mean ± CI'), cdr_raw (mean), cdr_ci95 (half-width), cdr_n."""
    v = aw_cdr_seeds(aw_by_scn, scn, ref)
    txt, m, ci = _fmt_mean_ci(v, 2)
    return {"cdr": txt, "cdr_raw": m, "cdr_ci95": ci, "cdr_n": len(v)}


def summarize(scn_rows, aw_rows):
    """Summarize one scenario into formatted strings and raw metrics.
    scn_rows = summary CSV rows, aw_rows = attack-window rows for the same scenario."""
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
    # Attack window: delay weighted by legit_mbps per 0.5 s sample (aw_legit_delay_bw_ms; blank if no
    # sample has legit throughput > 0), then averaged across runs; unweighted mean saved in delay_aw_unw_ms_mean.
    if aw_rows and "aw_legit_delay_bw_ms" not in aw_rows[0]:
        raise SystemExit("[make_tables] attack-window CSV lacks aw_legit_delay_bw_ms - "
                         "re-run tools/attack_window_metrics.py")
    d_aw = [float(r["aw_legit_delay_bw_ms"]) for r in aw_rows if r["aw_legit_delay_bw_ms"] not in ("", None)]
    txt, m, ci = _fmt_mean_ci(d_aw, 1)
    out["delay_aw_ms"], out["delay_aw_ms_mean"], out["delay_aw_ms_ci95"] = txt, m, ci
    out["delay_aw_n_runs"] = len(d_aw)
    d_unw = [float(r["aw_legit_delay_ms"]) for r in aw_rows if r["aw_legit_delay_ms"] not in ("", None)]
    out["delay_aw_unw_ms_mean"] = sum(d_unw) / len(d_unw) if d_unw else float("nan")
    # Attack-window throughput (per run: mean over 0.5 s samples in (10, 18] s)
    for src, dst in (("aw_legit_mbps", "legit_tput_aw_mbps"), ("aw_attack_mbps", "attack_tput_aw_mbps")):
        v = [float(r[src]) for r in aw_rows if r.get(src) not in ("", None)]
        txt, m, ci = _fmt_mean_ci(v, 2)
        out[dst], out[dst + "_mean"], out[dst + "_ci95"] = txt, m, ci
    # Recall is undefined without attackers or detector (defense == none)
    if has_attacker and defense != "none":
        rec = fs.col(scn_rows, "recall")
        out["recall_mean"] = sum(rec) / len(rec)
        out["recall"] = f"{out['recall_mean']:.3f}"
    else:
        out["recall_mean"] = float("nan")
        out["recall"] = DASH
    # TTD = first_detect_time - 10.0 across runs that detected (first_detect_time >= 0)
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
    """Return list of (group_title, [row dicts]) in configured group/defense order."""
    by_scn = fs.by_scenario(rows)
    groups = []
    for prefix, title in GROUPS:
        if not any(s.startswith(prefix) for s in by_scn):
            raise SystemExit(f"[make_tables] no scenario starting with '{prefix}' in CSV "
                             "- verify confirmatory seed block (301-330)")
        ref = "rq5_flash_none" if prefix == "rq5_flash_" else "rq5_base"
        if ref not in by_scn:
            raise SystemExit(f"[make_tables] reference CDR scenario '{ref}' not found in CSV")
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
    print("Table I - Summary metrics, confirmatory block seeds 301-330 (evade / flash / dist)")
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
    print(f"[{tag}] wrote {path} ({len(rows)} rows)")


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
    """Merge rows within a group whose cells across all cols are identical (ordered by first seen)
    -> [(label_list, cell_tuple)]; non-adjacent rows can merge (e.g., B1-agg sitting between identical rows)."""
    merged = {}
    for r in grows:
        key = tuple(str(r[c]) for c in cols)
        merged.setdefault(key, []).append(r["label"])
    return [(labels, key) for key, labels in merged.items()]


def write_grouped_tex(path, comment, headers, cols, groups, tag="make_tables", label_join=join_labels):
    """Write grouped booktabs tabular with \\multicolumn group headers.
    First column = label (left-aligned); remaining columns right-aligned."""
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
    print(f"[{tag}] wrote {path}")


def write_table1_tex(groups, path):
    write_grouped_tex(path, "% Table I: Summary metrics, confirmatory block seeds 301-330 (evade / flash / dist)",
                      TABLE1_HEADERS, TABLE1_COLS, groups)


# ---------------------------------------------------------------------------
# Table II
# ---------------------------------------------------------------------------
def parse_model(path):
    """Parse a tree-ensemble model spec file according to its grammar.

    Returns (features, split_count, root_count):
      features    - ordered list from 'features:' line
      split_count - {feature_index: total splits on this feature}
      root_count  - {feature_index: root (node 0) splits on this feature}

    Fail loudly on malformed lines rather than skipping silently.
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
                    raise SystemExit(f"[make_tables] {path}:{lineno}: encountered 'node' before "
                                     "'features:' - feature_index mapping unknown")
                toks = line.split()
                if len(toks) == 7 and toks[2] == "split":
                    node_id = toks[1]
                    feat_idx = int(toks[3])
                    if feat_idx < 0 or feat_idx >= n_features:
                        raise SystemExit(f"[make_tables] {path}:{lineno}: feature_index {feat_idx} "
                                         f"out of range [0,{n_features-1}]: '{line}'")
                    split_count[feat_idx] += 1
                    if node_id == "0":
                        root_count[feat_idx] += 1
                elif len(toks) == 4 and toks[2] == "leaf":
                    pass
                else:
                    raise SystemExit(f"[make_tables] {path}:{lineno}: malformed 'node' line "
                                     f"(expected split=7 tokens, leaf=4 tokens): '{line}'")
                continue
            raise SystemExit(f"[make_tables] {path}:{lineno}: unrecognized line (not header, "
                             f"'tree', or 'node'): '{line}'")
    if features is None:
        raise SystemExit(f"[make_tables] {path}: missing 'features:' line")
    return features, split_count, root_count


def build_table2(path_a, path_b, label_a="ids_model", label_b="ids_model_adv"):
    feats_a, split_a, root_a = parse_model(path_a)
    feats_b, split_b, root_b = parse_model(path_b)
    if feats_a != feats_b:
        raise SystemExit("[make_tables] model specs declare mismatched feature lists:\n"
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
    print(f"Table II - Feature usage of the tree ensemble ({label_a} vs {label_b})")
    print(f"Total splits: {label_a}={total_a}  {label_b}={total_b}")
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
    print("\nFindings - features with zero splits in both models:")
    if zero_features:
        for f in zero_features:
            print(f"  - {f}: 0 splits in {label_a} and 0 splits in {label_b}")
    else:
        print("  (none - every feature is used at least once)")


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
    print(f"[make_tables] wrote {path} ({len(rows)} rows)")


def write_table2_tex(rows, path, label_a, label_b):
    lines = []
    lines.append(f"% Table II: Feature usage of the tree ensemble ({label_a} vs {label_b})")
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
    print(f"[make_tables] wrote {path}")


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="Build Table I (summary metrics + 95% CI) and Table II (model feature usage)")
    ap.add_argument("--table", choices=["1", "2", "all"], default="all")
    ap.add_argument("--summary-csv", default="results/p1/lab7_rq5confirm_summary.csv",
                    help="Summary CSV for Table I (default: confirmatory block seeds 301-330)")
    ap.add_argument("--attackwindow-csv", default="results/p1/lab7_rq5confirm_attackwindow.csv",
                    help="Per-run attack-window metrics (from attack_window_metrics.py)")
    ap.add_argument("--timeseries-csv", default="results/p1/lab7_rq5confirm_timeseries.csv",
                    help="Fallback timeseries CSV if --attackwindow-csv is absent")
    ap.add_argument("--model", default="results/p1/ids_model.txt",
                    help="Baseline model spec for Table II")
    ap.add_argument("--model-adv", default="results/p1/ids_model_adv.txt",
                    help="Adversarially hardened model spec for Table II")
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
