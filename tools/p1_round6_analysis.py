"""p1_round6_analysis.py - round 6 of paper 1: confirmation on a fresh seed block and forest replicates.

Seeds 1301-1330 were not used by any earlier analysis. Two parts:

1. Confirmation (lab7_round6_confirm{1,2}): the cells behind the round-4/5 claims, with the primary forests
   (random_state 1, with and without share_of_total), compared on the new block with the round 3-5 values
   (seeds 1201-1230). Within the new block, contrasts are paired by seed.
2. Replicates (lab7_round6_reps_k{2..11}): ten more forests per feature set (random_state 2-11, same data and
   settings), each run on five P-abl (lambda = 1) cells. For each cell the script reports the mean over the
   30 seeds per model, then the mean, SD, min and max over the 11 models (random_state 1 from part 1 included).

Attack-window values (10 < t <= 18 s) from tools/attack_window_metrics.py.

Usage (repository root, after the campaign):
    python3 tools/attack_window_metrics.py results/p1/lab7_round6_*_timeseries.csv --out results/p1/lab7_round6_attackwindow.csv
    python3 tools/p1_round6_analysis.py > results/p1/p1_round6_analysis.txt
"""
import csv
import glob
import math
import statistics as st
from collections import defaultdict

from scipy import stats

R = "results/p1/"
OLD = {  # round 3-5 cell (seeds 1201-1230) -> round 6 cell (seeds 1301-1330)
    "r3_evade_none": "r6_evade_none", "r3_evade_fq": "r6_evade_fq", "r3_evade_aggrl": "r6_evade_aggrl",
    "r3_evade_mladv_l1": "r6_evade_mladv_l1", "r4f_evade_mladv_ip_l1": "r6_evade_mladv_ip_l1",
    "r3_evade_twolevelcl": "r6_evade_twolevelcl", "r3_evade_twolevel_l1": "r6_evade_twolevel_l1",
    "r4f_evade_twolevel_ip_l1": "r6_evade_twolevel_ip_l1", "r4ns_evade_twolevel_l1": "r6_evade_twolevel_l1_ns",
    "r3_split15_none": "r6_split15_none", "r3_split15_fq": "r6_split15_fq", "r3_split15_aggrl": "r6_split15_aggrl",
    "r4f_split15_mladv_l1": "r6_split15_mladv_l1", "r4f_split15_mladv_ip_l1": "r6_split15_mladv_ip_l1",
    "r3_split15_twolevelcl": "r6_split15_twolevelcl", "r4f_split15_twolevel_l1": "r6_split15_twolevel_l1",
    "r4f_split15_twolevel_ip_l1": "r6_split15_twolevel_ip_l1", "r4ns_split15_twolevel_l1": "r6_split15_twolevel_l1_ns",
    "r5_split15_twolevel_ip_l1_ns": "r6_split15_twolevel_ip_l1_ns",
    "r4sz_split15_fq": "r6sz_split15_fq", "r4sz_split15_twolevelcl": "r6sz_split15_twolevelcl",
    "r4sz_split15_twolevel_l1": "r6sz_split15_twolevel_l1", "r4sz_split15_twolevelcl_ns": "r6sz_split15_twolevelcl_ns",
    "r3_flash_none": "r6_flash_none", "r3_flash_aggregate": "r6_flash_aggregate", "r3_flash_aggrl": "r6_flash_aggrl",
    "r3_flash_fq": "r6_flash_fq", "r3_flash_twolevelcl": "r6_flash_twolevelcl",
    "r3_finplain_none": "r6_finplain_none", "r3_finplain_fq": "r6_finplain_fq", "r3_finplain_aggrl": "r6_finplain_aggrl",
    "r3_finplain_mladv_l1": "r6_finplain_mladv_l1", "r3_finplain_twolevelcl": "r6_finplain_twolevelcl",
    "r3_finplain_twolevel_l1": "r6_finplain_twolevel_l1", "r4ns_finplain_twolevelcl": "r6_finplain_twolevelcl_ns",
    "r4ns_finplain_twolevel_l1": "r6_finplain_twolevel_l1_ns",
    "r3_finevade_none": "r6_finevade_none", "r3_finevade_fq": "r6_finevade_fq", "r3_finevade_aggrl": "r6_finevade_aggrl",
    "r3_finevade_mladv_l1": "r6_finevade_mladv_l1", "r3_finevade_twolevelcl": "r6_finevade_twolevelcl",
    "r3_finevade_twolevel_l1": "r6_finevade_twolevel_l1", "r4ns_finevade_twolevelcl": "r6_finevade_twolevelcl_ns",
    "r4ns_finevade_twolevel_l1": "r6_finevade_twolevel_l1_ns",
    "r3t_flash_twolevelcl": "r6t_flash_twolevelcl", "r4nst_flash_twolevelcl": "r6t_flash_twolevelcl_ns",
    "r5t_flash_mladv_l1": "r6t_flash_mladv_l1", "r3t_finplain_none": "r6t_finplain_none",
    "r3t_finplain_fq": "r6t_finplain_fq", "r3t_finplain_twolevelcl": "r6t_finplain_twolevelcl",
    "r4nst_finplain_twolevelcl": "r6t_finplain_twolevelcl_ns", "r5t_finplain_mladv_l1": "r6t_finplain_mladv_l1",
}
METRICS = ["aw_attack_mbps", "aw_legit_mbps", "legit_drops_by_mitigation"]
# paired contrasts on the new block: (A, B, metrics)
CONTRASTS = [
    ("r6_split15_twolevel_l1", "r6_split15_fq", ["aw_attack_mbps", "aw_legit_mbps"]),
    ("r6_split15_twolevel_l1", "r6_split15_mladv_l1", ["aw_attack_mbps"]),
    ("r6_split15_twolevel_l1_ns", "r6_split15_twolevel_l1", ["aw_attack_mbps"]),
    ("r6_split15_twolevel_ip_l1_ns", "r6_split15_twolevel_ip_l1", ["aw_attack_mbps"]),
    ("r6_split15_twolevel_ip_l1_ns", "r6_split15_mladv_ip_l1", ["aw_attack_mbps"]),
    ("r6_evade_twolevel_ip_l1", "r6_evade_mladv_ip_l1", ["aw_attack_mbps"]),
    ("r6_evade_fq", "r6_evade_twolevelcl", ["aw_legit_mbps"]),
    ("r6_finplain_twolevelcl_ns", "r6_finplain_twolevelcl", ["legit_drops_by_mitigation", "aw_legit_mbps"]),
    ("r6_finevade_twolevelcl_ns", "r6_finevade_twolevelcl", ["legit_drops_by_mitigation", "aw_legit_mbps"]),
    ("r6_finplain_mladv_l1", "r6_finplain_twolevel_l1", ["aw_legit_mbps", "legit_drops_by_mitigation"]),
    ("r6sz_split15_twolevel_l1", "r6sz_split15_fq", ["aw_attack_mbps"]),
    ("r6t_flash_twolevelcl_ns", "r6t_flash_twolevelcl", ["legit_drops_by_mitigation"]),
    ("r6t_flash_mladv_l1", "r6t_flash_twolevelcl", ["legit_drops_by_mitigation"]),
    ("r6t_finplain_mladv_l1", "r6t_finplain_fq", ["aw_legit_mbps", "aw_attack_mbps"]),
]
REP_CELLS = ["flash_twolevel_l1", "finplain_twolevel_l1", "finevade_twolevel_l1", "split15_twolevel_l1",
             "split15_twolevel_ip_l1"]


def load(summary_globs, aw_files):
    rows = defaultdict(dict)
    for g in summary_globs:
        for f in sorted(glob.glob(g)):
            if "scores" in f:
                continue
            for r in csv.DictReader(open(f)):
                rows[r["scenario"]][r["seed"]] = r
    aw = {}
    for f in aw_files:
        for r in csv.DictReader(open(f)):
            aw[(r["scenario"], r["seed"])] = r
    return rows, aw


def vals(rows, aw, s, c):
    if s not in rows:
        raise SystemExit(f"[r6] missing cell {s}")
    out = {}
    for seed, r in rows[s].items():
        v = aw[(s, seed)][c] if c.startswith("aw_") else r[c]
        if v != "":
            out[seed] = float(v)
    return out


def mci(v):
    v = list(v)
    return st.mean(v), (stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v)) if len(v) > 1 else 0.0)


def esr(rows, s):
    return sum(float(r["ids_alerts"]) == 0 for r in rows[s].values()) / len(rows[s])


def main():
    rows, aw = load([R + "lab7_round3_*_summary.csv", R + "lab7_round4_*_summary.csv", R + "lab7_round5_*_summary.csv",
                     R + "lab7_round6_*_summary.csv"],
                    [R + f for f in ("lab7_round3_attackwindow.csv", "lab7_round4_attackwindow.csv",
                                     "lab7_round5_attackwindow.csv", "lab7_round6_attackwindow.csv")])
    print("== 1. confirmation: seeds 1201-1230 (old) vs 1301-1330 (new); mean +- 95% CI, n = 30 each")
    for old, new in OLD.items():
        for s in (old, new):
            if len(rows.get(s, {})) != 30:
                raise SystemExit(f"[r6] cell {s} has {len(rows.get(s, {}))} runs, need 30")
        parts = []
        for c in METRICS:
            (mo, co), (mn, cn) = mci(vals(rows, aw, old, c).values()), mci(vals(rows, aw, new, c).values())
            parts.append(f"{c.replace('aw_', '').replace('legit_drops_by_mitigation', 'drops')} {mo:.2f}+-{co:.2f} -> {mn:.2f}+-{cn:.2f}")
        print(f"  {new:30s} ESR {esr(rows, old):.2f}->{esr(rows, new):.2f} | " + " | ".join(parts))
    print("== paired contrasts on seeds 1301-1330 (A - B)")
    for a, b, cs in CONTRASTS:
        for c in cs:
            x, y = vals(rows, aw, a, c), vals(rows, aw, b, c)
            ks = sorted(set(x) & set(y))
            d = [x[k] - y[k] for k in ks]
            m = st.mean(d)
            if st.pvariance(d) == 0:
                print(f"  {a} vs {b} {c}: identical per seed (diff {m:.2f}) n={len(d)}")
                continue
            sd = st.stdev(d)
            h = stats.t.ppf(0.975, len(d) - 1) * sd / math.sqrt(len(d))
            p = stats.ttest_rel([x[k] for k in ks], [y[k] for k in ks]).pvalue
            print(f"  {a} vs {b} {c}: diff {m:.3f} CI [{m - h:.3f}, {m + h:.3f}] p={p:.3g} d_z={m / sd:.2f} n={len(d)}")
    print("== 2. forest replicates (random_state 1-11), P-abl lambda=1, seeds 1301-1330")
    print("   per model: mean over 30 seeds; across models: mean, SD, min, max (11 models)")
    rep_rows = []
    for cell in REP_CELLS:
        for sfx, tag in (("", "with share"), ("_ns", "no share")):
            per = {}
            for k in range(1, 12):
                s = f"r6_{cell}{sfx}" if k == 1 else f"r6r{k}_{cell}{sfx}"
                if len(rows.get(s, {})) != 30:
                    raise SystemExit(f"[r6] replicate cell {s} has {len(rows.get(s, {}))} runs, need 30")
                per[k] = {c: st.mean(vals(rows, aw, s, c).values()) for c in METRICS}
                per[k]["esr"] = esr(rows, s)
            line = []
            for c in METRICS + ["esr"]:
                v = [per[k][c] for k in per]
                line.append(f"{c.replace('aw_', '').replace('legit_drops_by_mitigation', 'drops')} "
                            f"{st.mean(v):.2f} sd {st.stdev(v):.2f} [{min(v):.2f}, {max(v):.2f}]")
            print(f"  {cell + sfx:28s} ({tag:10s}) " + " | ".join(line))
            print("      per model attack: " + " ".join(f"k{k}={per[k]['aw_attack_mbps']:.2f}" for k in per)
                  + " | drops: " + " ".join(f"k{k}={per[k]['legit_drops_by_mitigation']:.0f}" for k in per))
            rep_rows.append((cell, sfx, per))
    write_tables(rows, aw, rep_rows)


REP_TITLES = {
    "flash_twolevel_l1": "Flash crowd, no attacker",
    "finplain_twolevel_l1": "Attack in crowd, 3$\\times$10",
    "finevade_twolevel_l1": "Evading attack in crowd, 6$\\times$10",
    "split15_twolevel_l1": "Split+mimicry 15$\\times$4, (IP, port) key",
    "split15_twolevel_ip_l1": "Split+mimicry 15$\\times$4, IP key",
}
CONFIRM_ROWS = [  # (new cell, label, group) for the supplementary confirmation table
    ("r6_evade_twolevel_l1", "P-abl ($\\lambda$=1)", "Evasion channel"),
    ("r6_evade_twolevel_ip_l1", "P-abl ($\\lambda$=1, IP key)", "Evasion channel"),
    ("r6_evade_mladv_ip_l1", "B2 ($\\lambda$=1, IP key)", "Evasion channel"),
    ("r6_split15_fq", "FQ", "Split+mimicry 15$\\times$4"),
    ("r6_split15_twolevel_l1", "P-abl ($\\lambda$=1)", "Split+mimicry 15$\\times$4"),
    ("r6_split15_twolevel_l1_ns", "P-abl ($\\lambda$=1, no share)", "Split+mimicry 15$\\times$4"),
    ("r6_split15_twolevel_ip_l1_ns", "P-abl ($\\lambda$=1, IP key, no share)", "Split+mimicry 15$\\times$4"),
    ("r6sz_split15_twolevel_l1", "P-abl ($\\lambda$=1), size spoofing", "Split+mimicry 15$\\times$4"),
    ("r6_finplain_twolevelcl", "P", "Attack in crowd, 3$\\times$10"),
    ("r6_finplain_twolevelcl_ns", "P (no share)", "Attack in crowd, 3$\\times$10"),
    ("r6_finplain_mladv_l1", "B2 ($\\lambda$=1)", "Attack in crowd, 3$\\times$10"),
    ("r6_finevade_twolevelcl", "P", "Evading attack in crowd, 6$\\times$10"),
    ("r6_finevade_twolevelcl_ns", "P (no share)", "Evading attack in crowd, 6$\\times$10"),
    ("r6_flash_twolevelcl", "P", "Flash crowd, no attacker"),
    ("r6t_flash_twolevelcl", "P, TCP users", "Flash crowd, no attacker"),
    ("r6t_flash_twolevelcl_ns", "P (no share), TCP users", "Flash crowd, no attacker"),
    ("r6t_flash_mladv_l1", "B2 ($\\lambda$=1), TCP users", "Flash crowd, no attacker"),
    ("r6t_finplain_fq", "FQ, TCP users", "Attack in crowd, 3$\\times$10"),
    ("r6t_finplain_mladv_l1", "B2 ($\\lambda$=1), TCP users", "Attack in crowd, 3$\\times$10"),
]


def fmt_drops(v):
    return f"{v:,.0f}".replace(",", "{,}")


def write_tables(rows, aw, rep_rows):
    """table7_forest_replicates.tex (main paper) and tableS3_round6_confirm.tex (supplement)."""
    out = ["% Table: forest replicates (random_state 1-11), P-abl lambda=1, seeds 1301-1330; tools/p1_round6_analysis.py",
           "\\begin{tabular}{llrrrr}", "\\toprule",
           "Scenario & Forest & Attack (aw, Mbps) & Range & Legit drops & Range \\\\", "\\midrule"]
    for cell, sfx, per in rep_rows:
        at = [per[k]["aw_attack_mbps"] for k in per]
        dr = [per[k]["legit_drops_by_mitigation"] for k in per]
        name = REP_TITLES[cell] if sfx == "" else ""
        forest = "with share" if sfx == "" else "no share"
        out.append(f"{name} & {forest} & {st.mean(at):.2f} $\\pm$ {st.stdev(at):.2f} & {min(at):.2f}--{max(at):.2f} & "
                   f"{fmt_drops(st.mean(dr))} & {fmt_drops(min(dr))}--{fmt_drops(max(dr))} \\\\")
        if sfx == "_ns" and cell != REP_CELLS[-1]:
            out.append("\\midrule")
    out += ["\\bottomrule", "\\end{tabular}"]
    open(R + "table7_forest_replicates.tex", "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    inv = {v: k for k, v in OLD.items()}
    out = ["% Table S3: round 6 confirmation, seeds 1201-1230 vs 1301-1330 (primary forests); tools/p1_round6_analysis.py",
           "\\begin{tabular}{lrrrrrr}", "\\toprule",
           " & \\multicolumn{3}{c}{Seeds 1201--1230} & \\multicolumn{3}{c}{Seeds 1301--1330} \\\\",
           "Defense & Attack (aw) & Legit (aw) & Drops & Attack (aw) & Legit (aw) & Drops \\\\", "\\midrule"]
    group = None
    for new, label, g in CONFIRM_ROWS:
        if g != group:
            if group is not None:
                out.append("\\midrule")
            out.append(f"\\multicolumn{{7}}{{l}}{{\\textit{{{g}}}}} \\\\")
            group = g
        cells = []
        for s in (inv[new], new):
            cells += [f"{st.mean(vals(rows, aw, s, 'aw_attack_mbps').values()):.2f}",
                      f"{st.mean(vals(rows, aw, s, 'aw_legit_mbps').values()):.2f}",
                      fmt_drops(st.mean(vals(rows, aw, s, 'legit_drops_by_mitigation').values()))]
        out.append(f"{label} & " + " & ".join(cells) + " \\\\")
    out += ["\\bottomrule", "\\end{tabular}"]
    open(R + "tableS3_round6_confirm.tex", "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
