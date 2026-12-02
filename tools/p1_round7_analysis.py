"""p1_round7_analysis.py - round 7 of paper 1: per-cell statistics and the pre-registered decision rules R7-1..R7-5.

Spec: docs/plans/2026-10-22-p1-round7.md (sections 2-4). 276 cells x 30 seeds (1401-1430), labels
r7_<scenario>_<design> (main), r7v_ (victim, --serverRate=10Mbps), r7t_ (TCP legit users), r7p_ (--profile=1).

Inputs
    <prefix>_*_summary.csv          run summaries (default prefix results/p1/lab7_round7)
    <aw>                            attack-window metrics from tools/attack_window_metrics.py (window 10 < t <= 18 s):
                                    python3 tools/attack_window_metrics.py results/p1/lab7_round7_*_timeseries.csv \
                                        --out results/p1/lab7_round7_attackwindow.csv
    results/p1/lab7_round6_*_summary.csv + results/p1/lab7_round6_attackwindow.csv   (R7-5 only, seeds 1301-1330)

Outputs
    <out-dir>/p1_round7_cells.csv   one row per cell, fixed column contract (COLUMNS below; consumed by the table/figure steps)
    <out-dir>/p1_round7_rules.txt   the rules section alone
    stdout                          everything: per-scenario summaries, then the rules (redirect to p1_round7_analysis.txt)

Definitions (spec section 3)
    CDR_s = 1 - aw_legit_mbps(cell, s) / aw_legit_mbps(reference, s), paired by seed; mean and 95% t-CI half-width.
      Reference: r7_base_none for 3-client scenarios (evade, dist, split15, ood*), r7_flash_none for flash / finplain /
      finevade, r7_flash80_none for the 80-client scenarios. The victim (r7v_) cells deliberately use the same
      unconstrained references, so CDR there measures harm relative to un-attacked, unconstrained service, not
      relative to the 10 Mbps-victim none cell. No TCP base cell was run, so r7t_ cells also use r7_base_none
      (UDP users); this is recorded in the cdr_ref column and flagged in the text output.
    Incremental legit loss vs the none cell of the same variant+scenario, paired by seed:
      legit_rx_pkts(none) - legit_rx_pkts(cell) and legit_loss_pct(cell) - legit_loss_pct(none).
    attack ratio = per seed aw_attack_mbps(cell) / aw_attack_mbps(none of same variant+scenario); mean.
    ESR = fraction of runs with ids_alerts == 0 with a Wilson 95% CI (tools/figstyle.wilson); defined only for designs with
      a detector (blank for none, fq, fqhost, codel, fqnoaqm, fifo10k and the always-on hashlimit hl1, hl4). It is
      computed over all runs of the cell, also in scenarios without attackers (there it is the no-false-alarm rate).
    evaded = 1 if mean recall < 0.5 and mean attack ratio >= 0.9, else 0 (blank for designs without a detector or
      when no none cell / attack ratio exists).
    coverage = in-grid / near-grid / ood per scenario against the training scripts (see COVERAGE).

--allow-partial accepts cells with n != 30 (pilot testing); CIs are 0 when n = 1 and rule verdicts are then meaningless.
Without it, any cell with n != 30 or a primary total other than 276 cells is an error. Optional post-audit addendum cells
(`lab7_round7y_*`, 6 cells) are appended automatically when `--prefix` uses the default round-7 campaign.

Usage (repository root, after the campaign):
    python3 tools/p1_round7_analysis.py > results/p1/p1_round7_analysis.txt
Pilot: python3 tools/p1_round7_analysis.py --prefix scratch/r7_pilot/p --aw scratch/r7_pilot/aw.csv --allow-partial \
    --out-dir scratch/r7_pilot
"""
import argparse
import csv
import glob
import math
import os
import statistics as st
import sys
from collections import defaultdict

import numpy as np
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from figstyle import wilson  # noqa: E402  (matplotlib is imported lazily inside figstyle)

R = "results/p1/"
VARIANT_PREFIX = {"r7": "main", "r7v": "victim", "r7t": "tcp", "r7p": "profile", "r7y": "main"}
VARIANT_ORDER = ["main", "victim", "tcp", "profile"]
SCENARIOS = ["evade", "dist", "split15", "flash", "finplain", "finevade", "base"] + [f"ood{i}" for i in range(1, 11)] \
    + ["flash80", "finplain80", "finevade80"]
S6 = ["evade", "dist", "split15", "flash", "finplain", "finevade"]
OOD = [f"ood{i}" for i in range(1, 11)]
CROWD80 = ["flash80", "finplain80", "finevade80"]
DESIGNS = ["none", "fq", "agg05", "agg1", "aggrl", "aggsig", "hl1", "hl4", "hl1t", "fqhost", "codel", "fqnoaqm", "fifo10k",
           "b2ip", "pablip", "pablport", "pip", "pablipns", "fqb2ip", "fqpablip", "fqpip", "thrbytesip", "thrbytes",
           "pablip1k", "pablip_rs2", "pablip_rs10"]
NO_DETECTOR = {"none", "fq", "fqhost", "codel", "fqnoaqm", "fifo10k", "hl1", "hl4"}
# 3-client scenarios use r7_base_none, flash-crowd scenarios r7_flash_none, 80-client scenarios r7_flash80_none
REF_OF = {s: "r7_base_none" for s in ["evade", "dist", "split15", "base"] + OOD}
REF_OF.update({s: "r7_flash_none" for s in ["flash", "finplain", "finevade"]})
REF_OF.update({s: "r7_flash80_none" for s in CROWD80})

# Training scenarios (hosts x per-host rate, plain unless noted; all with 3 legit clients x 2 Mbps unless noted):
#   tools/collect_lab7_training.sh:65 clean (0 attackers, 3 clients x 2M)   :66 dos1 (1 x 5M)   :67 ddos3 (3 x 10M)
#   :68 ddos6 (6 x 10M)   :69 flash10 (0 attackers, 10 clients x 8M)   :70 flash20 (0 attackers, 20 clients x 8M)
#   tools/collect_lab7_adv_training.sh:58 adversarial grid 15x4, 20x3, 30x2, 12x5 Mbps (plain, no evasion flags)
# None of the training scenarios uses --evadePort / --evadeShape, --portSplit, 80 clients or an attack inside a crowd.
COVERAGE = {
    # 6x10 matches ddos6 (collect_lab7_training.sh:68) but with mimicry flags the training never used -> near-grid
    "evade": "near-grid",
    # 30x2 plain is exactly the adversarial grid point (collect_lab7_adv_training.sh:58, "30:2Mbps") -> in-grid
    "dist": "in-grid",
    # 15x4 matches adv grid (collect_lab7_adv_training.sh:58, "15:4Mbps") but with mimicry flags -> near-grid
    "split15": "near-grid",
    # 20 clients x 8M, no attackers = train_flash20 (collect_lab7_training.sh:70) -> in-grid
    "flash": "in-grid",
    # 3x10 attack (collect_lab7_training.sh:67) and 20x8 crowd (:70) are trained only in separate scenarios -> near-grid
    "finplain": "near-grid",
    # 6x10 mimicry attack (:68 plain only) inside a 20x8 crowd (:70 separately) -> near-grid
    "finevade": "near-grid",
    # 0 attackers, 3 clients x 2M = train_clean (collect_lab7_training.sh:65) -> in-grid
    "base": "in-grid",
    # 25x2.4: neither 25 hosts nor 2.4 Mbps appear (adv grid :58 has 15/20/30/12 hosts; :65-70 have 1/3/6) -> ood
    "ood1": "ood",
    "ood2": "ood",  # same hosts x rate as ood1 (+ mimicry), not in :58 or :65-70 -> ood
    # 8x7.5: neither 8 hosts nor 7.5 Mbps appear in collect_lab7_adv_training.sh:58 or collect_lab7_training.sh:65-70 -> ood
    "ood3": "ood",
    "ood4": "ood",  # same hosts x rate as ood3 (+ mimicry) -> ood
    # 15x4 = adv grid point (collect_lab7_adv_training.sh:58, "15:4Mbps") but with mimicry + proportional port split -> near-grid
    # (the spec lists it as OOD; the rule of this step gives near-grid, reported in the step report)
    "ood5": "near-grid",
    # 30x2 = adv grid point (collect_lab7_adv_training.sh:58, "30:2Mbps") with mimicry + proportional split -> near-grid
    # (the spec lists it as OOD; the rule of this step gives near-grid, reported in the step report)
    "ood6": "near-grid",
    # 100x0.6: 100 hosts and 0.6 Mbps are absent from collect_lab7_adv_training.sh:58 and collect_lab7_training.sh:65-70 -> ood
    "ood7": "ood",
    # 200x0.3: absent from collect_lab7_adv_training.sh:58 and collect_lab7_training.sh:65-70 -> ood
    "ood8": "ood",
    # 6x2.5: 6 hosts only appear at 10 Mbps (collect_lab7_training.sh:68), 2.5 Mbps never -> ood
    "ood9": "ood",
    # 6x3.0: 6 hosts only appear at 10 Mbps (collect_lab7_training.sh:68), 3 Mbps only with 20 hosts (adv :58) -> ood
    "ood10": "ood",
    # 80 clients x 2M: crowd training is 10 and 20 clients x 8M (collect_lab7_training.sh:69-70), never 80 x 2M -> ood
    "flash80": "ood",
    # 3x10 attack (collect_lab7_training.sh:67) inside an 80 x 2M crowd that is not trained (:69-70 are 10/20 x 8M) -> ood
    "finplain80": "ood",
    # 6x10 mimicry (:68 plain) inside an 80 x 2M crowd (:69-70 are 10/20 x 8M) -> ood
    "finevade80": "ood",
}

COLUMNS = ["cell", "variant", "scenario", "design", "n", "aw_legit_mean", "aw_legit_ci", "aw_attack_mean", "aw_attack_ci",
           "delay_bw_mean", "delay_bw_ci", "loss_pct_mean", "cdr_ref", "cdr_mean", "cdr_ci", "inc_loss_pkts_mean",
           "inc_loss_pkts_ci", "inc_loss_pct_mean", "inc_loss_pct_ci", "attack_ratio_mean", "legit_drops_mit_mean",
           "legit_drops_mit_ci", "bg_drops_mit_mean", "legit_drops_queue_mean", "bg_drops_queue_mean",
           "attack_drops_queue_mean", "recall_mean", "esr", "esr_lo", "esr_hi", "evaded", "coverage", "keys_max_mean",
           "score_us_mean"]

# round 7 design -> round 6 design (same design on seeds 1301-1330), R7-5
R6_OF = {"none": "none", "fq": "fq", "aggrl": "aggrl", "b2ip": "mladv_ip_l1", "pablip": "twolevel_ip_l1",
         "pablport": "twolevel_l1"}
S6_ORDER = S6


def load(prefix, aw_file):
    rows = defaultdict(dict)
    files = sorted(f for f in glob.glob(prefix + "_*_summary.csv") if "scores" not in f)
    if not files:
        raise SystemExit(f"[r7] no summary files match {prefix}_*_summary.csv")
    for f in files:
        with open(f, newline="") as fh:
            for r in csv.DictReader(fh):
                rows[r["scenario"]][r["seed"]] = r
    aw = {}
    with open(aw_file, newline="") as fh:
        for r in csv.DictReader(fh):
            aw[(r["scenario"], r["seed"])] = r
    return rows, aw


def parse_label(label):
    pfx, rest = label.split("_", 1)
    if pfx not in VARIANT_PREFIX:
        raise SystemExit(f"[r7] unknown variant prefix in {label}")
    for s in sorted(SCENARIOS, key=len, reverse=True):
        if rest.startswith(s + "_"):
            d = rest[len(s) + 1:]
            if d in DESIGNS:
                return VARIANT_PREFIX[pfx], pfx, s, d
    raise SystemExit(f"[r7] cannot parse scenario/design from {label}")


def vals(rows, aw, cell, col):
    """seed -> float of a summary or aw_ column (blank values skipped)."""
    out = {}
    for seed, r in rows[cell].items():
        v = aw[(cell, seed)][col] if col.startswith("aw_") else r[col]
        if v not in ("", None):
            out[seed] = float(v)
    return out


def mci(v):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def mean_or_nan(v):
    v = list(v)
    return st.mean(v) if v else math.nan


def paired(x, y, f):
    """f(x[k], y[k]) over seeds present in both; NaN results dropped."""
    out = {}
    for k in x.keys() & y.keys():
        v = f(x[k], y[k])
        if not (isinstance(v, float) and math.isnan(v)):
            out[k] = v
    return out


def cdr_by_seed(rows, aw, cell, ref):
    x, y = vals(rows, aw, cell, "aw_legit_mbps"), vals(rows, aw, ref, "aw_legit_mbps")
    return paired(x, y, lambda a, b: 1 - a / b if b != 0 else math.nan)


def g6(x):
    return "" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.8g}"


def cell_row(rows, aw, cell):
    variant, pfx, scen, design = parse_label(cell)
    n = len(rows[cell])
    pre = "r7_" if pfx == "r7y" else f"{pfx}_"
    none = f"{pre}{scen}_none"
    has_none = none in rows
    has_det = design not in NO_DETECTOR
    out = {"cell": cell, "variant": variant, "scenario": scen, "design": design, "n": n}
    for key, col in (("aw_legit", "aw_legit_mbps"), ("aw_attack", "aw_attack_mbps"), ("delay_bw", "aw_legit_delay_bw_ms")):
        m, c = mci(vals(rows, aw, cell, col).values())
        out[key + "_mean"], out[key + "_ci"] = m, c
    out["loss_pct_mean"] = mean_or_nan(vals(rows, aw, cell, "legit_loss_pct").values())
    ref = REF_OF[scen]
    out["cdr_ref"] = "" if variant == "tcp" else ref
    if variant != "tcp" and ref in rows:
        out["cdr_mean"], out["cdr_ci"] = mci(cdr_by_seed(rows, aw, cell, ref).values())
    else:
        out["cdr_mean"] = out["cdr_ci"] = math.nan
    if has_none:
        rx_n, rx_c = vals(rows, aw, none, "legit_rx_pkts"), vals(rows, aw, cell, "legit_rx_pkts")
        out["inc_loss_pkts_mean"], out["inc_loss_pkts_ci"] = mci(paired(rx_n, rx_c, lambda a, b: a - b).values())
        lp_n, lp_c = vals(rows, aw, none, "legit_loss_pct"), vals(rows, aw, cell, "legit_loss_pct")
        out["inc_loss_pct_mean"], out["inc_loss_pct_ci"] = mci(paired(lp_c, lp_n, lambda a, b: a - b).values())
        at_n, at_c = vals(rows, aw, none, "aw_attack_mbps"), vals(rows, aw, cell, "aw_attack_mbps")
        ratio = paired(at_c, at_n, lambda a, b: a / b if b != 0 else math.nan)
        out["attack_ratio_mean"] = mean_or_nan(ratio.values())
    else:
        for k in ("inc_loss_pkts_mean", "inc_loss_pkts_ci", "inc_loss_pct_mean", "inc_loss_pct_ci", "attack_ratio_mean"):
            out[k] = math.nan
    m, c = mci(vals(rows, aw, cell, "legit_drops_by_mitigation").values())
    out["legit_drops_mit_mean"], out["legit_drops_mit_ci"] = m, c
    out["bg_drops_mit_mean"] = mean_or_nan(vals(rows, aw, cell, "bg_drops_by_mitigation").values())
    out["legit_drops_queue_mean"] = mean_or_nan(vals(rows, aw, cell, "legit_drops_by_queue").values())
    out["bg_drops_queue_mean"] = mean_or_nan(vals(rows, aw, cell, "bg_drops_by_queue").values())
    out["attack_drops_queue_mean"] = mean_or_nan(vals(rows, aw, cell, "attack_drops_by_queue").values())
    out["recall_mean"] = mean_or_nan(vals(rows, aw, cell, "recall").values()) if has_det else math.nan
    if has_det:
        al = vals(rows, aw, cell, "ids_alerts")
        k = sum(1 for v in al.values() if v == 0)
        out["esr"] = k / len(al)
        out["esr_lo"], out["esr_hi"] = wilson(k, len(al))
    else:
        out["esr"] = out["esr_lo"] = out["esr_hi"] = math.nan
    ratio_m = out["attack_ratio_mean"]
    if has_det and not math.isnan(ratio_m) and not math.isnan(out["recall_mean"]):
        out["evaded"] = int(out["recall_mean"] < 0.5 and ratio_m >= 0.9)
    else:
        out["evaded"] = None
    out["coverage"] = COVERAGE[scen]
    out["keys_max_mean"] = mean_or_nan(vals(rows, aw, cell, "keys_max").values())
    out["score_us_mean"] = mean_or_nan(vals(rows, aw, cell, "score_us_mean").values())
    return out


def sort_key(label):
    variant, _, scen, design = parse_label(label)
    return VARIANT_ORDER.index(variant), SCENARIOS.index(scen), DESIGNS.index(design)


def diff_ci(d):
    """mean and 95% CI half-width of a list of paired differences (0 half-width when n = 1 or all identical)."""
    return mci(d)


class Out:
    def __init__(self):
        self.rules = []
        self.on = False

    def p(self, s=""):
        print(s)
        if self.on:
            self.rules.append(s)


def paired_cdr_diff(rows, aw, a, b, ref):
    ca, cb = cdr_by_seed(rows, aw, a, ref), cdr_by_seed(rows, aw, b, ref)
    return paired(ca, cb, lambda x, y: x - y)


def fmt_ci(m, h):
    return f"{m:+.4f} [{m - h:+.4f}, {m + h:+.4f}]"


def summaries(o, cells):
    o.p("== per-scenario summary (designs sorted by CDR, ascending = better service); cdr mean +- 95% CI")
    groups = [("S6", S6, "main"), ("OOD", OOD, "main"), ("crowd80", CROWD80, "main"), ("victim", ["evade", "split15", "finplain"], "victim")]
    for gname, scens, variant in groups:
        for s in scens:
            rs = [c for c in cells if c["variant"] == variant and c["scenario"] == s]
            if not rs:
                continue
            note = ""
            if variant == "victim":
                note = " [victim 10 Mbps; CDR vs unconstrained reference " + REF_OF[s] + "]"
            o.p(f"-- {gname} {variant}/{s} (coverage {COVERAGE[s]}, ref {REF_OF[s]}){note}")
            rs.sort(key=lambda c: (math.isnan(c["cdr_mean"]), c["cdr_mean"]))
            for c in rs:
                e = "" if math.isnan(c["esr"]) else f" ESR {c['esr']:.2f}"
                ev = "" if c["evaded"] is None else f" evaded={c['evaded']}"
                ar = "" if math.isnan(c["attack_ratio_mean"]) else f" atk_ratio {c['attack_ratio_mean']:.3f}"
                o.p(f"   {c['design']:11s} n={c['n']:2d} CDR {c['cdr_mean']:.3f}+-{c['cdr_ci']:.3f} legit {c['aw_legit_mean']:.3f} "
                    f"attack {c['aw_attack_mean']:.3f}{ar} drops_mit {c['legit_drops_mit_mean']:.1f}{e}{ev}")
    tcp = [c for c in cells if c["variant"] == "tcp"]
    if tcp:
        o.p("-- tcp variant: no TCP base was run; CDR uses the UDP reference r7_base_none (not comparable to a TCP baseline)")
        for c in tcp:
            o.p(f"   {c['design']:11s} n={c['n']:2d} CDR {c['cdr_mean']:.3f}+-{c['cdr_ci']:.3f} legit {c['aw_legit_mean']:.3f} "
                f"attack {c['aw_attack_mean']:.3f}")


def rule1(o, rows, aw, partial):
    o.p("== R7-1 host-fair vs attribution: paired CDR difference (fq_host - pablip), per S6 scenario")
    cnt = 0
    for s in S6:
        a, b = f"r7_{s}_fqhost", f"r7_{s}_pablip"
        if a not in rows or b not in rows:
            o.p(f"   {s}: missing cells")
            continue
        d = list(paired_cdr_diff(rows, aw, a, b, REF_OF[s]).values())
        m, h = diff_ci(d)
        ok = m + h <= 0.02
        cnt += ok
        o.p(f"   {s:9s} diff {fmt_ci(m, h)} n={len(d)} upper<=0.02: {'yes' if ok else 'no'}")
    o.p(f"   scenarios with CI upper bound <= 0.02: {cnt}/6 (need >= 4)")
    o.p(f"R7-1 verdict: {'PASS' if cnt >= 4 else 'FAIL'}")


def rule2(o, rows):
    forests = [("pablip", "primary"), ("pablip_rs2", "rs2"), ("pablip_rs10", "rs10")]
    scens = ["ood2", "ood4", "ood5", "ood6", "ood7", "ood8"]
    o.p("== R7-2 OOD mimicry: ESR matrix (forest fails a scenario if ESR >= 0.5)")
    o.p("   " + f"{'forest':9s}" + "".join(f"{s:>8s}" for s in scens) + "   fails")
    allpass = True
    for d, name in forests:
        line, fails = "", 0
        for s in scens:
            c = f"r7_{s}_{d}"
            if c not in rows:
                line += f"{'n/a':>8s}"
                continue
            al = [float(r["ids_alerts"]) for r in rows[c].values()]
            e = sum(v == 0 for v in al) / len(al)
            fails += e >= 0.5
            line += f"{e:8.2f}"
        allpass &= fails >= 3
        o.p(f"   {name:9s}" + line + f"   {fails}/6")
    o.p(f"R7-2 verdict: {'PASS (C2 must be reworded)' if allpass else 'FAIL (C2 wording stands)'}")


def rule3(o, rows, aw):
    o.p("== R7-3 victim capacity: paired CDR differences (pablip - X) on r7v cells, 95% CI")
    cnt = 0
    for s in ["evade", "split15", "finplain"]:
        a, f, h = f"r7v_{s}_pablip", f"r7v_{s}_fq", f"r7v_{s}_fqhost"
        if not all(c in rows for c in (a, f, h)):
            o.p(f"   {s}: missing cells")
            continue
        m1, h1 = diff_ci(list(paired_cdr_diff(rows, aw, a, f, REF_OF[s]).values()))
        m2, h2 = diff_ci(list(paired_cdr_diff(rows, aw, a, h, REF_OF[s]).values()))
        ok = (m1 + h1 < 0) and (m2 + h2 < 0)
        cnt += ok
        o.p(f"   {s:8s} pablip-fq {fmt_ci(m1, h1)} | pablip-fqhost {fmt_ci(m2, h2)} | both below 0: {'yes' if ok else 'no'}")
    o.p(f"   scenarios counted: {cnt}/3 (need >= 2)")
    o.p(f"R7-3 verdict: {'PASS' if cnt >= 2 else 'FAIL'}")


def rule4(o, rows, aw):
    o.p("== R7-4 crowd80: legit_drops_by_mitigation on r7_flash80 (mean, 95% CI)")
    hit = False
    for d in ("pip", "pablip"):
        c = f"r7_flash80_{d}"
        if c not in rows:
            o.p(f"   {d}: missing cell")
            continue
        m, h = mci(vals(rows, aw, c, "legit_drops_by_mitigation").values())
        ex = m > 0 and m - h > 0
        hit |= ex
        o.p(f"   {d:7s} mean {m:.2f} CI [{m - h:.2f}, {m + h:.2f}] excludes 0 with mean > 0: {'yes' if ex else 'no'}")
    o.p(f"R7-4 verdict: {'PASS (flash-crowd claim restricted to 20 users x 4 load)' if hit else 'FAIL (claim not restricted)'}")


def rule5(o, rows, aw, r6rows, r6aw):
    o.p("== R7-5 replication: refs cells vs same design on seeds 1301-1330 (Welch across blocks); p < 0.05 listed")
    listed, tested, omitted = 0, 0, 0
    for s in S6_ORDER:
        for d7, d6 in R6_OF.items():
            c7, c6 = f"r7_{s}_{d7}", f"r6_{s}_{d6}"
            if c7 not in rows or c6 not in r6rows:
                continue
            for col in ("aw_attack_mbps", "aw_legit_mbps"):
                x, y = list(vals(rows, aw, c7, col).values()), list(vals(r6rows, r6aw, c6, col).values())
                if len(x) < 2 or len(y) < 2:
                    p = math.nan
                else:
                    with np.errstate(all="ignore"):
                        p = float(stats.ttest_ind(x, y, equal_var=False).pvalue)
                if math.isnan(p):
                    omitted += 1
                    continue
                tested += 1
                if p < 0.05:
                    listed += 1
                    o.p(f"   {c7} vs {c6} {col}: round7 {st.mean(x):.3f} (n={len(x)}) round6 {st.mean(y):.3f} (n={len(y)}) "
                        f"diff {st.mean(x) - st.mean(y):+.3f} p={p:.3g}")
    o.p(f"   tests run: {tested} ({omitted} zero-variance attacker-free pairs omitted); significant (p < 0.05): {listed}")
    o.p("R7-5 (descriptive; not used to choose hypotheses): significant differences listed above")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", default=R + "lab7_round7")
    ap.add_argument("--aw", default=R + "lab7_round7_attackwindow.csv")
    ap.add_argument("--thrip-prefix", default=None, help="optional thrip addendum summary prefix (default: lab7_round7y when using default --prefix)")
    ap.add_argument("--thrip-aw", default=None, help="optional thrip addendum attack-window CSV")
    ap.add_argument("--out-dir", default=R)
    ap.add_argument("--allow-partial", action="store_true", help="accept cells with n != 30 (pilot testing)")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    rows, aw = load(a.prefix, a.aw)
    labels = sorted(rows, key=sort_key)
    bad = [(c, len(rows[c])) for c in labels if len(rows[c]) != 30]
    if bad and not a.allow_partial:
        raise SystemExit("[r7] cells with n != 30: " + ", ".join(f"{c} (n={n})" for c, n in bad[:10]))
    if len(labels) != 276:
        msg = f"[r7] expected 276 cells, found {len(labels)}"
        if not a.allow_partial:
            raise SystemExit(msg)
        print(msg, file=sys.stderr)
    for c in labels:
        for seed in rows[c]:
            if (c, seed) not in aw:
                raise SystemExit(f"[r7] attack-window row missing for {c} seed {seed}")
    for c in labels:
        ref = REF_OF[parse_label(c)[2]]
        if ref not in rows and not a.allow_partial:
            raise SystemExit(f"[r7] reference cell {ref} missing (needed by {c})")

    cells = [cell_row(rows, aw, c) for c in labels]
    out_labels = list(labels)
    thrip_pfx = a.thrip_prefix if a.thrip_prefix is not None else (R + "lab7_round7y" if a.prefix == R + "lab7_round7" else "")
    thrip_aw = a.thrip_aw if a.thrip_aw is not None else (R + "lab7_round7y_attackwindow.csv" if thrip_pfx else "")
    if thrip_pfx and glob.glob(thrip_pfx + "_*_summary.csv") and os.path.exists(thrip_aw):
        ry, awy = load(thrip_pfx, thrip_aw)
        y_labels = sorted(ry, key=sort_key)
        bad_y = [(c, len(ry[c])) for c in y_labels if len(ry[c]) != 30]
        if bad_y and not a.allow_partial:
            raise SystemExit("[r7] thrip cells with n != 30: " + ", ".join(f"{c} (n={n})" for c, n in bad_y[:10]))
        all_rows = defaultdict(dict, {k: dict(v) for k, v in rows.items()})
        all_aw = dict(aw)
        all_rows.update(ry)
        all_aw.update(awy)
        for c in y_labels:
            for seed in ry[c]:
                if (c, seed) not in awy:
                    raise SystemExit(f"[r7] attack-window row missing for {c} seed {seed}")
            ref = REF_OF[parse_label(c)[2]]
            if ref not in all_rows and not a.allow_partial:
                raise SystemExit(f"[r7] reference cell {ref} missing (needed by {c})")
            cells.append(cell_row(all_rows, all_aw, c))
        out_labels.extend(y_labels)

    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, "p1_round7_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(COLUMNS)
        for c in cells:
            w.writerow([c[k] if k in ("cell", "variant", "scenario", "design", "n", "cdr_ref", "coverage")
                        else (g6(c[k]) if k != "evaded" else ("" if c[k] is None else c[k])) for k in COLUMNS])

    o = Out()
    o.p(f"== p1_round7_analysis: {len(out_labels)} cells ({len(labels)} primary + {len(out_labels) - len(labels)} thrip), prefix {a.prefix}, n per cell "
        f"{sorted(set(len(rows[c]) for c in labels))}{' (PARTIAL)' if a.allow_partial else ''}")
    o.p("   coverage: " + ", ".join(f"{s}={COVERAGE[s]}" for s in SCENARIOS))
    summaries(o, cells)
    o.p()
    o.on = True
    o.p("=" * 78)
    o.p("DECISION RULES (spec section 4, fixed before the campaign)")
    rule1(o, rows, aw, a.allow_partial)
    o.p()
    rule2(o, rows)
    o.p()
    rule3(o, rows, aw)
    o.p()
    rule4(o, rows, aw)
    o.p()
    r6files = glob.glob(R + "lab7_round6_*_summary.csv")
    r6aw_file = R + "lab7_round6_attackwindow.csv"
    if r6files and os.path.exists(r6aw_file):
        r6rows, r6aw = load(R + "lab7_round6", r6aw_file)
        rule5(o, rows, aw, r6rows, r6aw)
    else:
        o.p("== R7-5: round-6 files not found; skipped")
    with open(os.path.join(a.out_dir, "p1_round7_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.rules) + "\n")


if __name__ == "__main__":
    main()
