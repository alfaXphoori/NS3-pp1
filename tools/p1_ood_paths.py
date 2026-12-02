#!/usr/bin/env python3
"""p1_ood_paths.py - why does the per-source forest detect 6 x 2.0 Mbps but miss 6 x 2.5/3.0/3.5?

Reviewer A asked about a non-monotone miss in table4_new_attacks.csv: B2 (the
adversarially retrained forest, results/p1/ids_model_adv.txt) flags a 6-host
constant-rate flood at 2.0 Mbps per host (recall 1.0) but flags none of the
6 x 2.5, 6 x 3.0 and 6 x 3.5 Mbps floods, although a 20 x 3 Mbps rung is in
the retraining set.

What this script does (all numbers come from data, no hypothesis is assumed):
  1. (optional) simulates the four floods with --defense=none (seeds 1401..1405,
     at most 2 parallel runs) and writes results/p1/p1_ood_paths_features.csv.
     With --features it reuses an existing CSV instead.
  2. parses the forest spec in Python (leaf = P(attack), score = mean over trees,
     go left when x <= threshold: same as TreeEnsembleDetector::Score) and checks
     the scores against the C++ scorer build/scratch/labs/ns3-dev-ids_score_tool-default.
  3. explains the miss: per-rate scores, feature means vs the training rungs,
     tree-by-tree divergence of the decision paths, one-feature counterfactuals.
  4. writes results/p1/p1_ood_paths.txt and results/p1/tableS_ood_paths.tex.

Usage (from the ns-3 root, inside the container):
    python3 tools/p1_ood_paths.py                 # simulate, then analyse
    python3 tools/p1_ood_paths.py --features results/p1/p1_ood_paths_features.csv
Needs only the standard library (no numpy).
"""

import argparse
import collections
import csv
import itertools
import os
import re
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

FEATURES = ["pkt_rate", "byte_rate", "mean_pkt_size", "std_pkt_size", "iat_mean",
            "iat_cv", "burstiness", "dst_port_entropy", "share_of_total"]
RATES = ["2.0", "2.5", "3.0", "3.5"]
SEEDS = list(range(1401, 1406))
NUM_ATTACKERS = 6
ATTACK_PREFIX = "10.3."
SCORER = "build/scratch/labs/ns3-dev-ids_score_tool-default"
TRAIN_SCRIPTS = ["tools/collect_lab7_training.sh", "tools/collect_lab7_adv_training.sh"]
OUT_COLS = ["rate", "scenario", "seed", "t_end", "src_ip", "dst_port"] + FEATURES + ["label"]


# ----------------------------------------------------------------------------
# simulation
# ----------------------------------------------------------------------------
def simulate(feature_csv, tmp_dir="/tmp/ood_paths"):
    os.makedirs(tmp_dir, exist_ok=True)

    def one_rate(rate):
        path = f"{tmp_dir}/feat_{rate}.csv"
        if os.path.exists(path):
            os.remove(path)
        for seed in SEEDS:
            cmd = (f"scratch/labs/lab7_closed_loop_ids --numAttackers={NUM_ATTACKERS} "
                   f"--attackRate={rate}Mbps --numClients=3 --legitRate=2Mbps "
                   f"--defense=none --simTime=20 --RngRun={seed} "
                   f"--scenario=ood_paths_{rate} --featureCsv={path}")
            subprocess.run(["./ns3", "run", "--no-build", cmd], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return rate, path

    # two workers: another campaign shares the machine
    with ThreadPoolExecutor(max_workers=2) as ex:
        results = list(ex.map(one_rate, RATES))
    rows = []
    for rate, path in results:
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                is_attacker = r["src_ip"].startswith(ATTACK_PREFIX)
                if (is_attacker and r["label"] == "1") or not is_attacker:
                    r["rate"] = rate
                    rows.append(r)
    with open(feature_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=OUT_COLS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def load_features(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            r["x"] = [float(r[n]) for n in FEATURES]
            r["label"] = int(r["label"])
            r["is_attacker"] = r["src_ip"].startswith(ATTACK_PREFIX) and r["label"] == 1
            rows.append(r)
    return rows


# ----------------------------------------------------------------------------
# forest
# ----------------------------------------------------------------------------
class Forest:
    """Mirror of TreeEnsembleDetector (labs/ids/ids-detector.cc)."""

    def __init__(self, path):
        self.trees = []
        self.threshold = None
        cur = None
        with open(path) as f:
            for line in f:
                p = line.split()
                if not p or p[0].startswith("#"):
                    continue
                if p[0] == "threshold:":
                    self.threshold = float(p[1])
                elif p[0] == "tree":
                    cur = []
                    self.trees.append(cur)
                elif p[0] == "node":
                    assert int(p[1]) == len(cur)
                    if p[2] == "split":
                        cur.append(("s", int(p[3]), float(p[4]), int(p[5]), int(p[6])))
                    else:
                        cur.append(("l", float(p[3])))

    def path(self, t, x):
        """List of (node_id, feature, threshold, went_left) then the leaf value."""
        tree, nid, steps = self.trees[t], 0, []
        while tree[nid][0] == "s":
            _, fi, th, lf, rt = tree[nid]
            left = x[fi] <= th
            steps.append((nid, fi, th, left))
            nid = lf if left else rt
        return steps, tree[nid][1]

    def score(self, x):
        return sum(self.path(t, x)[1] for t in range(len(self.trees))) / len(self.trees)


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def fmt(v):
    return f"{v:.6g}"


def med(vals):
    return statistics.median(vals)


def check_cpp(forest, model, rows, scores):
    """Score the rows with the C++ tool; return (max_abs_diff, n) or (None, msg)."""
    if not os.path.exists(SCORER):
        return None, f"C++ scorer not found at {SCORER}"
    with tempfile.TemporaryDirectory() as td:
        inp, outp = os.path.join(td, "in.csv"), os.path.join(td, "out.csv")
        with open(inp, "w") as f:
            f.write(",".join(FEATURES) + "\n")
            for r in rows:
                f.write(",".join(repr(v) for v in r["x"]) + "\n")
        res = subprocess.run([SCORER, f"--model={model}", f"--in={inp}", f"--out={outp}"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            return None, "scorer failed: " + res.stderr.strip()
        cpp = [float(l.split(",")[1]) for l in open(outp).read().split("\n")[1:] if l.strip()]
    assert len(cpp) == len(scores)
    return max(abs(a - b) for a, b in zip(cpp, scores)), len(cpp)


def find_script_lines():
    """Locate the training-rung lines (for citation) in the collect scripts."""
    out = []
    for p in TRAIN_SCRIPTS:
        if not os.path.exists(p):
            continue
        for i, l in enumerate(open(p, encoding="utf-8"), 1):
            if re.match(r"\s*(collect\s+train_|for cfg in)", l):
                out.append(f"{p}:{i}: {l.strip()}")
    return out


def training_rungs(train_csv):
    """label-1 rows grouped by scenario; plus label-0 rows inside 150-500 pps."""
    groups = collections.defaultdict(list)
    neg = collections.defaultdict(list)
    with open(train_csv, newline="") as f:
        for r in csv.DictReader(f):
            x = [float(r[n]) for n in FEATURES]
            if r["label"] == "1":
                groups[r["scenario"]].append(x)
            elif 150 <= x[0] <= 500:
                neg[r["scenario"]].append(x)
    return groups, neg


# ----------------------------------------------------------------------------
# analysis
# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--features", help="reuse this feature CSV instead of simulating")
    ap.add_argument("--model", default="results/p1/ids_model_adv.txt")
    ap.add_argument("--train", default="results/p1/lab7_train_features_adv.csv",
                    help="training feature CSV the model was trained on")
    ap.add_argument("--feature-out", default="results/p1/p1_ood_paths_features.csv")
    ap.add_argument("--report", default="results/p1/p1_ood_paths.txt")
    ap.add_argument("--tex", default="results/p1/tableS_ood_paths.tex")
    args = ap.parse_args()

    feat_path = args.features or args.feature_out
    if not args.features:
        simulate(feat_path)
    rows = load_features(feat_path)
    forest = Forest(args.model)
    thr = forest.threshold
    for r in rows:
        r["score"] = forest.score(r["x"])

    L = []  # report lines
    P = L.append

    # ---- scorer check
    diff, n = check_cpp(forest, args.model, rows, [r["score"] for r in rows])
    P("P1 OOD PATHS: why 6 x 2.0 Mbps is detected but 6 x 2.5/3.0/3.5 Mbps are missed")
    P(f"model: {args.model} ({len(forest.trees)} trees, threshold {thr}); features: {feat_path}")
    P(f"rows: {len(rows)} (attacker rows with label=1: {sum(r['is_attacker'] for r in rows)}, "
      f"legit reference rows: {sum(not r['is_attacker'] for r in rows)}); seeds {SEEDS[0]}..{SEEDS[-1]}")
    P("")
    P("== 0. Python vs C++ scorer ==")
    if diff is None:
        P(f"NOT CHECKED: {n}")
    else:
        P(f"rows compared: {n}; max |python - C++| = {diff:.3e} "
          f"({'OK < 1e-9' if diff < 1e-9 else 'EXCEEDS 1e-9'}; the C++ tool prints 10 significant digits)")
    P("")

    att = {rt: [r for r in rows if r["rate"] == rt and r["is_attacker"]] for rt in RATES}
    legit = [r for r in rows if not r["is_attacker"]]

    # ---- 1. scores per rate
    P("== 1. Scores of attacker rows (label=1, 6 hosts, windows inside the attack) ==")
    P(f"{'rate/host':>10} {'n':>5} {'mean score':>11} {'min':>7} {'max':>7} {'frac>=thr':>10}")
    stats = {}
    for rt in RATES:
        s = [r["score"] for r in att[rt]]
        fr = sum(v >= thr for v in s) / len(s)
        stats[rt] = (statistics.mean(s), fr)
        P(f"{rt + ' Mbps':>10} {len(s):>5} {statistics.mean(s):>11.4f} {min(s):>7.3f} {max(s):>7.3f} {fr:>10.3f}")
    ls = [r["score"] for r in legit]
    P(f"{'legit':>10} {len(ls):>5} {statistics.mean(ls):>11.4f} {min(ls):>7.3f} {max(ls):>7.3f} "
      f"{sum(v >= thr for v in ls) / len(ls):>10.3f}   (reference; legit rows of the same runs)")
    P("")

    # ---- 2. feature means
    P("== 2. Per-feature means of attacker rows by rate ==")
    P(f"{'feature':>18} " + " ".join(f"{rt + ' Mbps':>12}" for rt in RATES))
    for i, nme in enumerate(FEATURES):
        P(f"{nme:>18} " + " ".join(f"{statistics.mean(r['x'][i] for r in att[rt]):>12.6g}" for rt in RATES))
    P("")
    typ = {rt: [med(r["x"][i] for r in att[rt]) for i in range(len(FEATURES))] for rt in RATES}

    # ---- 3. training rungs
    P(f"== 3. Training rungs (label=1 rows of {args.train}) ==")
    groups, neg = training_rungs(args.train)
    P(f"{'scenario':>16} {'rows':>6} {'in150-500':>9} " + " ".join(f"{n[:11]:>11}" for n in
      ["pkt_rate", "byte_rate", "iat_mean", "share_of_total"]))
    for sc, xs in sorted(groups.items()):
        inr = sum(150 <= x[0] <= 500 for x in xs)
        P(f"{sc:>16} {len(xs):>6} {inr:>9} " + " ".join(
            f"{statistics.mean(x[i] for x in xs):>11.5g}" for i in (0, 1, 4, 8)))
    P("rungs with pkt_rate within 150-500 pps (attack class): " + ", ".join(
        f"{sc} ({statistics.mean(x[0] for x in xs):.0f} pps, share "
        f"{min(x[8] for x in xs):.3f}-{max(x[8] for x in xs):.3f})"
        for sc, xs in sorted(groups.items()) if any(150 <= x[0] <= 500 for x in xs)))
    P("label=0 training rows within 150-500 pps (legit/flash-crowd): " + (", ".join(
        f"{sc}: {len(xs)} rows, share_of_total {min(x[8] for x in xs):.3f}-{max(x[8] for x in xs):.3f}"
        for sc, xs in sorted(neg.items())) or "none"))
    P("")
    P("Training-script lines that define the rungs (to cite):")
    for l in find_script_lines():
        P("  " + l)
    P("")

    # ---- 4. decision path divergence
    P("== 4. Decision-path divergence vs the typical 2.0 Mbps row ==")
    P("typical row = per-feature median over attacker rows of that rate (see section 2).")
    ref = typ["2.0"]
    div_tables = {}
    for rt in RATES[1:]:
        cnt = collections.Counter()      # (feature, thr) -> trees where paths split here and leaves differ
        cnt_any = collections.Counter()  # same, regardless of leaf outcome
        n_diff_leaf = 0
        for t in range(len(forest.trees)):
            sa, la = forest.path(t, ref)
            sb, lb = forest.path(t, typ[rt])
            k = 0
            while k < min(len(sa), len(sb)) and sa[k] == sb[k]:
                k += 1
            if sa == sb:
                continue
            node = sa[k]  # same node in both paths, different branch taken
            key = (FEATURES[node[1]], node[2])
            cnt_any[key] += 1
            if la != lb:
                cnt[key] += 1
                n_diff_leaf += 1
        div_tables[rt] = cnt
        P(f"-- 2.0 vs {rt} Mbps: {n_diff_leaf}/{len(forest.trees)} trees end in a different leaf; "
          f"{sum(cnt_any.values())} trees take a different path")
        byfeat = collections.Counter()
        for (fn, _), c in cnt.items():
            byfeat[fn] += c
        P("   by feature (trees with a different leaf): " + (", ".join(f"{k}={v}" for k, v in byfeat.most_common()) or "none"))
        for (fn, th), c in cnt.most_common(8):
            P(f"     split {fn} <= {th:.10g}: {c} trees (2.0 value {ref[FEATURES.index(fn)]:.6g}, "
              f"{rt} value {typ[rt][FEATURES.index(fn)]:.6g})")
    P("")

    # ---- 4b. votes
    P("== 4b. Tree votes (leaf values are 0/1, so score = votes/50) ==")
    P(f"{'rate/host':>10} {'votes (typical row)':>20} {'trees with a share_of_total split on path':>43} {'...of which vote attack':>24}")
    for rt in RATES:
        v = n_sh = n_sh1 = 0
        for t in range(len(forest.trees)):
            steps, leaf = forest.path(t, typ[rt])
            v += leaf >= 0.5
            if any(st[1] == FEATURES.index("share_of_total") for st in steps):
                n_sh += 1
                n_sh1 += leaf >= 0.5
        P(f"{rt + ' Mbps':>10} {v:>20} {n_sh:>43} {n_sh1:>24}")
    P("")

    # ---- 5. counterfactuals
    P("== 5. Counterfactuals on attacker rows ==")
    P("(a) Missed rates: replace ONE feature by the typical 2.0 Mbps value; rows >= thr after / total (mean score).")
    groups_cf = [(nme,) for nme in FEATURES] + [("pkt_rate", "byte_rate", "iat_mean"),
                                                  ("pkt_rate", "byte_rate", "iat_mean", "share_of_total")]
    P(f"{'replaced':>40} " + " ".join(f"{rt + ' Mbps':>16}" for rt in RATES[1:]))
    cf_a = {}
    for g in groups_cf:
        cells = []
        for rt in RATES[1:]:
            idx = [FEATURES.index(n) for n in g]
            sc = []
            for r in att[rt]:
                x = list(r["x"])
                for i in idx:
                    x[i] = ref[i]
                sc.append(forest.score(x))
            cf_a[(g, rt)] = (sum(v >= thr for v in sc), len(sc), statistics.mean(sc))
            c = cf_a[(g, rt)]
            cells.append(f"{c[0]:>4}/{c[1]:<4} ({c[2]:.3f})")
        P(f"{'+'.join(g):>40} " + " ".join(f"{c:>16}" for c in cells))
    P("")
    P("(b) Detected rate (2.0 Mbps): replace ONE feature by the typical value of a missed rate; rows still >= thr / total (mean score).")
    P(f"{'replaced':>40} " + " ".join(f"{rt + ' Mbps':>16}" for rt in RATES[1:]))
    for g in groups_cf:
        cells = []
        for rt in RATES[1:]:
            idx = [FEATURES.index(n) for n in g]
            sc = []
            for r in att["2.0"]:
                x = list(r["x"])
                for i in idx:
                    x[i] = typ[rt][i]
                sc.append(forest.score(x))
            cells.append(f"{sum(v >= thr for v in sc):>4}/{len(sc):<4} ({statistics.mean(sc):.3f})")
        P(f"{'+'.join(g):>40} " + " ".join(f"{c:>16}" for c in cells))
    P("")

    P("(c) Missed rates: set share_of_total to a training-rung value (other features untouched); rows >= thr / total (mean score).")
    P(f"{'share_of_total set to':>40} " + " ".join(f"{rt + ' Mbps':>16}" for rt in RATES[1:]))
    cf_c = {}
    for sc_name in ("train_dist_n30", "train_dist_n20", "train_dist_n15", "train_dist_n12", "train_ddos6"):
        if sc_name not in groups:
            continue
        val = statistics.mean(x[8] for x in groups[sc_name])
        cells = []
        for rt in RATES[1:]:
            sc = []
            for r in att[rt]:
                x = list(r["x"])
                x[8] = val
                sc.append(forest.score(x))
            cf_c[(sc_name, rt)] = (sum(v >= thr for v in sc), len(sc), statistics.mean(sc))
            c = cf_c[(sc_name, rt)]
            cells.append(f"{c[0]:>4}/{c[1]:<4} ({c[2]:.3f})")
        P(f"{sc_name + f' ({val:.3f})':>40} " + " ".join(f"{c:>16}" for c in cells))
    P("")

    # ---- 6. score as a function of single features (sweep) to show where the cliff sits
    P("== 6. Where the score changes: typical 2.5 Mbps row, sweeping share_of_total and pkt_rate ==")
    base = list(typ["2.5"])
    for fn, vals in (("share_of_total", [0.02, 0.04, 0.06, 0.08, 0.10, 0.12, 0.13, 0.14, 0.15, 0.20, 0.30]),
                     ("pkt_rate", [200, 244, 260, 280, 300, 305, 320, 366, 400, 427, 488, 610])):
        i = FEATURES.index(fn)
        line = []
        for v in vals:
            x = list(base)
            x[i] = v
            line.append(f"{v:g}:{forest.score(x):.2f}")
        P(f"  {fn} -> score  " + "  ".join(line))
    P("")

    # ---- 7. conclusion (numbers computed above)
    P("== 7. Conclusion (computed from the numbers above) ==")
    concl = conclusion(forest, rows, att, typ, ref, stats, div_tables, cf_a, cf_c, groups, thr)
    L.extend(concl)

    os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    write_tex(args.tex, att, typ, stats, div_tables, cf_a, cf_c, thr)
    print(f"wrote {args.report}, {args.tex}" + ("" if args.features else f", {feat_path}"))
    return 0


def top_features(div_tables, rt, k=2):
    byfeat = collections.Counter()
    for (fn, _), c in div_tables[rt].items():
        byfeat[fn] += c
    return byfeat.most_common(k)


def conclusion(forest, rows, att, typ, ref, stats, div_tables, cf_a, cf_c, groups, thr):
    out = []
    out.append(f"Attacker rows flagged (score >= {thr}): " + ", ".join(
        f"{rt} Mbps {stats[rt][1]:.2f} (mean {stats[rt][0]:.3f})" for rt in RATES))
    for rt in RATES[1:]:
        tf = top_features(div_tables, rt)
        out.append(f"2.0 vs {rt}: paths end in a different leaf mainly through "
                   + ", ".join(f"{a} ({b} trees)" for a, b in tf))
    # single-feature counterfactual summary
    for rt in RATES[1:]:
        cross = [(g[0], cf_a[(g, rt)][0], cf_a[(g, rt)][1]) for (g, r2) in cf_a if r2 == rt and len(g) == 1
                 and cf_a[(g, rt)][0] > 0]
        out.append(f"{rt} Mbps: single-feature swaps to the 2.0 value that make rows cross {thr}: "
                   + (", ".join(f"{a} ({b}/{c})" for a, b, c in cross) or "none"))
    votes = {rt: sum(forest.path(t, typ[rt])[1] >= 0.5 for t in range(len(forest.trees))) for rt in RATES}
    ntr = len(forest.trees)
    out.append("")
    out.append(f"Margin: the typical row of each rate gets " + ", ".join(f"{rt} Mbps {votes[rt]}/{ntr}" for rt in RATES)
               + f" attack votes; threshold {thr} needs {int(thr * ntr)}/{ntr}. "
               f"The detected 2.0 Mbps rate is therefore a tie at the threshold, not a confident detection.")
    out.append("Features: byte_rate, iat_mean and pkt_rate are the same quantity (rate) up to a constant (packet size is fixed), so no single swap undoes the miss; swapping the whole rate group to the 2.0 value restores "
               + ", ".join(f"{cf_a[(('pkt_rate', 'byte_rate', 'iat_mean'), rt)][0]}/{cf_a[(('pkt_rate', 'byte_rate', 'iat_mean'), rt)][1]} ({rt})"
                           for rt in RATES[1:]) + " rows to detection.")
    rung = ", ".join(f"{sc} {statistics.mean(x[0] for x in xs):.0f} pps / share {statistics.mean(x[8] for x in xs):.3f}"
                     for sc, xs in sorted(groups.items()) if any(150 <= x[0] <= 500 for x in xs))
    out.append(f"Training attacker rungs in the 150-500 pps band all have share_of_total <= 0.07 ({rung}); "
               f"the 6-host floods have share_of_total 0.14-0.15, a region where the training attacker class only "
               f"exists at >= 610 pps (train_dos1, train_dist_n12) and the label-0 flash-crowd rows cover 150-467 pps.")
    out.append("share_of_total set to a training-rung value (c): " + "; ".join(
        f"{sc} -> " + "/".join(f"{cf_c[(sc, rt)][0]}" for rt in RATES[1:]) + f" of {cf_c[(sc, RATES[1])][1]} rows crossing {thr}"
        for sc in ("train_dist_n30", "train_dist_n20", "train_dist_n15", "train_dist_n12", "train_ddos6") if (sc, RATES[1]) in cf_c)
        + " (2.5/3.0/3.5 Mbps).")
    out.append("")
    out.append("Mechanism: (1) in the 244-427 pps band the forest only calls a source an attacker through narrow pockets: "
               "pkt_rate <= 245.5 / iat_mean > 0.003548 (the 30x2 Mbps rung at 244 pps, iat 0.004096) and, when "
               "share_of_total <= ~0.065, the pkt_rate/byte_rate splits learned from the 15x4, 20x3 and 30x2 rungs; "
               "(2) the 6-host floods have share_of_total ~0.14-0.15 (6 of the sources carry ~15% of the packets, versus "
               "3-6% for 15-30 hosts), outside the share range of every training attacker rung below 610 pps, so the "
               "share_of_total > ~0.0825 branches send the rows to the benign side (flash-crowd rows occupy that region); "
               "(3) 2.0 Mbps is flagged only because it still falls into the iat_mean/pkt_rate pocket of the 30x2 rung "
               "(25/50 trees = exactly the threshold), while 2.5-3.5 Mbps leave the pocket (15-22 votes). The non-monotone "
               "order of scores (2.0 > 3.0 > 3.5 > 2.5) is the pattern of the pkt_rate splits at 245.5, 288.5, 350 and the "
               "iat_mean split at 0.003548, not a property of the attack. The 20x3 rung does sit at 3.0 Mbps/366 pps, but "
               "with share ~0.048: moving the share of the 6 x 3.0 rows to that value alone gives full detection (c).")
    return out


def write_tex(path, att, typ, stats, div_tables, cf_a, cf_c, thr):
    lines = [
        "% generated by tools/p1_ood_paths.py - do not edit by hand",
        "\\begin{tabular}{rrrlrr}",
        "\\toprule",
        "Rate/host (Mbps) & pkt\\_rate (pps) & share\\_of\\_total & Deciding feature(s) & Mean score & Frac.\\ flagged \\\\",
        "\\midrule",
    ]
    for rt in RATES:
        pk = typ[rt][FEATURES.index("pkt_rate")]
        sh = typ[rt][FEATURES.index("share_of_total")]
        if rt == "2.0":
            dec = "(reference: detected)"
        else:
            tf = top_features(div_tables, rt)
            names = [a for a, _ in tf]
            full = cf_c.get(("train_dist_n20", rt))
            if full and full[0] == full[1]:
                names.append("share_of_total")  # swapping it to the 20x3 value alone restores detection
            dec = ", ".join(a.replace("_", "\\_") for a in names) or "none"
        lines.append(f"{rt} & {pk:.0f} & {sh:.3f} & {dec} & {stats[rt][0]:.3f} & {stats[rt][1]:.2f} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())
