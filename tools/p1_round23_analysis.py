"""p1_round23_analysis.py - round 23 of paper 1: per-cell statistics, rules R23-1 to R23-8, reported items, Holm.

Spec: docs/plans/2026-12-08-p1-round23.md (sections 3-4). 134 cells x 30 seeds (3001-3030); runner tools/run_p1_round23.sh.
Adapted from tools/p1_round22_analysis.py (same CDR, paired-by-seed contrasts, W_s^0.02, Holm machinery, vocabulary).
Labels r23<g>_<pop><flood>_<design> (pop u|v). Design suffixes: g = --flowspecScope=global; rl = --flowspecAction=rate
--flowspecRate=2.5Mbps; _nN = --telemetrySample=N.
    group w (4:3:2:1 users and attackers over four access routers; sim 40 s; window (10, 18]):
        {u,v}base: none fsany_{S,Q,Qg,Qrl,Qgrl,H,Hg}; {u,v}x{dist,split15}: none fqhost fsany_{S,Q,Qg,Qrl,H,Hg} fsanyfq_{H,Hg}   56
    group c (attackers 7:1:1:1; sim 40 s; window (10, 18]):
        {u,v}base: none fsany_{P,Pg}; {u,v}x{dist,split15}: none fsany_{S,P,Pg,Q,Qg} fsanyfq_{P,Pg}                           38
    group s (dumbbell, attack 10-40 s, sim 62 s; window (10, 40]; as round 22 group t):
        {u,v}x{base,distz}: none fsany_{n1,n10,n30,n100,n300,n1000,n3000,n100rl,n1000rl}                                      40
CDR reference of every cell: r23<g>_<pop>base_none of the same group, same seed.

Inputs: <prefix>_*_summary.csv + matching _timeseries.csv (default prefix results/p1/lab7_round23; per-job files
lab7_round23_b<k>_<g>_*), or with --aw-csv a committed attack-window file (lab7_round23_attackwindow.csv; it carries the per-run
summary figures legit_throughput_mbps, legit_drops_by_mitigation, mitigation_drops, legit_tx_pkts and sim_time, so the output is
identical). --selfcheck: expected labels vs the runner's DRYRUN labels (134) and 30 seeds 3001-3030 per label under --prefix.
Outputs (--out-dir): p1_round23_cells.csv, p1_round23_rules.txt, p1_round23_holm.txt, lab7_round23_attackwindow.csv (when computed
from time series).

Rules (plan section 4); each contrast tested one-sided in the stated mode, all in one Holm family (familywise 0.025):
    R23-1 c {u,v}x{dist,split15}: fsany_Pg - fsany_P upper < -0.02 [sup], all 4.
    R23-2 same 4 sets: fsany_Pg - fsany_S upper <= +0.02 [ni].
    R23-3 w {u,v}x{dist,split15}: fsany_Hg - fsany_H upper <= +0.02 [ni], all 4.
    R23-4 w vbase: fsany_Qg - none lower > +0.02 [gt02].
    R23-5 w vbase: (a) fsany_Qrl - none upper <= +0.02 [ni]; (b) fsany_Qrl - fsany_Q upper < -0.02 [sup].
    R23-6 s vbase: (a) fsany_n1000rl - none upper <= +0.02 [ni]; (b) fsany_n1000rl - fsany_n1000 upper < -0.02 [sup].
    R23-7 s vbase: fsany_n1, n10, n30 each - none upper <= +0.02 [ni]; fsany_n1000, n3000 each - none lower > +0.02 [gt02]; all 5.
    R23-8 s udistz, vdistz: fsany_n100rl - fsany_n100 upper <= +0.02 [ni].
Reported (not registered): per-cell CDR and whole-run loss, runs with legit_drops_by_mitigation > 0; fsany_Qg - fsany_Q (w),
fsany_Hg - fsany_S (w), fsanyfq_Hg - fsanyfq_H (w), fsanyfq_Pg - fsanyfq_P (c); the s sampling table; W_s^0.02 per set.
"""
import argparse
import csv
import glob
import math
import os
import statistics as st
import subprocess
import sys
from collections import defaultdict

from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402

SEEDS = list(range(3001, 3031))
WIN_HI = 18.0
WIN_HI_S = 40.0
MARGIN = 0.02
ALPHA = 0.025
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac", "capped05_legit_mbps", "capped2_legit_mbps",
           "legit_throughput_mbps", "legit_drops_by_mitigation", "mitigation_drops", "legit_tx_pkts", "sim_time"]
SUMMARY_KEYS = ["legit_throughput_mbps", "legit_drops_by_mitigation", "mitigation_drops", "legit_tx_pkts",
                "sim_time"]   # copied from the summary rows
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps", "cdr05": "capped05_legit_mbps", "cdr2": "capped2_legit_mbps",
            "wloss": "legit_throughput_mbps"}
DEN_COL = {"cdr05": "aw_legit_mbps", "cdr2": "aw_legit_mbps"}      # capped CDR: denominator = reference's uncapped window mean
DROPS = "legit_drops_by_mitigation"
MDROPS = "mitigation_drops"
GROUPS = "wcs"
N_EXPECTED = 134
SAMPLE_NS = [1, 10, 30, 100, 300, 1000, 3000]

POPS = ["u", "v"]
X_FLOODS = ["dist", "split15"]                  # attack sets of groups w and c
W_B_DES = ["none", "fsany_S", "fsany_Q", "fsany_Qg", "fsany_Qrl", "fsany_Qgrl", "fsany_H", "fsany_Hg"]
W_DES = ["none", "fqhost", "fsany_S", "fsany_Q", "fsany_Qg", "fsany_Qrl", "fsany_H", "fsany_Hg", "fsanyfq_H", "fsanyfq_Hg"]
C_B_DES = ["none", "fsany_P", "fsany_Pg"]
C_DES = ["none", "fsany_S", "fsany_P", "fsany_Pg", "fsany_Q", "fsany_Qg", "fsanyfq_P", "fsanyfq_Pg"]
S_DES = ["none"] + [f"fsany_n{n}" for n in SAMPLE_NS] + ["fsany_n100rl", "fsany_n1000rl"]
S_FLOODS = ["base", "distz"]

META = {}          # label -> {g, pop, flood, design}
EXPECTED = []      # labels in runner order
DESIGNS = defaultdict(list)    # (g, flood) -> designs in runner order (all pops)


def lab(g, pop, flood, d):
    """Label of a cell (users alone: flood 'base')."""
    return f"r23{g}_{pop}{flood}_{d}"


def ref_label(label):
    return f"r23{META[label]['g']}_{META[label]['pop']}base_none"


def _add(g, pop, flood, d):
    label = lab(g, pop, flood, d)
    META[label] = {"g": g, "pop": pop, "flood": flood, "design": d}
    EXPECTED.append(label)
    if d not in DESIGNS[(g, flood)]:
        DESIGNS[(g, flood)].append(d)


def _build():
    for p in POPS:                                         # group w, runner order
        for d in W_B_DES:
            _add("w", p, "base", d)
        for f in X_FLOODS:
            for d in W_DES:
                _add("w", p, f, d)
    for p in POPS:                                         # group c
        for d in C_B_DES:
            _add("c", p, "base", d)
        for f in X_FLOODS:
            for d in C_DES:
                _add("c", p, f, d)
    for p in POPS:                                         # group s
        for f in S_FLOODS:
            for d in S_DES:
                _add("s", p, f, d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    return ref_label(label)


def win_hi(label):
    """Attack-window upper edge (s): 40 in group s, 18 in groups w and c."""
    return WIN_HI_S if META[label]["g"] == "s" else WIN_HI


def xsets():
    """[(pop, flood)] of the attack sets of groups w and c."""
    return [(p, f) for p in POPS for f in X_FLOODS]


def sname(p, f):
    return f"{p}{f}"


def group_sets(g):
    """[(pop, flood)] of every set of a group, in runner order."""
    seen = []
    for l in EXPECTED:
        m = META[l]
        if m["g"] == g and (m["pop"], m["flood"]) not in seen:
            seen.append((m["pop"], m["flood"]))
    return seen


def runner_labels(group):
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round23.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round23.sh")
    if not os.path.exists(sh):
        return None
    env = dict(os.environ, GROUP=group, DRYRUN="1")
    for bash in ("C:/Program Files/Git/bin/bash.exe", "bash"):
        try:
            out = subprocess.run([bash, sh], env=env, capture_output=True, text=True, check=True).stdout
            break
        except (OSError, subprocess.CalledProcessError):
            continue
    else:
        return None
    return [ln for ln in out.splitlines() if ln and not ln.startswith(" ") and not ln.startswith("[")]


def selfcheck(prefix):
    """Labels vs runner DRYRUN labels (134), then 30 seeds 3001-3030 per label in the summary files under `prefix`."""
    exp_by = defaultdict(list)
    for l in EXPECTED:
        exp_by[META[l]["g"]].append(l)
    ok = True
    for g in GROUPS:
        got = runner_labels(g)
        if got is None:
            print(f"[selfcheck] group {g}: runner tools/run_p1_round23.sh missing or not executable here; "
                  f"expected {len(exp_by[g])} labels listed explicitly")
            ok = False
            continue
        same = got == exp_by[g]
        same_set = sorted(got) == sorted(exp_by[g])
        ok &= same
        print(f"[selfcheck] group {g}: runner {len(got)} labels, expected_cells {len(exp_by[g])}, "
              f"{'identical (same order)' if same else ('same set, DIFFERENT ORDER' if same_set else 'DIFFERENT')}")
        if not same_set:
            print("   only in runner:", sorted(set(got) - set(exp_by[g]))[:10], " only in analysis:",
                  sorted(set(exp_by[g]) - set(got))[:10])
    n_ok = len(EXPECTED) == N_EXPECTED and len(set(EXPECTED)) == N_EXPECTED
    print(f"[selfcheck] total expected cells {len(EXPECTED)} ({len(set(EXPECTED))} distinct); "
          + ("OK" if ok and n_ok else "MISMATCH"))
    ok &= n_ok
    files = sorted(glob.glob(prefix + "_*_summary.csv"))
    seeds = defaultdict(list)
    for f in files:
        with open(f, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if r["scenario"] in META:
                    seeds[r["scenario"]].append(int(r["seed"]))
    bad = []
    for l in EXPECTED:
        s = seeds.get(l, [])
        if sorted(set(s)) != SEEDS:
            bad.append(f"{l}: {len(set(s))} distinct seeds" + (f" ({len(s) - len(set(s))} duplicate rows)" if len(s) != len(set(s)) else ""))
    print(f"[selfcheck] seeds under {prefix}_*_summary.csv ({len(files)} files): "
          + ("all 134 cells have exactly seeds 3001-3030" if not bad else f"{len(bad)} of {len(EXPECTED)} cells FAIL"))
    for b in bad[:20]:
        print("   FAIL", b)
    return ok and not bad


def fmean(v):
    v = list(v)
    return st.fmean(v) if v else None


def capped_mean(bins, ref_bins, width):
    """Mean over blocks of min(block mean of the run, block mean of the reference), blocks of `width` 0.5 s bins aligned to the
    window start (bin (10, 10.5] is index 0). None when no bin has a reference."""
    run, ref = defaultdict(list), defaultdict(list)
    for b in bins:
        k = round((b[0] - AWM.WIN_LO) / 0.5) - 1
        if round(b[0], 6) in ref_bins:
            run[k // width].append(b[1])
            ref[k // width].append(ref_bins[round(b[0], 6)])
    if not run:
        return None
    return st.fmean(min(st.fmean(run[k]), st.fmean(ref[k])) for k in sorted(run))


def compute_aw(bins, ref_bins):
    """Attack-window metrics of one run from its window bins [(t, legit, attack, delay, goodput|None)]."""
    lm = [b[1] for b in bins]
    dl = [b[3] for b in bins if b[1] > 0]
    gp = [b[4] for b in bins]
    out = {
        "aw_legit_mbps": fmean(lm),
        "aw_attack_mbps": fmean(b[2] for b in bins),
        "aw_legit_delay_ms": fmean(dl),
        "aw_legit_goodput_mbps": fmean(gp) if gp and all(g is not None for g in gp) else None,
        "onset_legit_mbps": fmean(b[1] for b in bins if AWM.in_window(b[0], AWM.WIN_LO, 12.0)),
        "steady_legit_mbps": fmean(b[1] for b in bins if b[0] > 12.0 + AWM.EPS),
        "outage_frac": None, "capped05_legit_mbps": None, "capped2_legit_mbps": None,
    }
    if ref_bins is not None:
        matched = [(b[1], ref_bins[round(b[0], 6)]) for b in bins if round(b[0], 6) in ref_bins]
        if matched:
            out["outage_frac"] = sum(1 for x, r in matched if x < 0.5 * r) / len(matched)
        out["capped05_legit_mbps"] = capped_mean(bins, ref_bins, 1)
        out["capped2_legit_mbps"] = capped_mean(bins, ref_bins, 4)
    return out


def _num(v):
    return float(v) if v not in (None, "") else None


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r23] no summary files match {prefix}_*_summary.csv")
        exp = set(EXPECTED)
        sd = set(SEEDS)
        self.rows = defaultdict(dict)
        self.aw = {}
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    if r["scenario"] in exp and int(r["seed"]) in sd:
                        self.rows[r["scenario"]][int(r["seed"])] = r
        if aw_csv:
            with open(aw_csv, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    if r["scenario"] in exp and int(r["seed"]) in sd:
                        self.aw[(r["scenario"], int(r["seed"]))] = {k: _num(r.get(k, "")) for k in AW_KEYS}
            if not files:  # committed attack-window file only: its rows define which runs exist
                for (l, s), r in self.aw.items():
                    self.rows[l][s] = r
        else:
            bins = defaultdict(list)
            for f in files:
                with open(f, newline="", encoding="utf-8") as fh:
                    labels = {r["scenario"] for r in csv.DictReader(fh)} & exp
                with open(f.replace("_summary.csv", "_timeseries.csv"), newline="", encoding="utf-8") as fh:
                    for r in csv.DictReader(fh):
                        l = r["scenario"]
                        if l not in labels or int(r["seed"]) not in sd:
                            continue
                        t = float(r["time_s"])
                        if not AWM.in_window(t, AWM.WIN_LO, win_hi(l)):
                            continue
                        g = r.get("legit_goodput_mbps")
                        bins[(l, int(r["seed"]))].append(
                            (t, float(r["legit_mbps"]), float(r["attack_mbps"]), float(r["legit_delay_ms"]),
                             float(g) if g not in (None, "") else None))
            self.bins = bins
            refmap = {}
            for (l, s), b in bins.items():
                if l == ref_of(l):
                    refmap[(l, s)] = {round(x[0], 6): x[1] for x in b}
            for (l, s), b in bins.items():
                b.sort()
                self.aw[(l, s)] = compute_aw(b, refmap.get((ref_of(l), s)))
                row = self.rows.get(l, {}).get(s)          # per-run summary figures travel with the attack-window row
                for k in SUMMARY_KEYS:
                    self.aw[(l, s)][k] = _num(row.get(k, "")) if row else None
        self._col, self._met, self._ok = {}, {}, {}

    def complete(self, label):
        """True iff the cell has all 30 seeds, each with an attack-window row."""
        if label not in self._ok:
            have = self.rows.get(label, {})
            self._ok[label] = all(s in have and (label, s) in self.aw for s in SEEDS)
        return self._ok[label]

    def ok(self, label):
        return self.complete(label) and self.complete(ref_of(label))

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows.get(label, {}).items():
                if name in AW_KEYS:
                    if (label, seed) not in self.aw:
                        continue
                    v = self.aw[(label, seed)][name]
                else:
                    v = r.get(name)
                if v not in ("", None) and not (isinstance(v, float) and math.isnan(v)):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def metric(self, label, kind):
        """{seed: value}: CDR variants (1 - x/x_ref; 'wloss' = whole-run loss), raw outage_frac ('outage') or raw delay ('delay')."""
        key = (label, kind)
        if key not in self._met:
            if kind == "outage":
                self._met[key] = self.col(label, "outage_frac")
            elif kind == "delay":
                self._met[key] = self.col(label, "aw_legit_delay_ms")
            else:
                c = KIND_COL[kind]
                a, b = self.col(label, c), self.col(ref_of(label), DEN_COL.get(kind, c))
                self._met[key] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._met[key]


# ---------------------------------------------------------------- statistics and vocabulary
def mci(v, q=0.975):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(q, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def _p1(diffs, null, alt):
    n = len(diffs)
    if n < 2:
        return 1.0
    m, sd = st.mean(diffs), st.stdev(diffs)
    x = m - null
    if sd == 0:
        if x == 0:
            return 1.0
        return 0.0 if (alt == "two" or (alt == "less") == (x < 0)) else 1.0
    t = x / (sd / math.sqrt(n))
    if alt == "two":
        return float(2 * stats.t.sf(abs(t), n - 1))
    return float(stats.t.cdf(t, n - 1) if alt == "less" else stats.t.sf(t, n - 1))


# mode -> (null, alternative)
CLAIM = {"ni": (MARGIN, "less"), "gt02": (MARGIN, "greater"), "gtm02": (-MARGIN, "greater"), "sup": (-MARGIN, "less"),
         "tost": (None, "tost")}
CLAIM_TXT = {"ni": ("membership in W_s^0.02 / non-inferiority", "H0 delta >= +0.02", "less"),
             "gt02": ("exclusion from W_s^0.02 / lower bound > +0.02", "H0 delta <= +0.02", "greater"),
             "gtm02": ("does not beat (lower bound > -0.02)", "H0 delta <= -0.02", "greater"),
             "sup": ("beats", "H0 delta >= -0.02", "less"),
             "tost": ("equal", "H0 delta >= +0.02 or delta <= -0.02 (larger one-sided p)", "tost")}


def pval(diffs, mode):
    """p of the claim test `mode` (see module docstring)."""
    null, alt = CLAIM[mode]
    if alt == "tost":
        return max(_p1(diffs, MARGIN, "less"), _p1(diffs, -MARGIN, "greater"))
    return _p1(diffs, null, alt)


def canon(kind, vec, mode):
    """Key of the tested hypothesis; a vector and its exact negation give the same test (null and direction flip)."""
    null, alt = CLAIM[mode]
    neg = tuple(-x for x in vec)
    if alt == "tost":
        return (kind, alt, min(vec, neg))
    flip = {"less": "greater", "greater": "less"}[alt]
    return (kind,) + min((alt, null, vec), (flip, -null, neg), key=lambda t: (t[2], t[0], t[1]))


def contrast(diffs):
    n = len(diffs)
    m, h = mci(diffs)
    _, h90 = mci(diffs, 0.95)
    return {"n": n, "m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90, "diffs": list(diffs)}


def vocab(r):
    """The one classification of a contrast A - B (plan section 4)."""
    if r is None:
        return "n/a"
    if r["hi"] < -MARGIN:
        return "beats"
    if r["lo"] > MARGIN:
        return "beaten"
    if r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN:
        return "equal"
    if r["hi"] < 0:
        return "better"
    if r["lo"] > 0:
        return "worse"
    return "inconclusive"


def noninf(r):
    """Non-inferior (A to B at margin 0.02): upper bound of A - B <= +0.02."""
    return r is not None and r["hi"] <= MARGIN


def fmt(r, mode=None):
    """Estimate [CI]; with a mode also the p of the claim test the rule states for it."""
    if r is None:
        return "n/a (metric unavailable, e.g. no goodput column)"
    s = f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}]"
    if mode:
        s += f" p[{mode}]={pval(r['diffs'], mode):.3g}"
    return s + f" n={r['n']}"


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}     # canonical hypothesis key -> member
        self.dropped = {}    # (A, B, kind, mode) -> {...}  identical to 0 on every seed
        self.stage = []

    def peek(self, a, b, kind="cdr"):
        """Paired contrast a - b of a metric, NOT registered in the Holm family."""
        ca, cb = self.d.metric(a, kind), self.d.metric(b, kind)
        common = sorted(ca.keys() & cb.keys())
        return contrast([ca[s] - cb[s] for s in common]) if common else None

    def use(self, a, b, tags, mode, kind="cdr"):
        """Stage a contrast a verdict rests on, tested in the direction `mode` the rule text states."""
        self.stage.append((a, b, [tags] if isinstance(tags, str) else list(tags), mode, kind))

    def flush(self, commit):
        """Commit the staged contrasts of one rule (only when the rule is evaluable) to the family."""
        stage, self.stage = self.stage, []
        if not commit:
            return
        for a, b, tags, mode, kind in stage:
            r = self.peek(a, b, kind)
            if r is None:
                continue
            vec = tuple(r["diffs"])
            if all(x == 0 for x in vec):
                f = self.dropped.setdefault((a, b, kind, mode), {"A": a, "B": b, "kind": kind, "mode": mode, "tags": set()})
                f["tags"].update(tags)
                continue
            key = canon(kind, vec, mode)
            f = self.family.get(key)
            if f is None:
                f = self.family[key] = {"A": a, "B": b, "kind": kind, "mode": mode, "rec": r, "tags": set(), "dups": [],
                                        "vec": vec}
            elif (a, b) != (f["A"], f["B"]):
                tag = f"{a}-{b}" + (" (negated orientation)" if vec != f["vec"] else "")
                if tag not in f["dups"]:
                    f["dups"].append(tag)
            f["tags"].update(tags)

    def missing(self, labels):
        return sorted({l for l in labels if not self.d.ok(l)})


class Out:
    def __init__(self):
        self.lines = []
        self.parts = []   # (tag, holds): holds None = not evaluable

    def p(self, s=""):
        print(s)
        self.lines.append(s)

    def verdict(self, rule, text, parts):
        """parts: [(tag, holds)] of the sub-verdicts (holds None: not evaluable), for the Holm summary."""
        self.p(f"{rule} verdict: {text}")
        self.parts.extend(parts)


NE = "NOT EVALUABLE"


def skip(o, what, miss):
    o.p(f"   SKIPPED {what}: incomplete cells (or reference): {', '.join(miss)}")


def cmean(cm, l, k="cdr_mean"):
    return cm[l][k]


def drops_mean(d, l):
    v = d.col(l, DROPS)
    return st.fmean(v.values()) if v else math.nan


def f_drops(cm, l):
    dm = cm[l]["legit_drops_mean"]
    return "n/a" if dm != dm else f"{dm:.1f}"


def n_drops(d, l, col):
    """Number of runs of the cell with column `col` > 0 (None when no summary figure is available)."""
    v = d.col(l, col)
    return sum(1 for x in v.values() if x > 0) if v else None


# ---------------------------------------------------------------- W_s^0.02 (reported, decides nothing)
def compute_W(C, cm):
    """W_s^0.02 per set (group, pop, flood) over the designs other than none; returns report lines."""
    lines = []
    for g in GROUPS:
        for (p, f) in group_sets(g):
            des = [x for x in DESIGNS[(g, f)] if x != "none"]
            miss = C.missing([lab(g, p, f, x) for x in des])
            if miss:
                lines.append(f"   SKIPPED W {g} {sname(p, f)}: incomplete cells (or reference): {', '.join(miss)}")
                continue
            key = lambda x: (cmean(cm, lab(g, p, f, x)), x)  # noqa: E731
            best = min(des, key=key)
            w02 = {best}
            for x in des:
                if x != best and noninf(C.peek(lab(g, p, f, x), lab(g, p, f, best))):
                    w02.add(x)
            lines.append(f"   W^0.02 [{g}:{sname(p, f)}] best = {best}; W^0.02 = {{"
                         + ", ".join(f"{x} ({cmean(cm, lab(g, p, f, x)):.4f})" for x in sorted(w02, key=key)) + "}")
    return lines


def flush_parts(C, parts):
    """Commit each part's staged contrasts separately (a part whose cells are incomplete is not evaluable; others are)."""
    stage, C.stage = C.stage, []
    for tag, evl in parts:
        C.stage = [s for s in stage if tag in s[2]]
        C.flush(bool(evl))


def test_part(o, C, tag, items, mode, test, desc):
    """Contrast rows of one rule part. items: [(set name, A label, B label, A-B text)]; test(r) -> bool; mode = Holm mode.
    Returns (k holding, evaluable)."""
    k, ok = 0, True
    for name, A, B, txt in items:
        miss = C.missing([A, B])
        if miss:
            skip(o, f"{tag} {name}", miss)
            ok = False
            continue
        r = C.peek(A, B)
        C.use(A, B, [tag], mode)
        h = test(r)
        k += h
        o.p(f"   {name:10s} {txt} {fmt(r, mode)} -> {vocab(r)}; {desc}: {h}")
    return k, ok


def part_verdict(o, tag, ok, k, n, text):
    """Print the verdict of one part; returns holds (None when not evaluable)."""
    if not ok:
        o.p(f"{tag} verdict: {NE}")
        return None
    h = k == n
    o.p(f"{tag} verdict: {text}: {'HOLDS' if h else 'FAILS'} ({k}/{n})")
    return h


def combine(o, rule, text, a, b, ta, tb):
    both = None if (a is None or b is None) else (a and b)
    o.verdict(rule, NE if both is None else f"{text} (a and b): {'HOLDS' if both else 'FAILS'} "
              f"({int(bool(a)) + int(bool(b))}/2 parts)", [(ta, a), (tb, b)])


def whole_rule(o, C, rule, text, items, mode, test, desc, n, claim):
    """A rule that is one part: all n contrasts must pass `test`."""
    k, ok = test_part(o, C, rule, items, mode, test, desc)
    C.flush(ok)
    h = part_verdict(o, rule, ok, k, n, claim)
    o.parts.append((rule, h))


LO = lambda r: r["lo"] > MARGIN          # noqa: E731
SUP = lambda r: r["hi"] < -MARGIN        # noqa: E731


def rule1(o, C):
    o.p("== R23-1 (a network-wide rule beats a view-local one; group c) fsany_Pg - fsany_P upper 95% bound < -0.02 [sup] in all 4 "
        "C attack sets (u,v x dist,split15)")
    items = [(sname(p, f), lab("c", p, f, "fsany_Pg"), lab("c", p, f, "fsany_P"), "fsany_Pg-fsany_P") for (p, f) in xsets()]
    whole_rule(o, C, "R23-1", "", items, "sup", SUP, "beats (upper bound < -0.02)", 4,
               "fsany_Pg beats fsany_P in all 4 sets")


def rule2(o, C):
    o.p("== R23-2 (global scope is not worse than one detector; group c) fsany_Pg - fsany_S upper bound <= +0.02 [ni] in the same "
        "4 sets")
    items = [(sname(p, f), lab("c", p, f, "fsany_Pg"), lab("c", p, f, "fsany_S"), "fsany_Pg-fsany_S") for (p, f) in xsets()]
    whole_rule(o, C, "R23-2", "", items, "ni", noninf, "non-inferior (upper bound <= +0.02)", 4,
               "fsany_Pg is non-inferior to fsany_S in all 4 sets")


def rule3(o, C):
    o.p("== R23-3 (scope under share-scaled triggers; group w) fsany_Hg - fsany_H upper bound <= +0.02 [ni] in all 4 W attack sets "
        "(u,v x dist,split15)")
    items = [(sname(p, f), lab("w", p, f, "fsany_Hg"), lab("w", p, f, "fsany_H"), "fsany_Hg-fsany_H") for (p, f) in xsets()]
    whole_rule(o, C, "R23-3", "", items, "ni", noninf, "non-inferior (upper bound <= +0.02)", 4,
               "fsany_Hg is non-inferior to fsany_H in all 4 sets")


def rule4(o, C):
    o.p("== R23-4 (false firing spreads; group w, vbase) fsany_Qg - none (CDR) lower bound > +0.02 [gt02]")
    items = [("vbase", lab("w", "v", "base", "fsany_Qg"), lab("w", "v", "base", "none"), "fsany_Qg CDR vs none")]
    whole_rule(o, C, "R23-4", "", items, "gt02", LO, "lower bound > +0.02", 1,
               "global scope spreads the false firing (fsany_Qg CDR lower bound > +0.02)")


def rule5(o, C):
    o.p("== R23-5 (rate action on false firing; group w, vbase) (a) fsany_Qrl - none upper <= +0.02 [ni]; (b) fsany_Qrl - fsany_Q "
        "upper < -0.02 [sup]")
    ref = lab("w", "v", "base", "none")
    ka, oka = test_part(o, C, "R23-5a", [("vbase", lab("w", "v", "base", "fsany_Qrl"), ref, "fsany_Qrl CDR vs none")], "ni",
                        noninf, "upper bound <= +0.02")
    kb, okb = test_part(o, C, "R23-5b", [("vbase", lab("w", "v", "base", "fsany_Qrl"), lab("w", "v", "base", "fsany_Q"),
                                          "fsany_Qrl-fsany_Q")], "sup", SUP, "beats (upper bound < -0.02)")
    flush_parts(C, [("R23-5a", oka), ("R23-5b", okb)])
    a = part_verdict(o, "R23-5a", oka, ka, 1, "the rate action does not cost the users (CDR upper bound <= +0.02)")
    b = part_verdict(o, "R23-5b", okb, kb, 1, "the rate action beats the drop action on false firing")
    combine(o, "R23-5", "THE RATE ACTION ON FALSE FIRING (w)", a, b, "R23-5a", "R23-5b")


def rule6(o, C):
    o.p("== R23-6 (rate action on false firing; group s, vbase) (a) fsany_n1000rl - none upper <= +0.02 [ni]; (b) fsany_n1000rl - "
        "fsany_n1000 upper < -0.02 [sup]")
    ref = lab("s", "v", "base", "none")
    ka, oka = test_part(o, C, "R23-6a", [("vbase", lab("s", "v", "base", "fsany_n1000rl"), ref, "fsany_n1000rl CDR vs none")],
                        "ni", noninf, "upper bound <= +0.02")
    kb, okb = test_part(o, C, "R23-6b", [("vbase", lab("s", "v", "base", "fsany_n1000rl"),
                                          lab("s", "v", "base", "fsany_n1000"), "fsany_n1000rl-fsany_n1000")],
                        "sup", SUP, "beats (upper bound < -0.02)")
    flush_parts(C, [("R23-6a", oka), ("R23-6b", okb)])
    a = part_verdict(o, "R23-6a", oka, ka, 1, "the rate action does not cost the users (CDR upper bound <= +0.02)")
    b = part_verdict(o, "R23-6b", okb, kb, 1, "the rate action beats the drop action on false firing")
    combine(o, "R23-6", "THE RATE ACTION ON FALSE FIRING (s)", a, b, "R23-6a", "R23-6b")


def rule7(o, C):
    o.p("== R23-7 (samples per window; group s, vbase) fsany_n1, n10, n30 each - none upper <= +0.02 [ni]; fsany_n1000, n3000 "
        "each - none lower > +0.02 [gt02]; holds if all five hold")
    ref = lab("s", "v", "base", "none")
    mk = lambda ns: [("vbase", lab("s", "v", "base", f"fsany_n{n}"), ref, f"fsany_n{n} CDR vs none") for n in ns]  # noqa: E731
    ka, oka = test_part(o, C, "R23-7", mk([1, 10, 30]), "ni", noninf, "upper bound <= +0.02")
    kb, okb = test_part(o, C, "R23-7", mk([1000, 3000]), "gt02", LO, "lower bound > +0.02")
    C.flush(oka and okb)
    h = part_verdict(o, "R23-7", oka and okb, ka + kb, 5, "n1, n10, n30 do not cost the users and n1000, n3000 do")
    o.parts.append(("R23-7", h))


def rule8(o, C):
    o.p("== R23-8 (the rate action keeps protection; group s) fsany_n100rl - fsany_n100 upper bound <= +0.02 [ni] in s udistz and "
        "vdistz")
    items = [(f"{p}distz", lab("s", p, "distz", "fsany_n100rl"), lab("s", p, "distz", "fsany_n100"), "fsany_n100rl-fsany_n100")
             for p in POPS]
    whole_rule(o, C, "R23-8", "", items, "ni", noninf, "non-inferior (upper bound <= +0.02)", 2,
               "fsany_n100rl is non-inferior to fsany_n100 in both sets")


# ---------------------------------------------------------------- reported (decides nothing)
def f4(v):
    return "   n/a" if v != v else f"{v:+.4f}"


def rep_pair(o, C, title, pairs):
    """pairs: [(set name, A, B)]; prints A - B (CDR) with CI and vocabulary."""
    o.p(f"-- {title}")
    for name, A, B in pairs:
        if C.missing([A, B]):
            skip(o, f"{name} {A}-{B}", C.missing([A, B]))
            continue
        r = C.peek(A, B)
        o.p(f"   {name:10s} {A.split('_', 2)[2]}-{B.split('_', 2)[2]} {fmt(r)} -> {vocab(r)}")


def sampling_table(o, C, d, cm):
    o.p("-- s-group sampling table (group s). pkts/s = mean over the 30 seeds of legit_tx_pkts / (sim_time - 2) in "
        "r23s_<pop>base_none (users' packets per second at the detector; sim_time - 2 as the fixed 2 s offset of "
        "legit_throughput_mbps); samples/window = pkts/s x 1 s / N; firing = fraction of the 30 runs of fsany_nN on <pop>base "
        "with legit_drops_by_mitigation > 0; base CDR = CDR of fsany_nN on <pop>base (vs none); distz CDR = CDR of fsany_nN on "
        "<pop>distz (vs none)")
    o.p("   pop  N      pkts/s   samples/window  firing   base CDR   distz CDR")
    for p in POPS:
        ref = lab("s", p, "base", "none")
        tx, sim = d.col(ref, "legit_tx_pkts"), d.col(ref, "sim_time")
        rate = st.fmean(tx[s] / (sim[s] - 2) for s in tx.keys() & sim.keys()) if tx and sim else math.nan
        for n in SAMPLE_NS:
            lb, lz = lab("s", p, "base", f"fsany_n{n}"), lab("s", p, "distz", f"fsany_n{n}")
            if not (d.ok(lb) and d.ok(lz) and rate == rate):
                o.p(f"   {p}  {n:<5d} SKIPPED (incomplete cells or no legit_tx_pkts)")
                continue
            nd = n_drops(d, lb, DROPS)
            fr = "n/a" if nd is None else f"{nd / len(SEEDS):.3f}"
            o.p(f"   {p}  {n:<5d} {rate:9.1f}  {rate / n:14.3f}  {fr:>6s}  {f4(cm[lb]['cdr_mean'])}  {f4(cm[lz]['cdr_mean'])}")


def reported(o, C, d, cm, labels, Wlines):
    o.p("== REPORTED (not registered; decides nothing; plan section 4)")
    sets_all = lambda g: [(sname(p, f), p, f) for (p, f) in group_sets(g)]  # noqa: E731
    rep_pair(o, C, "w: fsany_Qg - fsany_Q (all sets that have both)",
             [(n, lab("w", p, f, "fsany_Qg"), lab("w", p, f, "fsany_Q")) for n, p, f in sets_all("w")])
    rep_pair(o, C, "w: fsany_Hg - fsany_S (attack sets)",
             [(sname(p, f), lab("w", p, f, "fsany_Hg"), lab("w", p, f, "fsany_S")) for (p, f) in xsets()])
    rep_pair(o, C, "w: fsanyfq_Hg - fsanyfq_H (attack sets)",
             [(sname(p, f), lab("w", p, f, "fsanyfq_Hg"), lab("w", p, f, "fsanyfq_H")) for (p, f) in xsets()])
    rep_pair(o, C, "c: fsanyfq_Pg - fsanyfq_P (attack sets)",
             [(sname(p, f), lab("c", p, f, "fsanyfq_Pg"), lab("c", p, f, "fsanyfq_P")) for (p, f) in xsets()])
    sampling_table(o, C, d, cm)
    o.p("-- W_s^0.02 per set over the designs other than none: best = lowest-mean CDR; member iff upper 95% CI bound of (D - best) "
        "<= +0.02")
    for ln in Wlines:
        o.p(ln)
    o.p("-- consistency checks")
    for g in GROUPS:
        for p in POPS:
            l = lab(g, p, "base", "none")
            v = d.col(l, "aw_legit_mbps")
            w = d.col(l, "legit_throughput_mbps")
            o.p(f"   {l}: {len(v)} of {len(SEEDS)} seeds, mean aw_legit " + (f"{st.fmean(v.values()):.4f}" if v else "n/a")
                + (f", sd {st.stdev(v.values()):.4f}" if len(v) > 1 else "")
                + "; mean legit_throughput_mbps " + (f"{st.fmean(w.values()):.4f}" if w else "n/a"))
    o.p("-- per-cell: CDR | whole-run loss | onset CDR | steady CDR | outage | capped CDR 0.5 s | capped CDR 2 s | legit dropped by "
        "mitigation per run (mean) | runs with legit_drops_by_mitigation > 0 (goodput CDR, delay and attack ratio are in "
        "p1_round23_cells.csv)")
    for l in labels:
        c = cm[l]
        o.p(f"   {l:30s} cdr {f4(c['cdr_mean'])}  wloss {f4(c['wloss_mean'])}  onset {f4(c['onset_cdr_mean'])}  "
            f"steady {f4(c['steady_cdr_mean'])}  outage {f4(c['outage_mean'])}  cap05 {f4(c['cdr05_mean'])}  "
            f"cap2 {f4(c['cdr2_mean'])}  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}")
            + "  drop-runs " + ("n/a" if c["drop_runs"] is None else str(c["drop_runs"])))



# ---------------------------------------------------------------- Holm
HOLM_SLACK = {}


def holm(C, path, o):
    fam = list(C.family.values())
    dropped = list(C.dropped.values())
    name = lambda f: f"{f['A']}-{f['B']}"  # noqa: E731
    m = len(fam)
    for f in fam:
        f["p"] = pval(list(f["vec"]), f["mode"])
    order = sorted(range(m), key=lambda i: (fam[i]["p"], fam[i]["kind"], fam[i]["mode"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["p"]))
        adj[i] = run
    surv = {}
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R23-1 to R23-8 (plan section 4, as campaigns 17-21)"
             f"; familywise alpha {ALPHA} one-sided",
             "# every contrast a verdict rests on is tested one-sided in the direction the rule text states, whatever its own "
             "result: ni = membership in W_s^0.02(M) / non-inferiority, H0 delta >= +0.02 (alternative less); gt02 = lower bound "
             "> +0.02, H0 delta <= +0.02 (alternative greater); gtm02 = does not beat (R23-4a), H0 delta <= -0.02 (alternative "
             "greater); sup = 'beats', H0 delta >= -0.02 (alternative less); tost = 'equal', larger of the two one-sided p at "
             "+-0.02. Failed claims stay in the family.",
             "# contrasts (same metric) with identical per-seed difference vectors, or one the exact negation of the other for the "
             "mirrored hypothesis, are one member (duplicates listed after 'also'); contrasts identical to 0 on every seed are "
             "dropped and listed",
             "# contrast = A-B in CDR (kind cdr); a base cell is contrasted with its reference (CDR vector)"]
    lines += [f"# dropped (identical to 0 on every seed): {name(f)} [{f['kind']}/{f['mode']}] ({','.join(sorted(f['tags']))})"
              for f in dropped]
    lines.append("# id | claim [kind/mode] | null | direction | estimate [95% CI] | raw p | Holm p | survives | (verdict tags) "
                 "| also duplicates")
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        ok = adj[i] <= ALPHA
        surv[id(f)] = ok
        claim, null, direction = CLAIM_TXT[f["mode"]]
        also = "".join(f" | also {t}" for t in f["dups"])
        lines.append(f"{name(f)} | {claim} [{f['kind']}/{f['mode']}] | {null} | {direction} | "
                     f"{r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | {f['p']:.3g} | {adj[i]:.3g} | "
                     f"{'yes' if ok else 'no'} | ({','.join(sorted(f['tags']))}){also}")
    k = sum(adj[i] <= ALPHA for i in range(m))
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm family (revised definition): {m} distinct contrasts; {len(dropped)} dropped (identical to 0); "
        f"duplicates merged: {sum(len(f['dups']) for f in fam)}")
    o.p(f"== Holm over the round-23 family: {k} of {m} survive at familywise {ALPHA} (one-sided)")
    o.p("== verdicts with and without Holm (registered criteria decide; Holm column is the robustness check)")
    for tag, holds in o.parts:
        if holds is None:
            o.p(f"{tag} holds after Holm: n/a (not evaluable)")
            continue
        if not holds:
            o.p(f"{tag} holds after Holm: n/a (verdict does not hold)")
            continue
        used = [f for f in fam if tag in f["tags"]]
        nd = sum(1 for f in dropped if tag in f["tags"])
        extra = f"; {nd} contrast(s) identical to 0 dropped" if nd else ""
        ns = sum(surv[id(f)] for f in used)
        slack = HOLM_SLACK.get(tag, 0)  # sets the registered count may lose (none registered)
        o.p(f"{tag} holds after Holm: {'yes' if len(used) - ns <= slack else 'no'} ({ns} of {len(used)} contrasts survive"
            f"{'; at most ' + str(slack) + ' may fail, as the registered count allows' if slack else ''}{extra})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round23")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--selfcheck", action="store_true",
                    help="expected labels vs the runner's DRYRUN labels, and 30 seeds 3001-3030 per label under --prefix")
    a = ap.parse_args()
    if a.selfcheck:
        raise SystemExit(0 if selfcheck(a.prefix) else 1)
    d = Data(a.prefix, a.aw_csv)
    exp = EXPECTED
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r23] {len(incomplete)} of {len(exp)} expected cells lack seeds 3001-3030: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round23_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["scenario", "seed"] + AW_KEYS)
            for (l, s) in sorted(d.aw):
                if l in d.rows:
                    w.writerow([l, s] + ["" if d.aw[(l, s)][k] is None else repr(d.aw[(l, s)][k]) for k in AW_KEYS])
    cm = {}
    nan = math.nan

    def mean_of(x):
        x = list(x)
        return st.mean(x) if x else nan

    for l in labels:
        cd = d.metric(l, "cdr")
        m, h = mci(cd.values())
        wl = d.metric(l, "wloss")
        wm, wh = mci(wl.values())
        legit, atk = d.col(l, "aw_legit_mbps"), d.col(l, "aw_attack_mbps")
        dly = d.col(l, "aw_legit_delay_ms")
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "gcdr_mean": mean_of(d.metric(l, "gcdr").values()),
                 "wloss_mean": wm, "wloss_lo": wm - wh, "wloss_hi": wm + wh,
                 "outage_mean": mean_of(d.metric(l, "outage").values()),
                 "onset_cdr_mean": mean_of(d.metric(l, "onset").values()),
                 "steady_cdr_mean": mean_of(d.metric(l, "steady").values()),
                 "cdr05_mean": mean_of(d.metric(l, "cdr05").values()),
                 "cdr2_mean": mean_of(d.metric(l, "cdr2").values()),
                 "aw_legit_mean": mean_of(legit.values()), "aw_attack_mean": mean_of(atk.values()),
                 "aw_delay_mean": mean_of(dly.values()), "legit_drops_mean": drops_mean(d, l),
                 "drop_runs": n_drops(d, l, DROPS), "mit_drop_runs": n_drops(d, l, MDROPS)}
    for l in labels:
        p = META[l]
        nl = lab(p["g"], p["pop"], p["flood"], "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else nan
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "wloss_mean", "wloss_lo", "wloss_hi", "drop_runs", "gcdr_mean",
            "outage_mean", "onset_cdr_mean", "steady_cdr_mean", "cdr05_mean", "cdr2_mean", "aw_legit_mean", "aw_attack_mean",
            "aw_delay_mean", "atk_ratio", "legit_drops_mean", "mit_drop_runs"]
    with open(os.path.join(a.out_dir, "p1_round23_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if v is None or (isinstance(v, float) and math.isnan(v)) else
                        (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 23: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction the rule text states for each contrast (ni: H0 delta >= +0.02; gt02: H0 "
        f"delta <= +0.02; sup: H0 delta >= -0.02), whatever the contrast's own result; familywise alpha {ALPHA}")
    C = Contrasts(d)
    Wlines = compute_W(C, cm)
    for rule in (rule1, rule2, rule3, rule4, rule5, rule6, rule7, rule8):
        rule(o, C)
    holm(C, os.path.join(a.out_dir, "p1_round23_holm.txt"), o)
    reported(o, C, d, cm, labels, Wlines)
    with open(os.path.join(a.out_dir, "p1_round23_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
