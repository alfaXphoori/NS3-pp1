"""p1_round21_analysis.py - round 21 of paper 1: per-cell statistics, rules R21-1 to R21-5, consistency checks, Holm.

Spec: docs/plans/2026-12-08-p1-round21.md (sections 2-4). 96 cells x 30 seeds (2801-2830); runner tools/run_p1_round21.sh;
topology as campaign 20 (4 access routers, 100 Mb/s, one-way delays 2/10/25/50 ms); campaign 21 adds per-router views for the
detector-driven designs. Labels r21<g>_<pop><flood>_<design>[_P|_Q] (8 s attack window (10, 18] in every cell):
    group R: pop {u,v} x flood {dist,oog40,split15} x designs none fqhost fsany fsanyfq fsany_P fsanyfq_P fsany_Q fsanyfq_Q   48
    group A: pop {u,v} x flood {distz,n100} x designs none fqhost ppsaclc fsanyfq thrppsc fsanyfq_P thrppsc_P fsanyfq_Q
             thrppsc_Q                                                                                                      36
    group B: pop {u,v} x base x designs none fsany fsany_P fsany_Q fsanyfq_Q thrppsc_Q                                       12
Modes of the detector-driven designs: S (no suffix: one view, whole router), P (_P: four views, trigger 3000 pps each),
Q (_Q: four views, trigger 750 pps each).

Inputs
    <prefix>_<block>_<group>_summary.csv (glob <prefix>_*_summary.csv) and the matching <...>_timeseries.csv (default), or,
        with --aw-csv, a committed attack-window file (results/p1/lab7_round21_attackwindow.csv). Attack window (10, 18]
        (bins with time_s in (start, end], as attack_window_metrics.py). Summary files, when present, also supply
        legit_drops_by_mitigation and mitigation_drops (nan / n/a when no summary file exists).
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round21.sh.
Outputs (--out-dir): p1_round21_cells.csv, p1_round21_rules.txt, p1_round21_holm.txt and lab7_round21_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv except summary-only drop counts).

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins (0.5 s)
whose legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed). CDR_s = 1 - x(cell, s) / x(ref, s) for
x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset, steady. Registered secondary (reported, decides nothing): capped CDR,
each bin's design throughput capped at the same seed's reference bin before averaging, for bins of 0.5 s and of 2 s (2 s bins =
4 consecutive 0.5 s bins aligned to the window start (10 s); capped mean over bins; denominator = the reference's uncapped
window mean). Reference of every cell: r21b_<pop>base_none (u or v), same seed.

Vocabulary (contrast A - B, 95% paired-t CI over 30 seeds; vocab() is the only place it is implemented):
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02(M) = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the designs of the set other than none,
    the detector-driven ones taken in mode M (set = pop x flood within group R or A).

Rules (plan section 3):
    R21-1 fsanyfq_Q in W_Q in all 6 group-R sets.
    R21-2 fsany_Q - fsany non-inferior (upper bound <= +0.02) in all 6 group-R sets.
    R21-3 (a) fsany_P - fsany beaten (lower bound > +0.02) in all 6 group-R sets; (b) fsanyfq_P - fqhost non-inferior in all 6.
    R21-4 thrppsc_P in W_P and thrppsc_Q in W_Q in all 4 group-A sets.
    R21-5 on ubase and vbase, fsany_Q, fsanyfq_Q and thrppsc_Q each have a CDR (paired against r21b_<pop>base_none) with upper
          95% bound <= +0.02; reported with it: per cell the number of runs with mitigation_drops > 0.
    Reported, decides nothing: W_S per set; fsanyfq_P - fsanyfq and fsanyfq_Q - fsanyfq on group A; per-cell outage, onset,
    steady and capped CDR, legit drops by mitigation.

Holm (plan section 3, as campaigns 17-20). Every contrast a verdict rests on is tested one-sided in the direction the RULE TEXT
states, whatever its own result: membership / non-inferiority (mode 'ni'): H0 delta >= +0.02; R21-3a (mode 'gt02'): H0
delta <= +0.02. Membership of x in W_s^0.02(M) is the contrast (x - best) of the set, none when x is the best. Failed claims stay
in the family. Contrasts (same metric) with identical per-seed difference vectors, or one the exact negation of the other, are one
family member; contrasts identical to 0 on every seed are dropped and listed. Holm step-down at familywise alpha = 0.025
(one-sided). A verdict "holds after Holm" iff it holds and every contrast it rests on survives; for a verdict that does not hold
the line reads "n/a (verdict does not hold)".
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

SEEDS = list(range(2801, 2831))
WIN_HI = 18.0
MARGIN = 0.02
ALPHA = 0.025
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac", "capped05_legit_mbps", "capped2_legit_mbps"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps", "cdr05": "capped05_legit_mbps", "cdr2": "capped2_legit_mbps"}
DEN_COL = {"cdr05": "aw_legit_mbps", "cdr2": "aw_legit_mbps"}      # capped CDR: denominator = reference's uncapped window mean
DROPS = "legit_drops_by_mitigation"
MDROPS = "mitigation_drops"
GROUPS = "rab"
N_EXPECTED = 96
MODES = ["S", "P", "Q"]
SUF = {"S": "", "P": "_P", "Q": "_Q"}

POPS = ["u", "v"]
R_FLOODS = ["dist", "oog40", "split15"]
R_DES = ["none", "fqhost", "fsany", "fsanyfq", "fsany_P", "fsanyfq_P", "fsany_Q", "fsanyfq_Q"]
A_FLOODS = ["distz", "n100"]
A_DES = ["none", "fqhost", "ppsaclc", "fsanyfq", "thrppsc", "fsanyfq_P", "thrppsc_P", "fsanyfq_Q", "thrppsc_Q"]
B_DES = ["none", "fsany", "fsany_P", "fsany_Q", "fsanyfq_Q", "thrppsc_Q"]
DES = {"r": R_DES, "a": A_DES, "b": B_DES}


def wset(g, mode):
    """Designs of the W_s set of a group in mode M (the detector-driven designs taken in mode M; none excluded)."""
    s = SUF[mode]
    if g == "r":
        return ["fqhost", "fsany" + s, "fsanyfq" + s]
    return ["fqhost", "ppsaclc", "fsanyfq" + s, "thrppsc" + s]


META = {}          # label -> {g, pop, flood, design}
EXPECTED = []      # labels in runner order


def lab(g, pop, flood, d):
    """Label of a cell (group B: flood 'base')."""
    return f"r21{g}_{pop}{flood}_{d}"


def ref_label(label):
    return f"r21b_{META[label]['pop']}base_none"


def _add(label, g, pop, flood, d):
    META[label] = {"g": g, "pop": pop, "flood": flood, "design": d}
    EXPECTED.append(label)


def _build():
    for p in POPS:                                         # group R, runner order
        for f in R_FLOODS:
            for d in R_DES:
                _add(lab("r", p, f, d), "r", p, f, d)
    for p in POPS:                                         # group A
        for f in A_FLOODS:
            for d in A_DES:
                _add(lab("a", p, f, d), "a", p, f, d)
    for p in POPS:                                         # group B
        for d in B_DES:
            _add(lab("b", p, "base", d), "b", p, "base", d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    return ref_label(label)


def win_hi(label):
    """Attack-window upper edge (s): 18 in every cell."""
    return WIN_HI


def sets_of(g):
    """[(pop, flood)] of the sets of group R or A (a set = pop x flood)."""
    if g == "r":
        return [(p, f) for p in POPS for f in R_FLOODS]
    return [(p, f) for p in POPS for f in A_FLOODS]


def sname(g, p, f):
    return f"{p}{f}"


def runner_labels(group):
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round21.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round21.sh")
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


def selfcheck():
    exp_by = defaultdict(list)
    for l in EXPECTED:
        exp_by[META[l]["g"]].append(l)
    ok = True
    for g in GROUPS:
        got = runner_labels(g)
        if got is None:
            print(f"[selfcheck] group {g}: runner tools/run_p1_round21.sh missing or not executable here; "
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
    print(f"[selfcheck] total expected cells {len(EXPECTED)}; " + ("OK" if ok and len(EXPECTED) == N_EXPECTED else "MISMATCH"))
    return ok and len(EXPECTED) == N_EXPECTED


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


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r21] no summary files match {prefix}_*_summary.csv")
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
                        self.aw[(r["scenario"], int(r["seed"]))] = {
                            k: (float(r[k]) if r.get(k, "") != "" else None) for k in AW_KEYS}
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
        """{seed: value}: CDR variants (1 - x/x_ref), raw outage_frac ('outage') or raw delay ('delay')."""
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


# mode -> (null, alternative, claim text, null text, direction text)
CLAIM = {"ni": (MARGIN, "less"), "gt02": (MARGIN, "greater"), "sup": (-MARGIN, "less"), "tost": (None, "tost")}
CLAIM_TXT = {"ni": ("membership in W_s^0.02 / non-inferiority", "H0 delta >= +0.02", "less"),
             "gt02": ("exclusion from W_s^0.02", "H0 delta <= +0.02", "greater"),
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
    """The one classification of a contrast A - B (plan section 3)."""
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


# ---------------------------------------------------------------- W_s^0.02(M) (per set and mode)
def n_drops(d, l, col):
    """Number of runs of the cell with column `col` > 0 (None when no summary file supplies it)."""
    v = d.col(l, col)
    return sum(1 for x in v.values() if x > 0) if v else None


def compute_W(o, C, cm):
    o.p("== W_s^0.02(M) per set (group, pop x flood) and mode M (S one view, P four views at 3000 pps, Q four views at 750 pps) "
        "over the designs other than none (detector-driven ones in mode M): best = lowest-mean CDR; member iff upper 95% CI "
        "bound of (D - best) <= +0.02; mode S is reported only")
    W = {}
    for g in "ra":
        for (p, f) in sets_of(g):
            for M in MODES:
                sid = (g, p, f, M)
                des = wset(g, M)
                miss = C.missing([lab(g, p, f, x) for x in des])
                if miss:
                    skip(o, f"W_{M} {g} {sname(g, p, f)}", miss)
                    W[sid] = None
                    continue
                key = lambda x: (cmean(cm, lab(g, p, f, x)), x)  # noqa: E731
                best = min(des, key=key)
                w02 = {best}
                for x in des:
                    if x == best:
                        continue
                    r = C.peek(lab(g, p, f, x), lab(g, p, f, best))
                    if noninf(r):
                        w02.add(x)
                    o.p(f"   [{g}:{M}] {sname(g, p, f):10s} {x}-best({best}) {fmt(r)} -> {vocab(r)}")
                W[sid] = {"best": best, "w02": sorted(w02, key=key)}
                o.p(f"W_{M}^0.02 [{g}:{sname(g, p, f)}] best = {best}; W_{M}^0.02 = {{"
                    + ", ".join(f"{x} ({cmean(cm, lab(g, p, f, x)):.4f})" for x in W[sid]["w02"]) + "}"
                    + (" (reported)" if M == "S" else ""))
    return W


def design_lines(o, cm, g, p, f, nm):
    for x in DES[g]:
        l = lab(g, p, f, x)
        if l not in cm:
            continue
        o.p(f"   {nm} {x:12s} outage {cmean(cm, l, 'outage_mean'):.4f}  onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}  "
            f"steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  CDR {cmean(cm, l):+.4f}  "
            f"capped CDR 0.5 s {cmean(cm, l, 'cdr05_mean'):+.4f} / 2 s {cmean(cm, l, 'cdr2_mean'):+.4f}  "
            f"legit drops {f_drops(cm, l)}")


def stage_member(C, W, sid, x, tags):
    """Membership of x in W_s^0.02(M): (x - best), H0 delta >= +0.02; no contrast when x is the best."""
    g, p, f, M = sid
    best = W[sid]["best"]
    if x != best:
        C.use(lab(g, p, f, x), lab(g, p, f, best), tags, "ni")


def flush_parts(C, parts):
    """Commit each part's staged contrasts separately (a part whose cells are incomplete is not evaluable; others are)."""
    stage, C.stage = C.stage, []
    for tag, evl in parts:
        C.stage = [s for s in stage if tag in s[2]]
        C.flush(bool(evl))


# ---------------------------------------------------------------- rules
def member_lines(o, C, cm, W, rule, g, x, M):
    """x (full design label, e.g. fsanyfq_Q) in W_s^0.02(M) over the sets of group g: (k members, ok evaluable)."""
    k, ok = 0, True
    for (p, f) in sets_of(g):
        sid = (g, p, f, M)
        if W[sid] is None:
            ok = False
            continue
        member = x in W[sid]["w02"]
        k += member
        stage_member(C, W, sid, x, [rule])
        r = None if x == W[sid]["best"] else C.peek(lab(g, p, f, x), lab(g, p, f, W[sid]["best"]))
        o.p(f"   {sname(g, p, f):10s} {x} in W_{M}^0.02: {member} (best {W[sid]['best']}"
            + ("" if r is None else f"; {x}-best {fmt(r, 'ni')} -> {vocab(r)}") + ")")
        design_lines(o, cm, g, p, f, f"{sname(g, p, f):10s}")
    return k, ok


def rule1(o, C, cm, W):
    rule = "R21-1"
    o.p(f"== {rule} (scaled per-router triggers keep the stack; group R) fsanyfq_Q in W_Q^0.02 in all 6 sets (u,v x "
        "dist,oog40,split15); reported: outage / onset / steady / capped CDR of every design")
    k, ok = member_lines(o, C, cm, W, rule, "r", "fsanyfq_Q", "Q")
    o.p(f"   fsanyfq_Q in W_Q^0.02 in {k} of 6 sets")
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = k == 6
    o.verdict(rule, "THE LENGTH RULE IN FRONT OF FQ-HOST WITH PER-ROUTER TRIGGERS SCALED TO 750 pps "
              + ("IS" if h else "IS NOT SHOWN") + f" IN W_Q^0.02 IN ALL 6 SETS: {'HOLDS' if h else 'FAILS'} ({k}/6 sets)",
              [(rule, h)])


def rule2(o, C, cm, W):
    rule = "R21-2"
    o.p(f"== {rule} (scaled per-router triggers keep the rule alone; group R) fsany_Q - fsany non-inferior (upper bound <= +0.02) "
        "in all 6 sets")
    k, ok = 0, True
    for (p, f) in sets_of("r"):
        A, B = lab("r", p, f, "fsany_Q"), lab("r", p, f, "fsany")
        miss = C.missing([A, B])
        if miss:
            skip(o, f"{rule} {sname('r', p, f)}", miss)
            ok = False
            continue
        r = C.peek(A, B)
        C.use(A, B, [rule], "ni")
        k += noninf(r)
        o.p(f"   {sname('r', p, f):10s} fsany_Q-fsany {fmt(r, 'ni')} -> {vocab(r)}; non-inferior: {noninf(r)}")
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = k == 6
    o.verdict(rule, "THE LENGTH RULE ALONE WITH PER-ROUTER TRIGGERS SCALED TO 750 pps "
              + ("IS" if h else "IS NOT SHOWN") + f" NON-INFERIOR TO THE ONE-VIEW RULE IN ALL 6 SETS: {'HOLDS' if h else 'FAILS'} "
              f"({k}/6 sets)", [(rule, h)])


def rule3(o, C, cm, W):
    o.p("== R21-3 (unscaled per-router triggers lose the rule; FQ-host carries the stack; group R) (a) fsany_P - fsany beaten "
        "(lower bound > +0.02) in all 6 sets; (b) fsanyfq_P - fqhost non-inferior (upper bound <= +0.02) in all 6 sets")
    ka, kb, oka, okb = 0, 0, True, True
    for (p, f) in sets_of("r"):
        n = sname("r", p, f)
        A, B = lab("r", p, f, "fsany_P"), lab("r", p, f, "fsany")
        if C.missing([A, B]):
            skip(o, f"R21-3a {n}", C.missing([A, B]))
            oka = False
        else:
            r = C.peek(A, B)
            C.use(A, B, ["R21-3a"], "gt02")
            beaten = r["lo"] > MARGIN
            ka += beaten
            o.p(f"   {n:10s} fsany_P-fsany {fmt(r, 'gt02')} -> {vocab(r)}; beaten (lower bound > +0.02): {beaten}")
        A, B = lab("r", p, f, "fsanyfq_P"), lab("r", p, f, "fqhost")
        if C.missing([A, B]):
            skip(o, f"R21-3b {n}", C.missing([A, B]))
            okb = False
        else:
            r = C.peek(A, B)
            C.use(A, B, ["R21-3b"], "ni")
            kb += noninf(r)
            o.p(f"   {n:10s} fsanyfq_P-fqhost {fmt(r, 'ni')} -> {vocab(r)}; non-inferior: {noninf(r)}")
    flush_parts(C, [("R21-3a", oka), ("R21-3b", okb)])
    a = (ka == 6) if oka else None
    b = (kb == 6) if okb else None
    if a is None:
        o.p(f"R21-3a verdict: {NE}")
    else:
        o.p(f"R21-3a verdict: fsany_P is beaten by fsany (lower bound > +0.02) in all 6 sets: "
            f"{'HOLDS' if a else 'FAILS'} ({ka}/6 sets)")
    if b is None:
        o.p(f"R21-3b verdict: {NE}")
    else:
        o.p(f"R21-3b verdict: fsanyfq_P is non-inferior to fqhost in all 6 sets: {'HOLDS' if b else 'FAILS'} ({kb}/6 sets)")
    both = None if (a is None or b is None) else (a and b)
    o.verdict("R21-3", NE if both is None else
              f"unscaled per-router triggers lose the rule and FQ-host carries the stack (a and b): "
              f"{'HOLDS' if both else 'FAILS'} ({int(bool(a)) + int(bool(b))}/2 parts)", [("R21-3a", a), ("R21-3b", b)])


def rule4(o, C, cm, W):
    rule = "R21-4"
    o.p(f"== {rule} (the calibrated limit under partial view; group A) thrppsc_P in W_P^0.02 and thrppsc_Q in W_Q^0.02 in all "
        "4 sets (u,v x distz,n100)")
    kp, okp = member_lines(o, C, cm, W, rule, "a", "thrppsc_P", "P")
    kq, okq = member_lines(o, C, cm, W, rule, "a", "thrppsc_Q", "Q")
    o.p(f"   thrppsc_P in W_P^0.02 in {kp} of 4 sets; thrppsc_Q in W_Q^0.02 in {kq} of 4 sets")
    ok = okp and okq
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = kp == 4 and kq == 4
    o.verdict(rule, f"THE CALIBRATED LIMIT UNDER PARTIAL VIEW (P and Q): {'HOLDS' if h else 'FAILS'} "
              f"({kp}/4 sets in W_P, {kq}/4 sets in W_Q)", [(rule, h)])


def rule5(o, C, cm, d):
    rule = "R21-5"
    o.p(f"== {rule} (scaled triggers on users alone; group B) fsany_Q, fsanyfq_Q, thrppsc_Q on ubase and vbase: CDR upper 95% "
        "bound <= +0.02 (paired against r21b_<pop>base_none, same seed); reported: runs with mitigation_drops > 0 per cell")
    k, ok, total = 0, True, 0
    for p in POPS:
        for x in ["fsany_Q", "fsanyfq_Q", "thrppsc_Q"]:
            l = lab("b", p, "base", x)
            ref = lab("b", p, "base", "none")
            total += 1
            if C.missing([l, ref]):
                skip(o, f"{rule} {l}", C.missing([l, ref]))
                ok = False
                continue
            r = C.peek(l, ref)
            C.use(l, ref, [rule], "ni")
            k += noninf(r)
            nm, nl = n_drops(d, l, MDROPS), n_drops(d, l, DROPS)
            o.p(f"   {p}base {x:10s} CDR vs {ref} {fmt(r, 'ni')} -> {vocab(r)}; upper bound <= +0.02: {noninf(r)}; runs with "
                f"mitigation_drops > 0: {'n/a' if nm is None else nm} of {len(SEEDS)}; with legit_drops_by_mitigation > 0: "
                f"{'n/a' if nl is None else nl} of {len(SEEDS)}")
    for p in POPS:                                                          # reported counts of the other group-B cells
        for x in ["fsany", "fsany_P"]:
            l = lab("b", p, "base", x)
            if d.complete(l):
                nm = n_drops(d, l, MDROPS)
                o.p(f"   {p}base {x:10s} runs with mitigation_drops > 0: {'n/a' if nm is None else nm} of {len(SEEDS)} (reported)")
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = k == total
    o.verdict(rule, f"SCALED PER-ROUTER TRIGGERS DO NOT COST THE USERS ALONE (all 6 cells, CDR upper bound <= +0.02): "
              f"{'HOLDS' if h else 'FAILS'} ({k}/{total} cells)", [(rule, h)])


def reported_stack(o, C):
    o.p("== reported, decides nothing: fsanyfq_P - fsanyfq and fsanyfq_Q - fsanyfq (group A)")
    for (p, f) in sets_of("a"):
        for M in ("P", "Q"):
            A, B = lab("a", p, f, "fsanyfq_" + M), lab("a", p, f, "fsanyfq")
            if C.missing([A, B]):
                skip(o, f"{sname('a', p, f)} fsanyfq_{M}-fsanyfq", C.missing([A, B]))
                continue
            r = C.peek(A, B)
            o.p(f"   {sname('a', p, f):10s} fsanyfq_{M}-fsanyfq {fmt(r)} -> {vocab(r)} (reported)")


# ---------------------------------------------------------------- consistency checks
def identity(o, d):
    o.p("== consistency checks")
    for l in [lab("b", "u", "base", "none"), lab("b", "v", "base", "none")]:
        v = d.col(l, "aw_legit_mbps")
        o.p(f"   {l}: {len(v)} of {len(SEEDS)} seeds, mean aw_legit " + (f"{st.fmean(v.values()):.4f}" if v else "n/a")
            + (f", sd {st.stdev(v.values()):.4f}" if len(v) > 1 else ""))
    o.p("   thrppsc vs ppsaclc in group A (attack-window values; identical on a seed iff neither limit dropped a packet the "
        "other did not; reported, not tested):")
    for (p, f) in sets_of("a"):
        a, b = lab("a", p, f, "thrppsc"), lab("a", p, f, "ppsaclc")
        if not (d.complete(a) and d.complete(b)):
            o.p(f"   {a} vs {b}: SKIPPED (incomplete)")
            continue
        same = sum(d.aw[(a, sd)] == d.aw[(b, sd)] for sd in SEEDS)
        o.p(f"   {a} vs {b}: identical on {same} of {len(SEEDS)} seeds")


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
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R21-1 to R21-5 (plan section 3, as campaigns 17-20)"
             f"; familywise alpha {ALPHA} one-sided",
             "# every contrast a verdict rests on is tested one-sided in the direction the rule text states, whatever its own "
             "result: ni = membership in W_s^0.02(M) / non-inferiority, H0 delta >= +0.02 (alternative less); gt02 = exclusion from "
             "W_s^0.02(M), H0 delta <= +0.02 (alternative greater); sup = 'beats', H0 delta >= -0.02 (alternative less); tost = "
             "'equal', larger of the two one-sided p at +-0.02. Failed claims stay in the family.",
             "# contrasts (same metric) with identical per-seed difference vectors, or one the exact negation of the other for the "
             "mirrored hypothesis, are one member (duplicates listed after 'also'); contrasts identical to 0 on every seed are "
             "dropped and listed",
             "# contrast = A-B in CDR (kind cdr)"]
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
    o.p(f"== Holm over the round-21 family: {k} of {m} survive at familywise {ALPHA} (one-sided)")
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
    ap.add_argument("--prefix", default="results/p1/lab7_round21")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--selfcheck", action="store_true", help="compare expected_cells() with the runner's DRYRUN labels")
    a = ap.parse_args()
    if a.selfcheck:
        raise SystemExit(0 if selfcheck() else 1)
    d = Data(a.prefix, a.aw_csv)
    exp = EXPECTED
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r21] {len(incomplete)} of {len(exp)} expected cells lack seeds 2801-2830: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round21_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
        legit, atk = d.col(l, "aw_legit_mbps"), d.col(l, "aw_attack_mbps")
        dly = d.col(l, "aw_legit_delay_ms")
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "gcdr_mean": mean_of(d.metric(l, "gcdr").values()),
                 "outage_mean": mean_of(d.metric(l, "outage").values()),
                 "onset_cdr_mean": mean_of(d.metric(l, "onset").values()),
                 "steady_cdr_mean": mean_of(d.metric(l, "steady").values()),
                 "cdr05_mean": mean_of(d.metric(l, "cdr05").values()),
                 "cdr2_mean": mean_of(d.metric(l, "cdr2").values()),
                 "aw_legit_mean": mean_of(legit.values()), "aw_attack_mean": mean_of(atk.values()),
                 "aw_delay_mean": mean_of(dly.values()), "legit_drops_mean": drops_mean(d, l),
                 "mit_drop_runs": n_drops(d, l, MDROPS)}
    for l in labels:
        p = META[l]
        nl = lab(p["g"], p["pop"], p["flood"], "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else nan
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "gcdr_mean", "outage_mean", "onset_cdr_mean", "steady_cdr_mean",
            "cdr05_mean", "cdr2_mean", "aw_legit_mean", "aw_attack_mean", "aw_delay_mean", "atk_ratio", "legit_drops_mean", "mit_drop_runs"]
    with open(os.path.join(a.out_dir, "p1_round21_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if v is None or (isinstance(v, float) and math.isnan(v)) else
                        (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 21: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction the rule text states for each contrast (ni: H0 delta >= +0.02), "
        f"whatever the contrast's own result; familywise alpha {ALPHA}")
    C = Contrasts(d)
    W = compute_W(o, C, cm)
    rule1(o, C, cm, W)
    rule2(o, C, cm, W)
    rule3(o, C, cm, W)
    rule4(o, C, cm, W)
    rule5(o, C, cm, d)
    reported_stack(o, C)
    identity(o, d)
    holm(C, os.path.join(a.out_dir, "p1_round21_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | capped CDR 0.5 s | capped CDR 2 s (secondary, decides "
        "nothing) | legit delay (ms) | attack throughput ratio to None | legit dropped by mitigation per run | runs with mitigation_drops > 0")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:34s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  cap05 {f4(c['cdr05_mean'])}  "
            f"cap2 {f4(c['cdr2_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}")
            + "  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}")
            + "  mit-runs " + ("n/a" if c["mit_drop_runs"] is None else str(c["mit_drop_runs"])))
    with open(os.path.join(a.out_dir, "p1_round21_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
