"""p1_round19_analysis.py - round 19 of paper 1: per-cell statistics, rules R19-1 and R19-2, consistency checks, Holm.

Spec: docs/plans/2026-12-07-p1-round19.md (sections 2-7, 9). 56 cells x 30 seeds (2601-2630); runner tools/run_p1_round19.sh;
labels r19l_u<flood>_L30_<design>[_dN] (group L: 80 users, floods b100 / b500 / b1000, attack 10-40 s, designs none fqhost fsany
fsany_d5 fsany_d10 fsanyfq fsanyfq_d5 fsanyfq_d10 portaclfq, + r19l_ubase_L30_none) and r19n_<crowd>_<design> (group N: no attacker,
crowds n160u / n160v / n240u / n240v of new users at 1 Mb/s each, designs none fqhost thrppsc ppsaclc fsany fsanyfq pablip).

Inputs
    <prefix>_<block>_<group>_summary.csv (glob <prefix>_*_summary.csv) and the matching <...>_timeseries.csv (default), or,
        with --aw-csv, a committed attack-window file (results/p1/lab7_round19_attackwindow.csv). Attack window (10, 40] for
        group L and (10, 18] for group N (bins with time_s in (start, end], as attack_window_metrics.py). Summary files, when
        present, also supply legit_drops_by_mitigation (nan when no summary file exists).
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round19.sh.
Outputs (--out-dir): p1_round19_cells.csv, p1_round19_rules.txt, p1_round19_holm.txt and lab7_round19_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv except summary-only drop counts).

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins (0.5 s)
whose legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed). CDR_s = 1 - x(cell, s) / x(ref, s) for
x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset, steady. Registered secondary (reported, decides nothing): capped CDR,
each bin's design throughput capped at the same seed's reference bin before averaging, for bins of 0.5 s and of 2 s (2 s bins =
4 consecutive 0.5 s bins aligned to the window start (10 s); capped mean over bins; denominator = the reference's uncapped
window mean). Reference of a cell: group L -> r19l_ubase_L30_none; group N -> the crowd's own none cell (CDR of a design = its
users' throughput loss relative to none on the same crowd and seed, as campaigns 10, 15 and 18).

Vocabulary (plan section 5; vocab() is the only place it is implemented), contrast A - B, 95% paired-t CI over 30 seeds:
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02 = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the set's designs (reported for group L;
    no R19 verdict rests on it).

Holm (plan section 6, as campaigns 17 and 18). Every contrast a verdict rests on is tested one-sided in the direction the RULE
TEXT states, whatever its own result: non-inferiority (mode 'ni'): H0 delta >= +0.02 ('gt02' / 'sup' / 'tost' exist but no R19
rule uses them). Failed claims stay in the family. Contrasts (same metric) with identical per-seed difference vectors, or one the
exact negation of the other, are one family member; contrasts identical to 0 on every seed are dropped and listed. Holm step-down
at familywise alpha = 0.025 (one-sided). A verdict "holds after Holm" iff it holds and every contrast it rests on survives; for a
verdict that does not hold the line reads "n/a (verdict does not hold)". R19-1 ("on all three floods") and R19-2(a)/(b) ("on all
four crowds") are conjunctions, so each contrast is in the family.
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

SEEDS = list(range(2601, 2631))
WIN_HI_L = 40.0
WIN_HI_N = 18.0
MARGIN = 0.02
ALPHA = 0.025
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac", "capped05_legit_mbps", "capped2_legit_mbps"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps", "cdr05": "capped05_legit_mbps", "cdr2": "capped2_legit_mbps"}
DEN_COL = {"cdr05": "aw_legit_mbps", "cdr2": "aw_legit_mbps"}      # capped CDR: denominator = reference's uncapped window mean
DROPS = "legit_drops_by_mitigation"
GROUPS = "ln"
N_EXPECTED = 56

FLOODS = ["b100", "b500", "b1000"]
L_DES = ["none", "fqhost", "fsany", "fsany_d5", "fsany_d10", "fsanyfq", "fsanyfq_d5", "fsanyfq_d10", "portaclfq"]
CROWDS = ["n160u", "n160v", "n240u", "n240v"]
N_DES = ["none", "fqhost", "thrppsc", "ppsaclc", "fsany", "fsanyfq", "pablip"]
WSET_L = [x for x in L_DES if x != "none"]
UBASE = "r19l_ubase_L30_none"

META = {}          # label -> {g, scen, design}
EXPECTED = []      # labels in runner order


def lab_l(flood, d):
    return UBASE if flood == "base" else f"r19l_u{flood}_L30_{d}"


def lab_n(crowd, d):
    return f"r19n_{crowd}_{d}"


def _add(label, g, scen, d):
    META[label] = {"g": g, "scen": scen, "design": d}
    EXPECTED.append(label)


def _build():
    _add(UBASE, "l", "base", "none")
    for f in FLOODS:
        for d in L_DES:
            _add(lab_l(f, d), "l", f, d)
    for c in CROWDS:
        for d in N_DES:
            _add(lab_n(c, d), "n", c, d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    m = META[label]
    return UBASE if m["g"] == "l" else lab_n(m["scen"], "none")


def win_hi(label):
    """Attack-window upper edge (s): 40 for group L (30 s attack), 18 for group N."""
    return WIN_HI_L if META[label]["g"] == "l" else WIN_HI_N


def runner_labels(group):
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round19.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round19.sh")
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
            print(f"[selfcheck] group {g}: runner tools/run_p1_round19.sh missing or not executable here; "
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
            raise SystemExit(f"[r19] no summary files match {prefix}_*_summary.csv")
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
    """The one classification of a contrast A - B (plan section 5)."""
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


# ---------------------------------------------------------------- W_s^0.02 (group L, reported)
def compute_W(o, C, cm):
    o.p("== W_s^0.02 per flood over {fqhost, fsany, fsany_d5, fsany_d10, fsanyfq, fsanyfq_d5, fsanyfq_d10, portaclfq}: best = "
        "lowest-mean CDR; member iff upper 95% CI bound of (D - best) <= +0.02 (reported; no R19 verdict rests on it)")
    W = {}
    for f in FLOODS:
        miss = C.missing([lab_l(f, x) for x in WSET_L])
        if miss:
            skip(o, f"W_s {f}", miss)
            W[f] = None
            continue
        key = lambda x: (cmean(cm, lab_l(f, x)), x)  # noqa: E731
        best = min(WSET_L, key=key)
        w02 = {best}
        for x in WSET_L:
            if x == best:
                continue
            r = C.peek(lab_l(f, x), lab_l(f, best))
            if noninf(r):
                w02.add(x)
            o.p(f"   {f:6s} {x}-best({best}) {fmt(r)} -> {vocab(r)}")
        W[f] = {"best": best, "w02": sorted(w02, key=key)}
        o.p(f"W_s^0.02 [{f}] best = {best}; W_s^0.02 = {{"
            + ", ".join(f"{x} ({cmean(cm, lab_l(f, x)):.4f})" for x in W[f]["w02"]) + "}")
    return W


def design_lines(o, cm, labels_by_design, nm, designs):
    for x in designs:
        l = labels_by_design(x)
        if l not in cm:
            continue
        o.p(f"   {nm} {x:12s} outage {cmean(cm, l, 'outage_mean'):.4f}  onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}  "
            f"steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  CDR {cmean(cm, l):+.4f}  "
            f"capped CDR 0.5 s {cmean(cm, l, 'cdr05_mean'):+.4f} / 2 s {cmean(cm, l, 'cdr2_mean'):+.4f}  "
            f"legit drops {f_drops(cm, l)}")


def flush_parts(C, parts):
    """Commit each part's staged contrasts separately (a part whose cells are incomplete is not evaluable; others are)."""
    stage, C.stage = C.stage, []
    for tag, evl in parts:
        C.stage = [s for s in stage if tag in s[2]]
        C.flush(bool(evl))


def seg(label, holds, yes, no):
    return f"{label} " + (NE if holds is None else (yes if holds else no))


# ---------------------------------------------------------------- rules
def rule1(o, C, cm, W):
    o.p("== R19-1 install latency at scale (u; b100/b500/b1000; _L30; window (10, 40]): the length rule in front of FQ-host is "
        "robust to 10 s of install latency iff fsanyfq_d10 - fsanyfq non-inferior (upper bound <= +0.02) on all three floods; "
        "reported: fsanyfq_d5 - fsanyfq, fsany_d5 - fsany, fsany_d10 - fsany, W_s^0.02 per flood")
    k = 0
    ok = True
    for f in FLOODS:
        A, B = lab_l(f, "fsanyfq_d10"), lab_l(f, "fsanyfq")
        miss = C.missing([A, B])
        if miss:
            skip(o, f"R19-1 {f}", miss)
            ok = False
            continue
        r = C.peek(A, B)
        k += noninf(r)
        C.use(A, B, ["R19-1"], "ni")
        o.p(f"   {f:6s} fsanyfq_d10-fsanyfq {fmt(r, 'ni')} -> {vocab(r)}; non-inferior: {noninf(r)}")
    o.p(f"   fsanyfq_d10-fsanyfq non-inferior on {k} of 3 floods")
    for f in FLOODS:                                                       # reported contrasts
        for x, y in (("fsanyfq_d5", "fsanyfq"), ("fsany_d5", "fsany"), ("fsany_d10", "fsany")):
            A, B = lab_l(f, x), lab_l(f, y)
            if C.missing([A, B]):
                skip(o, f"{f} {x}-{y}", C.missing([A, B]))
                continue
            r = C.peek(A, B)
            o.p(f"   {f:6s} {x}-{y} {fmt(r)} -> {vocab(r)} (reported)")
    for f in FLOODS:
        design_lines(o, cm, lambda x, f=f: lab_l(f, x), f"{f:6s}", L_DES)
    C.flush(ok)
    if not ok:
        o.verdict("R19-1", NE, [("R19-1", None)])
        return
    h = k == 3
    o.verdict("R19-1", ("THE LENGTH RULE IN FRONT OF FQ-HOST IS ROBUST TO 10 s OF INSTALL LATENCY AT 100 TO 1,000 HOSTS "
                        "(non-inferior on all 3 floods)" if h else
                        f"THE LENGTH RULE IN FRONT OF FQ-HOST IS NOT SHOWN ROBUST TO 10 s OF INSTALL LATENCY AT 100 TO 1,000 "
                        f"HOSTS ({k}/3 floods non-inferior)"), [("R19-1", h)])


def rule2(o, C, cm):
    o.p("== R19-2 crowds of new users at the usual rate (n160u, n160v, n240u, n240v; no attacker; window (10, 18]; reference = "
        "the crowd's own none cell): (a) thrppsc - none non-inferior (upper bound <= +0.02) on all four crowds; (b) the same "
        "for ppsaclc; (c) fqhost, fsany, fsanyfq, pablip against none and user packets dropped by mitigation reported")
    res = {}
    for tag, x in (("R19-2a", "thrppsc"), ("R19-2b", "ppsaclc")):
        k, ok = 0, True
        for c in CROWDS:
            T, N = lab_n(c, x), lab_n(c, "none")
            miss = C.missing([T, N])
            if miss:
                skip(o, f"{tag} {c}", miss)
                ok = False
                continue
            r = C.peek(T, N)
            k += noninf(r)
            C.use(T, N, [tag], "ni")
            o.p(f"   ({tag[-1]}) {c} {x}-none {fmt(r, 'ni')} -> {vocab(r)}; non-inferior: {noninf(r)}; legit dropped by "
                f"mitigation per run {f_drops(cm, T)}")
        o.p(f"   ({tag[-1]}) {x}-none non-inferior on {k} of 4 crowds")
        res[tag] = (k, ok)
    for c in CROWDS:                                                        # (c)
        N = lab_n(c, "none")
        for x in ("fqhost", "fsany", "fsanyfq", "pablip"):
            X = lab_n(c, x)
            if C.missing([X, N]):
                skip(o, f"(c) {c} {x}", C.missing([X, N]))
                continue
            r = C.peek(X, N)
            o.p(f"   (c) {c} {x}-none {fmt(r)} -> {vocab(r)}; non-inferior: {noninf(r)}; legit dropped by mitigation per run "
                f"{f_drops(cm, X)}")
    for c in CROWDS:
        design_lines(o, cm, lambda x, c=c: lab_n(c, x), f"{c:6s}", N_DES)
    flush_parts(C, [("R19-2a", res["R19-2a"][1]), ("R19-2b", res["R19-2b"][1])])
    a = (res["R19-2a"][0] == 4) if res["R19-2a"][1] else None
    b = (res["R19-2b"][0] == 4) if res["R19-2b"][1] else None
    ka, kb = res["R19-2a"][0], res["R19-2b"][0]
    o.verdict("R19-2", "; ".join([
        seg("(a)", a, "THE CALIBRATED THRESHOLD IS SAFE ON A CROWD OF NEW USERS AT THE USUAL RATE (non-inferior to None on all 4 "
            "crowds)", f"THE CALIBRATED THRESHOLD IS NOT SHOWN SAFE ON A CROWD OF NEW USERS AT THE USUAL RATE ({ka}/4 crowds "
            "non-inferior)"),
        seg("(b)", b, "THE ALWAYS-ON 82 pps LIMIT (PPS-82) IS SAFE ON A CROWD OF NEW USERS AT THE USUAL RATE (non-inferior to "
            "None on all 4 crowds)", f"THE ALWAYS-ON 82 pps LIMIT IS NOT SHOWN SAFE ON A CROWD OF NEW USERS AT THE USUAL RATE "
            f"({kb}/4 crowds non-inferior)"),
        "(c) reported above"]), [("R19-2a", a), ("R19-2b", b)])


# ---------------------------------------------------------------- consistency checks
def identity(o, d):
    o.p("== consistency checks")
    for l in [UBASE]:
        v = d.col(l, "aw_legit_mbps")
        o.p(f"   {l}: {len(v)} of {len(SEEDS)} seeds, mean aw_legit " + (f"{st.fmean(v.values()):.4f}" if v else "n/a")
            + (f", sd {st.stdev(v.values()):.4f}" if len(v) > 1 else ""))
    o.p("   thrppsc vs ppsaclc on the crowds (attack-window values; identical on a seed iff neither limit dropped a packet "
        "the other did not; reported, not tested):")
    for c in CROWDS:
        a, b = lab_n(c, "thrppsc"), lab_n(c, "ppsaclc")
        if not (d.complete(a) and d.complete(b)):
            o.p(f"   {a} vs {b}: SKIPPED (incomplete)")
            continue
        same = sum(d.aw[(a, sd)] == d.aw[(b, sd)] for sd in SEEDS)
        o.p(f"   {a} vs {b}: identical on {same} of {len(SEEDS)} seeds")


# ---------------------------------------------------------------- Holm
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
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R19-1 and R19-2 (plan section 6, as campaign 17)"
             f"; familywise alpha {ALPHA} one-sided",
             "# every contrast a verdict rests on is tested one-sided in the direction the rule text states, whatever its own "
             "result: ni = membership in W_s^0.02 / non-inferiority, H0 delta >= +0.02 (alternative less); gt02 = exclusion from "
             "W_s^0.02, H0 delta <= +0.02 (alternative greater); sup = 'beats', H0 delta >= -0.02 (alternative less); tost = "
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
    o.p(f"== Holm over the round-19 family: {k} of {m} survive at familywise {ALPHA} (one-sided)")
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
        o.p(f"{tag} holds after Holm: {'yes' if ns == len(used) else 'no'} ({ns} of {len(used)} contrasts survive{extra})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round19")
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
        raise SystemExit(f"[r19] {len(incomplete)} of {len(exp)} expected cells lack seeds 2601-2630: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round19_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
                 "aw_delay_mean": mean_of(dly.values()), "legit_drops_mean": drops_mean(d, l)}
    for l in labels:
        p = META[l]
        nl = lab_l(p["scen"], "none") if p["g"] == "l" else lab_n(p["scen"], "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else nan
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "gcdr_mean", "outage_mean", "onset_cdr_mean", "steady_cdr_mean",
            "cdr05_mean", "cdr2_mean", "aw_legit_mean", "aw_attack_mean", "aw_delay_mean", "atk_ratio", "legit_drops_mean"]
    with open(os.path.join(a.out_dir, "p1_round19_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 19: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction the rule text states for each contrast (ni: H0 delta >= +0.02), "
        f"whatever the contrast's own result; familywise alpha {ALPHA}")
    C = Contrasts(d)
    W = compute_W(o, C, cm)
    rule1(o, C, cm, W)
    rule2(o, C, cm)
    identity(o, d)
    holm(C, os.path.join(a.out_dir, "p1_round19_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | capped CDR 0.5 s | capped CDR 2 s (secondary, decides "
        "nothing) | legit delay (ms) | attack throughput ratio to None | legit dropped by mitigation per run")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:34s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  cap05 {f4(c['cdr05_mean'])}  "
            f"cap2 {f4(c['cdr2_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}")
            + "  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}"))
    with open(os.path.join(a.out_dir, "p1_round19_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
