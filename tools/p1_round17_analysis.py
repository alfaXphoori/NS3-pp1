"""p1_round17_analysis.py - round 17 of paper 1: per-cell statistics, rules R17-1..R17-4, identity checks, Holm (revised).

Spec: docs/plans/2026-12-06-p1-round17.md (sections 3-7). 196 cells x 30 seeds (2401-2430); runner tools/run_p1_round17.sh;
labels r17<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>; pop u = 80 users TCP 80/443 + UDP 8080, v = 80 users all UDP,
U / V = 240 users (as u / v) on a 60 Mb/s bottleneck; groups t (Linux-like TCP: cond rto02da / rto02dabuf250), c (calibrated
per-source threshold: distz / n60 / n100), s (shaped many-host floods: n60s / n100s), x (3x scale: distz3 / ood73);
_L30 / _L120 = 30 s / 120 s attack.

Inputs
    <prefix>_<block>_<group>_summary.csv (glob <prefix>_*_summary.csv) and the matching <...>_timeseries.csv (default), or,
        with --aw-csv, a committed attack-window file (results/p1/lab7_round17_attackwindow.csv). Attack window (10, 18] for
        8 s cells, (10, 40] for _L30, (10, 130] for _L120 (bins with time_s in (start, end], as attack_window_metrics.py).
        Summary files, when present, also supply legit_drops_by_mitigation (nan when no summary file exists).
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round17.sh.
Outputs (--out-dir): p1_round17_cells.csv, p1_round17_rules.txt, p1_round17_holm.txt and lab7_round17_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv except summary-only drop counts).

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins whose
legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed, reference cell of the same group, population,
duration and condition). CDR_s = 1 - x(cell, s) / x(ref, s) for x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset,
steady. Reference of a cell = r17<g>_<pop>base[_Lx][_cond]_none.

Vocabulary (plan section 5; vocab() is the only place it is implemented), contrast A - B, 95% paired-t CI over 30 seeds:
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02 = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the group's designs minus none.

Holm (plan section 6, definition revised after review r17). Every contrast a verdict rests on is tested one-sided at the
direction the RULE TEXT states, whatever its own result: membership in W / non-inferiority (mode 'ni'): H0 delta >= +0.02;
exclusion from W (mode 'gt02'): H0 delta <= +0.02; 'beats' (mode 'sup'): H0 delta >= -0.02; 'equal' (mode 'tost'): larger of
the two one-sided p at +-0.02. Failed claims stay in the family. Contrasts (same metric) with identical per-seed difference
vectors, or one the exact negation of the other (same hypothesis mirrored), are one family member; contrasts identical to 0 on
every seed are dropped and listed. Holm step-down at familywise alpha = 0.025 (one-sided). A verdict "holds after Holm" iff it
holds and every contrast it rests on survives; for a verdict that does not hold the line reads "n/a (verdict does not hold)".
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

SEEDS = list(range(2401, 2431))
HI = {"": 18.0, "_L30": 40.0, "_L120": 130.0}
MARGIN = 0.02
ALPHA = 0.025
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps"}
DROPS = "legit_drops_by_mitigation"
GROUPS = "tcsx"
N_EXPECTED = 196

DURS = ["", "_L30", "_L120"]
DUR_NAME = {"": "8 s", "_L30": "30 s", "_L120": "120 s"}
T_CONDS = ["rto02da", "rto02dabuf250"]
T_DES = ["none", "fqhost", "pablip", "thrpps", "fsanyfq"]
C_POPS = ["u", "v"]
C_DURS = ["", "_L30"]
C_FL = ["distz", "n60", "n100"]
C_DES = ["none", "fqhost", "pablip", "thrpps", "thrppsc", "ppsaclc", "fsanyfq"]
S_FL = ["n60s", "n100s"]
S_DES = ["none", "fqhost", "pablip", "thrppsc", "ppsaclc", "fsanyfq"]
X_DES = ["none", "fqhost", "pablip", "thrppsc", "fsany", "fsanyfq"]
X_CELLS = [("U", "distz3"), ("U", "ood73"), ("V", "distz3")]
WSET = {g: [x for x in des if x != "none"] for g, des in
        (("t", T_DES), ("c", C_DES), ("s", S_DES), ("x", X_DES))}

META = {}          # label -> {g, pop, scen, dur, cond, design}
EXPECTED = []      # labels in runner order


def lab(g, scen, dur, cond, d):
    return f"r17{g}_{scen}{dur}{'_' + cond if cond else ''}_{d}"


def _add(g, pop, scen, dur, cond, d):
    label = lab(g, pop + scen, dur, cond, d)
    META[label] = {"g": g, "pop": pop, "scen": scen, "dur": dur, "cond": cond, "design": d}
    EXPECTED.append(label)


def _build():
    for cond in T_CONDS:
        for dur in DURS:
            _add("t", "u", "base", dur, cond, "none")
            for d in T_DES:
                _add("t", "u", "distz", dur, cond, d)
    for g, fls, des in (("c", C_FL, C_DES), ("s", S_FL, S_DES)):
        for p in C_POPS:
            for dur in C_DURS:
                _add(g, p, "base", dur, "", "none")
                for s in fls:
                    for d in des:
                        _add(g, p, s, dur, "", d)
    for P in ("U", "V"):
        _add("x", P, "base", "", "", "none")
        for pp, s in X_CELLS:
            if pp == P:
                for d in X_DES:
                    _add("x", P, s, "", "", d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    m = META[label]
    return lab(m["g"], m["pop"] + "base", m["dur"], m["cond"], "none")


def win_hi(label):
    """Attack window upper edge (s): 18 (8 s), 40 (_L30), 130 (_L120)."""
    return HI[META[label]["dur"]]


def runner_labels(group):
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round17.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round17.sh")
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
            print(f"[selfcheck] group {g}: runner tools/run_p1_round17.sh missing or not executable here; "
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
        "outage_frac": None,
    }
    if ref_bins is not None:
        matched = [(b[1], ref_bins[round(b[0], 6)]) for b in bins if round(b[0], 6) in ref_bins]
        if matched:
            out["outage_frac"] = sum(1 for x, r in matched if x < 0.5 * r) / len(matched)
    return out


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r17] no summary files match {prefix}_*_summary.csv")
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
                a, b = self.col(label, c), self.col(ref_of(label), c)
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


# ---------------------------------------------------------------- W_s^0.02
def sid_name(sid):
    g, scen, dur, cond = sid
    return f"{g}:{scen} {DUR_NAME[dur]}" + (f" {cond}" if cond else "")


def sl(sid, d):
    return lab(sid[0], sid[1], sid[2], sid[3], d)


T_SIDS = [("t", "udistz", dur, cond) for cond in T_CONDS for dur in DURS]
C_SIDS = [("c", p + s, dur, "") for p in C_POPS for s in C_FL for dur in C_DURS]
S_SIDS = [("s", p + s, dur, "") for p in C_POPS for s in S_FL for dur in C_DURS]
X_SIDS = [("x", p + s, "", "") for p, s in X_CELLS]


def compute_W(o, C, cm, sids):
    o.p("== W_s^0.02: best = lowest-mean CDR over the group's designs minus none; member iff upper 95% CI bound of "
        "(D - best) <= +0.02")
    W = {}
    for sid in sids:
        ds = WSET[sid[0]]
        miss = C.missing([sl(sid, x) for x in ds])
        if miss:
            skip(o, f"W_s {sid_name(sid)}", miss)
            W[sid] = None
            continue
        key = lambda x: (cmean(cm, sl(sid, x)), x)  # noqa: E731
        best = min(ds, key=key)
        w02 = {best}
        for x in ds:
            if x == best:
                continue
            r = C.peek(sl(sid, x), sl(sid, best))
            if noninf(r):
                w02.add(x)
            o.p(f"   {sid_name(sid):28s} {x}-best({best}) {fmt(r)} -> {vocab(r)}")
        W[sid] = {"best": best, "w02": sorted(w02, key=key)}
        o.p(f"W_s^0.02 [{sid_name(sid)}] best = {best}; W_s^0.02 = {{"
            + ", ".join(f"{x} ({cmean(cm, sl(sid, x)):.4f})" for x in W[sid]["w02"]) + "}")
    return W


def stage_member(C, W, sid, x, tags):
    """Membership of x in W_s^0.02: (x - best), H0 delta >= +0.02; no contrast when x is the best."""
    best = W[sid]["best"]
    if x != best:
        C.use(sl(sid, x), sl(sid, best), tags, "ni")


def stage_excl(C, W, sid, x, tags):
    """Exclusion of x from W_s^0.02: (x - best), H0 delta <= +0.02; no contrast when x is the best."""
    best = W[sid]["best"]
    if x != best:
        C.use(sl(sid, x), sl(sid, best), tags, "gt02")


def pick(W, cm, sid, cands):
    """The candidate a verdict rests on: the best-ranked (lowest mean CDR) candidate in W_s^0.02, or, when none is in
    W_s^0.02, the best-ranked candidate (its failed membership claim stays in the Holm family)."""
    pool = [x for x in cands if x in W[sid]["w02"]] or list(cands)
    return min(pool, key=lambda x: (cmean(cm, sl(sid, x)), x))


def design_lines(o, cm, sid, nm, drops_for=()):
    for x in WSET[sid[0]]:
        l = sl(sid, x)
        s = (f"   {nm} {x:8s} outage {cmean(cm, l, 'outage_mean'):.4f}  onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}  "
             f"steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  CDR {cmean(cm, l):+.4f}")
        if x in drops_for:
            dm = cm[l]["legit_drops_mean"]
            s += "  legit drops " + ("n/a" if math.isnan(dm) else f"{dm:.1f}")
        o.p(s)


# ---------------------------------------------------------------- rules
def ref_mean(path, label):
    """Mean aw_legit_mbps of one cell in a committed attack-window file (None when file or label is absent)."""
    if not os.path.exists(path):
        return None
    with open(path, newline="", encoding="utf-8") as fh:
        v = [float(r["aw_legit_mbps"]) for r in csv.DictReader(fh) if r["scenario"] == label and r["aw_legit_mbps"] != ""]
    return st.fmean(v) if v else None


def rule1(o, C, cm, W):
    o.p("== R17-1 Linux-like TCP (u, distz): W_s^0.02 over {fqhost, pablip, thrpps, fsanyfq}; pablip-fqhost classified; "
        "outage of each design reported")
    ok = all(W[sid] is not None for sid in T_SIDS)
    res_a, res_b, sets = {}, {}, {}
    for cond in T_CONDS:
        for dur in DURS:
            sid = ("t", "udistz", dur, cond)
            if W[sid] is None:
                continue
            nm = f"{cond} {DUR_NAME[dur]:5s}"
            P, F = sl(sid, "pablip"), sl(sid, "fqhost")
            r = C.peek(P, F)
            o.p(f"   {nm} pablip-fqhost {fmt(r)} -> {vocab(r)}")
            design_lines(o, cm, sid, nm)
            w = W[sid]["w02"]
            sets[(cond, dur)] = w
            if dur == "":
                res_a[cond] = vocab(r) == "beats"
                C.use(P, F, ["R17-1a"], "sup")
            else:
                cand = pick(W, cm, sid, ("pablip", "thrpps"))
                stage_member(C, W, sid, cand, ["R17-1b"])
                stage_excl(C, W, sid, "fqhost", ["R17-1b"])
                res_b[(cond, dur)] = (cand in w) and "fqhost" not in w
                o.p(f"   {nm} pablip or thrpps in W_s^0.02: {cand in w} (via {cand}); fqhost not in W_s^0.02: "
                    f"{'fqhost' not in w}")
    # (c) attack-free throughput of the references against campaign 16 / 15
    o.p("   (c) attack-free user throughput (aw_legit mean, Mb/s) of each r17t base cell, against the 1 s-RTO references "
        "(campaign 16: r16n_ubase_none, r16n_ubase_L30_none; campaign 15: r15d_ubase_L120_none) (reported)")
    r16f, r15f = "results/p1/lab7_round16_attackwindow.csv", "results/p1/lab7_round15_attackwindow.csv"
    cmp = {"": (r16f, "r16n_ubase_none"), "_L30": (r16f, "r16n_ubase_L30_none"), "_L120": (r15f, "r15d_ubase_L120_none")}
    for cond in T_CONDS:
        for dur in DURS:
            l = lab("t", "ubase", dur, cond, "none")
            mine = cm[l]["aw_legit_mean"] if l in cm else math.nan
            f, rl = cmp[dur]
            rv = ref_mean(f, rl)
            o.p(f"   (c) {l:34s} {'n/a' if mine != mine else f'{mine:.4f}'} Mb/s; {rl} "
                + ("n/a" if rv is None else f"{rv:.4f} Mb/s"))
    ev = ok
    C.flush(ev)
    if not ev:
        o.verdict("R17-1", f"{NE} ({len(sets)}/6 condition x duration sets complete)",
                  [("R17-1a", None), ("R17-1b", None)])
        return
    a = all(res_a.values())
    b = all(res_b.values())
    ta = ("TWO-LEVEL'S 8 s WIN WITH TCP USERS HOLDS UNDER LINUX-LIKE TCP (both conditions)" if a else
          "TWO-LEVEL'S 8 s WIN WITH TCP USERS IS NOT SHOWN UNDER LINUX-LIKE TCP ("
          + ", ".join(f"{c}: {'beats' if res_a[c] else 'not beats'}" for c in T_CONDS) + ")")
    tb = ("WITH TCP USERS A PER-SOURCE DETECTOR WINS LONG ATTACKS UNDER LINUX-LIKE TCP (both conditions, 30 s and 120 s)"
          if b else "THE PER-SOURCE-DETECTOR RESULT IS NOT SHOWN UNDER LINUX-LIKE TCP FOR ALL OF BOTH CONDITIONS x 30/120 s; "
          "W_s^0.02: " + "; ".join(f"{c} {DUR_NAME[d]}: {{{', '.join(sets[(c, d)])}}}" for c in T_CONDS
                                    for d in ("_L30", "_L120")))
    o.verdict("R17-1", f"(a) {ta}; (b) {tb}", [("R17-1a", a), ("R17-1b", b)])


def rule2(o, C, cm, W):
    o.p("== R17-2 calibrated per-source threshold (u, v; distz/n60/n100; 8 and 30 s): W_s^0.02 over {fqhost, pablip, thrpps, "
        "thrppsc, ppsaclc, fsanyfq} per set; (a) thrppsc-pablip non-inferior in all 12; (b) ppsaclc-thrppsc non-inferior in "
        "all 12; (c) pablip in W and neither thrppsc nor ppsaclc in at least 6 of the 8 n60/n100 sets")
    ok = all(W[sid] is not None for sid in C_SIDS)
    a_k = b_k = c_k = c_n = 0
    for sid in C_SIDS:
        w = W[sid]
        if w is None:
            continue
        nm = f"{sid[1]:7s} {DUR_NAME[sid[2]]:5s}"
        design_lines(o, cm, sid, nm, drops_for=("thrppsc", "ppsaclc"))
        pab, tc, pc = sl(sid, "pablip"), sl(sid, "thrppsc"), sl(sid, "ppsaclc")
        ra, rb = C.peek(tc, pab), C.peek(pc, tc)
        a_k += noninf(ra)
        b_k += noninf(rb)
        C.use(tc, pab, ["R17-2a"], "ni")
        C.use(pc, tc, ["R17-2b"], "ni")
        o.p(f"   {nm} (a) thrppsc-pablip {fmt(ra, 'ni')} -> {vocab(ra)}; non-inferior: {noninf(ra)}")
        o.p(f"   {nm} (b) ppsaclc-thrppsc {fmt(rb, 'ni')} -> {vocab(rb)}; non-inferior: {noninf(rb)}")
        if sid[1][1:] in ("n60", "n100"):
            c_n += 1
            hit = "pablip" in w["w02"] and "thrppsc" not in w["w02"] and "ppsaclc" not in w["w02"]
            c_k += hit
            stage_member(C, W, sid, "pablip", ["R17-2c"])
            stage_excl(C, W, sid, "thrppsc", ["R17-2c"])
            stage_excl(C, W, sid, "ppsaclc", ["R17-2c"])
            o.p(f"   {nm} (c) pablip in W: {'pablip' in w['w02']}; thrppsc in W: {'thrppsc' in w['w02']}; ppsaclc in W: "
                f"{'ppsaclc' in w['w02']} -> forest alone: {hit}")
    o.p(f"   (a) non-inferior in {a_k} of 12; (b) non-inferior in {b_k} of 12; (c) forest alone in {c_k} of {c_n} (8 registered)")
    C.flush(ok)
    parts = [("R17-2a", None), ("R17-2b", None), ("R17-2c", None)]
    if not ok:
        o.verdict("R17-2", NE, parts)
        return
    a, b, c = a_k == 12, b_k == 12, c_k >= 6
    ta = ("A PER-SOURCE PACKET-RATE THRESHOLD CALIBRATED ON THE USERS MATCHES THE FOREST (12 of 12 sets)" if a else
          f"A CALIBRATED PER-SOURCE THRESHOLD IS NOT SHOWN TO MATCH THE FOREST ({a_k}/12 sets non-inferior)")
    tb = ("THE CALIBRATED PER-SOURCE LIMIT NEEDS NO TRIGGER (12 of 12 sets)" if b else
          f"THE CALIBRATED LIMIT IS NOT SHOWN TO NEED NO TRIGGER ({b_k}/12 sets non-inferior)")
    tc = ("ONLY THE FOREST KEEPS THE USERS' CDR LOW WITH 60 OR 100 HOSTS (may be written; "
          f"{c_k}/8 sets)" if c else f"'ONLY THE FOREST' IS NOT TO BE WRITTEN ({c_k}/8 sets, 6 needed)")
    o.verdict("R17-2", f"(a) {ta}; (b) {tb}; (c) {tc}", [("R17-2a", a), ("R17-2b", b), ("R17-2c", c)])


def rule3(o, C, cm, W):
    o.p("== R17-3 shaped many-host floods (u, v; n60s/n100s; 8 and 30 s): W_s^0.02 over {fqhost, pablip, thrppsc, ppsaclc, "
        "fsanyfq} per set; survives iff pablip, thrppsc or ppsaclc in W_s^0.02 in at least 6 of the 8 sets")
    ok = all(W[sid] is not None for sid in S_SIDS)
    k = n = 0
    for sid in S_SIDS:
        w = W[sid]
        if w is None:
            continue
        nm = f"{sid[1]:7s} {DUR_NAME[sid[2]]:5s}"
        design_lines(o, cm, sid, nm)
        cand = pick(W, cm, sid, ("pablip", "thrppsc", "ppsaclc"))
        stage_member(C, W, sid, cand, ["R17-3"])
        hit = cand in w["w02"]
        n += 1
        k += hit
        o.p(f"   {nm} W_s^0.02 = {{{', '.join(w['w02'])}}} (best {w['best']}); per-source design in W: {hit} (via {cand})")
    o.p(f"   a per-source design in W_s^0.02 in {k} of {n} sets (8 registered)")
    C.flush(ok)
    if not ok:
        o.verdict("R17-3", f"{NE} ({n}/8 sets complete)", [("R17-3", None)])
        return
    h = k >= 6
    o.verdict("R17-3", ("PER-SOURCE ATTRIBUTION SURVIVES ON/OFF SHAPING WITH MANY HOSTS" if h else
                        "THE MANY-HOST RESULT IS LIMITED TO CONSTANT-RATE HOSTS") + f" ({k}/8 sets, 6 needed)",
              [("R17-3", h)])


def rule4(o, C, cm, W):
    o.p("== R17-4 3x scale: W_s^0.02 over {fqhost, pablip, thrppsc, fsany, fsanyfq} per flood; (i) fsanyfq in W at U ood73; "
        "(ii) pablip-fqhost beats at U distz3; (iii) fqhost in W at V distz3")
    S = {s[1]: s for s in X_SIDS}
    for sid in X_SIDS:
        if W[sid] is None:
            continue
        design_lines(o, cm, sid, f"{sid[1]:8s}")
    parts = []
    # (i)
    sid = S["Uood73"]
    if W[sid] is None:
        parts.append(("R17-4i", None, None))
    else:
        stage_member(C, W, sid, "fsanyfq", ["R17-4i"])
        h = "fsanyfq" in W[sid]["w02"]
        o.p(f"   (i) fsanyfq in W_s^0.02 at Uood73: {h} (W = {{{', '.join(W[sid]['w02'])}}})")
        parts.append(("R17-4i", h, True))
    # (ii)
    sid = S["Udistz3"]
    if W[sid] is None:
        parts.append(("R17-4ii", None, None))
    else:
        P, F = sl(sid, "pablip"), sl(sid, "fqhost")
        r = C.peek(P, F)
        C.use(P, F, ["R17-4ii"], "sup")
        h = vocab(r) == "beats"
        o.p(f"   (ii) pablip-fqhost at Udistz3 {fmt(r, 'sup')} -> {vocab(r)}")
        parts.append(("R17-4ii", h, True))
    # (iii)
    sid = S["Vdistz3"]
    if W[sid] is None:
        parts.append(("R17-4iii", None, None))
    else:
        stage_member(C, W, sid, "fqhost", ["R17-4iii"])
        h = "fqhost" in W[sid]["w02"]
        o.p(f"   (iii) fqhost in W_s^0.02 at Vdistz3: {h} (W = {{{', '.join(W[sid]['w02'])}}})")
        parts.append(("R17-4iii", h, True))
    # each part is committed separately (a part whose set is incomplete is not evaluable; the others are)
    stage, C.stage = C.stage, []
    for tag, h, evl in parts:
        C.stage = [s for s in stage if tag in s[2]]
        C.flush(bool(evl))
    txt = {"R17-4i": "THE LAYERED STACK'S RESULT HOLDS AT 3x SCALE", "R17-4ii": "TWO-LEVEL'S 8 s WIN WITH TCP USERS HOLDS AT 3x SCALE",
           "R17-4iii": "HOST-FAIR QUEUEING'S 8 s WIN WITH ALL-UDP USERS HOLDS AT 3x SCALE"}
    sub = {"R17-4i": "(i)", "R17-4ii": "(ii)", "R17-4iii": "(iii)"}
    segs = []
    for tag, h, evl in parts:
        segs.append(f"{sub[tag]} " + (NE if h is None else (txt[tag] if h else txt[tag].replace("HOLDS", "IS NOT SHOWN"))))
    o.verdict("R17-4", "; ".join(segs), [(t, h) for t, h, _ in parts])


# ---------------------------------------------------------------- identity checks
def identity(o, d):
    o.p("== identity checks (same seeds and arguments; summary columns except scenario, and aw values)")
    for p in C_POPS:
        for dur in C_DURS:
            a, b = lab("c", p + "base", dur, "", "none"), lab("s", p + "base", dur, "", "none")
            if not (d.complete(a) and d.complete(b)):
                o.p(f"   {a} vs {b}: SKIPPED (incomplete)")
                continue
            same = 0
            for sd in SEEDS:
                ra = {k: v for k, v in d.rows[a][sd].items() if k != "scenario"}
                rb = {k: v for k, v in d.rows[b][sd].items() if k != "scenario"}
                same += ra == rb and d.aw[(a, sd)] == d.aw[(b, sd)]
            o.p(f"   {a} vs {b}: identical on {same} of {len(SEEDS)} seeds" + ("" if same == len(SEEDS) else "  <-- NOT IDENTICAL"))
    o.p("   thrpps vs none (attack-window values), group c at n60 and n100 (expected identical, not tested):")
    for p in C_POPS:
        for dur in C_DURS:
            for fl in ("n60", "n100"):
                a, b = lab("c", p + fl, dur, "", "thrpps"), lab("c", p + fl, dur, "", "none")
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
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R17-1..R17-4 (definition revised after review r17, "
             f"plan section 6); familywise alpha {ALPHA} one-sided",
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
    o.p(f"== Holm over the round-17 family: {k} of {m} survive at familywise {ALPHA} (one-sided)")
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
    ap.add_argument("--prefix", default="results/p1/lab7_round17")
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
        raise SystemExit(f"[r17] {len(incomplete)} of {len(exp)} expected cells lack seeds 2401-2430: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round17_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
                 "aw_legit_mean": mean_of(legit.values()), "aw_attack_mean": mean_of(atk.values()),
                 "aw_delay_mean": mean_of(dly.values()), "legit_drops_mean": drops_mean(d, l)}
    for l in labels:
        p = META[l]
        nl = lab(p["g"], p["pop"] + p["scen"], p["dur"], p["cond"], "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else nan
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "gcdr_mean", "outage_mean", "onset_cdr_mean", "steady_cdr_mean",
            "aw_legit_mean", "aw_attack_mean", "aw_delay_mean", "atk_ratio", "legit_drops_mean"]
    with open(os.path.join(a.out_dir, "p1_round17_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 17: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction the rule text states for each contrast (ni: H0 delta >= +0.02; gt02: "
        "H0 delta <= +0.02; sup: H0 delta >= -0.02; tost: larger one-sided p), whatever the contrast's own result; "
        f"familywise alpha {ALPHA}")
    C = Contrasts(d)
    W = compute_W(o, C, cm, T_SIDS + C_SIDS + S_SIDS + X_SIDS)
    rule1(o, C, cm, W)
    rule2(o, C, cm, W)
    rule3(o, C, cm, W)
    rule4(o, C, cm, W)
    identity(o, d)
    holm(C, os.path.join(a.out_dir, "p1_round17_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | legit delay (ms) | attack throughput ratio to None "
        "| legit dropped by mitigation per run")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:40s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}")
            + "  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}"))
    with open(os.path.join(a.out_dir, "p1_round17_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
