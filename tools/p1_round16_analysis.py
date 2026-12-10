"""p1_round16_analysis.py - round 16 of paper 1: per-cell statistics, rules R16-1..R16-4, identity check, Holm (corrected).

Spec: docs/plans/2026-12-05-p1-round16.md (sections 3-8). 116 cells x 30 seeds (2301-2330); runner tools/run_p1_round16.sh;
labels r16<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>; pop u = 80 users TCP 80/443 + UDP 8080, v = 80 users all UDP;
groups t (Linux-like TCP: cond rto02 / rto02buf250), h (hash buckets: fqhost64k / fsanyfq64k), n (host count: n60 / n100);
_L30 / _L120 = 30 s / 120 s attack.

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round16_attackwindow.csv). Attack window (10, 18] for 8 s cells, (10, 40] for
        _L30, (10, 130] for _L120 (bins with time_s in (start, end], as attack_window_metrics.py). The summary files, when
        present, also supply legit_drops_by_mitigation (nan when no summary file exists).
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round16.sh.
Outputs (--out-dir): p1_round16_cells.csv, p1_round16_rules.txt, p1_round16_holm.txt and lab7_round16_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv except summary-only drop counts).

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins whose
legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed, reference cell of the same population,
duration and condition). CDR_s = 1 - x(cell, s) / x(ref, s) for x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset,
steady. Reference of a cell = <g>_<pop>base[_Lx][_cond]_none of the same group.

Vocabulary (plan section 5; vocab() is the only place it is implemented), contrast A - B, 95% paired-t CI over 30 seeds:
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02 = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the group's designs minus none.

Holm (plan section 6, CORRECTED definition). Every contrast a verdict rests on gets a claim direction from its own result:
    membership in W / non-inferior (hi <= +0.02): mode 'ni', H0 delta >= +0.02; exclusion from W or 'beaten' (lo > +0.02):
    mode 'gt02', H0 delta <= +0.02; 'beats' (hi < -0.02): mode 'sup', H0 delta >= -0.02; 'CI above 0': 'gt0', H0 delta <= 0;
    'CI above +0.02': 'gt02'; 'equal' (TOST passes): 'tost', larger of the two one-sided p; 'better'/'worse': 'two', two-sided
    p of delta = 0. A contrast whose result makes no claim (inconclusive; an exclusion whose CI straddles +0.02; a failed
    CI-above test) is listed as 'no claim' and is not in the family. Contrasts (same metric) with identical per-seed difference
    vectors are one family member; contrasts identical to 0 on every seed are dropped.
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

SEEDS = list(range(2301, 2331))
HI = {"": 18.0, "_L30": 40.0, "_L120": 130.0}
MARGIN = 0.02
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps"}
DROPS = "legit_drops_by_mitigation"
GROUPS = "thn"
N_EXPECTED = 116

DURS = ["", "_L30", "_L120"]
DUR_NAME = {"": "8 s", "_L30": "30 s", "_L120": "120 s"}
T_CONDS = ["rto02", "rto02buf250"]
T_DES = ["none", "fqhost", "pablip", "thrpps", "fsanyfq"]
H_FL = ["ood7", "b500", "b1000"]
H_DES = ["none", "fqhost", "fqhost64k", "fsanyfq", "fsanyfq64k"]
N_POPS = ["u", "v"]
N_DURS = ["", "_L30"]
N_FL = ["distz", "n60", "n100"]
N_DES = ["none", "fqhost", "pablip", "thrpps", "fsanyfq"]
WSET = {"t": [x for x in T_DES if x != "none"], "h": [x for x in H_DES if x != "none"],
        "n": [x for x in N_DES if x != "none"]}

META = {}          # label -> {g, pop, scen, dur, cond, design}
EXPECTED = []      # labels in runner order


def lab(g, scen, dur, cond, d):
    return f"r16{g}_{scen}{dur}{'_' + cond if cond else ''}_{d}"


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
    _add("h", "u", "base", "", "", "none")
    for s in H_FL:
        for d in H_DES:
            _add("h", "u", s, "", "", d)
    for p in N_POPS:
        for dur in N_DURS:
            _add("n", p, "base", dur, "", "none")
            for s in N_FL:
                for d in N_DES:
                    _add("n", p, s, dur, "", d)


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
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round16.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round16.sh")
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
            print(f"[selfcheck] group {g}: runner tools/run_p1_round16.sh missing or not executable here; "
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
            raise SystemExit(f"[r16] no summary files match {prefix}_*_summary.csv")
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


CLAIM = {"sup": (-MARGIN, "less"), "gt02": (MARGIN, "greater"), "tost": (None, "tost"), "ni": (MARGIN, "less"),
         "gt0": (0.0, "greater"), "two": (0.0, "two")}


def pval(diffs, code):
    """p of the claim test `code` (see module docstring)."""
    null, alt = CLAIM[code]
    if alt == "tost":
        return max(_p1(diffs, MARGIN, "less"), _p1(diffs, -MARGIN, "greater"))
    return _p1(diffs, null, alt)


def canon(kind, vec, code):
    """Key of the statistical test; a vector and its exact negation give the same test (null and direction flip)."""
    null, alt = CLAIM[code]
    neg = tuple(-x for x in vec)
    if alt in ("two", "tost"):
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


def classify(r, kind, intent):
    """Claim code a contrast's own result supports, given the claim the rule intends (None: no claim).
    Precedence: beats / beaten, equal (TOST), membership / non-inferiority, CI-above tests, better / worse. Outage: only
    'CI above 0'. Same logic as tools/p1_round15_holm_posthoc.py classify()."""
    if r is None:
        return None
    if kind == "outage":
        return "gt0" if intent == "gt0" and r["lo"] > 0 else None
    if r["hi"] < -MARGIN:
        return "sup"
    if r["lo"] > MARGIN:
        return "gt02"
    if intent in ("two", "sup") and r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN:
        return "tost"
    if intent == "ni" and r["hi"] <= MARGIN:
        return "ni"
    if intent == "gt0" and r["lo"] > 0:
        return "gt0"
    if intent == "two" and (r["hi"] < 0 or r["lo"] > 0):
        return "two"
    return None


def fmt(r, intent=None, kind="cdr"):
    """Estimate [CI]; with an intent also the claim made and its p (or 'no claim')."""
    if r is None:
        return "n/a (metric unavailable, e.g. no goodput column)"
    s = f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}]"
    if intent:
        c = classify(r, kind, intent)
        s += f" p[{c}]={pval(r['diffs'], c):.3g}" if c else " no claim"
    return s + f" n={r['n']}"


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}     # (kind, mode, difference vector) -> member
        self.dropped = {}    # (A, B, kind, mode) -> {...}  identical to 0 on every seed
        self.noclaim = {}    # (A, B, kind) -> {...}
        self.stage = []

    def peek(self, a, b, kind="cdr"):
        """Paired contrast a - b of a metric, NOT registered in the Holm family."""
        ca, cb = self.d.metric(a, kind), self.d.metric(b, kind)
        common = sorted(ca.keys() & cb.keys())
        return contrast([ca[s] - cb[s] for s in common]) if common else None

    def use(self, a, b, tags, intent, kind="cdr"):
        """Stage a contrast a verdict rests on; intent = the claim the rule makes ('ni', 'two', 'gt0', 'gt02'); the claim
        actually tested is classify(result, intent)."""
        self.stage.append((a, b, [tags] if isinstance(tags, str) else list(tags), intent, kind))

    def flush(self, commit):
        """Commit the staged contrasts of one rule (only when the rule is evaluable) to the family."""
        stage, self.stage = self.stage, []
        if not commit:
            return
        for a, b, tags, intent, kind in stage:
            r = self.peek(a, b, kind)
            if r is None:
                continue
            vec = tuple(r["diffs"])
            if all(x == 0 for x in vec):
                f = self.dropped.setdefault((a, b, kind), {"A": a, "B": b, "kind": kind, "mode": "-", "tags": set()})
                f["tags"].update(tags)
                continue
            code = classify(r, kind, intent)
            if code is None:
                f = self.noclaim.setdefault((a, b, kind), {"A": a, "B": b, "kind": kind, "rec": r, "tags": set()})
                f["tags"].update(tags)
                continue
            key = canon(kind, vec, code)
            f = self.family.get(key)
            if f is None:
                f = self.family[key] = {"A": a, "B": b, "kind": kind, "mode": code, "rec": r, "tags": set(), "dups": [],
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
        self.verdicts = []   # (rule, text, [tags whose contrasts the verdict uses], evaluable)

    def p(self, s=""):
        print(s)
        self.lines.append(s)

    def verdict(self, rule, text, tags, evaluable=True):
        self.p(f"{rule} verdict: {text}")
        self.verdicts.append((rule, text, tags, evaluable))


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
H_SIDS = [("h", "u" + s, "", "") for s in H_FL]
N_SIDS = [("n", p + s, dur, "") for p in N_POPS for s in N_FL for dur in N_DURS]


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
            o.p(f"   {sid_name(sid):28s} {x}-best({best}) {fmt(r, "ni")} -> {vocab(r)}")
        W[sid] = {"best": best, "w02": sorted(w02, key=key)}
        o.p(f"W_s^0.02 [{sid_name(sid)}] best = {best}; W_s^0.02 = {{"
            + ", ".join(f"{x} ({cmean(cm, sl(sid, x)):.4f})" for x in W[sid]["w02"]) + "}")
    return W


def tagW(C, W, sid, tags, designs):
    """Stage the (D - best) contrasts of the given designs of a scenario under the tags; claim from each result."""
    if W.get(sid) is None:
        return
    best = W[sid]["best"]
    for x in designs:
        if x != best:
            C.use(sl(sid, x), sl(sid, best), tags, "ni")


# ---------------------------------------------------------------- rules
def rule1(o, C, cm, W):
    o.p("== R16-1 Linux-like TCP (u, distz): W_s^0.02 over {fqhost, pablip, thrpps, fsanyfq}; pablip-fqhost and thrpps-fqhost "
        "classified; outage of each design reported")
    res, sets = {}, {}
    for cond in T_CONDS:
        for dur in DURS:
            sid = ("t", "udistz", dur, cond)
            if W[sid] is None:
                continue
            nm = f"{cond} {DUR_NAME[dur]:5s}"
            F, P, T = sl(sid, "fqhost"), sl(sid, "pablip"), sl(sid, "thrpps")
            for x, l in (("pablip", P), ("thrpps", T)):
                r = C.peek(l, F)
                o.p(f"   {nm} {x}-fqhost {fmt(r, "two")} -> {vocab(r)}")
            for x in WSET["t"]:
                l = sl(sid, x)
                o.p(f"   {nm} {x:8s} outage {cmean(cm, l, 'outage_mean'):.4f}  onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}  "
                    f"steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  CDR {cmean(cm, l):+.4f}")
            sets[(cond, dur)] = W[sid]["w02"]
            if dur != "":
                tagW(C, W, sid, ["R16-1"], ("fqhost", "pablip", "thrpps"))
                w = W[sid]["w02"]
                res[(cond, dur)] = ("pablip" in w or "thrpps" in w) and "fqhost" not in w
                o.p(f"   {nm} pablip or thrpps in W_s^0.02: {'pablip' in w or 'thrpps' in w}; fqhost not in W_s^0.02: "
                    f"{'fqhost' not in w}")
    ev = len(res) == 4
    C.flush(ev)
    if not ev:
        o.verdict("R16-1", f"{NE} ({len(res)}/4 condition x duration sets complete)", ["R16-1"], False)
        return
    sets_txt = "; ".join(f"{c} {DUR_NAME[d]}: {{{', '.join(sets[(c, d)])}}}" for c in T_CONDS for d in ("_L30", "_L120"))
    if all(res.values()):
        txt = ("WITH TCP USERS A PER-SOURCE DETECTOR WINS LONG ATTACKS UNDER LINUX-LIKE TCP SETTINGS "
               "(both conditions, 30 s and 120 s)")
    else:
        txt = ("THE PER-SOURCE-DETECTOR RESULT IS STATED FOR THE 1 s RTO ONLY (not all of both conditions x 30/120 s met); "
               f"W_s^0.02 per condition: {sets_txt}")
    o.verdict("R16-1", txt, ["R16-1"])


def rule2(o, C, cm, W):
    o.p("== R16-2 hash buckets (u): (a) fqhost64k b1000 - ood7 CI above +0.02; (b) fqhost64k - none at b1000 CI above 0 "
        "(b500 reported); (c) fqhost64k-fqhost and fsanyfq64k-fsanyfq per flood, W_s^0.02 per flood")
    for fl in H_FL:
        for x, y in (("fqhost64k", "fqhost"), ("fsanyfq64k", "fsanyfq")):
            a, b = lab("h", "u" + fl, "", "", x), lab("h", "u" + fl, "", "", y)
            if C.missing([a, b]):
                skip(o, f"R16-2c {fl} {x}-{y}", C.missing([a, b]))
                continue
            r = C.peek(a, b)
            o.p(f"   (c) {fl:5s} {x}-{y} CDR {fmt(r)} -> {vocab(r)} (reported)")
    for sid in H_SIDS:
        if W[sid] is not None:
            o.p(f"   (c) {sid[1]:6s} W_s^0.02 = {{{', '.join(W[sid]['w02'])}}} (best {W[sid]['best']}) (reported)")
    ra = rb = None
    a, b = lab("h", "ub1000", "", "", "fqhost64k"), lab("h", "uood7", "", "", "fqhost64k")
    if C.missing([a, b]):
        skip(o, "R16-2a fqhost64k b1000-ood7", C.missing([a, b]))
    else:
        r = C.peek(a, b)
        ra = r["lo"] > MARGIN
        C.use(a, b, ["R16-2", "R16-2a"], "gt02")
        o.p(f"   (a) fqhost64k CDR b1000-ood7 {fmt(r, 'gt02')} -> CI above +0.02: {'yes' if ra else 'no'}")
    for fl in ("b500", "b1000"):
        a, b = lab("h", "u" + fl, "", "", "fqhost64k"), lab("h", "u" + fl, "", "", "none")
        if C.missing([a, b]):
            skip(o, f"R16-2b fqhost64k-none {fl}", C.missing([a, b]))
            continue
        r = C.peek(a, b)
        if fl == "b1000":
            rb = r["lo"] > 0
            C.use(a, b, ["R16-2", "R16-2b"], "gt0")
            o.p(f"   (b) fqhost64k-none {fl} CDR {fmt(r, 'gt0')} -> CI above 0: {'yes' if rb else 'no'}")
        else:
            o.p(f"   (b) fqhost64k-none {fl} CDR {fmt(r)} (reported)")
    ev = ra is not None and rb is not None
    C.flush(ev)
    ta = NE if ra is None else ("FQ-HOST'S FALL WITH THE NUMBER OF HOSTS IS NOT A HASH-COLLISION ARTEFACT" if ra else
                                "FQ-HOST'S FALL WITH THE NUMBER OF HOSTS IS NOT SHOWN TO SURVIVE 65,536 BUCKETS")
    tb = NE if rb is None else ("FQ-HOST IS WORSE THAN NO DEFENCE AT 1000 HOSTS (may be written)" if rb else
                                "FQ-HOST IS NOT SHOWN TO BE WORSE THAN NO DEFENCE AT 1000 HOSTS (not to be written)")
    o.verdict("R16-2", f"(a) {ta}; (b) {tb}", ["R16-2a", "R16-2b", "R16-2"], ev)


def rule3(o, C, cm, W):
    o.p("== R16-3 host count (both populations, 8 and 30 s): W_s^0.02 per (pop, flood, L); (a) thrpps not in W_s^0.02 at n60 "
        "and n100 in all four (pop, L); (b) neither pablip nor thrpps in W_s^0.02 at n100 in all four; (c) thrpps-none, "
        "pablip-none reported")
    for p in N_POPS:
        for dur in N_DURS:
            for fl in ("n60", "n100"):
                nn = lab("n", p + fl, dur, "", "none")
                for x in ("thrpps", "pablip"):
                    l = lab("n", p + fl, dur, "", x)
                    if C.missing([l, nn]):
                        skip(o, f"R16-3c {p} {fl} {DUR_NAME[dur]} {x}-none", C.missing([l, nn]))
                        continue
                    r = C.peek(l, nn)
                    o.p(f"   (c) {p} {fl:4s} {DUR_NAME[dur]:5s} {x}-none CDR {fmt(r)} -> {vocab(r)} (reported)")
    a_n = a_k = b_n = b_k = 0
    for p in N_POPS:
        for dur in N_DURS:
            for fl in ("n60", "n100"):
                sid = ("n", p + fl, dur, "")
                w = W[sid]
                if w is None:
                    continue
                a_n += 1
                a_k += "thrpps" not in w["w02"]
                tagW(C, W, sid, ["R16-3", "R16-3a"], ("thrpps",))
                if fl == "n100":
                    b_n += 1
                    b_k += "thrpps" not in w["w02"] and "pablip" not in w["w02"]
                    tagW(C, W, sid, ["R16-3", "R16-3b"], ("pablip", "thrpps"))
                o.p(f"   {p} {fl:4s} {DUR_NAME[dur]:5s} W_s^0.02 = {{{', '.join(w['w02'])}}} (best {w['best']}); "
                    f"thrpps not in W: {'thrpps' not in w['w02']}"
                    + (f"; pablip and thrpps both out: {'thrpps' not in w['w02'] and 'pablip' not in w['w02']}"
                       if fl == "n100" else ""))
    o.p(f"   (a) thrpps outside W_s^0.02 in {a_k} of {a_n} (pop, flood, L) sets (8 registered); (b) pablip and thrpps both "
        f"outside at n100 in {b_k} of {b_n} (4 registered)")
    ev = a_n == 8
    C.flush(ev)
    if not ev:
        o.verdict("R16-3", f"{NE} ({a_n}/8 sets complete)", ["R16-3a", "R16-3b", "R16-3"], False)
        return
    ta = ("THE PER-SOURCE PACKET-RATE THRESHOLD STOPS PAYING ONCE EACH HOST SENDS LESS THAN ITS LIMIT" if a_k == 8 else
          f"THE PER-SOURCE PACKET-RATE THRESHOLD IS NOT SHOWN TO STOP PAYING AT n60 AND n100 ({a_k}/8 sets exclude thrpps)")
    tb = ("PER-SOURCE ATTRIBUTION PAYS ONLY WHILE EACH HOST SENDS ABOVE THE DETECTOR'S PER-HOST LIMIT" if b_k == 4 else
          f"PER-SOURCE ATTRIBUTION IS NOT SHOWN TO PAY ONLY ABOVE THE PER-HOST LIMIT ({b_k}/4 sets exclude both at n100)")
    o.verdict("R16-3", f"(a) {ta}; (b) {tb}", ["R16-3a", "R16-3b", "R16-3"])


def rule4(o, C, cm, W):
    o.p("== R16-4 replication of campaign 15 at distz (N group): 8 s pablip-fqhost beats in u and is beaten or worse in v; "
        "30 s thrpps best in v and fqhost not in W_s^0.02 in u and in v")
    fails, ev = [], True
    cls = {}
    for p in N_POPS:
        sid = ("n", p + "distz", "", "")
        P, F = sl(sid, "pablip"), sl(sid, "fqhost")
        if C.missing([P, F]):
            skip(o, f"R16-4 {p} 8 s", C.missing([P, F]))
            ev = False
            continue
        r = C.peek(P, F)
        cls[p] = vocab(r)
        C.use(P, F, ["R16-4"], "two")
        o.p(f"   {p} distz 8 s pablip-fqhost {fmt(r, "two")} -> {vocab(r)}")
    if "u" in cls and cls["u"] != "beats":
        fails.append(f"8 s u: pablip-fqhost is {cls['u']}, not beats")
    if "v" in cls and cls["v"] not in ("beaten", "worse"):
        fails.append(f"8 s v: pablip-fqhost is {cls['v']}, not beaten or worse")
    for p in N_POPS:
        sid = ("n", p + "distz", "_L30", "")
        w = W[sid]
        if w is None:
            ev = False
            continue
        if p == "v":
            o.p(f"   v distz 30 s best = {w['best']} (thrpps best: {w['best'] == 'thrpps'}; no contrast: best is by mean CDR)")
            if w["best"] != "thrpps":
                fails.append(f"30 s v: best is {w['best']}, not thrpps")
        tagW(C, W, sid, ["R16-4"], ("fqhost",))
        o.p(f"   {p} distz 30 s W_s^0.02 = {{{', '.join(w['w02'])}}}; fqhost not in W_s^0.02: {'fqhost' not in w['w02']}")
        if "fqhost" in w["w02"]:
            fails.append(f"30 s {p}: fqhost in W_s^0.02")
    ev = ev and len(cls) == 2
    C.flush(ev)
    if not ev:
        o.verdict("R16-4", NE, ["R16-4"], False)
        return
    o.verdict("R16-4", "REPLICATED" if not fails else "NOT REPLICATED (" + "; ".join(fails) + ")", ["R16-4"])


# ---------------------------------------------------------------- identity check
def identity(o, d):
    o.p("== identity check (same seeds and arguments; summary columns except scenario, and aw values)")
    a, b = lab("h", "ubase", "", "", "none"), lab("n", "ubase", "", "", "none")
    if not (d.complete(a) and d.complete(b)):
        o.p(f"   {a} vs {b}: SKIPPED (incomplete)")
        return
    same = 0
    for sd in SEEDS:
        ra = {k: v for k, v in d.rows[a][sd].items() if k != "scenario"}
        rb = {k: v for k, v in d.rows[b][sd].items() if k != "scenario"}
        same += ra == rb and d.aw[(a, sd)] == d.aw[(b, sd)]
    o.p(f"   {a} vs {b}: identical on {same} of {len(SEEDS)} seeds" + ("" if same == len(SEEDS) else "  <-- NOT IDENTICAL"))


# ---------------------------------------------------------------- Holm
def holm(C, path, o):
    fam = list(C.family.values())
    dropped = list(C.dropped.values())
    noclaim = list(C.noclaim.values())
    name = lambda f: f"{f['A']}-{f['B']}"  # noqa: E731
    m = len(fam)
    for f in fam:
        f["p"] = pval(list(f["vec"]), f["mode"])
    order = sorted(range(m), key=lambda i: (fam[i]["p"], fam[i]["kind"], fam[i]["mode"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R16-1..R16-4 (corrected definition, plan section 6); "
             "alpha 0.05",
             "# definition: each contrast a verdict rests on gets a claim direction from its own result and is tested one-sided "
             "in that direction: ni = membership in W_s^0.02 / non-inferior (hi <= +0.02), H0 delta >= +0.02; gt02 = exclusion "
             "from W_s^0.02 or 'beaten' or 'CI above +0.02' (lo > +0.02), H0 delta <= +0.02; sup = 'beats' (hi < -0.02), H0 delta "
             ">= -0.02; gt0 = 'CI above 0', H0 delta <= 0; tost = 'equal', larger of the two one-sided p; two = 'better'/'worse', "
             "two-sided p of delta = 0.",
             "# a contrast whose result makes no claim (inconclusive; an exclusion whose CI straddles +0.02; a failed CI-above "
             "test) is listed as 'no claim' and is NOT in the family; contrasts (same metric) with identical per-seed difference "
             "vectors or an exact negation of one (same pair, other orientation, mirrored claim) are one member (duplicates "
             "listed after 'also'); contrasts identical to 0 on every seed are dropped. Claim precedence: beats/beaten, equal, "
             "membership/non-inferiority, CI-above tests, better/worse; outage contrasts only 'CI above 0'.",
             "# contrast = A-B in CDR (kind cdr), or the stated metric"]
    lines += [f"# dropped (identical to 0 on every seed): {name(f)} [{f['kind']}] ({','.join(sorted(f['tags']))})"
              for f in dropped]
    lines += [f"# no claim: {name(f)} [{f['kind']}] ({','.join(sorted(f['tags']))}) | {f['rec']['m']:+.5f} "
              f"[{f['rec']['lo']:+.5f}, {f['rec']['hi']:+.5f}] | vocabulary: {vocab(f['rec'])}" for f in noclaim]
    lines.append("# id [metric/mode] (verdict tags) | estimate [95% CI] | raw p | Holm p | survives")
    surv = {}
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        surv[id(f)] = adj[i] < 0.05
        also = "".join(f" | also {t}" for t in f["dups"])
        lines.append(f"{name(f)} [{f['kind']}/{f['mode']}] ({','.join(sorted(f['tags']))}) | "
                     f"{r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | {f['p']:.3g} | {adj[i]:.3g} | "
                     f"{'yes' if adj[i] < 0.05 else 'no'}{also}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm family (corrected definition): {m} distinct contrasts; {len(dropped)} dropped (identical to 0), "
        f"{len(noclaim)} make no claim and are not in the family; "
        f"duplicates merged: {sum(len(f['dups']) for f in fam)}")
    o.p(f"== Holm over the round-16 family: {k} of {m} significant after adjustment")
    o.p("== verdicts with and without Holm (registered criteria decide; Holm column is the robustness check)")
    seen = set()
    for rule, text, tags, evaluable in o.verdicts:
        for tg in tags:
            if tg in seen:
                continue
            seen.add(tg)
            if not evaluable:
                o.p(f"{tg} holds after Holm: n/a (not evaluable)")
                continue
            used = [f for f in fam if tg in f["tags"]]
            nc = sum(1 for f in noclaim if tg in f["tags"])
            extra = f"; {nc} further contrast(s) make no claim" if nc else ""
            if not used:
                o.p(f"{tg} holds after Holm: no (0 of 0 contrasts survive; no claim made{extra})")
                continue
            ns = sum(surv[id(f)] for f in used)
            o.p(f"{tg} holds after Holm: {'yes' if ns == len(used) else 'no'} ({ns} of {len(used)} contrasts survive{extra})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round16")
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
        raise SystemExit(f"[r16] {len(incomplete)} of {len(exp)} expected cells lack seeds 2301-2330: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round16_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
    with open(os.path.join(a.out_dir, "p1_round16_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 16: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction of the claim each contrast's own result makes (ni: H0 delta >= +0.02; "
        "gt02: H0 delta <= +0.02; sup: H0 delta >= -0.02; gt0: H0 delta <= 0; tost: larger one-sided p; two: two-sided p of "
        "delta = 0); contrasts with no claim are outside the family")
    C = Contrasts(d)
    W = compute_W(o, C, cm, T_SIDS + H_SIDS + N_SIDS)
    rule1(o, C, cm, W)
    rule2(o, C, cm, W)
    rule3(o, C, cm, W)
    rule4(o, C, cm, W)
    identity(o, d)
    holm(C, os.path.join(a.out_dir, "p1_round16_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | legit delay (ms) | attack throughput ratio to None "
        "| legit dropped by mitigation per run")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:40s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}")
            + "  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}"))
    with open(os.path.join(a.out_dir, "p1_round16_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
