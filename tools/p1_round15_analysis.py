"""p1_round15_analysis.py - round 15 of paper 1: per-cell statistics, rules R15-1..R15-8, identity checks, Holm.

Spec: docs/plans/2026-12-05-p1-round15.md (sections 3-7). 210 cells x 30 seeds (2201-2230); runner tools/run_p1_round15.sh;
labels r15<g>_<pop><scen>[_L30|_L120][_<cond>]_<design>; pop u = 80 users TCP 80/443 + UDP 8080, v = 80 users all UDP,
c20u / c20t / c80u = flash-crowd populations (campaign 10); _L30 / _L120 = 30 s / 120 s attack.

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round15_attackwindow.csv). Attack window (10, 18] for 8 s cells, (10, 40] for
        _L30, (10, 130] for _L120 (bins with time_s in (start, end], as attack_window_metrics.py). The summary files, when
        present, also supply legit_drops_by_mitigation (nan when no summary file exists).
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 tools/run_p1_round15.sh for every group.
Outputs (--out-dir): p1_round15_cells.csv, p1_round15_rules.txt, p1_round15_holm.txt and lab7_round15_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv).

Per run: aw_* = mean over the attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins whose
legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed, reference cell of the same population,
duration and condition). CDR_s = 1 - x(cell, s) / x(ref, s) for x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset,
steady. Reference of a crowd cell = r15c_<crowd>flash_none (campaign 10); of everything else <pop>base[_Lx][_cond]_none.

Vocabulary (plan section 5; vocab() is the only place it is implemented), contrast A - B, 95% paired-t CI over 30 seeds:
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02 = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the group's designs minus none.
Holm (plan section 6): one-sided p-values as registered. mode 'ni': H0 delta >= +0.02 (non-inferiority, W membership, upper
    bound <= 0.02 claims); 'sup': H0 delta >= -0.02 ("beats"); 'gt0': H0 delta <= 0 ("CI above 0"); 'gt02': H0 delta <= +0.02
    ("CI above +0.02"); 'two': two-sided p of delta = 0 (classification in any direction).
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

SEEDS = list(range(2201, 2231))
HI = {"": 18.0, "_L30": 40.0, "_L120": 130.0}
MARGIN = 0.02
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac"]
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps"}
DROPS = "legit_drops_by_mitigation"

DURS = ["", "_L30", "_L120"]
DUR_NAME = {"": "8 s", "_L30": "30 s", "_L120": "120 s"}
D_DES = ["none", "fqhost", "pablip", "thrpps", "b2ip", "fsanyfq"]
D_W = [x for x in D_DES if x != "none"]
CROWDS = ["c20u", "c20t", "c80u"]
CSCEN = ["flash", "finplain", "finevade"]
C_DES = ["none", "fqhost", "fsany", "fsanyfq", "pablip"]
C_BASE_DES = ["none", "fsany1k", "fsanyfq1k", "pablip1k"]
K_CONDS = {"u": ["", "rto02", "buf250", "rto02buf250", "fq1000"], "v": ["", "buf250", "fq1000"]}
K_DES = ["none", "fqhost", "pablip", "thrpps", "fsanyfq"]
S_FL = ["ood7", "b500", "b1000", "o2", "o2m"]
S_DES = ["none", "fqhost", "hl05", "fsany", "fsanyfq", "pablip", "portacl", "portaclfq"]
S_W = [x for x in S_DES if x != "none"]
P_FL = ["dist", "distz", "oog40", "split15", "evade"]
P_DES = ["none", "fqhost", "fsanyfq", "portacl", "portaclfq"]
P_W = [x for x in P_DES if x != "none"]

META = {}          # label -> {g, pop, scen, dur, cond, design}
EXPECTED = []      # labels in runner order


def lab(g, scen, dur, cond, d):
    return f"r15{g}_{scen}{dur}{'_' + cond if cond else ''}_{d}"


def _add(g, pop, scen, dur, cond, d):
    label = lab(g, pop + scen, dur, cond, d)
    META[label] = {"g": g, "pop": pop, "scen": scen, "dur": dur, "cond": cond, "design": d}
    EXPECTED.append(label)


def _build():
    for p in "uv":
        for dur in DURS:
            _add("d", p, "base", dur, "", "none")
            for d in D_DES:
                _add("d", p, "distz", dur, "", d)
    for c in CROWDS:
        for s in CSCEN:
            for d in C_DES:
                _add("c", c, s, "", "", d)
    for p in "uv":
        for d in C_BASE_DES:
            _add("c", p, "base", "", "", d)
    for p in "uv":
        for cond in K_CONDS[p]:
            _add("k", p, "base", "", cond, "none")
            for d in K_DES:
                _add("k", p, "distz", "", cond, d)
    _add("s", "u", "base", "", "", "none")
    for s in S_FL:
        for d in S_DES:
            _add("s", "u", s, "", "", d)
    _add("p", "u", "base", "", "", "none")
    for s in P_FL:
        for d in P_DES:
            _add("p", "u", s, "", "", d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    m = META[label]
    if m["g"] == "c" and m["pop"] in CROWDS:
        return f"r15c_{m['pop']}flash_none"
    return lab(m["g"], m["pop"] + "base", m["dur"], m["cond"], "none")


def win_hi(label):
    """Attack window upper edge (s): 18 (8 s), 40 (_L30), 130 (_L120)."""
    return HI[META[label]["dur"]]


def runner_labels(group):
    """Labels printed by DRYRUN=1 tools/run_p1_round15.sh for a group (None when the runner cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round15.sh")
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
    for g in "dckps":
        got = runner_labels(g)
        if got is None:
            print(f"[selfcheck] group {g}: runner not executable here; expected {len(exp_by[g])} labels listed explicitly")
            continue
        same = got == exp_by[g]
        ok &= same
        print(f"[selfcheck] group {g}: runner {len(got)} labels, expected_cells {len(exp_by[g])}, "
              f"{'identical (same order)' if same else 'DIFFERENT'}")
        if not same:
            print("   only in runner:", sorted(set(got) - set(exp_by[g]))[:10], " only in analysis:",
                  sorted(set(exp_by[g]) - set(got))[:10])
    print(f"[selfcheck] total expected cells {len(EXPECTED)}; " + ("OK" if ok and len(EXPECTED) == 210 else "MISMATCH"))
    return ok and len(EXPECTED) == 210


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
            raise SystemExit(f"[r15] no summary files match {prefix}_*_summary.csv")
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


def pval(diffs, mode):
    """One-sided / two-sided p of the registered test (see module docstring)."""
    n = len(diffs)
    if n < 2:
        return 1.0
    m, sd = st.mean(diffs), st.stdev(diffs)
    null = {"two": 0.0, "ni": MARGIN, "sup": -MARGIN, "gt0": 0.0, "gt02": MARGIN}[mode]
    alt = {"two": "two", "ni": "less", "sup": "less", "gt0": "greater", "gt02": "greater"}[mode]
    x = m - null
    if sd == 0:
        if x == 0:
            return 1.0
        return 0.0 if (alt == "two" or (alt == "less") == (x < 0)) else 1.0
    t = x / (sd / math.sqrt(n))
    if alt == "two":
        return float(2 * stats.t.sf(abs(t), n - 1))
    return float(stats.t.cdf(t, n - 1) if alt == "less" else stats.t.sf(t, n - 1))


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


def fmt(r, mode="two"):
    if r is None:
        return "n/a (metric unavailable, e.g. no goodput column)"
    return (f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p[{mode}]={pval(r['diffs'], mode):.3g} n={r['n']}")


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}
        self.free = defaultdict(int)     # count rules: contrasts that need no test (design is the best one)

    def peek(self, a, b, kind="cdr"):
        """Paired contrast a - b of a metric (b None: the metric of a alone), NOT registered in the Holm family."""
        ca = self.d.metric(a, kind)
        if b is None:
            seeds = sorted(ca)
            return contrast([ca[s] for s in seeds]) if seeds else None
        cb = self.d.metric(b, kind)
        common = sorted(ca.keys() & cb.keys())
        return contrast([ca[s] - cb[s] for s in common]) if common else None

    def use(self, a, b, tags, mode, kind="cdr", sat=None):
        """Registered contrast; tags feed 'holds after Holm'. sat: criterion satisfied (count rules only)."""
        r = self.peek(a, b, kind)
        if r is None:
            return None
        key = (frozenset((a, b)) if mode == "two" else (a, b), kind, mode)
        f = self.family.setdefault(key, {"A": a, "B": b, "kind": kind, "mode": mode, "rec": r, "tags": set(), "sat": {}})
        for t in ([tags] if isinstance(tags, str) else tags):
            f["tags"].add(t)
            if sat is not None:
                f["sat"][t] = sat
        return r

    def missing(self, labels):
        return sorted({l for l in labels if not self.d.ok(l)})


class Out:
    def __init__(self):
        self.lines = []
        self.verdicts = []   # (rule, text, [tags whose contrasts the verdict uses])

    def p(self, s=""):
        print(s)
        self.lines.append(s)

    def verdict(self, rule, text, tags):
        self.p(f"{rule} verdict: {text}")
        self.verdicts.append((rule, text, tags))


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
    return f"{scen} {DUR_NAME[dur]}" + (f" {cond}" if cond else "")


def sl(sid, d):
    return lab(sid[0], sid[1], sid[2], sid[3], d)


D_SIDS = [("d", p + "distz", dur, "") for p in "uv" for dur in DURS]
S_SIDS = [("s", "u" + s, "", "") for s in S_FL]
P_SIDS = [("p", "u" + s, "", "") for s in P_FL]
WSET = {"d": D_W, "s": S_W, "p": P_W}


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
            o.p(f"   {sid_name(sid):14s} {x}-best({best}) {fmt(r, 'ni')} -> {vocab(r)}")
        W[sid] = {"best": best, "w02": sorted(w02, key=key)}
        o.p(f"W_s^0.02 [{sid_name(sid)}] best = {best}; W_s^0.02 = {{"
            + ", ".join(f"{x} ({cmean(cm, sl(sid, x)):.4f})" for x in W[sid]["w02"]) + "}")
    return W


def tagW(C, W, sid, tags, sat_tag=None):
    """Register the (D - best) contrasts of a scenario (mode ni) under the given tags; they are used by that rule."""
    if W.get(sid) is None:
        return
    best = W[sid]["best"]
    for x in WSET[sid[0]]:
        if x != best:
            r = C.peek(sl(sid, x), sl(sid, best))
            C.use(sl(sid, x), sl(sid, best), tags, "ni", sat=(None if sat_tag is None else noninf(r)))


# ---------------------------------------------------------------- rules
def rule1(o, C, cm, W):
    o.p("== R15-1 duration (distz): pablip-fqhost and thrpps-fqhost classified (two-sided), W_s^0.02 over "
        "{fqhost, pablip, thrpps, b2ip, fsanyfq}; outage/onset/steady reported")
    champ = {"v": "fqhost", "u": "pablip"}
    wres = {}
    for p in "uv":
        for dur in DURS:
            sid = ("d", p + "distz", dur, "")
            F, P, T = sl(sid, "fqhost"), sl(sid, "pablip"), sl(sid, "thrpps")
            tags = ["R15-1", f"R15-1:{p}"]
            if C.missing([F, P, T]):
                skip(o, f"R15-1 {p} {DUR_NAME[dur]}", C.missing([F, P, T]))
            else:
                for x, l in (("pablip", P), ("thrpps", T)):
                    r = C.use(l, F, tags, "two")
                    o.p(f"   {p} distz {DUR_NAME[dur]:5s} {x}-fqhost {fmt(r)} -> {vocab(r)}")
                for x, l in (("fqhost", F), ("pablip", P), ("thrpps", T)):
                    o.p(f"   {p} distz {DUR_NAME[dur]:5s} {x:7s} outage {cmean(cm, l, 'outage_mean'):.4f}  "
                        f"onset CDR {cmean(cm, l, 'onset_cdr_mean'):+.4f}  steady CDR {cmean(cm, l, 'steady_cdr_mean'):+.4f}  "
                        f"CDR {cmean(cm, l):+.4f}")
                o.p(f"   {p} distz {DUR_NAME[dur]:5s} outage pablip-fqhost {fmt(C.peek(P, F, 'outage'))}")
            tagW(C, W, sid, tags)
            wres[(p, dur)] = W[sid]
    parts = []
    for p in "uv":
        c = champ[p]
        w = [wres[(p, dur)] for dur in DURS]
        if any(x is None for x in w):
            parts.append(f"{p}: PENDING")
            continue
        inw = [c in x["w02"] for x in w]
        dep = inw[0] and not inw[2]
        allin = all(inw)
        o.p(f"   {p}: {c} in W_s^0.02 at 8/30/120 s: {inw[0]}/{inw[1]}/{inw[2]}  (best: "
            + "/".join(x["best"] for x in w) + ")")
        parts.append(f"{p} ({c}): winner depends on attack duration = {'yes' if dep else 'no'}; "
                     f"{c} wins without a duration condition = {'yes' if allin else 'no'}")
    o.verdict("R15-1", "; ".join(parts), ["R15-1:u", "R15-1:v", "R15-1"])


def rule2(o, C, cm):
    o.p("== R15-2 crowds: (a) upper CI bound of the flash-cell CDR <= 0.02 for fsany and fsanyfq; (b) fsanyfq-fqhost "
        "non-inferior in all six attack-in-crowd cells; (c) legit packets dropped by mitigation reported")
    parts = []
    a_ok, a_n, b_ok, b_n = 0, 0, 0, 0
    for c in CROWDS:
        for x in ("fsany", "fsanyfq"):
            l = lab("c", c + "flash", "", "", x)
            if C.missing([l]):
                skip(o, f"R15-2a {c} {x}", C.missing([l]))
                continue
            r = C.use(l, None, ["R15-2", "R15-2:a"], "ni")
            a_n += 1
            a_ok += noninf(r)
            o.p(f"   (a) {c} flash {x:8s} CDR {fmt(r, 'ni')} -> upper bound <= +0.02: {'yes' if noninf(r) else 'no'}")
    for c in CROWDS:
        for s in ("finplain", "finevade"):
            A, B = lab("c", c + s, "", "", "fsanyfq"), lab("c", c + s, "", "", "fqhost")
            if C.missing([A, B]):
                skip(o, f"R15-2b {c} {s}", C.missing([A, B]))
                continue
            r = C.use(A, B, ["R15-2", "R15-2:b"], "ni")
            b_n += 1
            b_ok += noninf(r)
            o.p(f"   (b) {c} {s:8s} fsanyfq-fqhost {fmt(r, 'ni')} -> {vocab(r)}; non-inferior: {'yes' if noninf(r) else 'no'}")
    for c in CROWDS:
        for s in CSCEN:
            o.p(f"   (c) {c} {s:8s} legit packets dropped by the rule/mitigation per run (mean): "
                + ", ".join(f"{x} {drops_mean(C.d, lab('c', c + s, '', '', x)):.1f}" for x in ("fsany", "fsanyfq", "pablip")))
    o.p(f"   (a) {a_ok} of {a_n} flash cells with upper bound <= +0.02 (6 registered); (b) {b_ok} of {b_n} non-inferior (6 registered)")
    ta = "PENDING" if a_n < 6 else ("FLOWSPEC-ANY AND FS-ANY+FQ-HOST SPARE FLASH CROWDS IN ALL THREE POPULATIONS" if a_ok == 6 else
                                   f"FLASH CROWDS ARE NOT SPARED IN ALL CASES ({a_ok}/6 cells with upper bound <= +0.02)")
    tb = "PENDING" if b_n < 6 else ("THE STACK COSTS NOTHING OVER FQ-HOST IN CROWDS" if b_ok == 6 else
                                   f"THE STACK IS NOT SHOWN TO COST NOTHING OVER FQ-HOST IN CROWDS ({b_ok}/6 non-inferior)")
    o.verdict("R15-2", f"(a) {ta}; (b) {tb}", ["R15-2:a", "R15-2:b", "R15-2"])


def rule3(o, C, cm):
    o.p("== R15-3 trigger firing on users (1000 pps trigger, no attack): upper CI bound of fsany1k's CDR <= 0.02 in v base; "
        "fsanyfq1k, pablip1k and the u base control reported")
    res = None
    for p in "vu":
        for x in ("fsany1k", "fsanyfq1k", "pablip1k"):
            l = lab("c", p + "base", "", "", x)
            if C.missing([l]):
                skip(o, f"R15-3 {p} {x}", C.missing([l]))
                continue
            r = C.peek(l, None)
            o.p(f"   {p} base {x:9s} CDR {fmt(r, 'ni')} -> upper bound <= +0.02: {'yes' if noninf(r) else 'no'}"
                f"   legit dropped by mitigation per run {drops_mean(C.d, l):.1f}")
            if p == "v" and x == "fsany1k":
                C.use(l, None, ["R15-3"], "ni")
                res = noninf(r)
    o.verdict("R15-3", "PENDING" if res is None else
              ("A TRIGGER FIRING ON ALL-UDP USERS COSTS THE LENGTH RULE NOTHING (upper bound <= +0.02)" if res else
               "A TRIGGER FIRING ON ALL-UDP USERS IS NOT SHOWN TO BE FREE (upper bound > +0.02)"), ["R15-3"])


def rule4(o, C, cm):
    o.p("== R15-4 TCP settings (u distz 8 s): pablip-fqhost CDR classified (two-sided) per condition; "
        "outage(pablip) - outage(fqhost)")
    classes, rto = {}, None
    for cond in K_CONDS["u"][:4]:
        sid = ("k", "udistz", "", cond)
        P, F = sl(sid, "pablip"), sl(sid, "fqhost")
        name = cond or "default"
        if C.missing([P, F]):
            skip(o, f"R15-4 {name}", C.missing([P, F]))
            continue
        r = C.use(P, F, ["R15-4"], "two")
        classes[cond] = vocab(r)
        o.p(f"   {name:12s} pablip-fqhost CDR {fmt(r)} -> {vocab(r)}")
        if cond == "rto02":
            ro = C.use(P, F, ["R15-4"], "gt0", kind="outage")
            rto = ro["lo"] > 0
            o.p(f"   {name:12s} outage pablip-fqhost {fmt(ro, 'gt0')} -> CI above 0: {'yes' if rto else 'no'}")
        else:
            o.p(f"   {name:12s} outage pablip-fqhost {fmt(C.peek(P, F, 'outage'))}")
        for x, l in (("pablip", P), ("fqhost", F)):
            o.p(f"   {name:12s} {x:7s} outage {cmean(cm, l, 'outage_mean'):.4f}  CDR {cmean(cm, l):+.4f}")
    if len(classes) < 4:
        t1 = f"PENDING ({len(classes)}/4 conditions)"
    elif len(set(classes.values())) == 1:
        t1 = f"THE ATTRIBUTION RANKING WITH TCP USERS IS ROBUST TO MINRTO AND BUFFER (all four: {next(iter(classes.values()))})"
    else:
        t1 = "THE CLASSIFICATION CHANGES WITH THE CONDITION (" + ", ".join(f"{c or 'default'}: {v}" for c, v in classes.items()) + ")"
    t2 = ("PENDING" if rto is None else
          ("THE ONSET OUTAGE IS NOT AN ARTEFACT OF THE 1 s RTO (rto02 outage CI above 0)" if rto else
           "THE ONSET OUTAGE IS NOT SHOWN TO SURVIVE A 0.2 s RTO (rto02 outage CI not above 0)"))
    o.verdict("R15-4", f"{t1}; {t2}", ["R15-4"])


def rule5(o, C, cm):
    o.p("== R15-5 FQ buffer confound (distz 8 s): fqhost-pablip classified (two-sided) under default and fq1000; "
        "fqhost(fq1000) - fqhost(default) reported")
    same, nav = {}, 0
    for p in "uv":
        cl = {}
        for cond in ("", "fq1000"):
            sid = ("k", p + "distz", "", cond)
            F, P = sl(sid, "fqhost"), sl(sid, "pablip")
            if C.missing([F, P]):
                skip(o, f"R15-5 {p} {cond or 'default'}", C.missing([F, P]))
                continue
            r = C.use(F, P, ["R15-5"], "two")
            cl[cond] = vocab(r)
            o.p(f"   {p} {cond or 'default':8s} fqhost-pablip {fmt(r)} -> {vocab(r)}")
        a, b = lab("k", p + "distz", "", "fq1000", "fqhost"), lab("k", p + "distz", "", "", "fqhost")
        if not C.missing([a, b]):
            o.p(f"   {p} fqhost(fq1000)-fqhost(default) CDR {fmt(C.peek(a, b))}")
        if len(cl) == 2:
            nav += 1
            same[p] = cl[""] == cl["fq1000"]
    if nav < 2:
        txt = f"PENDING ({nav}/2 populations)"
    elif all(same.values()):
        txt = "FQ-HOST'S RESULTS DO NOT DEPEND ON ITS LARGER DEFAULT BUFFER (same classification under both, u and v)"
    else:
        txt = ("FQ-HOST'S RESULTS DEPEND ON ITS BUFFER (classification differs in "
               + ", ".join(p for p in same if not same[p]) + ")")
    o.verdict("R15-5", txt, ["R15-5"])


def rule6(o, C, cm, W):
    o.p("== R15-6 scale (group S): (a) fsanyfq in W_s^0.02 on >= 4 of 5 floods; (b) fqhost CDR at b1000 - at ood7 has a CI "
        "above +0.02 (b500 reported); (c) W_s^0.02 per flood")
    k = n = 0
    for sid in S_SIDS:
        w = W[sid]
        if w is None:
            continue
        n += 1
        hit = "fsanyfq" in w["w02"]
        k += hit
        if w["best"] == "fsanyfq":
            C.free["R15-6a"] += 1
        else:
            r = C.peek(sl(sid, "fsanyfq"), sl(sid, w["best"]))
            C.use(sl(sid, "fsanyfq"), sl(sid, w["best"]), ["R15-6a"], "ni", sat=noninf(r))
        o.p(f"   (a) {sid[1]:6s} fsanyfq in W_s^0.02: {'yes' if hit else 'no'}; (c) W_s^0.02 = {{{', '.join(w['w02'])}}} (best {w['best']})")
    o.p(f"   (a) fsanyfq in W_s^0.02 on {k} of {n} floods (5 registered)")
    rb = None
    for fl in ("b500", "b1000"):
        a, b = lab("s", "u" + fl, "", "", "fqhost"), lab("s", "uood7", "", "", "fqhost")
        if C.missing([a, b]):
            skip(o, f"R15-6b fqhost {fl}-ood7", C.missing([a, b]))
            continue
        if fl == "b1000":
            r = C.use(a, b, ["R15-6b"], "gt02")
            rb = r["lo"] > MARGIN
            o.p(f"   (b) fqhost CDR {fl}-ood7 {fmt(r, 'gt02')} -> CI above +0.02: {'yes' if rb else 'no'}")
        else:
            o.p(f"   (b) fqhost CDR {fl}-ood7 {fmt(C.peek(a, b))} (reported)")
    ta = "PENDING" if n < 5 else (f"THE LAYERED STACK HOLDS AS THE BOT COUNT GROWS ({k}/5)" if k >= 4 else
                                 f"THE LAYERED STACK IS NOT SHOWN TO HOLD ({k}/5)")
    tb = "PENDING" if rb is None else ("FQ-HOST'S PROTECTION FALLS WITH THE BOT-TO-USER RATIO" if rb else
                                       "FQ-HOST'S PROTECTION IS NOT SHOWN TO FALL WITH THE BOT-TO-USER RATIO")
    o.verdict("R15-6", f"(a) {ta}; (b) {tb}", ["R15-6a", "R15-6b"])


def rule7(o, C, cm, W):
    o.p("== R15-7 port allow-list (P u S, 10 floods): portaclfq-fsanyfq non-inferior in >= 8; fsanyfq-portaclfq beats in >= 5; "
        "portacl alone reported with W_s^0.02")
    ni = be = n = 0
    for sid in P_SIDS + S_SIDS:
        A, B = sl(sid, "portaclfq"), sl(sid, "fsanyfq")
        if C.missing([A, B]):
            skip(o, f"R15-7 {sid_name(sid)}", C.missing([A, B]))
            continue
        n += 1
        r1 = C.peek(A, B)
        r2 = C.peek(B, A)
        C.use(A, B, ["R15-7ni"], "ni", sat=noninf(r1))
        C.use(B, A, ["R15-7sup"], "sup", sat=(vocab(r2) == "beats"))
        ni += noninf(r1)
        be += vocab(r2) == "beats"
        o.p(f"   {sid[0]}:{sid[1]:6s} portaclfq-fsanyfq {fmt(r1, 'ni')} -> non-inferior {'yes' if noninf(r1) else 'no'}; "
            f"fsanyfq-portaclfq {fmt(r2, 'sup')} -> {vocab(r2)}")
    for sid in P_SIDS + S_SIDS:
        w = W[sid]
        if w is None:
            continue
        l = sl(sid, "portacl")
        o.p(f"   {sid[0]}:{sid[1]:6s} portacl alone: CDR {cmean(cm, l):+.4f}; in W_s^0.02: "
            f"{'yes' if 'portacl' in w['w02'] else 'no'} (best {w['best']}); legit dropped by mitigation per run "
            f"{drops_mean(C.d, l):.1f}")
    o.p(f"   portaclfq non-inferior to fsanyfq in {ni} of {n} floods (10 registered); fsanyfq beats portaclfq in {be} of {n}")
    if n < 10:
        o.verdict("R15-7", f"PENDING ({n}/10 floods)", ["R15-7ni", "R15-7sup"])
        return
    t1 = ("A STATIC PORT ALLOW-LIST IN FRONT OF FQ-HOST IS AS GOOD AS THE LAYERED STACK" if ni >= 8 else
          "A STATIC PORT ALLOW-LIST IN FRONT OF FQ-HOST IS NOT SHOWN TO BE AS GOOD AS THE LAYERED STACK")
    t2 = "THE LAYERED STACK BEATS THE ALLOW-LIST" if be >= 5 else "THE LAYERED STACK IS NOT SHOWN TO BEAT THE ALLOW-LIST"
    o.verdict("R15-7", f"{t1} ({ni}/10 non-inferior); {t2} ({be}/10 beats)", ["R15-7ni", "R15-7sup"])


def rule8(o, C, cm):
    o.p("== R15-8 replication (group D, 8 s distz): pablip-fqhost beats in u and is beaten or worse in v")
    cls = {}
    for p in "uv":
        sid = ("d", p + "distz", "", "")
        P, F = sl(sid, "pablip"), sl(sid, "fqhost")
        if C.missing([P, F]):
            skip(o, f"R15-8 {p}", C.missing([P, F]))
            continue
        r = C.use(P, F, ["R15-8"], "sup" if p == "u" else "gt0")
        cls[p] = vocab(r)
        o.p(f"   {p} distz pablip-fqhost {fmt(r, 'sup' if p == 'u' else 'gt0')} -> {vocab(r)}")
    if len(cls) < 2:
        txt = "PENDING"
    elif cls["u"] == "beats" and cls["v"] in ("beaten", "worse"):
        txt = "REPLICATED (u: beats; v: " + cls["v"] + ")"
    else:
        txt = f"NOT REPLICATED (u: {cls['u']}; v: {cls['v']})"
    o.verdict("R15-8", txt, ["R15-8"])


# ---------------------------------------------------------------- identity checks
def identity(o, d):
    o.p("== identity checks (same seeds and arguments; summary columns except scenario, and aw values)")

    def cmp_pair(a, b, name):
        if not (d.complete(a) and d.complete(b)):
            o.p(f"   {name} SKIPPED (incomplete)")
            return
        same = 0
        for sd in SEEDS:
            ra = {k: v for k, v in d.rows[a][sd].items() if k != "scenario"}
            rb = {k: v for k, v in d.rows[b][sd].items() if k != "scenario"}
            same += ra == rb and d.aw[(a, sd)] == d.aw[(b, sd)]
        o.p(f"   {name} identical on {same} of {len(SEEDS)} seeds" + ("" if same == len(SEEDS) else "  <-- NOT IDENTICAL"))

    for p in "uv":
        for x in D_DES:
            a, b = lab("d", p + "distz", "", "", x), lab("k", p + "distz", "", "", x)
            cmp_pair(a, b, f"{a} vs {b}:")
    for x in ("none", "fqhost", "fsanyfq"):
        a, b = lab("p", "udistz", "", "", x), lab("k", "udistz", "", "", x)
        cmp_pair(a, b, f"{a} vs {b}:")
    anchor = lab("d", "ubase", "", "", "none")
    for g in "ckps":
        b = lab(g, "ubase", "", "", "none")
        cmp_pair(anchor, b, f"{anchor} vs {b}:")
    anchor = lab("d", "vbase", "", "", "none")
    for g in "ck":
        b = lab(g, "vbase", "", "", "none")
        cmp_pair(anchor, b, f"{anchor} vs {b}:")


# ---------------------------------------------------------------- Holm
def holm(C, path, o):
    fam_all = sorted(C.family.values(), key=lambda f: (f["kind"], f["mode"], f["A"], f["B"] or ""))
    fam, dropped = [], []
    for f in fam_all:
        if f["B"] is not None:
            a, b = C.d.col(f["A"], "aw_legit_mbps"), C.d.col(f["B"], "aw_legit_mbps")
            common = a.keys() & b.keys()
            if common and all(a[s] == b[s] for s in common):
                dropped.append(f)
                continue
        fam.append(f)
    name = lambda f: f"{f['A']}-{f['B']}" if f["B"] is not None else f"{f['A']}"  # noqa: E731
    o.p(f"== Holm family: {len(fam_all)} distinct contrasts; dropped {len(dropped)} with identical aw_legit on every seed"
        + "".join(f"\n   dropped {name(f)} [{f['kind']}/{f['mode']}]" for f in dropped))
    m = len(fam)
    for f in fam:
        f["p"] = pval(f["rec"]["diffs"], f["mode"])
    order = sorted(range(m), key=lambda i: (fam[i]["p"], fam[i]["kind"], fam[i]["mode"], fam[i]["A"], fam[i]["B"] or ""))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R15-1..R15-8 "
             f"({len(dropped)} contrasts with identical aw_legit on every seed removed); alpha 0.05",
             "# p-values one-sided as registered: ni = non-inferiority (H0 delta >= +0.02), sup = 'beats' (H0 delta >= -0.02), "
             "gt0 = CI above 0 (H0 delta <= 0), gt02 = CI above +0.02 (H0 delta <= +0.02); two = two-sided p of delta = 0 "
             "(classification in any direction). 'B' empty: single-cell CDR (vs its reference).",
             "# a contrast listed with mode 'two' is stored in the orientation in which it was first used"]
    lines += [f"# dropped (identical aw_legit on every seed): {name(f)} [{f['kind']}/{f['mode']}]" for f in dropped]
    lines.append("# id [metric/mode] (verdict tags) | estimate [95% CI] | raw p | Holm p | survives")
    surv = {}
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        surv[id(f)] = adj[i] < 0.05
        lines.append(f"{name(f)} [{f['kind']}/{f['mode']}] ({','.join(sorted(f['tags']))}) | "
                     f"{r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | {f['p']:.3g} | {adj[i]:.3g} | "
                     f"{'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-15 family: {k} of {m} significant after adjustment")
    # a verdict holds after Holm iff every contrast it uses (verdict tags) survives; count rules (R15-6a, R15-7ni/sup):
    # the number of floods whose criterion is met by a surviving contrast (plus free passes) must reach the threshold
    need = {"R15-6a": 4, "R15-7ni": 8, "R15-7sup": 5}
    o.p("== verdicts with and without Holm (registered criteria decide; Holm column is the robustness check)")
    seen = set()
    for rule, text, tags in o.verdicts:
        for tg in tags:
            if tg in seen:
                continue
            seen.add(tg)
            used = [f for f in C.family.values() if tg in f["tags"]]
            if not used:
                o.p(f"{tg} holds after Holm: n/a (no contrasts evaluated)")
                continue
            ns = sum(surv.get(id(f), False) for f in used)
            if tg in need:
                good = C.free[tg] + sum(1 for f in used if f["sat"].get(tg) and surv.get(id(f), False))
                o.p(f"{tg} holds after Holm: {'yes' if good >= need[tg] else 'no'} ({ns} of {len(used)} contrasts survive; "
                    f"count rule: {good} floods satisfied after Holm, {need[tg]} needed)")
            else:
                ok = all(surv.get(id(f), False) for f in used)
                o.p(f"{tg} holds after Holm: {'yes' if ok else 'no'} ({ns} of {len(used)} contrasts survive)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round15")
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
        raise SystemExit(f"[r15] {len(incomplete)} of {len(exp)} expected cells lack seeds 2201-2230: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round15_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
    with open(os.path.join(a.out_dir, "p1_round15_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 15: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided as registered (ni: H0 delta >= +0.02; sup: H0 delta >= -0.02; gt0: H0 delta <= 0; "
        "gt02: H0 delta <= +0.02); classifications in any direction use the two-sided p of delta = 0 (mode two)")
    C = Contrasts(d)
    W = compute_W(o, C, cm, D_SIDS + S_SIDS + P_SIDS)
    rule1(o, C, cm, W)
    rule2(o, C, cm)
    rule3(o, C, cm)
    rule4(o, C, cm)
    rule5(o, C, cm)
    rule6(o, C, cm, W)
    rule7(o, C, cm, W)
    rule8(o, C, cm)
    identity(o, d)
    holm(C, os.path.join(a.out_dir, "p1_round15_holm.txt"), o)
    o.p("== per-cell: CDR | goodput CDR | outage | onset CDR | steady CDR | legit delay (ms) | attack throughput ratio to None "
        "| legit dropped by mitigation per run")
    f4 = lambda v: "   n/a" if v != v else f"{v:+.4f}"  # noqa: E731
    for l in labels:
        c = cm[l]
        o.p(f"   {l:40s} cdr {f4(c['cdr_mean'])}  gcdr {f4(c['gcdr_mean'])}  outage {f4(c['outage_mean'])}  "
            f"onset {f4(c['onset_cdr_mean'])}  steady {f4(c['steady_cdr_mean'])}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}")
            + "  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}"))
    with open(os.path.join(a.out_dir, "p1_round15_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
