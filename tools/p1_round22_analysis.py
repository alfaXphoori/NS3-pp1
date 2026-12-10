"""p1_round22_analysis.py - round 22 of paper 1: per-cell statistics, rules R22-1 to R22-7, consistency checks, Holm.

Spec: docs/plans/2026-12-08-p1-round22.md (sections 3-4). 214 cells x 30 seeds (2901-2930); runner tools/run_p1_round22.sh.
Labels r22<g>_<pop><flood>_<design> (pop u|v; floods dist oog40 split15 distz n100 base):
    group t (sampled telemetry; dumbbell; attack 10-40 s, sim 62 s; attack window (10, 40]); modes _n1 (unsampled), _n100
        (1:100), _n1000 (1:1000), _n1000w5 (1:1000, 5 s windows):
        R sets {u,v} x {dist,oog40,split15}: none fqhost fsany_{n1,n100,n1000} fsanyfq_{n1,n100,n1000,n1000w5}           54
        A sets {u,v} x {distz,n100}: none fqhost ppsaclc fsanyfq_{n1,n100,n1000} thrppsc_{n1,n100,n1000}                  36
        users alone {u,v} base: none fsany_{n100,n1000} fsanyfq_n1000w5 thrppsc_{n100,n1000}                              12
    group f (FlowSpec rate action; 8 s attacks, sim 40 s; window (10, 18]); rl = --flowspecAction=rate 2.5 Mbps:
        {u,v} base none; {u,v} x {distz,n100}: none fqhost ppsaclc fsany fsanyfq fsanyrl fsanyfqrl;
        {u,v} x dist: none fsany fsanyrl fsanyfqrl                                                                        38
    group w (users and attackers 4:3:2:1 over four access routers; window (10, 18]); modes _S (one detector), _Q (four views,
        750 pps), _H (four views, 1200/900/600/300 pps): {u,v} base: none fsany_{S,Q,H};
        {u,v} x {dist,split15}: none fqhost fsany_{S,Q,H} fsanyfq_{S,Q,H}                                                  40
    group c (attackers 7:1:1:1, users even; window (10, 18]); modes _S, _P (four views, 3000 pps), _Q (four views, 750 pps):
        {u,v} base none; {u,v} x {dist,split15}: none fqhost fsany_{S,P,Q} fsanyfq_{S,P,Q}                                 34

Inputs
    <prefix>_<block>_<group>_summary.csv (glob <prefix>_*_summary.csv) and the matching <...>_timeseries.csv (default; the queue
        writes lab7_round22_b<k>_<g>_{summary,timeseries}.csv), or, with --aw-csv, a committed attack-window file
        (results/p1/lab7_round22_attackwindow.csv, which also carries the per-run summary figures legit_throughput_mbps,
        legit_drops_by_mitigation and mitigation_drops, so the output is identical to the one from the raw files). Attack window
        (10, 40] in group t and (10, 18] in groups f, w, c (bins with time_s in (start, end], as attack_window_metrics.py).
        NOTE: with --aw-csv pass a --prefix that matches no summary file unless the raw files are meant to be read as well.
    --selfcheck: compare expected_cells() with the labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round22.sh.
Outputs (--out-dir): p1_round22_cells.csv, p1_round22_rules.txt, p1_round22_holm.txt and lab7_round22_attackwindow.csv (when
    computed from time series); stdout = full report (identical with and without --aw-csv).

Per run: aw_* = mean over the cell's attack window; onset = (10, 12]; steady = (12, end]; outage_frac = fraction of window bins
(0.5 s) whose legit_mbps < 0.5 x the reference run's legit_mbps in the same bin (same seed). CDR_s = 1 - x(cell, s) / x(ref, s)
for x = aw_legit (CDR), aw_legit_goodput (goodput CDR), onset, steady. Registered secondary (reported, decides nothing): capped
CDR, each bin's design throughput capped at the same seed's reference bin before averaging, for bins of 0.5 s and of 2 s (2 s
bins = 4 consecutive 0.5 s bins aligned to the window start (10 s); capped mean over bins; denominator = the reference's
uncapped window mean). Reference of every cell: r22<g>_<pop>base_none of the SAME group (t, f, w or c), same seed.
Whole-run loss (reported): 1 - legit_throughput_mbps(cell, s) / legit_throughput_mbps(ref, s) from the summary CSV.
legit_throughput_mbps is a whole-run figure (labs/lab7_closed_loop_ids.cc, end-of-run FlowMonitor summary): the sum of rxBytes
of all legitimate flows to the server over the whole simulation, x 8 / (simTime - 2 s) / 1e6 (the fixed 2 s offset is the same in
cell and reference, so it cancels in the ratio). It therefore dilutes an attack-window loss by window / (simTime - 2) but also
sees drops outside the window (e.g. after attack end, or by a rule that stays active).

Vocabulary (contrast A - B, 95% paired-t CI over 30 seeds; vocab() is the only place it is implemented):
    beats iff hi < -0.02; beaten iff lo > +0.02; equal iff TOST at +-0.02 passes (90% CI inside +-0.02); better iff hi < 0
    (and not beats, not equal); worse iff lo > 0 (and not beaten, not equal); else inconclusive. Non-inferior iff hi <= +0.02.
    W_s^0.02(M) = {best} + {D : hi of (D - best) <= +0.02}, best = lowest mean CDR over the designs of the set other than none,
    the detector-driven ones taken in mode M (set = pop x flood within a group; the F sets have a single mode 'all').
    A "CDR of a base cell" is the paired CDR against the reference, i.e. the per-seed CDR vector (contrast cell - ref).

Rules (plan section 4):
    R22-1 fsanyfq_n100 in W_n100 in all 6 T R sets.
    R22-2 (a) T vbase: fsany_n1000 CDR lower bound > +0.02; (b) T ubase: fsany_n1000 CDR upper bound <= +0.02.
    R22-3 thrppsc_n100 - ppsaclc lower bound > +0.02 in all 4 T A sets.
    R22-4 (a) fsanyfqrl - fsanyfq lower bound > -0.02 in all 4 F A sets (u,v x distz,n100); (b) on F udist and vdist,
          fsanyrl - fsany upper bound <= +0.02.
    R22-5 on W vbase: (a) fsany_Q CDR lower bound > +0.02; (b) fsany_H CDR upper bound <= +0.02.
    R22-6 fsanyfq_H in W_H in all 4 W attack sets (u,v x dist,split15).
    R22-7 (a) fsany_P - fsany_S lower bound > +0.02 in all 4 C attack sets; (b) fsanyfq_P in W_P in all 4.
    Reported, decides nothing (separate "Reported" section of the output): W per set and mode for every group (F included:
    W over fqhost, ppsaclc, fsany, fsanyfq, fsanyrl, fsanyfqrl on the F A sets, over fsany, fsanyrl, fsanyfqrl on the F dist
    sets); per cell: CDR, whole-run loss, onset, steady, outage, capped CDR 0.5 s / 2 s, legit drops by mitigation (mean), runs
    with mitigation_drops > 0; fsanyfq_n1000w5 per T R set (its CDR and fsanyfq_n1000w5 - fsanyfq_n1); the ubase rows of
    fsany_Q and fsany_H in W; CDR and whole-run loss of fsanyfq_n1000w5, thrppsc_n100 and thrppsc_n1000 on the T base cells.

Holm (plan section 4, as campaigns 17-21). Every contrast a verdict rests on is tested one-sided in the direction the RULE TEXT
states, whatever its own result: membership / "upper bound <=" (mode 'ni'): H0 delta >= +0.02; "lower bound > +0.02" (mode
'gt02'): H0 delta <= +0.02; R22-4a "does not beat" (mode 'gtm02'): H0 delta <= -0.02. Membership of x in W_s^0.02(M) is the
contrast (x - best) of the set, none when x is the best. Failed claims stay in the family. Contrasts (same metric) with identical
per-seed difference vectors, or one the exact negation of the other, are one family member; contrasts identical to 0 on every
seed are dropped and listed. Holm step-down at familywise alpha = 0.025 (one-sided). A verdict "holds after Holm" iff it holds
and every contrast it rests on survives; for a verdict that does not hold the line reads "n/a (verdict does not hold)".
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

SEEDS = list(range(2901, 2931))
WIN_HI = 18.0
WIN_HI_T = 40.0
MARGIN = 0.02
ALPHA = 0.025
AW_KEYS = ["aw_legit_mbps", "aw_attack_mbps", "aw_legit_delay_ms", "aw_legit_goodput_mbps", "onset_legit_mbps",
           "steady_legit_mbps", "outage_frac", "capped05_legit_mbps", "capped2_legit_mbps",
           "legit_throughput_mbps", "legit_drops_by_mitigation", "mitigation_drops"]
SUMMARY_KEYS = ["legit_throughput_mbps", "legit_drops_by_mitigation", "mitigation_drops"]   # copied from the summary rows
KIND_COL = {"cdr": "aw_legit_mbps", "gcdr": "aw_legit_goodput_mbps", "onset": "onset_legit_mbps",
            "steady": "steady_legit_mbps", "cdr05": "capped05_legit_mbps", "cdr2": "capped2_legit_mbps",
            "wloss": "legit_throughput_mbps"}
DEN_COL = {"cdr05": "aw_legit_mbps", "cdr2": "aw_legit_mbps"}      # capped CDR: denominator = reference's uncapped window mean
DROPS = "legit_drops_by_mitigation"
MDROPS = "mitigation_drops"
GROUPS = "tfwc"
N_EXPECTED = 214
MODES = {"t": ["n1", "n100", "n1000"], "w": ["S", "Q", "H"], "c": ["S", "P", "Q"], "f": ["all"]}

POPS = ["u", "v"]
R_FLOODS = ["dist", "oog40", "split15"]
A_FLOODS = ["distz", "n100"]
X_FLOODS = ["dist", "split15"]                  # attack sets of groups w and c
T_R_DES = ["none", "fqhost", "fsany_n1", "fsany_n100", "fsany_n1000", "fsanyfq_n1", "fsanyfq_n100", "fsanyfq_n1000",
           "fsanyfq_n1000w5"]
T_A_DES = ["none", "fqhost", "ppsaclc", "fsanyfq_n1", "fsanyfq_n100", "fsanyfq_n1000", "thrppsc_n1", "thrppsc_n100",
           "thrppsc_n1000"]
T_B_DES = ["none", "fsany_n100", "fsany_n1000", "fsanyfq_n1000w5", "thrppsc_n100", "thrppsc_n1000"]
F_A_DES = ["none", "fqhost", "ppsaclc", "fsany", "fsanyfq", "fsanyrl", "fsanyfqrl"]
F_D_DES = ["none", "fsany", "fsanyrl", "fsanyfqrl"]
W_B_DES = ["none", "fsany_S", "fsany_Q", "fsany_H"]
W_DES = ["none", "fqhost", "fsany_S", "fsany_Q", "fsany_H", "fsanyfq_S", "fsanyfq_Q", "fsanyfq_H"]
C_DES = ["none", "fqhost", "fsany_S", "fsany_P", "fsany_Q", "fsanyfq_S", "fsanyfq_P", "fsanyfq_Q"]


def wset(g, f, mode):
    """Designs of the W_s set of (group, flood) in mode M (the detector-driven designs taken in mode M; none excluded)."""
    if g == "t":
        if f in R_FLOODS:
            return ["fqhost", "fsany_" + mode, "fsanyfq_" + mode]
        return ["fqhost", "ppsaclc", "fsanyfq_" + mode, "thrppsc_" + mode]
    if g == "f":
        return ["fqhost", "ppsaclc", "fsany", "fsanyfq", "fsanyrl", "fsanyfqrl"] if f in A_FLOODS else \
            ["fsany", "fsanyrl", "fsanyfqrl"]
    return ["fqhost", "fsany_" + mode, "fsanyfq_" + mode]


META = {}          # label -> {g, pop, flood, design}
EXPECTED = []      # labels in runner order
DESIGNS = defaultdict(list)    # (g, flood) -> designs in runner order (all pops)


def lab(g, pop, flood, d):
    """Label of a cell (users alone: flood 'base')."""
    return f"r22{g}_{pop}{flood}_{d}"


def ref_label(label):
    return f"r22{META[label]['g']}_{META[label]['pop']}base_none"


def _add(g, pop, flood, d):
    label = lab(g, pop, flood, d)
    META[label] = {"g": g, "pop": pop, "flood": flood, "design": d}
    EXPECTED.append(label)
    if d not in DESIGNS[(g, flood)]:
        DESIGNS[(g, flood)].append(d)


def _build():
    for p in POPS:                                         # group t, runner order
        for f in R_FLOODS:
            for d in T_R_DES:
                _add("t", p, f, d)
        for f in A_FLOODS:
            for d in T_A_DES:
                _add("t", p, f, d)
        for d in T_B_DES:
            _add("t", p, "base", d)
    for p in POPS:                                         # group f
        _add("f", p, "base", "none")
        for f in A_FLOODS:
            for d in F_A_DES:
                _add("f", p, f, d)
        for d in F_D_DES:
            _add("f", p, "dist", d)
    for p in POPS:                                         # group w
        for d in W_B_DES:
            _add("w", p, "base", d)
        for f in X_FLOODS:
            for d in W_DES:
                _add("w", p, f, d)
    for p in POPS:                                         # group c
        _add("c", p, "base", "none")
        for f in X_FLOODS:
            for d in C_DES:
                _add("c", p, f, d)


_build()


def expected_cells():
    return list(EXPECTED)


def ref_of(label):
    return ref_label(label)


def win_hi(label):
    """Attack-window upper edge (s): 40 in group t, 18 in groups f, w, c."""
    return WIN_HI_T if META[label]["g"] == "t" else WIN_HI


def rsets():
    """[(pop, flood)] of the T R sets."""
    return [(p, f) for p in POPS for f in R_FLOODS]


def asets():
    """[(pop, flood)] of the A sets (group t and group f)."""
    return [(p, f) for p in POPS for f in A_FLOODS]


def xsets():
    """[(pop, flood)] of the attack sets of groups w and c."""
    return [(p, f) for p in POPS for f in X_FLOODS]


def all_sets(g):
    """[(pop, flood)] of every W set of a group."""
    if g == "t":
        return rsets() + asets()
    if g == "f":
        return asets() + [(p, "dist") for p in POPS]
    return xsets()


def sname(p, f):
    return f"{p}{f}"


def runner_labels(group):
    """Labels printed by DRYRUN=1 GROUP=<g> tools/run_p1_round22.sh (None when the runner is missing / cannot be executed)."""
    sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "run_p1_round22.sh")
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
            print(f"[selfcheck] group {g}: runner tools/run_p1_round22.sh missing or not executable here; "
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


def _num(v):
    return float(v) if v not in (None, "") else None


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r22] no summary files match {prefix}_*_summary.csv")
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


# ---------------------------------------------------------------- W_s^0.02(M) (per set and mode)
def compute_W(C, cm):
    """W_s^0.02(M) per (group, pop, flood, mode); returns (W, report lines). Reported, decides nothing, except where a rule
    uses a member (stage_member)."""
    lines = []
    W = {}
    for g in GROUPS:
        for (p, f) in all_sets(g):
            for M in MODES[g]:
                sid = (g, p, f, M)
                des = wset(g, f, M)
                miss = C.missing([lab(g, p, f, x) for x in des])
                if miss:
                    lines.append(f"   SKIPPED W_{M} {g} {sname(p, f)}: incomplete cells (or reference): {', '.join(miss)}")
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
                    lines.append(f"   [{g}:{M}] {sname(p, f):10s} {x}-best({best}) {fmt(r)} -> {vocab(r)}")
                W[sid] = {"best": best, "w02": sorted(w02, key=key)}
                lines.append(f"W_{M}^0.02 [{g}:{sname(p, f)}] best = {best}; W_{M}^0.02 = {{"
                             + ", ".join(f"{x} ({cmean(cm, lab(g, p, f, x)):.4f})" for x in W[sid]["w02"]) + "}")
    return W, lines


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
def member_lines(o, C, W, rule, g, x, M, sets):
    """x (full design label, e.g. fsanyfq_n100) in W_s^0.02(M) over the given (pop, flood) sets of group g: (k members, ok)."""
    k, ok = 0, True
    for (p, f) in sets:
        sid = (g, p, f, M)
        if W[sid] is None:
            ok = False
            continue
        member = x in W[sid]["w02"]
        k += member
        stage_member(C, W, sid, x, [rule])
        r = None if x == W[sid]["best"] else C.peek(lab(g, p, f, x), lab(g, p, f, W[sid]["best"]))
        o.p(f"   {sname(p, f):10s} {x} in W_{M}^0.02: {member} (best {W[sid]['best']}"
            + ("" if r is None else f"; {x}-best {fmt(r, 'ni')} -> {vocab(r)}") + ")")
    return k, ok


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


def rule1(o, C, W):
    rule = "R22-1"
    o.p(f"== {rule} (1:100 sampling keeps the stack; group t) fsanyfq_n100 in W_n100^0.02 in all 6 T R sets (u,v x "
        "dist,oog40,split15)")
    k, ok = member_lines(o, C, W, rule, "t", "fsanyfq_n100", "n100", rsets())
    o.p(f"   fsanyfq_n100 in W_n100^0.02 in {k} of 6 sets")
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = k == 6
    o.verdict(rule, "THE LENGTH RULE IN FRONT OF FQ-HOST WITH 1:100 SAMPLED TELEMETRY "
              + ("IS" if h else "IS NOT SHOWN") + f" IN W_n100^0.02 IN ALL 6 SETS: {'HOLDS' if h else 'FAILS'} ({k}/6 sets)",
              [(rule, h)])


def rule2(o, C):
    o.p("== R22-2 (1:1000 sampling fires on UDP users; group t, users alone) (a) vbase: fsany_n1000 CDR lower bound > +0.02; "
        "(b) ubase: fsany_n1000 CDR upper bound <= +0.02 (CDR paired against r22t_<pop>base_none, same seed)")
    items = lambda p: [(f"{p}base", lab("t", p, "base", "fsany_n1000"), lab("t", p, "base", "none"),  # noqa: E731
                        "fsany_n1000 CDR vs none")]
    ka, oka = test_part(o, C, "R22-2a", items("v"), "gt02", lambda r: r["lo"] > MARGIN, "lower bound > +0.02")
    kb, okb = test_part(o, C, "R22-2b", items("u"), "ni", noninf, "upper bound <= +0.02")
    flush_parts(C, [("R22-2a", oka), ("R22-2b", okb)])
    a = part_verdict(o, "R22-2a", oka, ka, 1, "on vbase fsany_n1000 costs the users (CDR lower bound > +0.02)")
    b = part_verdict(o, "R22-2b", okb, kb, 1, "on ubase fsany_n1000 does not cost the users (CDR upper bound <= +0.02)")
    combine(o, "R22-2", "1:1000 SAMPLING FIRES ON ALL-UDP USERS AND NOT ON MIXED USERS", a, b, "R22-2a", "R22-2b")


def rule3(o, C):
    rule = "R22-3"
    o.p(f"== {rule} (a sampled per-source limit falls behind the data-plane limit; group t) thrppsc_n100 - ppsaclc lower bound "
        "> +0.02 in all 4 T A sets (u,v x distz,n100)")
    items = [(sname(p, f), lab("t", p, f, "thrppsc_n100"), lab("t", p, f, "ppsaclc"), "thrppsc_n100-ppsaclc")
             for (p, f) in asets()]
    k, ok = test_part(o, C, rule, items, "gt02", lambda r: r["lo"] > MARGIN, "beaten (lower bound > +0.02)")
    C.flush(ok)
    h = part_verdict(o, rule, ok, k, 4, "the 1:100-sampled per-source limit is beaten by the data-plane limit in all 4 sets")
    o.parts.append((rule, h))


def rule4(o, C):
    o.p("== R22-4 (the rate action does not rescue the users of a copied length; group f) (a) fsanyfqrl - fsanyfq lower bound "
        "> -0.02 in all 4 F A sets (u,v x distz,n100); (b) on F udist and vdist, fsanyrl - fsany upper bound <= +0.02")
    ia = [(sname(p, f), lab("f", p, f, "fsanyfqrl"), lab("f", p, f, "fsanyfq"), "fsanyfqrl-fsanyfq") for (p, f) in asets()]
    ib = [(sname(p, "dist"), lab("f", p, "dist", "fsanyrl"), lab("f", p, "dist", "fsany"), "fsanyrl-fsany") for p in POPS]
    ka, oka = test_part(o, C, "R22-4a", ia, "gtm02", lambda r: r["lo"] > -MARGIN, "does not beat (lower bound > -0.02)")
    kb, okb = test_part(o, C, "R22-4b", ib, "ni", noninf, "non-inferior (upper bound <= +0.02)")
    flush_parts(C, [("R22-4a", oka), ("R22-4b", okb)])
    a = part_verdict(o, "R22-4a", oka, ka, 4, "fsanyfqrl does not beat fsanyfq in all 4 F A sets")
    b = part_verdict(o, "R22-4b", okb, kb, 2, "fsanyrl is non-inferior to fsany on F udist and vdist")
    combine(o, "R22-4", "THE RATE ACTION DOES NOT RESCUE THE USERS OF A COPIED LENGTH", a, b, "R22-4a", "R22-4b")


def rule5(o, C):
    o.p("== R22-5 (uneven users need share-scaled triggers; group w, vbase) (a) fsany_Q CDR lower bound > +0.02; (b) fsany_H CDR "
        "upper bound <= +0.02 (CDR paired against r22w_vbase_none, same seed)")
    ref = lab("w", "v", "base", "none")
    ka, oka = test_part(o, C, "R22-5a", [("vbase", lab("w", "v", "base", "fsany_Q"), ref, "fsany_Q CDR vs none")], "gt02",
                        lambda r: r["lo"] > MARGIN, "lower bound > +0.02")
    kb, okb = test_part(o, C, "R22-5b", [("vbase", lab("w", "v", "base", "fsany_H"), ref, "fsany_H CDR vs none")], "ni",
                        noninf, "upper bound <= +0.02")
    flush_parts(C, [("R22-5a", oka), ("R22-5b", okb)])
    a = part_verdict(o, "R22-5a", oka, ka, 1, "uniform 750 pps triggers cost the uneven users (CDR lower bound > +0.02)")
    b = part_verdict(o, "R22-5b", okb, kb, 1, "share-scaled triggers do not (CDR upper bound <= +0.02)")
    combine(o, "R22-5", "UNEVEN USERS NEED SHARE-SCALED TRIGGERS", a, b, "R22-5a", "R22-5b")


def rule6(o, C, W):
    rule = "R22-6"
    o.p(f"== {rule} (share-scaled triggers keep the stack under an uneven split; group w) fsanyfq_H in W_H^0.02 in all 4 W "
        "attack sets (u,v x dist,split15)")
    k, ok = member_lines(o, C, W, rule, "w", "fsanyfq_H", "H", xsets())
    o.p(f"   fsanyfq_H in W_H^0.02 in {k} of 4 sets")
    C.flush(ok)
    if not ok:
        o.verdict(rule, NE, [(rule, None)])
        return
    h = k == 4
    o.verdict(rule, "THE STACK WITH SHARE-SCALED TRIGGERS " + ("IS" if h else "IS NOT SHOWN")
              + f" IN W_H^0.02 IN ALL 4 SETS: {'HOLDS' if h else 'FAILS'} ({k}/4 sets)", [(rule, h)])


def rule7(o, C, W):
    o.p("== R22-7 (an attack concentrated behind one router; group c) (a) fsany_P - fsany_S lower bound > +0.02 in all 4 C attack "
        "sets (u,v x dist,split15); (b) fsanyfq_P in W_P^0.02 in all 4")
    ia = [(sname(p, f), lab("c", p, f, "fsany_P"), lab("c", p, f, "fsany_S"), "fsany_P-fsany_S") for (p, f) in xsets()]
    ka, oka = test_part(o, C, "R22-7a", ia, "gt02", lambda r: r["lo"] > MARGIN, "beaten (lower bound > +0.02)")
    kb, okb = member_lines(o, C, W, "R22-7b", "c", "fsanyfq_P", "P", xsets())
    o.p(f"   fsanyfq_P in W_P^0.02 in {kb} of 4 sets")
    flush_parts(C, [("R22-7a", oka), ("R22-7b", okb)])
    a = part_verdict(o, "R22-7a", oka, ka, 4, "fsany_P is beaten by fsany_S in all 4 sets")
    b = part_verdict(o, "R22-7b", okb, kb, 4, "fsanyfq_P is in W_P^0.02 in all 4 sets")
    combine(o, "R22-7", "AN ATTACK BEHIND ONE ROUTER", a, b, "R22-7a", "R22-7b")


# ---------------------------------------------------------------- reported (decides nothing)
def f4(v):
    return "   n/a" if v != v else f"{v:+.4f}"


def reported(o, C, d, cm, labels, Wlines):
    o.p("== REPORTED (decides nothing; plan section 4)")
    o.p("-- W_s^0.02(M) per set (group, pop x flood) and mode M over the designs other than none (detector-driven ones in mode M; "
        "group t modes n1/n100/n1000, w modes S/Q/H, c modes S/P/Q, f one mode 'all'): best = lowest-mean CDR; member iff upper "
        "95% CI bound of (D - best) <= +0.02")
    for ln in Wlines:
        o.p(ln)
    o.p("-- fsanyfq_n1000w5 per T R set: CDR (vs none) and fsanyfq_n1000w5 - fsanyfq_n1")
    for (p, f) in rsets():
        A, B, ref = lab("t", p, f, "fsanyfq_n1000w5"), lab("t", p, f, "fsanyfq_n1"), lab("t", p, f, "none")
        if C.missing([A, B]):
            skip(o, f"{sname(p, f)} fsanyfq_n1000w5", C.missing([A, B]))
            continue
        o.p(f"   {sname(p, f):10s} fsanyfq_n1000w5 CDR {fmt(C.peek(A, ref))}; fsanyfq_n1000w5-fsanyfq_n1 {fmt(C.peek(A, B))} "
            f"-> {vocab(C.peek(A, B))}")
    o.p("-- W vbase and ubase rows of fsany_Q and fsany_H (CDR vs none; R22-5 decides on vbase only)")
    for p in POPS:
        for x in ["fsany_Q", "fsany_H"]:
            l, ref = lab("w", p, "base", x), lab("w", p, "base", "none")
            if C.missing([l, ref]):
                skip(o, f"{p}base {x}", C.missing([l, ref]))
                continue
            nm = n_drops(d, l, MDROPS)
            o.p(f"   {p}base {x:8s} CDR {fmt(C.peek(l, ref))}; runs with mitigation_drops > 0: "
                f"{'n/a' if nm is None else nm} of {len(SEEDS)}")
    o.p("-- T base cells: CDR (vs none) and whole-run loss")
    for p in POPS:
        for x in ["fsanyfq_n1000w5", "thrppsc_n100", "thrppsc_n1000"]:
            l, ref = lab("t", p, "base", x), lab("t", p, "base", "none")
            if C.missing([l, ref]):
                skip(o, f"{p}base {x}", C.missing([l, ref]))
                continue
            wl = d.metric(l, "wloss")
            o.p(f"   {p}base {x:16s} CDR {fmt(C.peek(l, ref))}; whole-run loss {fmt(contrast(list(wl.values())) if wl else None)}")
    o.p("-- consistency checks")
    for g in GROUPS:
        for p in POPS:
            l = lab(g, p, "base", "none")
            v = d.col(l, "aw_legit_mbps")
            w = d.col(l, "legit_throughput_mbps")
            o.p(f"   {l}: {len(v)} of {len(SEEDS)} seeds, mean aw_legit " + (f"{st.fmean(v.values()):.4f}" if v else "n/a")
                + (f", sd {st.stdev(v.values()):.4f}" if len(v) > 1 else "")
                + "; mean legit_throughput_mbps " + (f"{st.fmean(w.values()):.4f}" if w else "n/a"))
    o.p("   thrppsc_n1 vs ppsaclc in group t A sets (attack-window values; identical on a seed iff neither limit dropped a packet "
        "the other did not; reported, not tested):")
    for (p, f) in asets():
        a, b = lab("t", p, f, "thrppsc_n1"), lab("t", p, f, "ppsaclc")
        if not (d.complete(a) and d.complete(b)):
            o.p(f"   {a} vs {b}: SKIPPED (incomplete)")
            continue
        same = sum(d.aw[(a, sd)] == d.aw[(b, sd)] for sd in SEEDS)
        o.p(f"   {a} vs {b}: identical on {same} of {len(SEEDS)} seeds")
    o.p("-- per-cell: CDR | whole-run loss | onset CDR | steady CDR | outage | capped CDR 0.5 s | capped CDR 2 s | legit dropped by "
        "mitigation per run (mean) | runs with mitigation_drops > 0 (goodput CDR, delay and attack ratio are in p1_round22_cells.csv)")
    for l in labels:
        c = cm[l]
        o.p(f"   {l:34s} cdr {f4(c['cdr_mean'])}  wloss {f4(c['wloss_mean'])}  onset {f4(c['onset_cdr_mean'])}  "
            f"steady {f4(c['steady_cdr_mean'])}  outage {f4(c['outage_mean'])}  cap05 {f4(c['cdr05_mean'])}  "
            f"cap2 {f4(c['cdr2_mean'])}  drops " + ("   n/a" if math.isnan(c["legit_drops_mean"]) else f"{c['legit_drops_mean']:.1f}")
            + "  mit-runs " + ("n/a" if c["mit_drop_runs"] is None else str(c["mit_drop_runs"])))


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
    lines = [f"# Holm adjustment over {m} distinct paired contrasts used by R22-1 to R22-7 (plan section 4, as campaigns 17-21)"
             f"; familywise alpha {ALPHA} one-sided",
             "# every contrast a verdict rests on is tested one-sided in the direction the rule text states, whatever its own "
             "result: ni = membership in W_s^0.02(M) / non-inferiority, H0 delta >= +0.02 (alternative less); gt02 = lower bound "
             "> +0.02, H0 delta <= +0.02 (alternative greater); gtm02 = does not beat (R22-4a), H0 delta <= -0.02 (alternative "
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
    o.p(f"== Holm over the round-22 family: {k} of {m} survive at familywise {ALPHA} (one-sided)")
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
    ap.add_argument("--prefix", default="results/p1/lab7_round22")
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
        raise SystemExit(f"[r22] {len(incomplete)} of {len(exp)} expected cells lack seeds 2901-2930: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = [l for l in exp if l in d.rows]
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round22_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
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
                 "wloss_mean": mean_of(d.metric(l, "wloss").values()),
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
    cols = ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "gcdr_mean", "wloss_mean", "outage_mean", "onset_cdr_mean",
            "steady_cdr_mean", "cdr05_mean", "cdr2_mean", "aw_legit_mean", "aw_attack_mean", "aw_delay_mean", "atk_ratio",
            "legit_drops_mean", "mit_drop_runs"]
    with open(os.path.join(a.out_dir, "p1_round22_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, cols)
        w.writeheader()
        for l in labels:
            w.writerow({k: ("" if v is None or (isinstance(v, float) and math.isnan(v)) else
                        (f"{v:.8g}" if isinstance(v, float) else v))
                        for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 22: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    if not any(cm[l]["gcdr_mean"] == cm[l]["gcdr_mean"] for l in labels):
        o.p("   NOTE: legit_goodput_mbps unavailable in the input; goodput metrics are reported as unavailable")
    o.p("   Holm p-values: one-sided in the direction the rule text states for each contrast (ni: H0 delta >= +0.02; gt02: H0 "
        f"delta <= +0.02; gtm02: H0 delta <= -0.02), whatever the contrast's own result; familywise alpha {ALPHA}")
    C = Contrasts(d)
    W, Wlines = compute_W(C, cm)
    rule1(o, C, W)
    rule2(o, C)
    rule3(o, C)
    rule4(o, C)
    rule5(o, C)
    rule6(o, C, W)
    rule7(o, C, W)
    holm(C, os.path.join(a.out_dir, "p1_round22_holm.txt"), o)
    reported(o, C, d, cm, labels, Wlines)
    with open(os.path.join(a.out_dir, "p1_round22_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
