"""p1_round13_analysis.py - round 13 of paper 1: per-cell statistics, rules R13-1..R13-8, Holm.

Spec: docs/plans/2026-12-04-p1-round13.md (sections 2-4). 244 cells x 30 seeds (2001-2030); runner tools/run_p1_round13.sh;
labels r13m_<mscen>_<design> (mixed sizes), r13v_<vscen>_<design> (all-UDP users), r13s_<scen>_<design> (spread),
r13d_<uscen>_<design>[_d2|h5] (delay / hold-down), r13w_<uscen>_<design> (30 s attacks).

Inputs
    <prefix>_<group>_summary.csv and either <prefix>_<group>_timeseries.csv (default) or, with --aw-csv, a committed
        attack-window file (results/p1/lab7_round13_attackwindow.csv). Attack window (10, 18]; labels r13w_* use (10, 40].
    --r12-aw / --r12-cells: campaign-12 per-seed attack-window file and cell means (R13-3 and R13-7, descriptive
        cross-campaign comparison; seeds 1901-1930, no paired test across campaigns).
Outputs (--out-dir): p1_round13_cells.csv, p1_round13_rules.txt, p1_round13_holm.txt, lab7_round13_attackwindow.csv
    (when computed from time series); stdout = full report.

CDR_s = 1 - aw_legit(cell, s) / aw_legit(ref, s); ref r13m_mbase_none (r13m), r13v_vbase_none (r13v), r13s_ubase_none (r13s),
r13d_ubase_none (r13d), r13w_ubase_none (r13w); paired contrasts with 95% t CI; wins: CI < 0; loses: CI > 0;
equal: 90% CI inside [-0.02, 0.02]. W_s = lowest-mean design in D11 minus none at scenario s plus every design whose
difference to it is not "loses". Delay contrasts (aw_legit_delay_ms, ms) are descriptive and outside the Holm family.
With --allow-partial, contrasts whose cells (or references) lack any of the 30 seeds are skipped and listed.
"""
import argparse
import csv
import glob
import math
import os
import statistics as st
import sys
from collections import defaultdict

from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as AWM  # noqa: E402

SEEDS = list(range(2001, 2031))
SEEDS12 = list(range(1901, 1931))
HI = 18.0
HI_LONG = 40.0
MARGIN = 0.02
D11 = ["none", "fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "pablip", "thrpps", "fsanyfq"]
D10 = D11[:-1]
WD = [x for x in D11 if x != "none"]             # designs that enter W_s
WD10 = [x for x in D10 if x != "none"]
MIX_S = ["mdists", "moog40s", "msplit15s", "mevades", "mood7s", "mood8s"]
MIXP_S = ["mdist", "moog40", "mood7"]
MBASE_D = ["aggsig", "flowspec", "fsany", "pablip", "thrpps", "fsanyfq"]
UDP_S = ["vdistz", "vdistz40", "voog40", "vood7", "vsplit15"]
SPREAD_S = ["uspread"]
DELAY_S = ["udist", "udistz", "uoog40", "usplit15", "uevade"]
DD5 = ["aggsig", "fsany", "b2ip", "pablip", "thrpps"]
HOLD_S = ["uoog40", "usplit15", "uevade"]
LONG_S = ["udist", "uoog40", "udistz40"]
DLONG = ["none", "fqhost", "fsany", "pablip", "thrpps"]
R8_S = MIX_S + MIXP_S + UDP_S + SPREAD_S         # 6 + 3 + 5 + 1 = 15 attack scenarios that run D11
R12_OF = {"vdistz": "r12a_udistz", "vdistz40": "r12a_udistz40", "voog40": "r12a_uoog40",
          "vood7": "r12l_uood7", "vsplit15": "r12a_usplit15"}
R12_REF = "r12a_ubase_none"
PFX_OF = {}
for _s in MIX_S + MIXP_S:
    PFX_OF[_s] = "r13m"
for _s in UDP_S:
    PFX_OF[_s] = "r13v"
PFX_OF["uspread"] = "r13s"


def lab(pfx, s, d):
    return f"{pfx}_{s}_{d}"


def parse(label):
    pfx, scen, design = label.split("_", 2)
    return pfx, scen, design


def ref_of(label):
    pfx = parse(label)[0]
    return {"r13m": "r13m_mbase_none", "r13v": "r13v_vbase_none", "r13s": "r13s_ubase_none",
            "r13d": "r13d_ubase_none", "r13w": "r13w_ubase_none"}[pfx]


def win_hi(label):
    """Attack window upper edge (s): 40 for the 30 s attacks (r13w), else 18."""
    return HI_LONG if label.startswith("r13w_") else HI


def expected_cells():
    cells = [lab("r13m", "mbase", "none")]
    cells += [lab("r13m", s, d) for s in MIX_S + MIXP_S for d in D11]
    cells += [lab("r13m", "mbase", d) for d in MBASE_D]
    cells += [lab("r13v", "vbase", "none")]
    cells += [lab("r13v", s, d) for s in UDP_S for d in D11]
    cells += [lab("r13s", "ubase", "none")]
    cells += [lab("r13s", "uspread", d) for d in D11]
    cells += [lab("r13d", "ubase", "none")]
    cells += [lab("r13d", s, d + suf) for s in DELAY_S for d in DD5 for suf in ("", "_d2")]
    cells += [lab("r13d", s, "fsanyh5") for s in HOLD_S]
    cells += [lab("r13w", "ubase", "none")]
    cells += [lab("r13w", s, d) for s in LONG_S for d in DLONG]
    return cells


class Data:
    def __init__(self, prefix, aw_csv):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files and not aw_csv:
            raise SystemExit(f"[r13] no summary files match {prefix}_*_summary.csv")
        self.rows = defaultdict(dict)
        self.aw = {}
        self.ts_files = []
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.rows[r["scenario"]][int(r["seed"])] = r
        if aw_csv:
            with open(aw_csv, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.aw[(r["scenario"], int(r["seed"]))] = {k: (float(v) if k != "scenario" else v)
                                                                for k, v in r.items()}
            if not files:  # committed attack-window file only: its rows define which runs exist
                for (l, s), r in self.aw.items():
                    self.rows[l][s] = r
        else:
            for f in files:
                ts = f.replace("_summary.csv", "_timeseries.csv")
                self.ts_files.append(ts)
                with open(f, newline="", encoding="utf-8") as fh:
                    labels = {r["scenario"] for r in csv.DictReader(fh)}
                # label-based window: (10, 40] for r13w_*, (10, 18] otherwise
                for hi, keep in ((HI, lambda l: not l.startswith("r13w_")), (HI_LONG, lambda l: l.startswith("r13w_"))):
                    if not any(keep(l) for l in labels):
                        continue
                    for r in AWM.compute([ts], hi=hi):
                        if r["scenario"] in labels and keep(r["scenario"]):
                            self.aw[(r["scenario"], int(r["seed"]))] = r
        self._col, self._cdr, self._ok = {}, {}, {}

    def complete(self, label):
        """True iff the cell has all 30 seeds, each with an attack-window row."""
        if label not in self._ok:
            have = self.rows.get(label, {})
            self._ok[label] = all(s in have and (label, s) in self.aw for s in SEEDS)
        return self._ok[label]

    def ok(self, label):
        """A cell is usable for CDR when it and its reference are complete."""
        return self.complete(label) and self.complete(ref_of(label))

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows.get(label, {}).items():
                if name.startswith("aw_"):
                    if (label, seed) not in self.aw:
                        continue
                    v = self.aw[(label, seed)][name]
                else:
                    v = r[name]
                if v not in ("", None) and not (isinstance(v, float) and math.isnan(v)):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def cdr(self, label):
        if label not in self._cdr:
            a, b = self.col(label, "aw_legit_mbps"), self.col(ref_of(label), "aw_legit_mbps")
            self._cdr[label] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[label]


class R12:
    """Campaign-12 per-seed aw_legit (committed file) and cell means; CDR against r12a_ubase_none."""

    def __init__(self, aw_path, cells_path):
        self.ok = os.path.isfile(aw_path) and os.path.isfile(cells_path)
        self.aw, self.mean, self._cdr = defaultdict(dict), {}, {}
        if not self.ok:
            return
        with open(aw_path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                self.aw[r["scenario"]][int(r["seed"])] = float(r["aw_legit_mbps"])
        with open(cells_path, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                self.mean[r["label"]] = float(r["cdr_mean"])

    def have(self, labels):
        return self.ok and all(l in self.mean and all(s in self.aw[l] for s in SEEDS12)
                               for l in list(labels) + [R12_REF])

    def cdr(self, label):
        if label not in self._cdr:
            a, b = self.aw[label], self.aw[R12_REF]
            self._cdr[label] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[label]

    def contrast(self, a, b):
        ca, cb = self.cdr(a), self.cdr(b)
        return contrast([ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())])


def mci(v, q=0.975):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(q, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def contrast(diffs):
    n = len(diffs)
    if n == 0:
        raise SystemExit("[r13] no paired seeds")
    m, h = mci(diffs)
    _, h90 = mci(diffs, 0.95)
    if n < 2:
        p = 1.0
    else:
        sd = st.stdev(diffs)
        p = (0.0 if m != 0 else 1.0) if sd == 0 else float(stats.ttest_1samp(diffs, 0.0).pvalue)
    return {"n": n, "m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90, "p": p}


def win(r):
    return r["hi"] < 0


def lose(r):
    return r["lo"] > 0


def equal(r):
    return r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN


def verdict3(r):
    return "wins" if win(r) else ("loses" if lose(r) else ("equal(TOST)" if equal(r) else "inconclusive"))


def fmt(r):
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


def fmtd(r):
    return f"{r['m']:+.2f} ms [{r['lo']:+.2f}, {r['hi']:+.2f}]"


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}

    def peek(self, a, b):
        """Paired CDR contrast a - b that is NOT registered in the Holm family (sensitivity checks)."""
        ca, cb = self.d.cdr(a), self.d.cdr(b)
        return contrast([ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())])

    def use(self, a, b, rule):
        r = self.peek(a, b)
        key = frozenset((a, b))
        self.family.setdefault(key, {"A": a, "B": b, "rec": r, "rules": set()})["rules"].add(rule)
        return r

    def dcontrast(self, a, b):
        """Paired difference of aw_legit_delay_ms (ms), same stats as contrast(); NOT in the Holm family."""
        ca, cb = self.d.col(a, "aw_legit_delay_ms"), self.d.col(b, "aw_legit_delay_ms")
        diffs = [ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())]
        return contrast(diffs) if diffs else None

    def missing(self, labels):
        return sorted({l for l in labels if not self.d.ok(l)})


class Out:
    def __init__(self):
        self.lines = []

    def p(self, s=""):
        print(s)
        self.lines.append(s)


def skip(o, what, miss):
    o.p(f"   SKIPPED {what}: incomplete cells (or reference): {', '.join(miss)}")


def dline(o, C, a, b, na, nb, indent="      "):
    r = C.dcontrast(a, b)
    o.p(f"{indent}delay {na}-{nb} " + (fmtd(r) if r else "n/a (no delay samples)"))


def cmean(cm, l):
    return cm[l]["cdr_mean"]


def sl(s, d):
    """Label of design d at a D11 scenario s (m, v, s groups)."""
    return lab(PFX_OF[s], s, d)


# ---------------------------------------------------------------- W_s (shared by R13-1, -2b, -3, -6, -8)
def compute_W(o, C, cm, scens):
    """W_s for every scenario in scens (D11 minus none). Returns {s: (best, [designs by mean CDR]) or None}."""
    o.p("== W_s: lowest-mean design in D11 minus none, plus every design whose difference to it is not 'loses'")
    W = {}
    for s in scens:
        miss = C.missing([sl(s, x) for x in WD])
        if miss:
            skip(o, f"W_s {s}", miss)
            W[s] = None
            continue
        key = lambda x: (cmean(cm, sl(s, x)), x)  # noqa: E731
        best = min(WD, key=key)
        w = {best}
        for x in WD:
            if x == best:
                continue
            r = C.use(sl(s, x), sl(s, best), "W_s")
            if not lose(r):
                w.add(x)
            o.p(f"   {s:9s} {x}-best({best}) {fmt(r)} -> {verdict3(r)}")
        W[s] = (best, sorted(w, key=key))
        o.p(f"W_s [{s}] best = {best}; W_s (by mean CDR) = {{"
            + ", ".join(f"{x} ({cmean(cm, sl(s, x)):.4f})" for x in W[s][1]) + "}")
    return W


def tagW(C, W, s, rule):
    """Register the W_s contrasts of s under a rule name (they are part of that rule's family)."""
    if W.get(s) is None:
        return
    best = W[s][0]
    for x in WD:
        if x != best:
            C.use(sl(s, x), sl(s, best), rule)


def pending(avail, total):
    return f"PENDING ({avail}/{total} scenarios complete)"


# ---------------------------------------------------------------- rules
R1_ROWS = [("Few keys (mevades, msplit15s)", ["mevades", "msplit15s"]),
           ("Tens of keys (mdists, moog40s)", ["mdists", "moog40s"]),
           ("Hundreds of keys (mood7s, mood8s)", ["mood7s", "mood8s"])]


def rule1(o, C, cm, W):
    o.p("== R13-1 size-copying attackers (users with mixed sizes, attackers draw sizes too): fsany in W_s in >= 5 of 6")
    k = navail = 0
    for s in MIX_S:
        tagW(C, W, s, "R13-1")
        if W[s] is None:
            continue
        navail += 1
        k += "fsany" in W[s][1]
        o.p(f"   {s:9s} fsany in W_s: {'yes' if 'fsany' in W[s][1] else 'no'}")
        for x in ("pablip", "thrpps", "fqhost"):
            r = C.use(sl(s, x), sl(s, "fsany"), "R13-1")
            o.p(f"   {s:9s} {x}-fsany {fmt(r)} -> {verdict3(r)}")
    o.p(f"   fsany in W_s: {k} of {navail} available scenarios (6 registered)")
    for name, scens in R1_ROWS:
        need = math.ceil(0.8 * len(scens))
        have = [s for s in scens if W[s] is not None]
        if len(have) < len(scens):
            o.p(f"   row [{name}]: {pending(len(have), len(scens))}")
            continue
        counts = defaultdict(int)
        for s in scens:
            for x in W[s][1]:
                counts[x] += 1
        q = sorted((x for x, n in counts.items() if n >= need), key=lambda x: (-counts[x], x))
        o.p(f"   row [{name}] (used only if the claim fails): names {', '.join(q) if q else 'NONE'} "
            f"(in W_s in >= {need} of {len(scens)}; counts: "
            + ", ".join(f"{x} {counts[x]}" for x in sorted(counts, key=lambda x: (-counts[x], x))) + ")")
    if navail < 6:
        o.p(f"R13-1 verdict: PENDING ({navail}/6 scenarios; fsany in W_s in {k} so far)")
    elif k >= 5:
        o.p(f"R13-1 verdict: CLAIM KEPT (fsany in W_s in {k} of 6)")
    else:
        o.p(f"R13-1 verdict: CLAIM CONDITIONAL on the attack's packet length differing from the users' "
            f"(fsany in W_s in {k} of 6); decision-table rows rewritten from the row lines above")


def rule2(o, C, cm, W):
    o.p("== R13-2 user size diversity alone: (a) CDR(D) on mbase (no attack); (b) fsany in W_s in >= 2 of 3 (1024 B attack)")
    harms, na = [], 0
    for x in MBASE_D:
        l = lab("r13m", "mbase", x)
        if C.missing([l]):
            skip(o, f"R13-2a {x}", [l])
            continue
        na += 1
        m, h = mci(C.d.cdr(l).values())
        f = (m - h) > MARGIN
        o.p(f"   mbase {x:9s} mean CDR {m:+.4f} [{m - h:+.4f}, {m + h:+.4f}]" + ("  HARMS (lo > 0.02)" if f else ""))
        if f:
            harms.append(x)
    o.p(f"   harms mixed-size users: {len(harms)} of {na} available designs (6 registered)")
    o.p("R13-2 (a) verdict: " + (f"HARMS MIXED-SIZE USERS: {', '.join(harms)}" if harms else "NO DESIGN HARMS (CI not above +0.02)")
        + ("" if na == 6 else f" (PARTIAL: {na}/6)"))
    k = nb = 0
    for s in MIXP_S:
        tagW(C, W, s, "R13-2")
        if W[s] is None:
            continue
        nb += 1
        k += "fsany" in W[s][1]
        o.p(f"   {s:9s} fsany in W_s: {'yes' if 'fsany' in W[s][1] else 'no'}")
    o.p(f"   fsany in W_s: {k} of {nb} available scenarios (3 registered)")
    if nb < 3:
        o.p(f"R13-2 (b) verdict: PENDING ({nb}/3 scenarios; fsany in W_s in {k} so far)")
    elif k >= 2:
        o.p(f"R13-2 (b) verdict: USER SIZE DIVERSITY ALONE DOES NOT REMOVE THE LENGTH RULE'S ADVANTAGE ({k}/3)")
    else:
        o.p(f"R13-2 (b) verdict: USER SIZE DIVERSITY REMOVES THE LENGTH RULE'S ADVANTAGE ({k}/3)")


def w12(r12, s12):
    """Campaign-12 W_s at s12 (D10 minus none); (best, [designs]) or None when cells are missing."""
    ds = WD10
    if not r12.have([f"{s12}_{x}" for x in ds]):
        return None
    key = lambda x: (r12.mean[f"{s12}_{x}"], x)  # noqa: E731
    best = min(ds, key=key)
    w = {best}
    for x in ds:
        if x != best and not lose(r12.contrast(f"{s12}_{x}", f"{s12}_{best}")):
            w.add(x)
    return best, sorted(w, key=key)


def rule3(o, C, cm, W, r12):
    o.p("== R13-3 transport: W_s at the five all-UDP scenarios vs the TCP counterpart in campaign 12 "
        "(descriptive cross-campaign, no paired test; v W_s over D11 as registered; D10-only variant as a check)")
    if not r12.ok:
        o.p("   SKIPPED: campaign-12 files not found (--r12-aw / --r12-cells)")
        o.p("R13-3 verdict: PENDING (no campaign-12 inputs)")
        return
    agree = agree10 = navail = 0
    for s in UDP_S:
        s12 = R12_OF[s]
        W12 = w12(r12, s12)
        if W[s] is None or W12 is None:
            skip(o, f"R13-3 {s}", [sl(s, "none")] if W[s] is None else [s12])
            continue
        navail += 1
        b13, w13 = W[s]
        b12, ww12 = W12
        a = (b13 in ww12) and (b12 in w13)
        # D10-only variant: v W_s without fsanyfq (not registered in the Holm family)
        key = lambda x: (cmean(cm, sl(s, x)), x)  # noqa: E731
        b10 = min(WD10, key=key)
        w10 = {b10} | {x for x in WD10 if x != b10 and not lose(C.peek(sl(s, x), sl(s, b10)))}
        a10 = (b10 in ww12) and (b12 in w10)
        agree += a
        agree10 += a10
        o.p(f"   {s:9s} v: best {b13}, W_s {{{', '.join(w13)}}} | {s12}: best {b12}, W_s {{{', '.join(ww12)}}} "
            f"-> {'AGREE' if a else 'DIFFER'}")
        o.p(f"   {'':9s} D10-only v: best {b10}, W_s {{{', '.join(sorted(w10, key=key))}}} -> {'AGREE' if a10 else 'DIFFER'}")
        o.p("   " + " " * 9 + " CDR mean v / r12: " + ", ".join(
            f"{x} {cmean(cm, sl(s, x)):.3f}/{r12.mean[f'{s12}_{x}']:.3f}" for x in WD10))
    o.p(f"   agree (best in the other's W_s, both ways): {agree} of {navail} (D11 W_s); {agree10} of {navail} (D10-only check)")
    if navail < 5:
        o.p(f"R13-3 verdict: PENDING ({navail}/5 scenarios; {agree} agree so far)")
    elif agree >= 4:
        o.p(f"R13-3 verdict: NOT A TRANSPORT ARTEFACT ({agree}/5)")
    else:
        o.p(f"R13-3 verdict: RESTATE PER TRANSPORT ({agree}/5)")


def rule4(o, C, cm):
    o.p("== R13-4 uniform install latency (--actDelay=2): X_d2 - X; pablip(_d2) - fsany_d2; thrpps_d2 - fsany_d2")
    c1 = c2 = navail = 0
    for s in DELAY_S:
        cells = [lab("r13d", s, d + suf) for d in DD5 for suf in ("", "_d2")]
        miss = C.missing(cells)
        if miss:
            skip(o, f"R13-4 {s}", miss)
            continue
        navail += 1
        for x in DD5:
            r = C.use(lab("r13d", s, x + "_d2"), lab("r13d", s, x), "R13-4")
            o.p(f"   {s:8s} {x}_d2-{x:8s} {fmt(r)} -> {verdict3(r)}")
        fa2 = lab("r13d", s, "fsany_d2")
        ra = C.use(lab("r13d", s, "pablip"), fa2, "R13-4")
        c1 += win(ra)
        o.p(f"   {s:8s} pablip-fsany_d2     {fmt(ra)} -> {verdict3(ra)}")
        dline(o, C, lab("r13d", s, "pablip"), fa2, "pablip", "fsany_d2")
        rb = C.use(lab("r13d", s, "pablip_d2"), fa2, "R13-4")
        c2 += win(rb)
        o.p(f"   {s:8s} pablip_d2-fsany_d2  {fmt(rb)} -> {verdict3(rb)}")
        dline(o, C, lab("r13d", s, "pablip_d2"), fa2, "pablip_d2", "fsany_d2")
        rc = C.use(lab("r13d", s, "thrpps_d2"), fa2, "R13-4")
        o.p(f"   {s:8s} thrpps_d2-fsany_d2  {fmt(rc)} -> {verdict3(rc)}")
    o.p(f"   wins: pablip - fsany_d2: {c1} of {navail}; pablip_d2 - fsany_d2: {c2} of {navail} (5 registered)")
    if navail < 5:
        o.p(f"R13-4 verdict: PENDING ({navail}/5 scenarios; {c1} and {c2} wins so far)")
    elif c1 >= 3 and c2 >= 3:
        o.p(f"R13-4 verdict: ROW 1 'TWO-LEVEL IF THE RULE TAKES LONGER TO ACT' ({c1}/5 and {c2}/5)")
    elif c1 >= 3:
        o.p(f"R13-4 verdict: ROW 1 'A LENGTH RULE LOSES ITS EDGE ONLY IF IT ACTS LATER THAN THE PER-SOURCE DETECTOR'; "
            f"abstract install-latency sentence restated ({c1}/5 and {c2}/5)")
    else:
        o.p(f"R13-4 verdict: CONDITION 1 NOT MET (pablip - fsany_d2 wins in {c1}/5; pablip_d2 - fsany_d2 {c2}/5); "
            "row 1 and the abstract sentence do not get the install-latency qualifier")


def rule5(o, C, cm):
    o.p("== R13-5 rule hold-down on on/off floods: fsanyh5 - fsany (descriptive)")
    wins = loses = navail = 0
    for s in HOLD_S:
        a, b = lab("r13d", s, "fsanyh5"), lab("r13d", s, "fsany")
        miss = C.missing([a, b])
        if miss:
            skip(o, f"R13-5 {s}", miss)
            continue
        navail += 1
        r = C.use(a, b, "R13-5")
        wins += win(r)
        loses += lose(r)
        o.p(f"   {s:8s} fsanyh5-fsany {fmt(r)} -> {verdict3(r)}")
        dline(o, C, a, b, "fsanyh5", "fsany")
    o.p(f"   wins: {wins} of {navail}; loses: {loses} of {navail} (3 registered)")
    o.p(f"R13-5 verdict: DESCRIPTIVE: hold-down wins in {wins}, loses in {loses}, "
        f"neither in {navail - wins - loses} of {navail} scenarios"
        + ("" if navail == 3 else f" (PARTIAL: {navail}/3)"))


def rule6(o, C, cm, W):
    o.p("== R13-6 copying ports and sizes (80 users): W_s at uspread")
    tagW(C, W, "uspread", "R13-6")
    if W["uspread"] is None:
        o.p("R13-6 verdict: PENDING (uspread incomplete)")
        return
    best, w = W["uspread"]
    o.p(f"   uspread W_s = {{{', '.join(w)}}} (best {best})")
    o.p("R13-6 verdict: row 'tens of keys copying ports and sizes' rewritten to W_s = {" + ", ".join(w) + "}; "
        + ("FQ-host IS in W_s" if "fqhost" in w else "FQ-host NOT in W_s: the row stops naming it"))


def rule7(o, C, cm, r12):
    o.p("== R13-7 duration: 30 s contrasts vs the 8 s sign (campaign 12); 'kept' iff not of opposite verdict (wins <-> loses)")
    PD = ["fqhost", "fsany", "pablip", "thrpps"]
    if not r12.ok:
        o.p("   SKIPPED: campaign-12 files not found (--r12-aw / --r12-cells)")
        o.p("R13-7 verdict: PENDING (no campaign-12 inputs)")
        return
    kept = tot = kept_sig = tot_sig = 0
    opposite = {"wins": "loses", "loses": "wins"}
    for s in LONG_S:
        l30 = [lab("r13w", s, x) for x in PD]
        l8 = [f"r12a_{s}_{x}" for x in PD]
        miss = C.missing(l30)
        if miss or not r12.have(l8):
            skip(o, f"R13-7 {s}", miss or l8)
            continue
        for i, a in enumerate(PD):
            for b in PD[i + 1:]:
                r30 = C.use(lab("r13w", s, a), lab("r13w", s, b), "R13-7")
                r8 = r12.contrast(f"r12a_{s}_{a}", f"r12a_{s}_{b}")
                v30, v8 = verdict3(r30), verdict3(r8)
                k = opposite.get(v8) != v30
                sig = v8 in opposite
                kept += k
                tot += 1
                kept_sig += k and sig
                tot_sig += sig
                o.p(f"   {s:9s} {a}-{b:7s} 8 s {r8['m']:+.4f} ({v8}); 30 s {r30['m']:+.4f} [{r30['lo']:+.4f}, {r30['hi']:+.4f}] "
                    f"({v30}) -> {'KEPT' if k else 'REVERSED'}; change (30-8) {r30['m'] - r8['m']:+.4f}"
                    + ("" if (sig or v30 in opposite) else "  (neither significant)"))
    o.p(f"   kept: {kept} of {tot} contrasts (18 registered); of those with a significant 8 s sign: {kept_sig} of {tot_sig}")
    if tot < 18:
        o.p(f"R13-7 verdict: PENDING ({tot}/18 contrasts; kept in {kept} so far)")
    else:
        o.p(f"R13-7 verdict: 'kept in {kept} of {tot} contrasts' (significant 8 s signs: {kept_sig} of {tot_sig})")


def rule8(o, C, cm, W):
    o.p("== R13-8 layered design: fsanyfq in W_s in >= 12 of 15 attack scenarios (mix 6+3, udp 5, spread 1)")
    k = navail = 0
    for s in R8_S:
        tagW(C, W, s, "R13-8")
        if W[s] is None:
            continue
        navail += 1
        k += "fsanyfq" in W[s][1]
        o.p(f"   {s:9s} fsanyfq in W_s: {'yes' if 'fsanyfq' in W[s][1] else 'no'}")
        for x in ("fsany", "fqhost"):
            r = C.use(sl(s, "fsanyfq"), sl(s, x), "R13-8")
            o.p(f"   {s:9s} fsanyfq-{x:7s} {fmt(r)} -> {verdict3(r)}")
    l = lab("r13m", "mbase", "fsanyfq")
    if not C.missing([l]):
        m, h = mci(C.d.cdr(l).values())
        o.p(f"   mbase fsanyfq (no attack) mean CDR {m:+.4f} [{m - h:+.4f}, {m + h:+.4f}]")
    o.p(f"   fsanyfq in W_s: {k} of {navail} available scenarios (15 registered; need 12)")
    if navail < 15:
        o.p(f"R13-8 verdict: PENDING ({navail}/15 scenarios; fsanyfq in W_s in {k} so far)")
    elif k >= 12:
        o.p(f"R13-8 verdict: RECOMMEND fsanyfq AS DEFAULT STACK ({k}/15)")
    else:
        o.p(f"R13-8 verdict: DO NOT RECOMMEND fsanyfq AS DEFAULT STACK ({k}/15)")


def holm(C, path, o):
    fam_all = sorted(C.family.values(), key=lambda f: (f["A"], f["B"]))
    fam, dropped = [], []
    for f in fam_all:
        a, b = C.d.col(f["A"], "aw_legit_mbps"), C.d.col(f["B"], "aw_legit_mbps")
        common = a.keys() & b.keys()
        if common and all(a[s] == b[s] for s in common):
            dropped.append(f)
        else:
            fam.append(f)
    o.p(f"== Holm family: {len(fam_all)} distinct contrasts; dropped {len(dropped)} with identical aw_legit on every seed"
        + ("".join(f"\n   dropped {f['A']}-{f['B']}" for f in dropped)))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R13-1, R13-2, R13-4..R13-8 "
             f"({len(dropped)} contrasts with identical aw_legit on every seed removed); alpha 0.05"]
    lines += [f"# dropped (identical aw_legit on every seed): {f['A']}-{f['B']}" for f in dropped]
    lines.append("# id (rules) | estimate [95% CI] | raw p | Holm p | survives")
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-13 family: {k} of {m} significant after adjustment")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round13")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--r12-aw", default="results/p1/lab7_round12_attackwindow.csv")
    ap.add_argument("--r12-cells", default="results/p1/p1_round12_cells.csv")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    exp = expected_cells()
    incomplete = [l for l in exp if not d.complete(l)]
    if incomplete and not a.allow_partial:
        raise SystemExit(f"[r13] {len(incomplete)} of {len(exp)} expected cells lack seeds 2001-2030: "
                         + ", ".join(f"{l} (n={len(d.rows.get(l, {}))})" for l in incomplete))
    os.makedirs(a.out_dir, exist_ok=True)
    labels = sorted(l for l in d.rows if l in set(exp))
    if not a.aw_csv:
        with open(os.path.join(a.out_dir, "lab7_round13_attackwindow.csv"), "w", newline="", encoding="utf-8") as fh:
            keys = ["scenario", "seed", "n_samples", "n_delay_samples", "aw_legit_mbps", "aw_attack_mbps",
                    "aw_legit_delay_ms", "aw_legit_delay_bw_ms"]
            w = csv.DictWriter(fh, keys, extrasaction="ignore")
            w.writeheader()
            for (l, s) in sorted(d.aw):
                if l in d.rows:
                    w.writerow(d.aw[(l, s)])
    cm = {}
    for l in labels:
        m, h = mci(d.cdr(l).values())
        legit, atk = d.col(l, "aw_legit_mbps"), d.col(l, "aw_attack_mbps")
        dly = d.col(l, "aw_legit_delay_ms")
        cm[l] = {"label": l, "n": len(d.rows[l]), "cdr_mean": m, "cdr_lo": m - h, "cdr_hi": m + h,
                 "aw_legit_mean": st.mean(legit.values()) if legit else math.nan,
                 "aw_attack_mean": st.mean(atk.values()) if atk else math.nan,
                 "aw_delay_mean": st.mean(dly.values()) if dly else math.nan}
    # attack throughput ratio to the None cell of the same scenario in the same group (blank where none exists:
    # r13d runs None only at ubase, no attack)
    for l in labels:
        pfx, scen, _ = parse(l)
        nl = lab(pfx, scen, "none")
        den = cm[nl]["aw_attack_mean"] if nl in cm else math.nan
        cm[l]["atk_ratio"] = cm[l]["aw_attack_mean"] / den if den and den > 0 else math.nan
    with open(os.path.join(a.out_dir, "p1_round13_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["label", "n", "cdr_mean", "cdr_lo", "cdr_hi", "aw_legit_mean", "aw_attack_mean",
                                "aw_delay_mean", "atk_ratio"])
        w.writeheader()
        for l in labels:
            w.writerow({k: (f"{v:.8g}" if isinstance(v, float) else v) for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 13: {len(labels)} cells present, {len(exp) - len(incomplete)} of {len(exp)} complete (30 seeds)")
    if incomplete:
        o.p(f"   PARTIAL run (--allow-partial); incomplete: {len(incomplete)} cells")
    r12 = R12(a.r12_aw, a.r12_cells)
    C = Contrasts(d)
    W = compute_W(o, C, cm, R8_S)
    rule1(o, C, cm, W)
    rule2(o, C, cm, W)
    rule3(o, C, cm, W, r12)
    rule4(o, C, cm)
    rule5(o, C, cm)
    rule6(o, C, cm, W)
    rule7(o, C, cm, r12)
    rule8(o, C, cm, W)
    holm(C, os.path.join(a.out_dir, "p1_round13_holm.txt"), o)
    o.p("== per-cell: mean attack-window CDR | mean legit delay (ms) | attack throughput ratio to None (same scenario)")
    for l in labels:
        c = cm[l]
        o.p(f"   {l:34s} cdr {c['cdr_mean']:+.4f}  delay {c['aw_delay_mean']:8.2f}  atk/none "
            + ("   n/a" if math.isnan(c["atk_ratio"]) else f"{c['atk_ratio']:6.3f}"))
    with open(os.path.join(a.out_dir, "p1_round13_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o.lines) + "\n")


if __name__ == "__main__":
    main()
