#!/usr/bin/env python3
"""p1_posthoc_capped.py - POST HOC robustness analysis of paper 1's metric: the "capped" attack-window CDR.

NOT REGISTERED. Written after review r18; it changes no registered verdict by itself.

Registered metric (campaigns 12-18): per seed, CDR = 1 - mean_b(legit_mbps of the design, bin b) / mean_b(legit_mbps of the
reference cell, same seed, bin b) over the 0.5 s bins of the attack window (10, 18] s ((10, 40] / (10, 130] for 30 s / 120 s
attacks), then the mean over the 30 seeds; paired contrasts = per-seed differences, 95% t interval.
With TCP users a design bin can exceed the reference bin (catch-up after an outage); the registered CDR credits it.
Capped CDR (post hoc): every design bin value is replaced by min(design bin, reference bin) (same seed, same bin) before the
bins are averaged. Nothing else changes (same window, same reference cell, same sets, same W_s^0.02 rule).

Everything cell-specific (seeds, window, reference cell, W-set definitions) is taken from the registered analysis modules
tools/p1_round<NN>_analysis.py (imported, not edited) or, for campaign 12, from tools/p1_round12_tables.py's table layout
(post-hoc W^0.02 on the sets of papers/paper1/tables/table_r12_attr.tex and table_r12_loaded.tex) and, for campaign 13, the 15
scenario sets of results/p1/p1_round13_rules.txt (W^0.02 computed post hoc; the rules file used the old W_s).

W_s^0.02: best = lowest mean CDR over the set's non-none designs (ties: by design name, as the registered code); member iff the
upper 95% t bound of the paired difference (D - best) <= +0.02.

Usage
    python tools/p1_posthoc_capped.py                  # writes results/p1/p1_posthoc_capped.txt
    python tools/p1_posthoc_capped.py --selfcheck      # only Step-1 validation (uncapped vs results/p1/p1_roundNN_cells.csv)
    python tools/p1_posthoc_capped.py --rounds 17 18   # subset
Inputs: results/p1/lab7_round<NN>_*_summary.csv and the matching *_timeseries.csv (as the registered analyses read them).
"""
import argparse
import csv
import datetime
import glob
import importlib
import math
import os
import re
import statistics as st
import sys
from collections import defaultdict

from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import attack_window_metrics as AWM  # noqa: E402

MARGIN = 0.02
WIDTHS = [0.5, 1, 2, 4]          # bin widths (s) of the capping
EXAMPLE_LABELS = {"r14t_vdist_fsany", "r14t_vbase_none"}
TOL = 1e-4
ALL_ROUNDS = list(range(12, 19))
TOKENS = {"distz", "dist", "n60", "n100", "n300", "n500", "n1000", "distz3"}
CONTRASTS = [("pablip", "fqhost"), ("thrppsc", "fqhost"), ("thrppsc", "fsanyfq"), ("pablip", "fsanyfq")]
TCP, UDP = "TCP+UDP users", "all-UDP users"

# campaign 12 table layout (tools/p1_round12_tables.py: ATTR_D, loaded_table d_main / d_vic)
R12_D_MAIN = ["fq", "fqhost", "hl1", "aggsig", "flowspec", "fsany", "b2ip", "thrpps", "pablip"]
R12_D_VIC = ["fq", "fqhost", "fsany", "b2ip", "thrpps", "pablip", "fqhost_sfqhost"]
R12_ATTR = ["distz", "distzs", "distz40", "dist", "oog40", "split15", "evade"]


def capkind(w):
    """kind string of the capped CDR at bin width w (0.5 s: 'cap', as before)."""
    return "cap" if w == 0.5 else f"cap:{w:g}"


def pop_of_scen(scen):
    """Population of a scenario string (first letter = users: u, x, m, U, h -> TCP+UDP; v, w, V -> all-UDP; none = 3 UDP users)."""
    return TCP if scen[:1] in "uxmUh" else UDP


# ---------------------------------------------------------------- per-campaign adapter
class Round:
    def __init__(self, n):
        self.n = n
        self.mod = importlib.import_module(f"p1_round{n}_analysis")
        self.prefix = os.path.join(ROOT, "results", "p1", f"lab7_round{n}")
        self.cells_csv = os.path.join(ROOT, "results", "p1", f"p1_round{n}_cells.csv")
        self.rules = os.path.join(ROOT, "results", "p1", f"p1_round{n}_rules.txt")
        self.seeds = list(self.mod.SEEDS)
        self.expected = list(self.mod.expected_cells())

    def ref_of(self, label):
        return self.mod.ref_of(label)

    def win_hi(self, label):
        if self.n == 12:
            return self.mod.HI
        if self.n == 18:
            return self.mod.WIN_HI   # all round-18 attacks are 8 s
        return self.mod.win_hi(label)

    # -- time series: {(label, seed): {t: legit_mbps}} over the attack window
    def load(self):
        exp, sd = set(self.expected), set(self.seeds)
        files = sorted(glob.glob(self.prefix + "_*_summary.csv"))
        if not files:
            raise SystemExit(f"[r{self.n}] no summary files match {self.prefix}_*_summary.csv")
        bins = defaultdict(dict)
        self.delay = defaultdict(dict)   # legit_delay_ms per bin, example cells only
        self.dups = 0
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                labels = {r["scenario"] for r in csv.DictReader(fh)} & exp
            with open(f.replace("_summary.csv", "_timeseries.csv"), newline="", encoding="utf-8") as fh:
                rd = csv.reader(fh)
                hdr = next(rd)
                i_s, i_seed, i_t, i_l = (hdr.index(c) for c in ("scenario", "seed", "time_s", "legit_mbps"))
                i_d = hdr.index("legit_delay_ms")
                his = {}
                for r in rd:
                    l = r[i_s]
                    if l not in labels:
                        continue
                    seed = int(r[i_seed])
                    if seed not in sd:
                        continue
                    t = float(r[i_t])
                    hi = his.get(l)
                    if hi is None:
                        hi = his[l] = self.win_hi(l)
                    if not AWM.in_window(t, AWM.WIN_LO, hi):
                        continue
                    k = round(t, 6)
                    b = bins[(l, seed)]
                    if k in b:
                        self.dups += 1
                    b[k] = float(r[i_l])
                    if self.n == 14 and l in EXAMPLE_LABELS:
                        self.delay[(l, seed)][k] = float(r[i_d])
        self.bins = bins
        self._cache = {}

    # -- per-cell per-seed metrics
    def cell(self, label):
        """per-seed CDRs {'unc', 'cap' (w = 0.5 s), 'cap:1', 'cap:2', 'cap:4'} plus bin counts and the per-seed shortfall measures.

        cap:<w> = CDR with the design's throughput capped at the reference's per merged bin of w seconds (0.5 s bins summed within bins of
        w seconds aligned to the window start (10 s); the last bin of a window that is not a multiple of w is shorter).
        up/tot: 0.5 s bin-seed pairs with design > reference / compared. out: pairs with design < 0.5 x reference (outage share = out / tot).
        short: per seed, the maximum over bins j of the cumulative sum_{b<=j} (reference_b - design_b) x 0.5 s in Mb, floored at 0."""
        if label in self._cache:
            return self._cache[label]
        ref = self.ref_of(label)
        out = {"unc": {}, "cap": {}, "up": 0, "tot": 0, "out": 0, "mism": 0, "short": {}}
        for w in WIDTHS:
            if w != 0.5:
                out[capkind(w)] = {}
        for s in self.seeds:
            d, r = self.bins.get((label, s)), self.bins.get((ref, s))
            if not d or not r:
                continue
            mr = st.fmean(r.values())
            if mr == 0:
                continue
            out["unc"][s] = 1 - st.fmean(d.values()) / mr
            common = [t for t in d if t in r]
            if len(common) != len(d) or len(common) != len(r):
                out["mism"] += 1
            out["cap"][s] = 1 - st.fmean(min(d[t], r[t]) for t in common) / mr
            for w in WIDTHS:
                if w == 0.5:
                    continue
                sd, sr = defaultdict(float), defaultdict(float)
                for t in common:
                    k = max(0, math.ceil((t - AWM.WIN_LO) / w - 1e-6) - 1)
                    sd[k] += d[t]
                    sr[k] += r[t]
                out[capkind(w)][s] = 1 - sum(min(sd[k], sr[k]) for k in sr) / sum(sr.values())
            out["up"] += sum(1 for t in common if d[t] > r[t])
            out["out"] += sum(1 for t in common if d[t] < 0.5 * r[t])
            out["tot"] += len(common)
            cum = mx = 0.0
            for t in sorted(common):
                cum += (r[t] - d[t]) * 0.5
                mx = max(mx, cum)
            out["short"][s] = mx
        self._cache[label] = out
        return out

    def mean(self, label, kind):
        v = list(self.cell(label)[kind].values())
        return st.mean(v) if v else math.nan

    def contrast(self, a, b, kind):
        ca, cb = self.cell(a)[kind], self.cell(b)[kind]
        common = sorted(ca.keys() & cb.keys())
        if not common:
            return None
        return ci([ca[s] - cb[s] for s in common])

    # -- validation against results/p1/p1_round<NN>_cells.csv
    def validate(self):
        with open(self.cells_csv, newline="", encoding="utf-8") as fh:
            rows = {r["label"]: float(r["cdr_mean"]) for r in csv.DictReader(fh)}
        worst, wl, missing, bad = 0.0, None, [], []
        for l, v in rows.items():
            if not self.bins.get((l, self.seeds[0])) and not any((l, s) in self.bins for s in self.seeds):
                missing.append(l)
                continue
            m = self.mean(l, "unc")
            dlt = abs(m - v) if m == m else math.inf
            if dlt > worst:
                worst, wl = dlt, l
            if not dlt <= TOL:
                bad.append((l, m, v))
        extra = sorted({l for (l, _s) in self.bins} - set(rows))
        return {"n_csv": len(rows), "max_abs": worst, "argmax": wl, "missing": missing, "bad": bad, "extra": extra,
                "ok": not bad and not missing}

    # -- W-set definitions: list of dicts {id, designs, label(d), pop, ref}
    def sets(self):
        m, n = self.mod, self.n
        out = []

        def add(sid_id, designs, fn, scen):
            out.append({"id": f"R{n} {sid_id}", "name": sid_id, "designs": list(designs), "label": fn,
                        "pop": pop_of_scen(scen), "ref": self.ref_of(fn(designs[0]))})

        if n == 12:
            for s in R12_ATTR:
                add(f"r12a:{s}", R12_D_MAIN, lambda d, s=s: f"r12a_{s}_{d}", s)
            for s in R12_ATTR:
                add(f"r12a:u{s}", R12_D_MAIN, lambda d, s=s: f"r12a_u{s}_{d}", "u" + s)
            for k in range(1, 11):
                add(f"r12l:uood{k}", R12_D_MAIN, lambda d, k=k: f"r12l_uood{k}_{d}", "u")
            for s in ("hevade", "hsplit15"):
                add(f"r12v:{s}", R12_D_VIC, lambda d, s=s: f"r12v_{s}_{d}", "h")
        elif n == 13:
            for s in m.R8_S:
                add(f"r13:{s}", m.WD, lambda d, s=s: m.sl(s, d), s)
        else:
            seen = []
            for name, val in vars(m).items():
                if name.endswith("_SIDS") and isinstance(val, list):
                    seen += val
            for sid in seen:
                nm = m.sid_name(sid)
                gid = sid[0][3:] if sid[0].startswith("r14") else sid[0]
                ident = nm if ":" in nm else f"{gid}:{nm}"
                ds = m.WD if n == 14 else m.WSET[sid[0]]
                scen = sid[1]
                add(ident, ds, lambda d, sid=sid: m.sl(sid, d), scen)
                out[-1]["sid_name"] = nm
        return out


def ci(v, q=0.975):
    n = len(v)
    m = st.mean(v)
    h = stats.t.ppf(q, n - 1) * st.stdev(v) / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "m": m, "lo": m - h, "hi": m + h}


def w_set(R, S, kind):
    ds = S["designs"]
    key = lambda x: (R.mean(S["label"](x), kind), x)  # noqa: E731
    best = min(ds, key=key)
    w = {best}
    for x in ds:
        if x == best:
            continue
        r = R.contrast(S["label"](x), S["label"](best), kind)
        if r is not None and r["hi"] <= MARGIN:
            w.add(x)
    return best, sorted(w, key=key)


def parse_rules(path):
    """[(name, best, [members])] of the 'W_s^0.02 [..]' lines (campaigns 14-18) or 'W_s [..]' lines (13)."""
    out = []
    if not os.path.exists(path):
        return out
    rx = re.compile(r"^W_s(?:\^0\.02)? \[(.+?)\] best = (\S+?); W_s(?:\^0\.02)?(?: \(by mean CDR\))? = \{(.*?)\}")
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            m = rx.match(ln)
            if m:
                out.append((m.group(1), m.group(2), re.findall(r"([A-Za-z0-9_]+) \(", m.group(3))))
    return out


# ---------------------------------------------------------------- report
def f4(x):
    return f"{x:.4f}"


def fci(r, d=4):
    return "n/a" if r is None else f"{r['m']:+.{d}f} [{r['lo']:+.{d}f}, {r['hi']:+.{d}f}]"


def run_validation(rounds):
    res = {}
    for n in rounds:
        R = Round(n)
        print(f"[validate] campaign {n}: reading time series ...", flush=True)
        R.load()
        v = R.validate()
        v["R"] = R
        res[n] = v
        print(f"[validate] campaign {n}: {v['n_csv']} cells in cells.csv, max |uncapped - cells.csv| = {v['max_abs']:.3g} "
              f"(at {v['argmax']}); cells without time series: {len(v['missing'])}; > {TOL}: {len(v['bad'])}; "
              f"time-series cells not in cells.csv: {len(v['extra'])}; duplicate bins: {R.dups}; "
              f"{'OK' if v['ok'] else 'MISMATCH'}", flush=True)
        for l, m, c in v["bad"][:10]:
            print(f"    MISMATCH {l}: computed {m:.8f} cells.csv {c:.8f}")
        for l in v["missing"][:10]:
            print(f"    NO TIME SERIES {l}")
    return res


def contrast_rows(R):
    """Contrasts of CONTRASTS on the TOKENS floods: [(group, pop, scen, dur, cond, A, B, labelA, labelB)]."""
    n, m = R.n, R.mod
    keyed = defaultdict(dict)
    for l in R.expected:
        if n == 14:
            p = m.parse(l)
            if p is None:
                continue
            key = (p["pfx"][3:], p["pop"], p["scen"], p["dur"], "")
            des = p["design"]
        else:
            if l not in m.META:
                continue
            q = m.META[l]
            key = (q["g"], q["pop"], q["scen"], q.get("dur", ""), q.get("cond", ""))
            des = q["design"]
        keyed[key][des] = l
    rows = []
    for key, ds in keyed.items():
        g, pop, scen, dur, cond = key
        if scen not in TOKENS:
            continue
        for a, b in CONTRASTS:
            if a in ds and b in ds:
                rows.append((g, pop, scen, dur, cond, a, b, ds[a], ds[b]))
    return rows


# ---------------------------------------------------------------- LaTeX tables for the supplement (LF, no hand edits)
TEX_DIR = os.path.join(ROOT, "papers", "paper1", "supplement", "tables")
TEX_HDR = "% generated by tools/p1_posthoc_capped.py; do not edit by hand"
USERS_TEX = {TCP: "TCP+UDP", UDP: "all-UDP"}
DNAME = {"pablip": "Two-level", "fqhost": "FQ-host", "thrppsc": "Two-level-pps-82", "fsanyfq": "FS-any+FQ-host", "ppsaclc": "PPS-82",
         "fsany": "FS-any", "none": "None"}


def tex(s):
    s = s.replace("W_s^0.02", "@@W@@")
    for ch in "&%#_":
        s = s.replace(ch, "\\" + ch)
    s = s.replace("<=", "$\\le$").replace(">=", "$\\ge$").replace("->", "$\\to$")
    return s.replace("@@W@@", "$W_s^{0.02}$")


def texnum(s):
    return s.replace("-", "$-$")


def write_tex(name, text):
    os.makedirs(TEX_DIR, exist_ok=True)
    path = os.path.join(TEX_DIR, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")
    print(f"[tables] wrote {path}")


def write_sets_table(summ_by, rounds):
    """summ_by: {w: [(campaign, pop, best_changed, w_changed, any)]}; cells 'best/W' (sets whose best design / member set differs)."""
    ncol = len(WIDTHS)
    L = [TEX_HDR, "\\begin{table}[t]", "\\centering", "\\footnotesize",
         "\\caption{Time-scale sensitivity of the winning sets (Section~\\ref{sec:s-capped}). The capped CDR at bin width $w$ was used to recompute the best design "
         "(lowest mean CDR) and $W_s^{0.02}$ of every set. Each cell gives the number of sets whose best design differs from the registered one and the number whose "
         "member set differs (best/$W$). Campaigns 12 and 13 use the sets of Tables~\\ref{M-tab:attr} and~\\ref{M-tab:loaded} and of the campaign-13 rules file "
         "(post hoc $W_s^{0.02}$ under both metrics). At $w$ equal to the window length the capped CDR is the registered CDR and nothing changes.}",
         "\\label{tab:s-capped-sets}", "\\begin{tabular}{llr" + "r" * ncol + "}", "\\toprule",
         "Campaign & Users & Sets & " + " & ".join(f"$w={w:g}$~s" for w in WIDTHS) + " \\\\", "\\midrule"]

    def cells(rows_fn):
        return " & ".join(f"{sum(r[2] for r in rows_fn(w))}/{sum(r[3] for r in rows_fn(w))}" for w in WIDTHS)
    for n in rounds:
        for pop in (TCP, UDP):
            rows0 = [r for r in summ_by[WIDTHS[0]] if r[0] == n and r[1] == pop]
            if rows0:
                L.append(f"{n if pop == TCP else ''} & {USERS_TEX[pop]} & {len(rows0)} & "
                         + cells(lambda w, n=n, pop=pop: [r for r in summ_by[w] if r[0] == n and r[1] == pop]) + " \\\\")
        if n != rounds[-1]:
            L.append("\\midrule")
    L.append("\\midrule")
    for pop in (TCP, UDP, None):
        rows0 = [r for r in summ_by[WIDTHS[0]] if pop is None or r[1] == pop]
        L.append(f"{'All' if pop == TCP else ''} & {USERS_TEX.get(pop, 'both')} & {len(rows0)} & "
                 + cells(lambda w, pop=pop: [r for r in summ_by[w] if pop is None or r[1] == pop]) + " \\\\")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write_tex("tableS_capped_sets.tex", "\n".join(L))


CLAIM_TEX = {
    "C2a": ("FS-any in $W_s^{0.02}$ on all but one flood whose length no user sends", "40 floods, 80 users, C12--C15"),
    "C2a-stack": ("FS-any+FQ-host in $W_s^{0.02}$ where it was run", "26 of the 40 (C13--C15; C12 did not run it)"),
    "C2a-stack-300": ("FS-any+FQ-host in $W_s^{0.02}$ on 300~B copied-size floods", "38 sets, C16--C18"),
    "C2b": ("FS-any+FQ-host $-$ FS-any costs at most 0.009", "22 floods, C14"),
    "C2c-1": ("FS-any+FQ-host moves by at most 0.005 with decisions 10~s late", "3 floods, C14, 30~s"),
    "C2c-2": ("single detector designs lose 0.17 to 0.51 at 10 windows of latency", "6 design-flood pairs, C14, 30~s"),
    "C2d-a": ("FS-any close to None against size-copying attackers", "9 floods, C13, C14"),
    "C2d-b": ("FQ-host best or within 0.006 of best in 8 of 9", "9 floods, C13, C14"),
    "C3": ("calibrated threshold (or twin) in $W_s^{0.02}$ in 19 of 20", "C17 c (12), x (2); C18 e (6)"),
    "C3-s": ("calibrated threshold in $W_s^{0.02}$ in 7 of 8 shaped sets", "C17 s (8)"),
    "C6a": ("Two-level beats FQ-host, TCP+UDP users, 8~s", "C14, C15, C16, C17 (rto02da)"),
    "C6b": ("Two-level loses to FQ-host, all-UDP users, 8~s", "C14, C15, C16"),
    "C6c": ("Two-level-pps best at 30 and 120~s, FQ-host outside $W_s^{0.02}$", "C17 t, 4 sets"),
    "C6d": ("Two-level-pps best at 30 and 120~s, all-UDP", "C15 d, 2 sets"),
    "C6e": ("FQ-host best at 8~s only, all-UDP", "C15 d, 1 set"),
    "C6f": ("Two-level in $W_s^{0.02}$ at every duration, TCP+UDP", "C15 d, 3 sets"),
    "C6g": ("FQ-host outside the 30~s $W_s^{0.02}$", "C16 n, 2 sets"),
    "C7a": ("rule spares only the TCP crowd (2 of 6 flash cells)", "C15 crowds"),
    "C7b": ("stack non-inferior to FQ-host in 4 of 6 attack-in-crowd cells", "C15 crowds"),
    "C7c": ("FQ-host costs flash crowds 0.007 to 0.026", "C18 r, 3 crowds"),
    "C7d": ("calibrated threshold costs flash crowds 0.23 to 0.56", "C18 r, 3 crowds"),
    "Cv": ("FS-any better than Two-level and host-fair FQ on the victim link", "C12 r12v hevade, hsplit15"),
}


def write_claims_table(recs):
    ks = [k for k, _ in MET]
    L = [TEX_HDR, "\\begingroup\\scriptsize\\setlength{\\tabcolsep}{3pt}",
         "\\begin{longtable}{@{}l p{0.24\\textwidth} p{0.13\\textwidth} p{0.22\\textwidth} cccc@{}}",
         "\\caption{Time-scale sensitivity of the headline claims of the main paper (\\texttt{python tools/p1\\_posthoc\\_capped.py --claims}; details and per-set lines in "
         "\\texttt{results/p1/p1\\_posthoc\\_capped\\_claims.txt}). ``Registered'' is the claim re-evaluated on the registered CDR (result and whether the claim as worded holds); "
         "the last four columns say whether it holds when the capped CDR at bin width $w$ replaces the registered one. The criterion of each claim, including the rounding at which a "
         "quoted number is tested, is stated in the results file.}"
         "\\label{tab:s-capped-claims} \\\\",
         "\\toprule", "ID & Claim & Sets & Registered & " + " & ".join(f"{w:g}~s" for w in WIDTHS) + " \\\\", "\\midrule", "\\endfirsthead",
         "\\toprule", "ID & Claim & Sets & Registered & " + " & ".join(f"{w:g}~s" for w in WIDTHS) + " \\\\", "\\midrule", "\\endhead", "\\bottomrule", "\\endlastfoot"]
    yes = lambda ok: "yes" if ok else "no"  # noqa: E731
    for cid, text, res in recs:
        c, sets = CLAIM_TEX[cid]
        br = lambda t: tex(re.sub(r"; outside:.*?(?=; max|$)", "", t))  # noqa: E731
        L.append(f"{tex(cid)} & {c} & {sets} & {br(res['unc'][0])} ({yes(res['unc'][1])}) & " + " & ".join(yes(res[k][1]) for k in ks[1:]) + " \\\\")
    L += ["\\end{longtable}", "\\endgroup"]
    write_tex("tableS_capped_claims.tex", "\n".join(L))


def write_contrast_table(ctx):
    rows = []
    for n in (17, 18):
        R = ctx.R[n]
        for (g, pop, scen, dur, cond, A, B, la, lb) in contrast_rows(R):
            if n == 17 and not (g in ("c", "x") and dur == "" and cond == ""):
                continue
            if n == 18 and not (g == "e" and scen in ("distz", "n100", "n300")):
                continue
            rows.append((n, g, pop, scen, A, B, R.contrast(la, lb, "unc"), R.contrast(la, lb, "cap"), R.contrast(la, lb, "cap:2")))
    L = [TEX_HDR, "\\begingroup\\scriptsize\\setlength{\\tabcolsep}{3pt}",
         "\\begin{longtable}{@{}rlllrrr@{}}",
         "\\caption{Paired contrasts of campaigns 17 and 18 (8~s attacks, 300~B copied-size floods): mean difference in CDR $A-B$ [95\\% CI], 30 seeds, with the registered CDR and with the capped CDR "
         "at bin widths 0.5 and 2~s. Flood: u/v = 80 TCP+UDP / all-UDP users, U/V = 240 users at 3$\\times$ scale; distz, n60, n100, n300 = 30, 60, 100, 300 hosts. "
         "Full list for every bin width: \\texttt{results/p1/p1\\_posthoc\\_capped.txt}.}"
         "\\label{tab:s-capped-contrasts} \\\\",
         "\\toprule", "C. & Flood & Users & Contrast ($A-B$) & Registered & $w=0.5$~s & $w=2$~s \\\\", "\\midrule", "\\endfirsthead",
         "\\toprule", "C. & Flood & Users & Contrast ($A-B$) & Registered & $w=0.5$~s & $w=2$~s \\\\", "\\midrule", "\\endhead", "\\bottomrule", "\\endlastfoot"]
    for n, g, pop, scen, A, B, ru, rc, r2 in rows:
        users = USERS_TEX[pop_of_scen(pop + scen)]
        L.append(f"{n} & {pop}{tex(scen)} & {users} & {DNAME[A]} $-$ {DNAME[B]} & {texnum(fci(ru))} & {texnum(fci(rc))} & {texnum(fci(r2))} \\\\")
    L += ["\\end{longtable}", "\\endgroup"]
    write_tex("tableS_capped_contrasts.tex", "\n".join(L))


def write_catchup_table(ctx):
    R = ctx.R[18]
    L = [TEX_HDR, "\\begin{table}[t]", "\\centering", "\\footnotesize",
         "\\caption{Examples of the quantities behind the capped CDR (campaign 18, 8~s attacks, 480 bin-seed pairs of 0.5~s per cell). Catch-up share: fraction of pairs in which the design's "
         "throughput exceeds the reference cell's in the same bin of the same seed. Outage share: fraction of pairs with throughput below half the reference's. Shortfall: mean over seeds of the maximum, "
         "over the bins of the window, of the cumulative delivered volume of the reference minus the design's (Mb, floored at 0). CDR at bin width $w$: registered ($w=8$~s) and capped. "
         "Values for every cell: \\texttt{results/p1/p1\\_posthoc\\_capped.txt}.}",
         "\\label{tab:s-capped-catchup}", "\\begin{tabular}{llrrrrrrr}", "\\toprule",
         "Flood & Design & Registered & $w=0.5$ & $w=2$ & $w=4$ & Catch-up & Outage & Shortfall \\\\", "\\midrule"]
    for si, scen in enumerate(("udistz", "un300", "vdistz")):
        S = ctx.S[(18, f"e:{scen}")]
        for di, d in enumerate(("fqhost", "pablip", "thrppsc", "fsanyfq")):
            l = S["label"](d)
            c = R.cell(l)
            sh = st.mean(c["short"].values())
            L.append(f"{tex(scen) if di == 0 else ''} & {DNAME[d]} & {R.mean(l, 'unc'):.4f} & {R.mean(l, 'cap'):.4f} & {R.mean(l, 'cap:2'):.4f} & {R.mean(l, 'cap:4'):.4f} & "
                     f"{c['up'] / c['tot']:.3f} & {c['out'] / c['tot']:.3f} & {sh:.2f} \\\\")
        if si < 2:
            L.append("\\midrule")
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write_tex("tableS_capped_catchup.tex", "\n".join(L))


def example_rows(ctx):
    """Per-bin mean over the 30 seeds for campaign 14, r14t_vdist: reference (none, no attack), FS-any, FS-any+FQ-host (throughput and delay of FS-any)."""
    R = ctx.R[14]
    lab, ref = "r14t_vdist_fsany", "r14t_vbase_none"
    times = sorted(next(iter(R.bins[(lab, R.seeds[0])])) for _ in [0])
    times = sorted(R.bins[(lab, R.seeds[0])])
    rows = []
    for t in times:
        d = [R.bins[(lab, s)][t] for s in R.seeds]
        r = [R.bins[(ref, s)][t] for s in R.seeds]
        dd = [R.delay[(lab, s)][t] for s in R.seeds]
        rd = [R.delay[(ref, s)][t] for s in R.seeds]
        rows.append((t, st.mean(r), st.mean(d), st.mean(d) - st.mean(r), sum(1 for x, y in zip(d, r) if x > y) / len(d), st.mean(dd), st.mean(rd)))
    return rows


def write_example(ctx):
    rows = example_rows(ctx)
    R = ctx.R[14]
    lab = "r14t_vdist_fsany"
    L = ["EXAMPLE: r14t_vdist_fsany (campaign 14, 80 all-UDP users, 30x2 flood at 1024 B, 8 s window), mean over 30 seeds per 0.5 s bin",
         f"  registered CDR {f4(R.mean(lab, 'unc'))}; capped CDR w=0.5 s {f4(R.mean(lab, 'cap'))}, w=1 s {f4(R.mean(lab, 'cap:1'))}, w=2 s {f4(R.mean(lab, 'cap:2'))}, w=4 s {f4(R.mean(lab, 'cap:4'))}",
         f"  {'bin end (s)':>11s} {'reference Mb/s':>15s} {'FS-any Mb/s':>12s} {'difference':>11s} {'share of seeds above':>21s} {'FS-any delay (ms)':>18s} {'reference delay (ms)':>21s}"]
    for t, r, d, df, up, dl, rdl in rows:
        L.append(f"  {t:11.1f} {r:15.4f} {d:12.4f} {df:+11.4f} {up:21.3f} {dl:18.2f} {rdl:21.2f}")
    T = [TEX_HDR, "\\begin{table}[t]", "\\centering", "\\footnotesize",
         "\\caption{Per-bin profile of one capped cell: campaign 14, \\texttt{r14t\\_vdist\\_fsany} (80 all-UDP users, 30 hosts at 2~Mb/s, 1024~B, 8~s window), mean over 30 seeds of the users' throughput "
         "in each 0.5~s bin for the reference cell (no attack) and for FS-any, the difference, the share of seeds in which FS-any is above the reference, and the mean one-way delay of the users' packets received in the bin. "
         f"CDR: registered {R.mean(lab, 'unc'):.4f}; capped {R.mean(lab, 'cap'):.4f} ($w=0.5$~s), {R.mean(lab, 'cap:1'):.4f} (1~s), {R.mean(lab, 'cap:2'):.4f} (2~s), {R.mean(lab, 'cap:4'):.4f} (4~s).}}",
         "\\label{tab:s-capped-example}", "\\begin{tabular}{rrrrrrr}", "\\toprule",
         "Bin end (s) & Reference (Mb/s) & FS-any (Mb/s) & Difference & Seeds above & FS-any delay (ms) & Ref. delay (ms) \\\\", "\\midrule"]
    for t, r, d, df, up, dl, rdl in rows:
        T.append(f"{t:.1f} & {r:.3f} & {d:.3f} & {texnum(f'{df:+.3f}')} & {up:.2f} & {dl:.1f} & {rdl:.1f} \\\\")
    T += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    write_tex("tableS_capped_example.tex", "\n".join(T))
    return L


# ---------------------------------------------------------------- --claims: headline claims of the paper, both metrics
CLAIMS_OUT = os.path.join(ROOT, "results", "p1", "p1_posthoc_capped_claims.txt")
MET = (("unc", "registered"),) + tuple((capkind(w), f"capped w={w:g} s") for w in WIDTHS)


class Ctx:
    def __init__(self, val):
        self.R, self.S = {}, {}
        for n, v in val.items():
            self.R[n] = v["R"]
            for S in v["R"].sets():
                self.S[(n, S["name"])] = S

    def W(self, n, name, kind):
        S = self.S[(n, name)]
        if ("W", kind) not in S:
            S[("W", kind)] = w_set(self.R[n], S, kind)
        return S[("W", kind)]

    def mean(self, n, label, kind):
        return self.R[n].mean(label, kind)

    def con(self, n, a, b, kind):
        return self.R[n].contrast(a, b, kind)


def claims_main(val, out_path):
    ctx = Ctx(val)
    recs = []     # compact table rows
    det = []      # detail lines

    def claim(cid, text, sets, rule, fn):
        """fn(kind) -> (result_text, holds, detail_lines); records the claim under the registered CDR and the capped CDR at every bin width."""
        det.append(f"[{cid}] CLAIM: {text}")
        det.append(f"   sets: {sets}")
        det.append(f"   criterion for HOLDS: {rule}")
        res = {}
        for k, kn in MET:
            txt, ok, lines = fn(k)
            res[k] = (txt, ok)
            det.append(f"   {kn.upper()} result: {txt}  -> {'HOLDS' if ok else 'FAILS'}")
            det.extend("      " + l for l in lines)
        flag = "" if all(res[k][1] == res["unc"][1] for k, _ in MET) else "   <== VERDICT CHANGES WITH THE BIN WIDTH"
        det.append("   => " + "; ".join(f"{kn}: {'HOLDS' if res[k][1] else 'FAILS'}" for k, kn in MET) + flag)
        det.append("")
        recs.append((cid, text, res))

    # ---- C2a
    univ = [(12, f"r12a:{s}") for s in ("udist", "uoog40", "usplit15", "uevade")] + [(12, f"r12l:uood{k}") for k in range(1, 11)]
    univ += [(13, f"r13:{s}") for s in ("mdist", "moog40", "mood7", "voog40", "vood7", "vsplit15")]
    univ += [(14, f"t:{p}{s} {d}") for p in "uv" for s in ("dist", "oog40", "split15") for d in ("8 s", "30 s")]
    univ += [(14, f"s:{s} 8 s") for s in ("wdist", "woog40", "wood7")]
    univ += [(15, f"s:{s} 8 s") for s in ("uood7", "ub500", "ub1000", "uo2", "uo2m")]

    def c2a(k):
        miss, lines, per = [], [], defaultdict(lambda: [0, 0])
        for n, name in univ:
            S = ctx.S[(n, name)]
            b, w = ctx.W(n, name, k)
            ok = "fsany" in w
            per[n][0] += ok
            per[n][1] += 1
            if not ok:
                miss.append(f"R{n} {name}")
            lines.append(f"R{n} {name:24s} fsany in W: {'yes' if ok else 'NO ':3s} best {b} ({f4(ctx.mean(n, S['label'](b), k))})  "
                         f"fsany {f4(ctx.mean(n, S['label']('fsany'), k))}")
        tot = sum(v[1] for v in per.values())
        k_in = sum(v[0] for v in per.values())
        txt = f"fsany in W_s^0.02 on {k_in} of {tot} floods (" + ", ".join(f"C{n}: {v[0]}/{v[1]}" for n, v in sorted(per.items())) + \
              "); outside: " + ("; ".join(miss) if miss else "none")
        return txt, len(miss) <= 1, lines
    claim("C2a", "A length rule that matches the attack on any port (FlowSpec-any) is in W_s^0.02 on all but one flood whose packet length no user sends "
          "(80 users; also users' sizes spread 200-1400 B; up to 1,000 hosts).",
          "40 floods: C12 r12a udist/uoog40/usplit15/uevade + r12l uood1-10 (the paper's 'twelve' = uood1-10 + uevade + usplit15); C13 mdist, moog40, mood7 (diverse TCP+UDP), voog40, vood7, vsplit15 (all-UDP); "
          "C14 t u/v dist,oog40,split15 x 8/30 s and s wdist/woog40/wood7 (diverse all-UDP); C15 s uood7 (100 hosts), ub500, ub1000, uo2, uo2m. Excluded: 300 B floods (users send 300 B) and size-copying floods. "
          "W sets: C12 over the 9 table designs (no fsanyfq), C13 over D11 (post hoc W^0.02), C14/15 as registered.",
          "at most one of the floods has fsany outside W_s^0.02", c2a)

    # ---- C2a-stack: FS-any+FQ-host in W_s^0.02 (W over all non-none designs of the set, incl. fsanyfq)
    def stack_eval(sets_list, note):
        def f(k):
            per, lines, out, gaps = defaultdict(lambda: [0, 0]), [], [], []
            skipped = defaultdict(int)
            for n, name in sets_list:
                S = ctx.S[(n, name)]
                if "fsanyfq" not in S["designs"]:
                    skipped[n] += 1
                    continue
                b, w = ctx.W(n, name, k)
                ms = {d: ctx.mean(n, S["label"](d), k) for d in S["designs"]}
                gap = ms["fsanyfq"] - ms[b]
                ok = "fsanyfq" in w
                per[(n, S["pop"])][0] += ok
                per[(n, S["pop"])][1] += 1
                gaps.append((gap, f"R{n} {name}"))
                if not ok:
                    out.append(f"R{n} {name}")
                lines.append(f"R{n} {name:22s} [{S['pop']}] fsanyfq in W: {'yes' if ok else 'NO '} best {b} ({ms[b]:.4f}) fsanyfq {ms['fsanyfq']:.4f} gap {gap:+.4f}")
            for n, c in sorted(skipped.items()):
                lines.append(f"campaign {n}: fsanyfq was not run in the {c} sets of this universe (not counted)")
            tot = sum(v[1] for v in per.values())
            inn = sum(v[0] for v in per.values())
            brk = "; ".join(f"C{n} {p.split()[0]} {v[0]}/{v[1]}" for (n, p), v in sorted(per.items()))
            mg = max(gaps)
            txt = f"fsanyfq in W in {inn} of {tot} sets ({brk}); outside: {'; '.join(out) if out else 'none'}; max gap to best {mg[0]:+.4f} ({mg[1]})"
            return txt, not out, lines
        return f
    claim("C2a-stack", "FS-any+FQ-host (fsanyfq) is in W_s^0.02 on the floods of the C2a universe in which it was run (campaigns 13, 14, 15; campaign 12 did not run it).",
          "the 40-flood universe of C2a restricted to sets where fsanyfq was run: C13 (6), C14 (15), C15 (5) = 26 sets; the 14 campaign-12 sets have no fsanyfq. W over all non-none designs of the set incl. fsanyfq; gap = mean CDR(fsanyfq) - best",
          "fsanyfq in W_s^0.02 in every set (the paper states this count in C2)", stack_eval(univ, ""))
    s300 = [(16, f"n:{p}{s} {d}") for p in "uv" for s in ("distz", "n60", "n100") for d in ("8 s", "30 s")]
    s300 += [(17, f"c:{p}{s} {d}") for p in "uv" for s in ("distz", "n60", "n100") for d in ("8 s", "30 s")]
    s300 += [(18, f"e:{p}{s}") for p in "uv" for s in ("distz", "n100", "n300", "n500", "n1000")]
    s300 += [(18, f"m:{p}{s}") for p in "wx" for s in ("distz", "n100")]
    claim("C2a-stack-300", "FS-any+FQ-host (fsanyfq) is in W_s^0.02 on the 300 B copied-size floods of campaigns 16-18.",
          "38 sets: C16 n (u/v x distz,n60,n100 x 8/30 s), C17 c (same 12), C18 e (u/v x distz,n100,n300,n500,n1000), C18 m (w/x x distz,n100)",
          "fsanyfq in W_s^0.02 in every set (informational)", stack_eval(s300, ""))

    # ---- C2b
    def c2b(k):
        R = ctx.R[14]
        rows = []
        for (n, name), S in ctx.S.items():
            if n != 14:
                continue
            rows.append((name, R.contrast(S["label"]("fsanyfq"), S["label"]("fsany"), k)))
        mx = max(rows, key=lambda t: t[1]["m"])
        ni = sum(1 for _, r in rows if r["hi"] <= MARGIN)
        lines = [f"{nm:20s} fsanyfq - fsany {fci(r)}" for nm, r in rows]
        txt = f"max mean cost {mx[1]['m']:+.4f} at {mx[0]} (upper CI {mx[1]['hi']:+.4f}); {len(rows)} floods; upper bound <= +0.02 in {ni} of {len(rows)}"
        return txt, mx[1]["m"] <= 0.0095 and len(rows) == 22, lines
    claim("C2b", "Host-fair queueing behind the rule costs at most 0.009 CDR in 22 floods.",
          "the 22 floods of R14-7 (campaign 14 G-T and G-S: u/v x distz,dist,oog40,split15 x 8/30 s [16] + w dist,oog40,ood7,dists,oog40s,ood7s at 8 s [6]); contrast fsanyfq - fsany",
          "max over the 22 of the mean paired difference <= 0.0095 (i.e. rounds to <= 0.009)", c2b)

    # ---- C2c
    R14 = ctx.R[14]
    floods = ("dist", "oog40", "split15")
    lat = lambda d, s, n: f"r14l_u{s}_L30_{d}_d{n}"  # noqa: E731

    def c2c1(k):
        rows = [(s, R14.contrast(lat("fsanyfq", s, 10), lat("fsanyfq", s, 0), k), R14.contrast(lat("fsanyfq", s, 5), lat("fsanyfq", s, 0), k)) for s in floods]
        mx = max(r[1]["m"] for r in rows)
        lines = [f"u{s} 30 s fsanyfq d10 - d0 {fci(r10)}   (d5 - d0 {fci(r5)});  CDR d0 {f4(R14.mean(lat('fsanyfq', s, 0), k))} d10 {f4(R14.mean(lat('fsanyfq', s, 10), k))}" for s, r10, r5 in rows]
        return f"max over 3 floods of (d10 - d0) = {mx:+.4f}", mx <= 0.0055, lines
    claim("C2c-1", "FS-any+FQ-host moves by at most 0.005 CDR when decisions take effect 10 s late.",
          "campaign 14 group l, 80 TCP+UDP users, 30 s attacks: udist, uoog40, usplit15; fsanyfq_d10 - fsanyfq_d0",
          "max of the three mean differences <= 0.0055 (rounds to <= 0.005)", c2c1)

    def c2c2(k):
        sel, lines = [], []
        for d in ("fsany", "pablip", "aggsig"):
            for s in floods:
                d0u = R14.mean(lat(d, s, 0), "unc")
                r = R14.contrast(lat(d, s, 10), lat(d, s, 0), k)
                stops = d0u < 0.05
                lines.append(f"{d:7s} u{s:8s} d0 CDR (uncapped) {d0u:.4f} {'stops the flood' if stops else 'does not stop it (excluded)'}: d10 - d0 {fci(r)}")
                if stops:
                    sel.append((d, s, r["m"]))
        lo = min(sel, key=lambda t: t[2])
        hi = max(sel, key=lambda t: t[2])
        txt = f"{len(sel)} (design, flood) pairs; loss at 10 windows ranges {lo[2]:.4f} ({lo[0]} u{lo[1]}) to {hi[2]:.4f} ({hi[0]} u{hi[1]})"
        return txt, lo[2] >= 0.165 and hi[2] <= 0.515, lines
    claim("C2c-2", "Each single detector-driven design loses 0.17 to 0.51 on floods it otherwise stops (10 windows of latency).",
          "campaign 14 group l, 80 TCP+UDP users, 30 s: designs fsany, pablip (Two-level), aggsig (Policer-sig) x udist, uoog40, usplit15; pairs kept where the design stops the flood at d0 (uncapped d0 CDR < 0.05; selection fixed from the uncapped data, same pairs under both metrics)",
          "all kept pairs lose between 0.165 and 0.515 (the quoted 0.17 and 0.51 at 2 dp)", c2c2)

    # ---- C2d
    s9 = [(13, f"r13:{s}") for s in ("mdists", "moog40s", "msplit15s", "mevades", "mood7s", "mood8s")] + [(14, f"s:{s} 8 s") for s in ("wdists", "woog40s", "wood7s")]

    def c2d_a(k):
        lines, nin, ratios, fas = [], 0, [], []
        for n, name in s9:
            S = ctx.S[(n, name)]
            b, w = ctx.W(n, name, k)
            fa, no = ctx.mean(n, S["label"]("fsany"), k), ctx.mean(n, S["label"]("none"), k)
            inw = "fsany" in w
            nin += inw
            ratios.append(fa / no)
            fas.append(fa)
            lines.append(f"R{n} {name:20s} fsany CDR {f4(fa)}  None CDR {f4(no)}  ratio {fa / no:.3f}  fsany in W: {'yes' if inw else 'no'} (best {b})")
        txt = f"fsany in W on {nin} of 9; fsany CDR {min(fas):.3f} to {max(fas):.3f}; min fsany/None ratio {min(ratios):.3f}"
        return txt, nin == 0 and min(ratios) >= 0.5, lines
    claim("C2d-a", "When attackers copy the users' sizes (attackSizeMix) the rule falls close to the undefended level in all nine floods (in the winning set in none).",
          "9 floods: C13 mdists, moog40s, msplit15s, mevades, mood7s, mood8s (TCP+UDP, mixed sizes) + C14 wdists, woog40s, wood7s (all-UDP, mixed sizes); fsany vs None",
          "fsany outside W_s^0.02 in all nine AND fsany CDR >= 0.5 x None's CDR in each (my operationalisation of 'close to the undefended level'; the paper quotes 0.36 to 0.81)", c2d_a)

    def c2d_b(k):
        lines, cnt, exc = [], 0, []
        for n, name in s9:
            S = ctx.S[(n, name)]
            ms = {d: ctx.mean(n, S["label"](d), k) for d in S["designs"]}
            best = min(ms, key=lambda d: (ms[d], d))
            gap = ms["fqhost"] - ms[best]
            ok = gap <= 0.0065
            cnt += ok
            if not ok:
                exc.append(f"R{n} {name}")
            lines.append(f"R{n} {name:20s} best {best} ({ms[best]:.4f}) fqhost {ms['fqhost']:.4f} gap {gap:+.4f} {'within 0.006' if ok else 'OUTSIDE'}")
        return f"FQ-host best or within 0.006 of best in {cnt} of 9; outside: {'; '.join(exc) if exc else 'none'}", cnt >= 8, lines
    claim("C2d-b", "FQ-host is best or within 0.006 of the best in eight of the nine size-copying floods.",
          "same 9 floods; best = lowest mean CDR over the set's designs (incl. fsanyfq); gap = mean CDR(fqhost) - best",
          "gap <= 0.006 (<= 0.0065 at 3 dp) in at least 8 of 9", c2d_b)

    # ---- C3
    c3sets = [(17, f"c:{p}{s} {d}") for p in "uv" for s in ("distz", "n60", "n100") for d in ("8 s", "30 s")]
    c3sets += [(17, "x:Udistz3 8 s"), (17, "x:Vdistz3 8 s")] + [(18, f"e:{p}{s}") for p in "uv" for s in ("distz", "n100", "n300")]

    def c3(k):
        lines, per, miss = [], defaultdict(lambda: [0, 0]), []
        for n, name in c3sets:
            S = ctx.S[(n, name)]
            b, w = ctx.W(n, name, k)
            ok = "thrppsc" in w or "ppsaclc" in w
            per[S["pop"]][0] += ok
            per[S["pop"]][1] += 1
            if not ok:
                miss.append(f"R{n} {name}")
            lines.append(f"R{n} {name:18s} [{S['pop']}] thrppsc in W: {'yes' if 'thrppsc' in w else 'no '} ppsaclc in W: {'yes' if 'ppsaclc' in w else 'no '} best {b} ({f4(ctx.mean(n, S['label'](b), k))}) W={{{', '.join(w)}}}")
        tot = sum(v[0] for v in per.values())
        txt = f"in W_s^0.02 in {tot} of {len(c3sets)} (" + "; ".join(f"{p}: {v[0]}/{v[1]}" for p, v in per.items()) + "); outside: " + ("; ".join(miss) if miss else "none")
        return txt, tot >= 19, lines
    claim("C3", "The calibrated per-source threshold (thrppsc, 82 pps; identical twin ppsaclc) is in the winning set in 19 of 20 settings (30 to 300 hosts copying a service's size).",
          "20 sets: C17 c-group u/v x distz,n60,n100 x 8/30 s (12), x:Udistz3, x:Vdistz3, C18 e: udistz, un100, un300, vdistz, vn100, vn300",
          "thrppsc or ppsaclc in W_s^0.02 in at least 19 of the 20", c3)

    s8 = [(17, f"s:{p}{s} {d}") for p in "uv" for s in ("n60s", "n100s") for d in ("8 s", "30 s")]

    def c3s(k):
        lines, nin, miss = [], 0, []
        for n, name in s8:
            S = ctx.S[(n, name)]
            b, w = ctx.W(n, name, k)
            ok = "thrppsc" in w or "ppsaclc" in w
            nin += ok
            if not ok:
                miss.append(name)
            lines.append(f"R{n} {name:16s} [{S['pop']}] thrppsc/ppsaclc in W: {'yes' if ok else 'NO '} best {b} ({f4(ctx.mean(n, S['label'](b), k))}) W={{{', '.join(w)}}}")
        return f"in W in {nin} of 8; outside: {'; '.join(miss) if miss else 'none'}", nin >= 7, lines
    claim("C3-s", "With on/off shaping added to 60 and 100 hosts the calibrated limit is in W_s^0.02 in seven of eight sets (R17-3).",
          "campaign 17 s-group: u/v x n60s, n100s x 8/30 s", "thrppsc or ppsaclc in W_s^0.02 in at least 7 of the 8", c3s)

    # ---- C6
    def tl_fq(spec, sign):
        def f(k):
            lines, okc = [], 0
            for n, name, nick in spec:
                S = ctx.S[(n, name)]
                r = ctx.con(n, S["label"]("pablip"), S["label"]("fqhost"), k)
                ok = r["hi"] < 0 if sign < 0 else r["lo"] > 0
                okc += ok
                lines.append(f"{nick:14s} Two-level - FQ-host {fci(r)} {'CI excludes 0 in the claimed direction' if ok else 'NOT excluded in the claimed direction'}")
            return f"claimed sign with CI excluding 0 in {okc} of {len(spec)}", okc == len(spec), lines
        return f
    u30 = [(14, "t:udistz 8 s", "C14"), (15, "d:udistz 8 s", "C15"), (16, "n:udistz 8 s", "C16"), (17, "t:udistz 8 s rto02da", "C17 (rto02da)")]
    claim("C6a", "Two-level beats FQ-host on 30x2 at 300 B, 8 s, 80 TCP+UDP users (C14 -0.042, C15 -0.046, C16 -0.039, C17 rto02da -0.042).",
          "r14t udistz 8 s; r15d udistz 8 s; r16n udistz 8 s; r17t udistz 8 s rto02da; contrast pablip - fqhost", "upper 95% CI bound < 0 in all four", tl_fq(u30, -1))
    v30 = [(14, "t:vdistz 8 s", "C14"), (15, "d:vdistz 8 s", "C15"), (16, "n:vdistz 8 s", "C16")]
    claim("C6b", "With all-UDP users Two-level loses to FQ-host at 8 s (C14 +0.035, C15 +0.037, C16 +0.034).",
          "r14t vdistz 8 s; r15d vdistz 8 s; r16n vdistz 8 s; contrast pablip - fqhost", "lower 95% CI bound > 0 in all three", tl_fq(v30, +1))

    def best_fq(spec, need_best, need_out):
        def f(k):
            lines, okc = [], 0
            for n, name in spec:
                S = ctx.S[(n, name)]
                b, w = ctx.W(n, name, k)
                ok = (need_best is None or b == need_best) and (not need_out or "fqhost" not in w)
                okc += ok
                lines.append(f"R{n} {name:26s} best {b} ({f4(ctx.mean(n, S['label'](b), k))}) W={{{', '.join(w)}}} fqhost in W: {'yes' if 'fqhost' in w else 'no'} -> {'ok' if ok else 'violates'}")
            return f"satisfied in {okc} of {len(spec)}", okc == len(spec), lines
        return f
    claim("C6c", "With TCP+UDP users and a 40 ms delayed ACK, Two-level-pps is best at 30 and 120 s with FQ-host outside W_s^0.02 (campaign 17).",
          "campaign 17 t: udistz 30 s and 120 s, conditions rto02da and rto02dabuf250", "best == thrpps AND fqhost not in W in all four sets",
          best_fq([(17, f"t:udistz {d} {c}") for c in ("rto02da", "rto02dabuf250") for d in ("30 s", "120 s")], "thrpps", True))
    claim("C6d", "With all-UDP users Two-level-pps is best at 30 and 120 s (0.037 and 0.009) (campaign 15).",
          "r15 d: vdistz 30 s, 120 s", "best == thrpps in both", best_fq([(15, "d:vdistz 30 s"), (15, "d:vdistz 120 s")], "thrpps", False))
    claim("C6e", "With all-UDP users FQ-host wins only at 8 s (campaign 15).", "r15 d: vdistz 8 s", "best == fqhost", best_fq([(15, "d:vdistz 8 s")], "fqhost", False))

    def tl_in(k):
        lines, okc = [], 0
        for d in ("8 s", "30 s", "120 s"):
            n, name = 15, f"d:udistz {d}"
            b, w = ctx.W(n, name, k)
            ok = "pablip" in w
            okc += ok
            lines.append(f"R15 {name:16s} best {b} W={{{', '.join(w)}}} Two-level (pablip) in W: {'yes' if ok else 'NO'}")
        return f"Two-level in W at {okc} of 3 durations", okc == 3, lines
    claim("C6f", "With TCP+UDP users Two-level is in W_s^0.02 at every duration (campaign 15).", "r15 d: udistz 8, 30, 120 s", "pablip in W at all three", tl_in)
    claim("C6g", "Campaign 16 replicates FQ-host's exclusion from the 30 s winning set.", "r16 n: udistz 30 s (TCP+UDP) and vdistz 30 s (all-UDP)", "fqhost not in W in both",
          best_fq([(16, "n:udistz 30 s"), (16, "n:vdistz 30 s")], None, True))

    # ---- C7 crowds
    crowds = ("c20u", "c20t", "c80u")
    R15, R18 = ctx.R[15], ctx.R[18]

    def cm(R, l, k):
        return ci(list(R.cell(l)[k].values()))

    def c7a(k):
        lines, okc = [], 0
        for c in crowds:
            for d in ("fsany", "fsanyfq"):
                r = cm(R15, f"r15c_{c}flash_{d}", k)
                ok = r["hi"] <= MARGIN
                okc += ok
                lines.append(f"{c} flash {d:8s} CDR {fci(r)} upper bound <= +0.02: {'yes' if ok else 'no'}")
        return f"{okc} of 6 flash cells with upper bound <= +0.02", okc == 2, lines
    claim("C7a", "The rule drops a crowd of UDP users (CDR 0.39 with 20 users, 0.48 with 80) and spares only the TCP crowd: 2 of 6 flash cells with upper bound <= +0.02 (R15-2a).",
          "campaign 15 crowds c20u, c20t, c80u, flash cell (no attacker), designs fsany, fsanyfq; reference = the crowd's own none cell", "exactly 2 of 6 (c20t only), the UDP crowds stay harmed", c7a)

    def c7b(k):
        lines, okc = [], 0
        for c in crowds:
            for s in ("finplain", "finevade"):
                r = R15.contrast(f"r15c_{c}{s}_fsanyfq", f"r15c_{c}{s}_fqhost", k)
                ok = r["hi"] <= MARGIN
                okc += ok
                lines.append(f"{c} {s:8s} fsanyfq - fqhost {fci(r)} non-inferior: {'yes' if ok else 'no'}")
        return f"{okc} of 6 non-inferior", okc == 4, lines
    claim("C7b", "With an attack inside the crowd the stack is non-inferior to FQ-host with 20 users but loses to it with 80 UDP users (R15-2b: 4 of 6 non-inferior; +0.065 and +0.106).",
          "campaign 15 crowds x finplain, finevade; fsanyfq - fqhost", "exactly 4 of 6 non-inferior (both c80u cells fail)", c7b)

    def c7c(k):
        lines = []
        for c in crowds:
            lines.append(f"C15 {c} flash: FQ-host vs None {fci(cm(R15, f'r15c_{c}flash_fqhost', k))}; Two-level (pablip) vs None {fci(cm(R15, f'r15c_{c}flash_pablip', k))}")
        for c in crowds:
            lines.append(f"C18 {c} flash: FQ-host vs None {fci(cm(R18, f'r18r_{c}flash_fqhost', k))}")
        fqs = [cm(R18, f"r18r_{c}flash_fqhost", k)["m"] for c in crowds]
        return f"C18 FQ-host cost on flash crowds {min(fqs):.4f} to {max(fqs):.4f}", min(fqs) >= 0.0065 and max(fqs) <= 0.0265, lines
    claim("C7c", "FQ-host costs flash crowds 0.007 to 0.026 CDR (R18-5; campaign 15 flash cells reported).",
          "campaign 18 r: c20u, c20t, c80u flash, fqhost vs none (campaign 15 c-group flash cells fqhost/pablip reported in the detail)", "all three C18 means within 0.0065-0.0265 (the quoted 0.007-0.026 at 3 dp)", c7c)

    def c7d(k):
        lines, vals = [], []
        for c in crowds:
            for d in ("thrppsc", "ppsaclc"):
                r = cm(R18, f"r18r_{c}flash_{d}", k)
                lines.append(f"C18 {c} flash {d:8s} vs None {fci(r)} non-inferior (hi <= +0.02): {'yes' if r['hi'] <= MARGIN else 'no'}")
                if d == "thrppsc":
                    vals.append(r)
        lo, hi = min(v["m"] for v in vals), max(v["m"] for v in vals)
        ni = sum(1 for v in vals if v["hi"] <= MARGIN)
        return f"thrppsc costs flash crowds {lo:.4f} to {hi:.4f}; non-inferior on {ni} of 3", round(lo, 2) >= 0.23 and round(hi, 2) <= 0.56 and ni == 0, lines
    claim("C7d", "The calibrated threshold costs flash crowds 0.23 to 0.56 CDR (abstract; R18-5: non-inferior on 0 of 3 crowds).",
          "campaign 18 r: c20u, c20t, c80u flash, thrppsc (and ppsaclc) vs none", "thrppsc means within 0.23-0.56 (2 dp) and non-inferior on 0 of 3", c7d)

    # ---- victim link (campaign 12)
    def cv(k):
        lines, okc, bests = [], 0, []
        for name in ("r12v:hevade", "r12v:hsplit15"):
            S = ctx.S[(12, name)]
            b, w = ctx.W(12, name, k)
            ok = True
            for X in ("pablip", "fqhost", "fqhost_sfqhost"):
                r = ctx.con(12, S["label"]("fsany"), S["label"](X), k)
                ok &= r["hi"] < 0
                lines.append(f"{name:13s} fsany - {X:15s} {fci(r)}")
            okc += ok
            bests.append(f"{name.split(':')[1]} best {b}")
            lines.append(f"{name:13s} best {b} ({f4(ctx.mean(12, S['label'](b), k))}) W={{{', '.join(f'{x} ({f4(ctx.mean(12, S['label'](x), k))})' for x in w)}}}; "
                         f"fsany {f4(ctx.mean(12, S['label']('fsany'), k))}, fqhost_sfqhost {f4(ctx.mean(12, S['label']('fqhost_sfqhost'), k))}")
        return f"fsany better (CI below 0) than Two-level, FQ-host and FQ-host both on {okc} of 2 victim-link floods; " + "; ".join(bests), okc == 2, lines
    claim("Cv", "On the 10 Mb/s victim link FlowSpec-any (0.004 and 0.000) is better than Two-level (0.021 and 0.019) and host-fair FQ (0.020 and 0.022) on the evasion channel and on 15x4 with mimicry.",
          "campaign 12 r12v: hevade, hsplit15 (80 users at 0.5 Mb/s, TCP+UDP); W over fq, fqhost, fsany, b2ip, thrpps, pablip, fqhost_sfqhost; fsany vs pablip, fqhost, fqhost_sfqhost",
          "upper 95% CI bound of fsany - X below 0 for X in Two-level, FQ-host, FQ-host both, on both floods", cv)

    # ---------------- write
    yn = lambda ok: "HOLDS" if ok else "FAILS"  # noqa: E731
    L = ["POST HOC CLAIM CHECK: HEADLINE CLAIMS OF PAPER 1 UNDER THE REGISTERED CDR AND THE CAPPED CDR AT BIN WIDTHS w = 0.5, 1, 2, 4 s",
         f"Generated {datetime.date.today().isoformat()} by tools/p1_posthoc_capped.py --claims. POST HOC: not registered; the registered CDR is the primary metric, the capped CDR a time-scale sensitivity analysis.",
         "Capped CDR at bin width w: the 0.5 s bins of the attack window are summed in bins of w seconds aligned to the window start; the design's bin is capped at the same seed's reference bin",
         "(min(design, reference) per merged bin) before summing. w = 0.5 s is the cap of per 0.5 s bin; w = the window length (8 s) equals the registered CDR.",
         "Sets, designs, windows and references come from the registered analysis modules; W_s^0.02 = best (lowest mean CDR) + every design whose upper 95% t bound of (D - best) <= +0.02.",
         "Each claim's criterion for 'HOLDS' is stated with it; claims quoted to 2 or 3 decimals are tested at that precision. HOLDS/FAILS under 'registered' is the claim's truth on the",
         "registered metric (which can differ from the paper where this file shows it).",
         "", "COMPACT TABLE (verdicts)", f"  {'id':14s} " + " ".join(f"{kn.replace('capped ', '') if k != 'unc' else 'registered':>11s}" for k, kn in MET)]
    for cid, text, res in recs:
        L.append(f"  {cid:14s} " + " ".join(f"{yn(res[k][1]):>11s}" for k, _ in MET))
    L.append("")
    L.append("COMPACT TABLE (results)")
    for cid, text, res in recs:
        for k, kn in MET:
            L.append(f"  {cid:14s} {kn:18s} {res[k][0]}")
    L.append("")
    L.extend(det)
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")
    print(f"[claims] wrote {out_path}")
    write_claims_table(recs)
    write_contrast_table(ctx)
    write_catchup_table(ctx)
    write_example(ctx)
    for cid, text, res in recs:
        print(f"  {cid:14s} " + "  ".join(f"{k}:{'H' if res[k][1] else 'F'}" for k, _ in MET))
    return 0


def report_block(a, val, kc, w, rules_notes):
    """Sections of the report for the capped CDR of kind kc (bin width w): summary, changed sets, contrasts, detail per set, per cell."""
    summ, changed, blocks, contr_lines, cell_lines = [], [], [], [], []
    for n in a.rounds:
        v = val[n]
        R = v["R"]
        if not v["ok"]:
            blocks.append(f"== campaign {n}: SKIPPED (uncapped means do not reproduce cells.csv; see validation)")
            continue
        rules = parse_rules(R.rules)
        S_list = R.sets()
        # rules-file cross-check (uncapped best / W^0.02 for 14-18, best only for 13)
        if n >= 14:
            names = [s["sid_name"] for s in S_list]
            if [r[0] for r in rules] != names:
                rules_notes.append(f"campaign {n}: rules-file set names/order differ from the module's sets; cross-check skipped")
                rules = []
        elif n != 13:
            rules = []
        rmap = {r[0]: r for r in rules}                       # campaign 13: by scenario name
        rpos = rules if n >= 14 else []                       # campaigns 14-18: by position (names repeat, e.g. r15 d/p groups)
        nchk = nbad = 0
        for si, S in enumerate(S_list):
            ub, uw = w_set(R, S, "unc")
            cb, cw = w_set(R, S, kc)
            bch, wch = ub != cb, set(uw) != set(cw)
            S.update(ub=ub, uw=uw, cb=cb, cw=cw, bch=bch, wch=wch)
            summ.append((n, S["pop"], bch, wch, bch or wch))
            r = None
            if n == 13:
                r = rmap.get(S["name"].split(":", 1)[1])
            elif n >= 14:
                r = rpos[si] if rpos else None
            if r is not None:
                nchk += 1
                same = r[1] == ub and (n == 13 or set(r[2]) == set(uw))
                if not same:
                    nbad += 1
                    rules_notes.append(f"campaign {n} {S['name']}: rules file best={r[1]} W={sorted(r[2])}, recomputed "
                                       f"uncapped best={ub} W={sorted(uw)}")
            b = [f"--- {S['id']}   [{S['pop']}]   reference {S['ref']}"]
            b.append(f"    {'design':16s} {'uncapped':>9s} {'capped':>9s}  catch-up share (design > ref bins)")
            for x in S["designs"]:
                l = S["label"](x)
                c = R.cell(l)
                share = c["up"] / c["tot"] if c["tot"] else math.nan
                b.append(f"    {x:16s} {f4(R.mean(l, 'unc')):>9s} {f4(R.mean(l, kc)):>9s}  {share:.3f}")
            fw = lambda ws, k: "{" + ", ".join(f"{x} ({f4(R.mean(S['label'](x), k))})" for x in ws) + "}"  # noqa: E731
            b.append(f"    uncapped: best = {ub} ({f4(R.mean(S['label'](ub), 'unc'))}); W_s^0.02 = {fw(uw, 'unc')}")
            b.append(f"    capped:   best = {cb} ({f4(R.mean(S['label'](cb), kc))}); W_s^0.02 = {fw(cw, kc)}")
            if bch or wch:
                what = ("best" if bch else "") + (" and " if bch and wch else "") + ("W" if wch else "")
                b.append(f"    CHANGED ({what})")
                changed.append((S, n))
            blocks.append("\n".join(b))
        if n >= 13:
            rules_notes.append(f"campaign {n}: cross-checked {nchk} sets against p1_round{n}_rules.txt "
                               f"({'best' if n == 13 else 'best and W_s^0.02 membership'}), {nbad} differ")
        # contrasts (campaigns 14-18)
        if n >= 14:
            for (g, pop, scen, dur, cond, A, B, la, lb) in contrast_rows(R):
                ru, rc = R.contrast(la, lb, "unc"), R.contrast(la, lb, kc)
                contr_lines.append((n, g, pop, scen, dur, cond, pop_of_scen(pop + scen), A, B, ru, rc))
        # per-cell table
        for l in sorted(R.expected):
            if not any((l, s) in R.bins for s in R.seeds):
                continue
            c = R.cell(l)
            share = c["up"] / c["tot"] if c["tot"] else math.nan
            osh = c["out"] / c["tot"] if c["tot"] else math.nan
            sh = st.mean(c["short"].values()) if c["short"] else math.nan
            cell_lines.append(f"R{n} {l:44s} ref {R.ref_of(l):34s} unc {f4(R.mean(l, 'unc')):>8s} cap {f4(R.mean(l, kc)):>8s} "
                              f"catch-up share {share:.4f} (bins {c['tot']}) outage share {osh:.4f} max cum. shortfall {sh:.3f} Mb")

    L = []
    p = L.append
    # ---------------- summary
    p(f"SUMMARY, w = {w:g} s (W-set robustness: 'best' = lowest-mean design differs; 'W' = member set differs; 'any' = CHANGED)")
    p(f"  {'campaign':9s} {'population':14s} {'sets':>5s} {'best changes':>13s} {'W changes':>10s} {'any (CHANGED)':>14s}")

    def tally(rows):
        return len(rows), sum(r[2] for r in rows), sum(r[3] for r in rows), sum(r[4] for r in rows)

    for n in a.rounds:
        for pop in (TCP, UDP, None):
            rows = [r for r in summ if r[0] == n and (pop is None or r[1] == pop)]
            if not rows:
                continue
            t = tally(rows)
            p(f"  {n:<9d} {(pop or 'both'):14s} {t[0]:5d} {t[1]:13d} {t[2]:10d} {t[3]:14d}")
    for pop in (TCP, UDP, None):
        rows = [r for r in summ if (pop is None or r[1] == pop)]
        t = tally(rows)
        p(f"  {'ALL':9s} {(pop or 'both'):14s} {t[0]:5d} {t[1]:13d} {t[2]:10d} {t[3]:14d}")
    p("")

    # ---------------- changed list
    p(f"CHANGED SETS, w = {w:g} s ({len(changed)})")
    for S, n in changed:
        what = ("best" if S["bch"] else "") + (" + " if S["bch"] and S["wch"] else "") + ("W" if S["wch"] else "")
        R = val[n]["R"]
        p(f"  {S['id']:34s} [{S['pop']}] {what:8s} uncapped best {S['ub']} ({f4(R.mean(S['label'](S['ub']), 'unc'))}) W={{{', '.join(S['uw'])}}}"
          f"  ->  capped best {S['cb']} ({f4(R.mean(S['label'](S['cb']), kc))}) W={{{', '.join(S['cw'])}}}")
    p("")

    # ---------------- contrasts
    p(f"PAIRED CONTRASTS, w = {w:g} s (campaigns 14-18; mean per-seed difference in CDR, design A - design B, [95% t CI], n = 30 seeds)")
    p("  floods = scenario tokens distz, dist, n60, n100, n300, n500, n1000 (dist = the 1024 B flood of campaigns 14-15, not 300 B),")
    p("  and distz3 (campaign 17 Udistz3/Vdistz3). scenario/pop as in the cell labels; dur '' = 8 s; cond = campaign condition.")
    p(f"  {'camp':4s} {'grp':3s} {'pop':3s} {'scen':8s} {'dur':5s} {'cond':14s} {'users':13s} {'contrast':20s} {'uncapped':36s} {'capped':36s} {'CI vs 0 changes?'}")

    def sgn(r):
        if r is None:
            return "n/a"
        return "<0" if r["hi"] < 0 else (">0" if r["lo"] > 0 else "ns")

    for (n, g, pop, scen, dur, cond, ptype, A, B, ru, rc) in contr_lines:
        flag = "" if sgn(ru) == sgn(rc) else f"YES ({sgn(ru)} -> {sgn(rc)})"
        p(f"  {n:<4d} {g:3s} {pop:3s} {scen:8s} {dur or '8s':5s} {cond or '-':14s} {ptype:13s} {A + ' - ' + B:20s} {fci(ru):36s} {fci(rc):36s} {flag}")
    p("")

    # ---------------- details
    p(f"DETAIL PER SET, w = {w:g} s (uncapped / capped mean CDR per design)")
    for b in blocks:
        p(b)
    p("")
    p("PER CELL (every cell in the campaign's cells.csv: uncapped and capped mean CDR; catch-up share = fraction of 0.5 s bin-seed pairs with design > reference; "
      "outage share = fraction with design < 0.5 x reference; max cum. shortfall = mean over seeds of the maximum cumulative (reference - design) volume in Mb, floored at 0)")
    for ln in cell_lines:
        p(ln)
    return L, summ


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selfcheck", action="store_true", help="only validate uncapped means against p1_round<NN>_cells.csv")
    ap.add_argument("--claims", action="store_true", help="evaluate the paper's headline claims under both metrics -> results/p1/p1_posthoc_capped_claims.txt")
    ap.add_argument("--rounds", type=int, nargs="+", default=ALL_ROUNDS)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "p1", "p1_posthoc_capped.txt"))
    a = ap.parse_args()

    val = run_validation(a.rounds)
    if a.claims:
        if not all(v["ok"] for v in val.values()) or set(val) != set(ALL_ROUNDS):
            print("[claims] needs all campaigns 12-18 and a clean validation")
            return 1
        return claims_main(val, CLAIMS_OUT)
    if a.selfcheck:
        ok = all(v["ok"] for v in val.values())
        print("[selfcheck] " + ("OK: every cell of every campaign matches cells.csv to 1e-4" if ok else "MISMATCH"))
        return 0 if ok else 1

    rules_notes = []
    blocks_w = {}
    summ_by = {}
    for wi, w in enumerate(WIDTHS):
        print(f"[posthoc] bin width {w:g} s ...", flush=True)
        blocks_w[w], summ_by[w] = report_block(a, val, capkind(w), w, rules_notes if wi == 0 else [])

    L = []
    p = L.append
    # ---------------- header
    p("POST HOC TIME-SCALE SENSITIVITY OF THE CDR: CAPPED ATTACK-WINDOW CDR AT BIN WIDTHS 0.5, 1, 2, 4 s (paper 1, campaigns 12-18)")
    p(f"Generated {datetime.date.today().isoformat()} by tools/p1_posthoc_capped.py. POST HOC: not registered, no registered verdict changed by it.")
    p("The registered CDR is the primary metric; the capped CDR is a sensitivity analysis of the time scale at which a design may not exceed the reference.")
    p("")
    p("Definition")
    p("  Registered CDR (per seed): 1 - mean_b(legit_mbps design) / mean_b(legit_mbps reference cell, same seed) over the 0.5 s bins of")
    p("  the attack window ((10,18] s; (10,40] / (10,130] s for 30 s / 120 s attacks); cell value = mean over the 30 seeds; paired contrasts =")
    p("  per-seed differences, 95% t interval.")
    p("  Capped CDR at bin width w: the 0.5 s bins of the window are summed in bins of w seconds aligned to the window start (10 s; the last")
    p("  bin of a window that is not a multiple of w is shorter); the design's value in each merged bin is capped at the reference's value in the")
    p("  same merged bin of the same seed, min(design, reference), before summing; CDR_w = 1 - sum_k min(design_k, reference_k) / sum_k reference_k.")
    p("  w = 0.5 s caps every 0.5 s bin; w = the window length (8 s for 8 s attacks) is the registered CDR. Window, reference, seeds, sets and the")
    p("  W_s^0.02 rule (best = lowest mean CDR over the set's non-none designs; member iff upper 95% t bound of (D - best) <= +0.02) are unchanged.")
    p("  Per-cell measures (computed on the 0.5 s bins, the same at every w): catch-up share = fraction of the window's bin-seed pairs with design bin >")
    p("  reference bin; outage share = fraction of bin-seed pairs with design bin < 0.5 x reference bin; max cum. shortfall = mean over seeds of the")
    p("  maximum over bins j of sum_{b<=j} (reference_b - design_b) x 0.5 s, in Mb, floored at 0 (the largest volume the design is behind the reference).")
    p("  Sets: campaigns 14-18 = every 'W_s^0.02 [' line of results/p1/p1_roundNN_rules.txt (sets and designs taken from the registered")
    p("  analysis modules); campaign 12 = the rows of papers/paper1/tables/table_r12_attr.tex and table_r12_loaded.tex (W^0.02 post hoc);")
    p("  campaign 13 = the 15 scenario sets of p1_round13_rules.txt (W^0.02 post hoc; the rules file used the old W_s).")
    p("  Population: TCP+UDP users = users on ports 80/443 TCP + 8080 UDP (u, x, m, U, h; campaign 12's 80-user and victim-link cells);")
    p("  all-UDP users = v, w, V (and campaign 12's 3-user cells, which are 3 UDP users).")
    p("")
    p("Validation (uncapped means recomputed from the time series vs results/p1/p1_roundNN_cells.csv, tolerance 1e-4)")
    for n in a.rounds:
        v = val[n]
        p(f"  campaign {n}: {v['n_csv']} cells, max |diff| = {v['max_abs']:.3g} at {v['argmax']}; "
          f"{'OK' if v['ok'] else 'MISMATCH (campaign skipped below)'}")
    for t in rules_notes:
        p(f"  rules-file cross-check: {t}")
    p("")
    if set(a.rounds) == set(ALL_ROUNDS):
        for ln in write_example(Ctx(val)):
            p(ln)
        p("")
    for w in WIDTHS:
        p("=" * 30 + f" BIN WIDTH w = {w:g} s " + "=" * 30)
        for ln in blocks_w[w]:
            p(ln)
        p("")

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")
    print(f"[posthoc] wrote {a.out}")
    if set(a.rounds) == set(ALL_ROUNDS):
        write_sets_table(summ_by, ALL_ROUNDS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
