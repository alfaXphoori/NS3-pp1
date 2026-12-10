"""p1_posthoc_latency_segments.py - POST HOC re-analysis of campaign 14's install-latency cells (group L); not registered.

For every latency cell (design X with --actDelay=N, N in {0, 5, 10}) the attack window (10, 40] s is split at the moment the
delayed decision takes effect, t_m = first_mitigate_time of that run (summary column; it already includes the N one-second
windows of delay: first_detect_time = detection + N, first_mitigate_time = first_detect_time + 1):
  segment A = bins with 10 < t <= t_m   (before the decision acts), segment B = bins with t_m < t <= 40.
CDR of a segment = 1 - mean legit throughput of the run in the segment / the same quantity of the attacker-free reference run
(r14l_ubase_L30_none, same seed, same bins); the cell value is the mean over seeds. The whole-window CDR is computed the same way
over (10, 40] and reproduces the mean CDR of papers/paper1/tables/table_r14_latency.tex (campaign-14 definition, 1 - x/x_ref per seed).
FQ-host is inline (first_mitigate_time = -1); in the delay-N rows it is cut at the segment boundary of the FS-any+FQ-host stack of the
same seed and N, so the stack and FQ-host are compared on identical bins. A run whose first_mitigate_time is -1 (decision never taken)
has segment A = the whole window and no segment B bins (such a run is skipped in segment B).

Inputs (not committed, git-ignored, present locally): results/p1/lab7_round14_l_timeseries.csv (seeds 2101-2115) and
results/p1/lab7_round14_s2_l_timeseries.csv (seeds 2116-2130), with their *_summary.csv files. No simulation is run.
Output: results/p1/p1_posthoc_latency_segments.txt and a summary on stdout. Run from anywhere:
    python tools/p1_posthoc_latency_segments.py
"""
import csv
import math
import os
import statistics as st
from collections import defaultdict

from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
P1 = os.path.join(ROOT, "results", "p1")
FILES = ["lab7_round14_l", "lab7_round14_s2_l"]
OUT = os.path.join(P1, "p1_posthoc_latency_segments.txt")
LO, HI, EPS = 10.0, 40.0, 1e-9
SEEDS = list(range(2101, 2131))
REF = "r14l_ubase_L30_none"
FLOODS = [("dist", "30x2"), ("oog40", "40x1.5, mimicry"), ("split15", "15x4, mimicry")]
DESIGNS = [("fsany", "FS-any"), ("pablip", "Two-level"), ("aggsig", "Pol-sig"), ("fsanyfq", "FS-any+FQ-host")]
NS = [0, 5, 10]
TABLE_TEX = os.path.join(ROOT, "papers", "paper1", "tables", "table_r14_latency.tex")


def load():
    series = defaultdict(dict)      # label -> seed -> {t: legit_mbps} for bins in the window
    tmit = {}                       # (label, seed) -> first_mitigate_time
    for f in FILES:
        with open(os.path.join(P1, f + "_summary.csv"), newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                tmit[(r["scenario"], int(r["seed"]))] = float(r["first_mitigate_time"])
        with open(os.path.join(P1, f + "_timeseries.csv"), newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                t = float(r["time_s"])
                if LO + EPS < t <= HI + EPS:
                    series[r["scenario"]].setdefault(int(r["seed"]), {})[round(t, 6)] = float(r["legit_mbps"])
    return series, tmit


def seg_cdr(run, ref, sel):
    """1 - mean(run over bins in sel)/mean(ref over the same bins); None when no bins or ref mean is 0."""
    ts = [t for t in ref if sel(t) and t in run]
    if not ts:
        return None
    b = st.fmean(ref[t] for t in ts)
    if b == 0:
        return None
    return 1 - st.fmean(run[t] for t in ts) / b


def mean_ci(v):
    v = list(v)
    if len(v) < 2:
        return (v[0] if v else math.nan), math.nan, math.nan
    m, h = st.mean(v), stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))
    return m, m - h, m + h


def table_values():
    """Mean CDR cells of table_r14_latency.tex: {(design_label, flood_index): [values]}."""
    out = {}
    with open(TABLE_TEX, encoding="utf-8") as fh:
        for ln in fh:
            if "&" in ln and ln.rstrip().endswith("\\\\") and not ln.startswith("Design"):
                cells = [c.strip().rstrip("\\").strip() for c in ln.strip().rstrip("\\").split("&")]
                out[cells[0]] = [[float(x) for x in c.split("/")] for c in cells[1:]]
    return out


def main():
    series, tmit = load()
    ref = series[REF]
    lines = [
        "# POST HOC re-analysis of campaign 14's install-latency cells (NOT registered; written after campaign 17's review). "
        "Window (10, 40] s split at t_m = first_mitigate_time of each run (it includes the N one-second windows of delay): "
        "segment A = 10 < t <= t_m, segment B = t_m < t <= 40. CDR = 1 - legit throughput in the segment / the attacker-free "
        f"reference's ({REF}, same seed, same bins), mean over 30 seeds (2101-2130).",
        "# FQ-host (inline) is cut at the segment boundary of the FS-any+FQ-host stack of the same seed and N; segment B of a run "
        "whose decision never took effect (first_mitigate_time = -1) is skipped; whole = whole-window CDR (reproduces "
        "papers/paper1/tables/table_r14_latency.tex).",
        "# columns: flood | design | N | whole CDR | segment-A CDR | segment-B CDR | mean segment-A length (s) | seeds A/B",
    ]
    res = {}   # (flood, design, N) -> dict
    for fl, _ in FLOODS:
        for n in NS:
            stack_l = f"r14l_u{fl}_L30_fsanyfq_d{n}"
            for d, _name in DESIGNS + [("fqhost", "FQ-host")]:
                label = f"r14l_u{fl}_L30_fqhost" if d == "fqhost" else f"r14l_u{fl}_L30_{d}_d{n}"
                whole, A, B, ln_a, vecA, vecB = {}, {}, {}, [], {}, {}
                for sd in SEEDS:
                    run = series[label].get(sd)
                    rr = ref.get(sd)
                    if run is None or rr is None:
                        raise SystemExit(f"[segments] missing time series: {label} seed {sd}")
                    tm = tmit[(stack_l if d == "fqhost" else label, sd)]
                    w = seg_cdr(run, rr, lambda t: True)
                    whole[sd] = w
                    if tm < 0:
                        a, b = w, None
                        ln_a.append(HI - LO)
                    else:
                        a = seg_cdr(run, rr, lambda t, tm=tm: t <= tm + EPS)
                        b = seg_cdr(run, rr, lambda t, tm=tm: t > tm + EPS)
                        ln_a.append(min(tm, HI) - LO)
                    if a is not None:
                        A[sd] = a
                    if b is not None:
                        B[sd] = b
                res[(fl, d, n)] = {"whole": whole, "A": A, "B": B, "lenA": st.fmean(ln_a),
                                   "w": st.fmean(v for v in whole.values() if v is not None),
                                   "a": st.fmean(A.values()) if A else math.nan,
                                   "b": st.fmean(B.values()) if B else math.nan}
                r = res[(fl, d, n)]
                lines.append(f"{fl} | {d} | {n} | {r['w']:+.4f} | {r['a']:+.4f} | "
                             + (f"{r['b']:+.4f}" if B else "n/a") + f" | {r['lenA']:.2f} | {len(A)}/{len(B)}")
    # key comparison: stack vs FQ-host in segment A (and B), paired by seed
    lines.append("")
    lines.append("# key comparison: FS-any+FQ-host minus FQ-host, same bins, paired by seed (mean [95% t CI]); negative = the stack "
                 "has the lower CDR")
    keyrows = []
    for fl, _ in FLOODS:
        for n in NS:
            S, F = res[(fl, "fsanyfq", n)], res[(fl, "fqhost", n)]
            parts = []
            for seg in ("A", "B", "whole"):
                sd_ = sorted(S[seg].keys() & F[seg].keys())
                sv = {s: S[seg][s] for s in sd_}
                fv = {s: F[seg][s] for s in sd_}
                diffs = [sv[s] - fv[s] for s in sd_ if sv[s] is not None and fv[s] is not None]
                m, lo, hi = mean_ci(diffs)
                parts.append(f"{seg}: {m:+.4f} [{lo:+.4f}, {hi:+.4f}] (n={len(diffs)})")
                if seg == "A":
                    keyrows.append((fl, n, S["a"], F["a"], m, lo, hi, S["lenA"]))
            lines.append(f"{fl} | N={n} | stack seg-A CDR {S['a']:+.4f} vs FQ-host {F['a']:+.4f} | " + " | ".join(parts))
    # reproduction of the paper's table
    tv = table_values()
    names = {"fqhost": "FQ-host (inline)", "fsany": "FS-any", "pablip": "Two-level", "aggsig": "Pol-sig",
             "fsanyfq": "FS-any +FQ-host"}
    maxdiff, nchk = 0.0, 0
    for fi, (fl, _) in enumerate(FLOODS):
        for d, nm in names.items():
            want = tv[nm][fi]
            for k, n in enumerate(NS if d != "fqhost" else [0]):
                got = res[(fl, d, n)]["w"]
                maxdiff = max(maxdiff, abs(round(got, 3) - want[k]))
                nchk += 1
    lines.append("")
    lines.append(f"# reproduction check: {nchk} whole-window cells vs papers/paper1/tables/table_r14_latency.tex (3 decimals): "
                 f"max |difference| = {maxdiff:.3f}")
    lines.append("# stack-vs-FQ-host boundary check: share of (seed, N) with identical first_mitigate_time across FS-any, "
                 "Two-level, Pol-sig and the stack")
    for fl, _ in FLOODS:
        for n in NS:
            same = sum(len({tmit[(f"r14l_u{fl}_L30_{d}_d{n}", sd)] for d, _x in DESIGNS}) == 1 for sd in SEEDS)
            lines.append(f"{fl} | N={n} | {same} of {len(SEEDS)} seeds identical")
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print("[segments] POST HOC; wrote", OUT)
    print(f"[segments] whole-window reproduction of table_r14_latency.tex: {nchk} cells, max |diff| = {maxdiff:.3f}")
    print("[segments] segment A: stack (FS-any+FQ-host) vs FQ-host alone")
    for fl, n, a, f, m, lo, hi, la in keyrows:
        print(f"   {fl:8s} N={n:2d}  A-length {la:5.2f} s  stack {a:+.4f}  FQ-host {f:+.4f}  diff {m:+.4f} [{lo:+.4f}, {hi:+.4f}]")


if __name__ == "__main__":
    main()
