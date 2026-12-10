"""p1_round9_analysis.py - round 9 of paper 1: per-cell statistics, the pre-registered rules R9-1..R9-6, Holm, TOST and
LaTeX tables.

Spec: docs/plans/2026-12-03-p1-round9.md (sections 2-4). 135 cells x 30 seeds (1601-1630); runner tools/run_p1_round9.sh;
labels r9<g>_<scenario>_<design>: j = jit (attacker start jitter 2 s), s = sync (no jitter), i = ingrid (jitter), t = tcp
(jitter, TCP users).

Inputs
    <prefix>_<group>_summary.csv / _timeseries.csv  (default prefix results/p1/lab7_round9); attack-window metrics from
        tools/attack_window_metrics.compute over (10, 18]
    results/p1/lab7_round7_attackwindow.csv  (R9-5: round-7 contrasts, seeds 1401-1430)

Outputs (in --out-dir): p1_round9_cells.csv, p1_round9_rules.txt, p1_round9_holm.txt,
    tableS_r9_{jit,sync,ingrid,tcp}.tex ; stdout = full report (redirect to p1_round9_analysis.txt)

Definitions (spec section 4)
    CDR_s = 1 - aw_legit(cell, s) / aw_legit(reference, s). References: r9j_base_none for r9j/r9s cells and for r9i evade/split15;
      r9i_flash_none for r9i flash/finplain/finevade; r9t_base_none for r9t.
    Contrast A - B: paired by seed; 95% t CI; paired t p. "wins" = CI upper < 0; "loses" = CI lower > 0.
    "equal" = TOST at +-0.02 CDR: the 90% paired t CI lies inside [-0.02, +0.02].
    attack ratio = mean over seeds of aw_attack(cell) / aw_attack(none of the same group and scenario).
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

N_CELLS = 135
GROUP_OF = {"r9j": "jit", "r9s": "sync", "r9i": "ingrid", "r9t": "tcp"}
GROUP_ORDER = ["jit", "sync", "ingrid", "tcp"]
SCEN_ORDER = ["base", "flash", "dist", "oog40p", "oog50p", "oog40", "evade", "split15", "finplain", "finevade"]
D9 = ["none", "fq", "fqhost", "fqhost64k", "hl1", "aggsig", "flowspec", "b2ip", "pablip"]
MANY = ["dist", "oog40p", "oog50p", "oog40"]
SINGLE_PORT = ["dist", "oog40p", "oog50p"]
INGRID = ["evade", "split15", "finplain", "finevade"]
FLASHY = {"flash", "finplain", "finevade"}
DISPLAY_SCEN = {"dist": "30$\\times$2", "oog40p": "40$\\times$1.5", "oog50p": "50$\\times$1.2",
                "oog40": "40$\\times$1.5 mim.", "evade": "Evasion", "split15": "Split 15$\\times$4",
                "finplain": "Crowd, plain", "finevade": "Crowd, evasion", "flash": "Flash crowd", "base": "Base"}
DISPLAY_DES = {"none": "None", "fq": "FQ-CoDel", "fqhost": "FQ-host", "fqhost64k": "FQ-host (64k)", "hl1": "Hashlimit",
               "aggsig": "Policer-sig", "flowspec": "FlowSpec", "b2ip": "Forest", "pablip": "Two-level"}
COLUMNS = ["label", "group", "scenario", "design", "n", "aw_legit_mean", "aw_attack_mean", "cdr_mean", "cdr_ci", "cdr_ref",
           "attack_ratio_mean", "legit_drops_mit_mean", "legit_lost_mean"]
MARGIN = 0.02


def parse(label):
    pfx, rest = label.split("_", 1)
    if pfx not in GROUP_OF:
        raise SystemExit(f"[r9] unknown label prefix in {label}")
    scen, design = rest.split("_", 1)
    return GROUP_OF[pfx], scen, design


def ref_of(label):
    g, scen, _ = parse(label)
    if g == "tcp":
        return "r9t_base_none"
    if g == "ingrid" and scen in FLASHY:
        return "r9i_flash_none"
    return "r9j_base_none"


def none_of(label):
    pfx = label.split("_", 1)[0]
    _, scen, _ = parse(label)
    return None if scen in ("base", "flash") else f"{pfx}_{scen}_none"


def lab(g, s, d):
    return f"r9{g}_{s}_{d}"


def sort_key(label):
    g, s, d = parse(label)
    return GROUP_ORDER.index(g), SCEN_ORDER.index(s), D9.index(d)


class Data:
    def __init__(self, prefix, aw_csv=""):
        files = sorted(glob.glob(prefix + "_*_summary.csv"))
        if not files:
            raise SystemExit(f"[r9] no summary files match {prefix}_*_summary.csv")
        self.rows = defaultdict(dict)
        self.aw = {}
        for f in files:
            with open(f, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.rows[r["scenario"]][int(r["seed"])] = r
            if aw_csv:
                continue
            ts = f.replace("_summary.csv", "_timeseries.csv")
            for r in AWM.compute([ts], hi=18.0):
                self.aw[(r["scenario"], r["seed"])] = r
        if aw_csv:  # committed attack-window file instead of the (uncommitted) time series
            with open(aw_csv, newline="", encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    self.aw[(r["scenario"], int(r["seed"]))] = {k: (v if k == "scenario" else float(v)) for k, v in r.items()}
        self._col, self._cdr = {}, {}

    def col(self, label, name):
        key = (label, name)
        if key not in self._col:
            out = {}
            for seed, r in self.rows[label].items():
                if name.startswith("aw_"):
                    v = self.aw[(label, seed)][name]
                elif name == "legit_lost":
                    v = float(r["legit_tx_pkts"]) - float(r["legit_rx_pkts"])
                else:
                    v = r[name]
                if v not in ("", None):
                    out[seed] = float(v)
            self._col[key] = out
        return self._col[key]

    def cdr(self, label):
        if label not in self._cdr:
            a, b = self.col(label, "aw_legit_mbps"), self.col(ref_of(label), "aw_legit_mbps")
            self._cdr[label] = {s: 1 - a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0}
        return self._cdr[label]

    def attack_ratio(self, label):
        none = none_of(label)
        if none is None or none not in self.rows:
            return math.nan
        a, b = self.col(label, "aw_attack_mbps"), self.col(none, "aw_attack_mbps")
        v = [a[s] / b[s] for s in a.keys() & b.keys() if b[s] != 0]
        return st.mean(v) if v else math.nan


def mci(v, q=0.975):
    v = list(v)
    if not v:
        return math.nan, math.nan
    if len(v) == 1:
        return v[0], 0.0
    return st.mean(v), stats.t.ppf(q, len(v) - 1) * st.stdev(v) / math.sqrt(len(v))


def mean_or_nan(v):
    v = list(v)
    return st.mean(v) if v else math.nan


def contrast(diffs):
    n = len(diffs)
    if n == 0:
        raise SystemExit("[r9] no paired seeds")
    m, h = mci(diffs)
    _, h90 = mci(diffs, 0.95)
    if n < 2:
        p = 1.0
    else:
        sd = st.stdev(diffs)
        p = (0.0 if m != 0 else 1.0) if sd == 0 else float(stats.ttest_1samp(diffs, 0.0).pvalue)
    return {"n": n, "m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90, "p": p}


class Contrasts:
    def __init__(self, d):
        self.d = d
        self.family = {}

    def use(self, a, b, rule):
        ca, cb = self.d.cdr(a), self.d.cdr(b)
        r = contrast([ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())])
        key = frozenset((a, b))
        self.family.setdefault(key, {"A": a, "B": b, "rec": r, "rules": set()})["rules"].add(rule)
        return r


def fmt(r):
    return f"{r['m']:+.4f} [{r['lo']:+.4f}, {r['hi']:+.4f}] p={r['p']:.3g} n={r['n']}"


def win(r):
    return r["hi"] < 0


def lose(r):
    return r["lo"] > 0


def equal(r):
    return r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN


def sgn(r):
    return "<0" if win(r) else (">0" if lose(r) else "ns")


def verdict3(r):
    return "wins" if win(r) else ("loses" if lose(r) else ("equal(TOST)" if equal(r) else "inconclusive"))


def agree(a, b):
    return (win(a) and win(b)) or (lose(a) and lose(b))


class Out:
    def __init__(self):
        self.rules = []

    def p(self, s=""):
        print(s)
        self.rules.append(s)


def agreement(o, name, items, need=0.8):
    den = agr = 0
    for desc, ref, cmp_ in items:
        if not (win(ref) or lose(ref)):
            o.p(f"   {desc:30s} ref {fmt(ref)} [ns] -> excluded")
            continue
        den += 1
        ok = agree(ref, cmp_)
        agr += ok
        o.p(f"   {desc:30s} ref {fmt(ref)} [{sgn(ref)}] | new {fmt(cmp_)} [{sgn(cmp_)}] -> agrees: {'yes' if ok else 'no'}")
    if den == 0:
        o.p(f"{name} verdict: PASS (vacuous)")
        return True
    ok = agr / den >= need
    o.p(f"   significant in reference: {den}; agreeing: {agr}; fraction {agr / den:.3f} (need >= {need})")
    o.p(f"{name} verdict: {'PASS' if ok else 'FAIL'}")
    return ok


# ---------------------------------------------------------------- rules
def rule1(o, C):
    o.p("== R9-1 artefact size: CDR_none(jitter) - CDR_none(sync), 4 many-host scenarios")
    k = 0
    for s in MANY:
        r = C.use(lab("j", s, "none"), lab("s", s, "none"), "R9-1")
        k += lose(r)
        o.p(f"   {s:8s} {fmt(r)} [{sgn(r)}]")
    o.p(f"   CI > 0 in {k} of 4 (need >= 3)")
    o.p(f"R9-1 verdict: {'CONFIRMED (synchronized CBR is an artefact)' if k >= 3 else 'NOT CONFIRMED'}")


def rule2(o, C, cm):
    o.p("== R9-2 headline under jitter (G1): pablip - X, X in 8 baselines x 4 scenarios = 32 pairs")
    passing = []
    for s in MANY:
        res = {}
        for x in [d for d in D9 if d != "pablip"]:
            res[x] = C.use(lab("j", s, "pablip"), lab("j", s, x), "R9-2")
            o.p(f"   {s:8s} pablip-{x:10s} {fmt(res[x])} -> {verdict3(res[x])}")
        allw = all(win(r) for r in res.values())
        fqw = win(res["fqhost"]) and win(res["fqhost64k"])
        best = min((x for x in res), key=lambda x: cm[lab("j", s, x)]["cdr_mean"])
        o.p(f"   {s}: beats all 8: {'yes' if allw else 'no'}; beats host-fair (both): {'yes' if fqw else 'no'}; "
            f"best baseline by mean CDR: {best} ({cm[lab('j', s, best)]['cdr_mean']:.4f}) vs pablip "
            f"({cm[lab('j', s, 'pablip')]['cdr_mean']:.4f})")
        if allw:
            passing.append(s)
    o.p(f"R9-2 verdict: Two-level beats every baseline in {passing if passing else 'no scenario'}"
        + ("" if passing else " -> the abstract may not claim Two-level is best"))


def rule3(o, C, d, cm):
    o.p("== R9-3 signature filter")
    eqs = []
    for s in SINGLE_PORT:
        r = C.use(lab("j", s, "pablip"), lab("j", s, "flowspec"), "R9-2")
        eqs.append(equal(r))
        o.p(f"   (a) {s:8s} pablip-flowspec {fmt(r)} 90% [{r['lo90']:+.4f}, {r['hi90']:+.4f}] -> {verdict3(r)}")
    o.p(f"   (a) equal (TOST +-{MARGIN}) in all three single-port floods: {'yes' if all(eqs) else 'no'}")
    r = C.use(lab("j", "oog40", "pablip"), lab("j", "oog40", "flowspec"), "R9-2")
    o.p(f"   (b) oog40    pablip-flowspec {fmt(r)} -> {verdict3(r)}; attribution needed when ports spread: "
        f"{'yes' if win(r) else 'no'}")
    r = C.use(lab("i", "flash", "pablip"), lab("i", "flash", "flowspec"), "R9-3")
    o.p(f"   (c) flash    pablip-flowspec {fmt(r)} -> {verdict3(r)}")
    for x in ("pablip", "flowspec", "aggsig", "b2ip"):
        c = cm[lab("i", "flash", x)]
        o.p(f"       flash {x:9s} CDR {c['cdr_mean']:.4f} legit drops by mitigation/run {c['legit_drops_mit_mean']:.1f}")
    o.p(f"R9-3 verdict: (a) {'signature filter suffices for single-port floods' if all(eqs) else 'not equal in all single-port floods'}; "
        f"(b) see above")


def rule4(o, C, cm):
    o.p("== R9-4 FQ-host bucket collisions: fqhost64k - fqhost in 8 attack scenarios")
    alleq = True
    for g, s in [("j", s) for s in MANY] + [("i", s) for s in INGRID]:
        r = C.use(lab(g, s, "fqhost64k"), lab(g, s, "fqhost"), "R9-4")
        alleq &= equal(r)
        stronger = min(("fqhost", "fqhost64k"), key=lambda x: cm[lab(g, s, x)]["cdr_mean"])
        o.p(f"   {s:8s} {fmt(r)} 90% [{r['lo90']:+.4f}, {r['hi90']:+.4f}] -> {verdict3(r)}; stronger: {stronger}")
    o.p(f"R9-4 verdict: {'collisions do not matter (all equal)' if alleq else 'collisions matter somewhere: use the stronger variant per scenario'}")


def r7_contrast(aw, s, a, b):
    ref = "r7_flash_none" if s in FLASHY else "r7_base_none"
    def cdr(c):
        return {k: 1 - aw[c][k] / aw[ref][k] for k in aw[c].keys() & aw[ref].keys() if aw[ref][k] != 0}
    ca, cb = cdr(f"r7_{s}_{a}"), cdr(f"r7_{s}_{b}")
    return contrast([ca[k] - cb[k] for k in sorted(ca.keys() & cb.keys())])


def rule5(o, C, r7path):
    o.p("== R9-5 in-grid under jitter (G3) vs round 7 (sync, seeds 1401-1430): pablip - {fqhost,fq,b2ip,hl1,aggsig} x 4 = 20 pairs")
    aw = {}
    with open(r7path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            aw.setdefault(r["scenario"], {})[r["seed"]] = float(r["aw_legit_mbps"])
    items = []
    for s in INGRID:
        for x in ("fqhost", "fq", "b2ip", "hl1", "aggsig"):
            new = C.use(lab("i", s, "pablip"), lab("i", s, x), "R9-5")
            items.append((f"{s} pablip-{x}", r7_contrast(aw, s, "pablip", x), new))
    agreement(o, "R9-5", items)
    o.p("   reported with R9-5: pablip - flowspec in the in-grid scenarios")
    for s in INGRID:
        r = C.use(lab("i", s, "pablip"), lab("i", s, "flowspec"), "R9-5")
        o.p(f"   {s:8s} pablip-flowspec {fmt(r)} -> {verdict3(r)}")


def rule6(o, C):
    o.p("== R9-6 TCP users (G4) vs UDP (G1): pablip - {fqhost,fq,b2ip,flowspec} x {dist,oog40p} = 8 pairs")
    items = []
    for s in ("dist", "oog40p"):
        for x in ("fqhost", "fq", "b2ip", "flowspec"):
            udp = C.use(lab("j", s, "pablip"), lab("j", s, x), "R9-2")
            tcp = C.use(lab("t", s, "pablip"), lab("t", s, x), "R9-6")
            items.append((f"{s} pablip-{x}", udp, tcp))
    agreement(o, "R9-6", items)


def holm(C, path, o):
    fam = sorted(C.family.values(), key=lambda f: (f["A"], f["B"]))
    m = len(fam)
    order = sorted(range(m), key=lambda i: (fam[i]["rec"]["p"], fam[i]["A"], fam[i]["B"]))
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * fam[i]["rec"]["p"]))
        adj[i] = run
    lines = [f"# Holm adjustment over {m} distinct paired CDR contrasts used by R9-1..R9-6; alpha 0.05",
             "# id (rules) | estimate [95% CI] | raw p | Holm p | survives"]
    for i in order:
        f, r = fam[i], fam[i]["rec"]
        lines.append(f"{f['A']}-{f['B']} ({','.join(sorted(f['rules']))}) | {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}] | "
                     f"{r['p']:.3g} | {adj[i]:.3g} | {'yes' if adj[i] < 0.05 else 'no'}")
    k = sum(a < 0.05 for a in adj)
    lines.append(f"# survive: {k} of {m}")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    o.p(f"== Holm over the round-9 family: {k} of {m} significant after adjustment ({path})")


# ---------------------------------------------------------------- LaTeX
def tn(v, nd=3):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "--"
    s = f"{abs(v):.{nd}f}"
    return ("$-$" + s) if v < 0 and float(s) != 0 else s


def table(path, cm, g, scens, designs, caption, label, fit=False):
    L = ["\\begin{table*}[!t]", "\\centering", f"\\caption{{{caption}}}", f"\\label{{{label}}}", "\\footnotesize",
         "\\setlength{\\tabcolsep}{3pt}"] + (["\\resizebox{\\textwidth}{!}{%"] if fit else []) + [
         "\\begin{tabular}{l" + "rr" * len(scens) + "}", "\\toprule",
         " & " + " & ".join(f"\\multicolumn{{2}}{{c}}{{{DISPLAY_SCEN[s]}}}" for s in scens) + " \\\\",
         " ".join(f"\\cmidrule(lr){{{2 + 2 * i}-{3 + 2 * i}}}" for i in range(len(scens))),
         "Design & " + " & ".join("CDR & Atk" for _ in scens) + " \\\\", "\\midrule"]
    for d in designs:
        cells = []
        for s in scens:
            c = cm.get(lab(g, s, d))
            if c is None:
                cells += ["--", "--"]
            else:
                cells += [f"{tn(c['cdr_mean'])} $\\pm$ {tn(c['cdr_ci'])}", tn(c["attack_ratio_mean"], 2)]
        L.append(f"{DISPLAY_DES[d]} & " + " & ".join(cells) + " \\\\")
    L += ["\\bottomrule", "\\end{tabular}" + ("}" if fit else ""), "\\end{table*}"]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round9")
    ap.add_argument("--out-dir", default="results/p1")
    ap.add_argument("--r7", default="results/p1/lab7_round7_attackwindow.csv")
    ap.add_argument("--allow-partial", action="store_true")
    ap.add_argument("--aw-csv", default="", help="use a committed attack-window file instead of the time series")
    a = ap.parse_args()
    d = Data(a.prefix, a.aw_csv)
    labels = sorted(d.rows, key=sort_key)
    ns = {len(d.rows[l]) for l in labels}
    if not a.allow_partial and (len(labels) != N_CELLS or ns != {30}):
        raise SystemExit(f"[r9] expected {N_CELLS} cells x 30 seeds, got {len(labels)} cells, n in {sorted(ns)}")
    cm = {}
    for l in labels:
        g, s, des = parse(l)
        m, h = mci(d.cdr(l).values())
        cm[l] = {"label": l, "group": g, "scenario": s, "design": des, "n": len(d.rows[l]),
                 "aw_legit_mean": mean_or_nan(d.col(l, "aw_legit_mbps").values()),
                 "aw_attack_mean": mean_or_nan(d.col(l, "aw_attack_mbps").values()),
                 "cdr_mean": m, "cdr_ci": h, "cdr_ref": ref_of(l), "attack_ratio_mean": d.attack_ratio(l),
                 "legit_drops_mit_mean": mean_or_nan(d.col(l, "legit_drops_by_mitigation").values()),
                 "legit_lost_mean": mean_or_nan(d.col(l, "legit_lost").values())}
    with open(os.path.join(a.out_dir, "p1_round9_cells.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, COLUMNS)
        w.writeheader()
        for l in labels:
            w.writerow({k: (f"{v:.8g}" if isinstance(v, float) else v) for k, v in cm[l].items()})
    o = Out()
    o.p(f"== round 9: {len(labels)} cells, n per cell {sorted(ns)}")
    for l in labels:
        c = cm[l]
        o.p(f"   {l:26s} CDR {c['cdr_mean']:+.4f} +- {c['cdr_ci']:.4f}  atk {c['attack_ratio_mean']:.3f}  "
            f"mit drops {c['legit_drops_mit_mean']:.1f}")
    C = Contrasts(d)
    rule1(o, C)
    rule2(o, C, cm)
    rule3(o, C, d, cm)
    rule4(o, C, cm)
    rule5(o, C, a.r7)
    rule6(o, C)
    holm(C, os.path.join(a.out_dir, "p1_round9_holm.txt"), o)
    with open(os.path.join(a.out_dir, "p1_round9_rules.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(x for x in o.rules if not x.startswith("   r9")) + "\n")
    od = a.out_dir
    table(os.path.join(od, "tableS_r9_jit.tex"), cm, "j", MANY, D9,
          "Campaign 9, attacker start jitter (seeds 1601--1630): CDR (mean $\\pm$ 95\\% CI) and attack ratio vs.\\ None.",
          "tab:r9jit")
    table(os.path.join(od, "tableS_r9_sync.tex"), cm, "s", MANY, D9,
          "Campaign 9, synchronized attacker starts (same seeds): CDR and attack ratio.", "tab:r9sync")
    table(os.path.join(od, "tableS_r9_ingrid.tex"), cm, "i", ["flash"] + INGRID, D9,
          "Campaign 9, in-grid scenarios with attacker start jitter: CDR and attack ratio.", "tab:r9ingrid", fit=True)
    table(os.path.join(od, "tableS_r9_tcp.tex"), cm, "t", ["dist", "oog40p"], [x for x in D9 if x != "fqhost64k"],
          "Campaign 9, TCP users with attacker start jitter: CDR and attack ratio.", "tab:r9tcp")


if __name__ == "__main__":
    main()
