"""p1_round15_holm_posthoc.py - POST HOC re-analysis of campaign 15's Holm family (not registered).

Recomputes the family of results/p1/p1_round15_holm.txt with the corrected definition of docs/plans/2026-12-05-p1-round16.md
section 6: each contrast is tested one-sided in the direction of the claim its own result supports, identical contrasts
(same cells reached through two groups) are counted once, all-zero contrasts are dropped.

Inputs: results/p1/p1_round15_holm.txt (list of contrasts and printed estimates), results/p1/lab7_round15_attackwindow.csv
(through p1_round15_analysis.Data, i.e. the --aw-csv path of that script). Output: results/p1/p1_round15_holm_posthoc.txt and
a summary on stdout. Run from anywhere: python tools/p1_round15_holm_posthoc.py
"""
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
import p1_round15_analysis as A  # noqa: E402

MARGIN = A.MARGIN
ALPHA = 0.05
HOLM_IN = os.path.join(ROOT, "results", "p1", "p1_round15_holm.txt")
AW_CSV = os.path.join(ROOT, "results", "p1", "lab7_round15_attackwindow.csv")
OUT = os.path.join(ROOT, "results", "p1", "p1_round15_holm_posthoc.txt")

ROW = re.compile(r"^(\S+) \[(\w+)/(\w+)\] \(([^)]*)\) \| ([+-]\d\.\d{5}) \[([+-]\d\.\d{5}), ([+-]\d\.\d{5})\] \| "
                 r"(\S+) \| (\S+) \| (yes|no)$")


def ttest(diffs, null, alt):
    """p of H0 on the paired differences; alt 'less' (H0 delta >= null), 'greater' (H0 delta <= null) or 'two'.
    Same conventions (incl. zero-variance handling) as p1_round15_analysis.pval."""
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


def classify(r, kind, mode):
    """Return (claim_text, null, alt) or None (no claim, or 'equal' handled as ('equal', ...))."""
    d = r["diffs"]
    if kind == "outage":                       # no +-0.02 margin defined for outage fractions: only 'CI above 0'
        if mode == "gt0" and r["lo"] > 0:
            return "gt0: H0 d<=0", 0.0, "greater"
        return None
    if r["hi"] < -MARGIN:
        return "beats: H0 d>=-0.02", -MARGIN, "less"
    if r["lo"] > MARGIN:
        return "beaten/CI above +0.02: H0 d<=+0.02", MARGIN, "greater"
    if mode in ("two", "sup") and r["lo90"] >= -MARGIN and r["hi90"] <= MARGIN:
        return "equal: TOST max p", None, "tost"
    if mode == "ni" and r["hi"] <= MARGIN:
        return "member/non-inferior: H0 d>=+0.02", MARGIN, "less"
    if mode == "gt0" and r["lo"] > 0:
        return "gt0: H0 d<=0", 0.0, "greater"
    if mode == "two" and r["hi"] < 0:
        return "better: two-sided p of d=0", 0.0, "two"
    if mode == "two" and r["lo"] > 0:
        return "worse: two-sided p of d=0", 0.0, "two"
    return None


def pvalue(diffs, null, alt):
    if alt == "tost":
        return max(ttest(diffs, MARGIN, "less"), ttest(diffs, -MARGIN, "greater"))
    return ttest(diffs, null, alt)


def canon(kind, vec, null, alt):
    """Key of the statistical test; a vector and its negation give the same test (null and direction flip)."""
    neg = tuple(-x for x in vec)
    if alt in ("two", "tost"):
        return (kind, alt, min(vec, neg))
    flip = {"less": "greater", "greater": "less"}[alt]
    a, b = (alt, null, vec), (flip, -null, neg)
    return (kind,) + min((a[0], a[1], a[2]), (b[0], b[1], b[2]), key=lambda t: (t[2], t[0], t[1]))


def main():
    d = A.Data(os.path.join(ROOT, "results", "p1", "lab7_round15"), AW_CSV)
    C = A.Contrasts(d)
    rows = []
    with open(HOLM_IN, encoding="utf-8") as fh:
        for ln in fh:
            if ln.startswith("#") or not ln.strip():
                continue
            m = ROW.match(ln.strip())
            if not m:
                raise SystemExit(f"[posthoc] cannot parse row: {ln!r}")
            rid, kind, mode, tags, est, lo, hi, _, _, _ = m.groups()
            a, b = (rid.split("-") + [None])[:2]
            r = C.peek(a, b, kind)
            if r is None:
                raise SystemExit(f"[posthoc] no data for {rid} [{kind}]")
            rows.append({"id": rid, "kind": kind, "mode": mode, "tags": [t for t in tags.split(",") if t], "r": r,
                         "printed": (est, lo, hi)})
    n_assert = 0
    for x in rows:
        r = x["r"]
        for got, want, nm in ((r["m"], x["printed"][0], "estimate"), (r["lo"], x["printed"][1], "CI lo"),
                              (r["hi"], x["printed"][2], "CI hi")):
            n_assert += 1
            if f"{got:+.5f}" != want:
                raise SystemExit(f"[posthoc] ABORT: {x['id']} [{x['kind']}] {nm} recomputed {got:+.5f}, printed {want}")
    print(f"[posthoc] {len(rows)} rows parsed; {n_assert} estimate/CI assertions passed")

    members, order_keys = {}, []
    zero, noclaim = [], []
    for x in rows:
        r = x["r"]
        vec = tuple(r["diffs"])
        if all(v == 0 for v in vec):
            x["status"] = "zero"
            zero.append(x)
            continue
        c = classify(r, x["kind"], x["mode"])
        if c is None:
            x["status"] = "noclaim"
            noclaim.append(x)
            continue
        text, null, alt = c
        x["claim"] = text
        key = canon(x["kind"], vec, null, alt)
        x["status"] = "family"
        if key not in members:
            members[key] = {"first": x, "rows": [x], "claim": text, "null": null, "alt": alt, "vec": vec, "tags": set()}
            order_keys.append(key)
        else:
            members[key]["rows"].append(x)
            x["dup_of"] = members[key]["first"]["id"]
        members[key]["tags"].update(x["tags"])
    fam = [members[k] for k in order_keys]
    n_merged = sum(len(f["rows"]) - 1 for f in fam)
    n_neg = sum(1 for f in fam for x in f["rows"][1:] if tuple(x["r"]["diffs"]) != f["vec"])
    for f in fam:
        f["p"] = pvalue(list(f["vec"]), f["null"], f["alt"])
    m = len(fam)
    idx = sorted(range(m), key=lambda i: (fam[i]["p"], fam[i]["first"]["id"]))
    run = 0.0
    for rank, i in enumerate(idx):
        run = max(run, min(1.0, (m - rank) * fam[i]["p"]))
        fam[i]["adj"] = run
        fam[i]["surv"] = run < ALPHA
    n_surv = sum(f["surv"] for f in fam)

    lines = [
        "# POST HOC re-analysis of campaign 15's Holm family (NOT registered; written after the campaign-15 verdicts). "
        "Definition: docs/plans/2026-12-05-p1-round16.md section 6 - every contrast a verdict rests on is tested one-sided in the "
        "direction of the claim its own result supports (hi <= +0.02: membership / non-inferiority, H0 d >= +0.02; lo > +0.02: "
        "beaten / CI above +0.02, H0 d <= +0.02; hi < -0.02: beats, H0 d >= -0.02; gt0 with lo > 0: H0 d <= 0; equal: larger of "
        "the two TOST p-values; better / worse: two-sided p of d = 0; anything else: no claim, not in the family), "
        "identical contrasts are counted once, all-zero contrasts are dropped, Holm step-down at alpha 0.05. Inputs: the "
        f"{len(rows)} contrasts listed in results/p1/p1_round15_holm.txt, recomputed from results/p1/lab7_round15_attackwindow.csv through "
        "tools/p1_round15_analysis.py (estimates and CIs reproduced to 5 decimals). The registered verdicts "
        "(results/p1/p1_round15_rules.txt) and the registered Holm file are unchanged.",
        f"# family: {m} contrasts after dedupe ({n_merged} duplicates merged, {len(zero)} all-zero dropped, "
        f"{len(noclaim)} no-claim excluded); {n_surv} survive",
        "# id | metric | claim | estimate [95% CI] | one-sided (or TOST / two-sided) p | Holm p | survives | duplicate-of",
    ]
    for x in rows:
        r = x["r"]
        est = f"{r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}]"
        if x["status"] == "zero":
            lines.append(f"{x['id']} | {x['kind']} | all-zero vector, dropped | {est} | - | - | - |")
        elif x["status"] == "noclaim":
            lines.append(f"{x['id']} | {x['kind']} | no claim (not in family) | {est} | - | - | - |")
        else:
            f = next(f for f in fam if x in f["rows"])
            dup = x.get("dup_of", "")
            lines.append(f"{x['id']} | {x['kind']} | {x['claim']} | {est} | {f['p']:.3g} | {f['adj']:.3g} | "
                         f"{'yes' if f['surv'] else 'no'} | {('duplicate of ' + dup) if dup else ''}")
    lines.append("")
    lines.append(f"family: {m} contrasts after dedupe ({n_merged} duplicates merged, {len(zero)} all-zero dropped, "
                 f"{len(noclaim)} no-claim excluded); {n_surv} survive")
    tagset = defaultdict(list)
    for f in fam:
        for t in f["tags"]:
            tagset[t].append(f)
    for t in sorted(tagset):
        used = tagset[t]
        ns = sum(f["surv"] for f in used)
        lines.append(f"{t} holds after Holm (post hoc): {'yes' if ns == len(used) else 'no'} ({ns} of {len(used)})")
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(l for l in lines[1:2] + lines[-(len(tagset) + 2):]))
    print(f"[posthoc] of the {n_merged} merged duplicates, {n_neg} are negated orientations of the same contrast")
    print("[posthoc] no-claim contrasts:")
    for x in noclaim:
        r = x["r"]
        print(f"   {x['id']} [{x['kind']}/{x['mode']}] {r['m']:+.5f} [{r['lo']:+.5f}, {r['hi']:+.5f}]")


if __name__ == "__main__":
    main()
