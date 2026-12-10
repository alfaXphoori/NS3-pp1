"""p1_posthoc_holm_r17def.py - POST HOC re-analysis of the Holm families of campaigns 14, 15 and 16 (not registered).

Definition (docs/plans/2026-12-06-p1-round17.md section 6, "Holm (definition revised after review r17)"): the family is every
contrast a registered verdict rests on, each tested one-sided at 0.025 in the direction the rule text states, whatever the
contrast's own result: membership in W_s^0.02 / non-inferiority H0 d >= +0.02 ('ni'); exclusion from W_s^0.02 or "CI above
+0.02" H0 d <= +0.02 ('gt02'); "beats" H0 d >= -0.02 ('sup'); "CI above 0" H0 d <= 0 ('gt0'); "negative" H0 d >= 0 ('neg');
"equal" larger TOST p ('tost'). A claim that fails stays in the family. Contrasts (same metric) with identical or exactly
negated per-seed vectors are one member (negation flips null and direction); vectors identical to 0 on every seed are dropped
and listed (their claim, if any, is true by exact equality and counts as supported). Holm step-down at familywise 0.025.

Where a rule text does not fix a direction, the choice made here is documented in DIRECTION NOTES below and printed in the output.

Inputs: results/p1/lab7_round{14,15,16}_attackwindow.csv through the campaigns' own analysis modules (tools/p1_round1{4,5,6}_
analysis.py, their --aw-csv path); results/p1/p1_round{14,15}_holm.txt and p1_round16_holm.txt (estimates are asserted equal to the
printed ones wherever the same contrast was in the registered family); results/p1/p1_round1{4,5,6}_rules.txt (W_s^0.02 sets for the
0.01-margin sensitivity: W_s^0.01 = {best} + {D : upper bound of D - best <= +0.01}, from the printed 4-decimal upper bounds).
Output: results/p1/p1_posthoc_holm_r17def.txt and a summary on stdout. Run from anywhere: python tools/p1_posthoc_holm_r17def.py

DIRECTION NOTES (documented resolutions)
 N1 Contrasts that no verdict rests on (classifications that are only reported, W_s^0.02 contrasts of designs other than the
    verdict's target, R14-6, R15-1 'two' rows) are not in the family; the registered Holm files included them. Counts printed.
 N2 W_s^0.02 claims: the verdict's target design is tested for membership ('ni') where the rule says "in W_s^0.02" and for
    exclusion ('gt02') where it says "not in". A target that is itself the best (lowest mean) needs no contrast: a slot that
    needs membership is then true, a slot that needs exclusion is then false (no contrast, the claim cannot hold).
 N3 R15-4 / R15-5 / R15-8 (u: pablip beats fqhost; v: pablip beaten or worse): the registered direction is the sign pattern of
    campaign 14's R14-1 that R15-8 registers: u 'sup' on pablip - fqhost; v 'gt0' (R15-8, "beaten or worse") and 'gt02' for the
    "same classification as default" claims of R15-5 (v default classification: beaten). R15-4's four conditions all test u 'sup'.
 N4 R14-8: "sign agrees" for pablip - fqhost at distz (campaign 12: -0.043) is tested as 'neg' (H0 d >= 0).
 N5 R14-7 contrasts are oriented fsanyfq - fsany whatever the registered file's orientation (claim: upper bound <= +0.02).
 N6 'holds after Holm (revised definition)' = the verdict is made unadjusted AND every contrast it rests on survives (the
    strict reading of the registered text); for k-of-n rules the rule-level re-evaluation (requirement recounted with survivors
    only) is printed beside it.
"""
import contextlib
import io
import math
import os
import re
import statistics as st
import sys
import tempfile
from collections import defaultdict

from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
P1 = os.path.join(ROOT, "results", "p1")
sys.path.insert(0, HERE)
import p1_round14_analysis as A14  # noqa: E402
import p1_round15_analysis as A15  # noqa: E402
import p1_round16_analysis as A16  # noqa: E402

M = 0.02
ALPHA = 0.025
OUT = os.path.join(P1, "p1_posthoc_holm_r17def.txt")
CLAIM = {"ni": (M, "less"), "gt02": (M, "greater"), "sup": (-M, "less"), "gt0": (0.0, "greater"), "neg": (0.0, "less"),
         "tost": (None, "tost")}
CLAIM_TXT = {"ni": "member/non-inferior: H0 d>=+0.02", "gt02": "excluded/CI above +0.02: H0 d<=+0.02",
             "sup": "beats: H0 d>=-0.02", "gt0": "CI above 0: H0 d<=0", "neg": "negative: H0 d>=0",
             "tost": "equal: TOST larger p"}


# ------------------------------------------------------------------ statistics
def ttest(diffs, null, alt):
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


def pvalue(vec, code):
    null, alt = CLAIM[code]
    if alt == "tost":
        return max(ttest(vec, M, "less"), ttest(vec, -M, "greater"))
    return ttest(vec, null, alt)


def ci(vec, q=0.975):
    n = len(vec)
    if n < 2:
        return (vec[0] if vec else math.nan), 0.0
    return st.mean(vec), stats.t.ppf(q, n - 1) * st.stdev(vec) / math.sqrt(n)


def interval(vec):
    m, h = ci(vec)
    _, h90 = ci(vec, 0.95)
    return {"m": m, "lo": m - h, "hi": m + h, "lo90": m - h90, "hi90": m + h90}


def supported(r, code):
    """The claim's own unadjusted 95% CI condition (equivalent to a one-sided test at 0.025)."""
    return {"ni": r["hi"] <= M, "gt02": r["lo"] > M, "sup": r["hi"] < -M, "gt0": r["lo"] > 0, "neg": r["hi"] < 0,
            "tost": r["lo90"] >= -M and r["hi90"] <= M}[code]


def canon(kind, vec, code):
    null, alt = CLAIM[code]
    neg = tuple(-x for x in vec)
    if alt == "tost":
        return (kind, alt, min(vec, neg))
    flip = {"less": "greater", "greater": "less"}[alt]
    return (kind,) + min((alt, null, vec), (flip, -null, neg), key=lambda t: (t[2], t[0], t[1]))


def vec_of(D, a, b, kind):
    ca = D.metric(a, kind)
    if b is None:
        seeds = sorted(ca)
        return [ca[s] for s in seeds]
    cb = D.metric(b, kind)
    return [ca[s] - cb[s] for s in sorted(ca.keys() & cb.keys())]


# ------------------------------------------------------------------ registered Holm files
ROW14 = re.compile(r"^(\S+) \[(\w+)\] \((.*)\) \| ([+-]\d\.\d{5}) \[([+-]\d\.\d{5}), ([+-]\d\.\d{5})\] \|")
ROW15 = re.compile(r"^(\S+) \[(\w+)/(\w+)\] \(([^)]*)\) \| ([+-]\d\.\d{5}) \[([+-]\d\.\d{5}), ([+-]\d\.\d{5})\] \| ")
ROW16 = re.compile(r"^(\S+) \[(\w+)/(\w+)\] \(([^)]*)\) \| ([+-]\d\.\d{5}) \[([+-]\d\.\d{5}), ([+-]\d\.\d{5})\] \| ")
NOCLAIM16 = re.compile(r"^# no claim: (\S+) \[(\w+)\] \(([^)]*)\) \| ([+-]\d\.\d{5}) \[([+-]\d\.\d{5}), ([+-]\d\.\d{5})\]")


def parse_registered(path, camp):
    """Rows of a registered Holm file: list of {a, b, kind, mode, tags, est, lo, hi}."""
    rows = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.rstrip("\n")
            if camp == 14:
                m = ROW14.match(ln)
                if m:
                    rid, kind, tags, est, lo, hi = m.groups()
                    mode = ""
            elif camp == 15:
                m = ROW15.match(ln)
                if m:
                    rid, kind, mode, tags, est, lo, hi = m.groups()
            else:
                m = ROW16.match(ln)
                if m:
                    rid, kind, mode, tags, est, lo, hi = m.groups()
                else:
                    m = NOCLAIM16.match(ln)
                    if m:
                        rid, kind, tags, est, lo, hi = m.groups()
                        mode = "noclaim"
            if not m or ln.startswith("#") and camp != 16:
                continue
            a, b = (rid.split("-") + [None])[:2]
            rows.append({"a": a, "b": b, "kind": kind, "mode": mode, "tags": [t for t in tags.split(",") if t],
                         "est": float(est), "lo": float(lo), "hi": float(hi)})
    return rows


def design_of(label):
    return label.rsplit("_", 1)[1]


def prefix_of(label):
    return label.rsplit("_", 1)[0]


# ------------------------------------------------------------------ claim machinery
class Camp:
    """Claims, verdict slots, family, Holm for one campaign."""

    def __init__(self, num, D, registered, name):
        self.num, self.D, self.reg, self.name = num, D, registered, name
        self.claims = []       # dicts: a, b, kind, code, vec, r
        self.verdicts = []     # dicts: tag, text, expected, slots, need
        self.checked = 0
        self.regmap = {}
        for x in registered:
            self.regmap.setdefault((frozenset((x["a"], x["b"])), x["kind"]), x)

    def claim(self, a, b, kind, code):
        vec = vec_of(self.D, a, b, kind)
        if not vec:
            raise SystemExit(f"[holm] no data for {a} - {b} [{kind}]")
        r = interval(vec)
        # estimate assertion against the registered file (same pair, either orientation)
        x = self.regmap.get((frozenset((a, b)), kind))
        if x is not None:
            sign = 1 if (x["a"], x["b"]) == (a, b) else -1
            if f"{sign * r['m']:+.5f}" != f"{x['est']:+.5f}":
                raise SystemExit(f"[holm] ABORT: {a}-{b} [{kind}] estimate {sign * r['m']:+.5f}, registered file {x['est']:+.5f}")
            self.checked += 1
        self.claims.append({"a": a, "b": b, "kind": kind, "code": code, "vec": tuple(vec), "r": r})
        return len(self.claims) - 1

    def verdict(self, tag, text, expected, slots, need):
        self.verdicts.append({"tag": tag, "text": text, "expected": expected, "slots": slots, "need": need})

    # --- family
    def build(self):
        self.members, order = {}, []
        self.dropped = []
        for i, c in enumerate(self.claims):
            if all(v == 0 for v in c["vec"]):
                c["status"] = "zero"
                self.dropped.append(i)
                continue
            key = canon(c["kind"], c["vec"], c["code"])
            c["status"] = "family"
            if key not in self.members:
                self.members[key] = {"first": i, "claims": [i], "code": c["code"], "vec": c["vec"], "kind": c["kind"]}
                order.append(key)
            else:
                self.members[key]["claims"].append(i)
            c["key"] = key
        self.fam = [self.members[k] for k in order]
        m = len(self.fam)
        for f in self.fam:
            f["p"] = pvalue(list(f["vec"]), f["code"])
        idx = sorted(range(m), key=lambda i: (self.fam[i]["p"], self.fam[i]["kind"], self.fam[i]["code"],
                                              self.claims[self.fam[i]["first"]]["a"], str(self.claims[self.fam[i]["first"]]["b"])))
        run = 0.0
        for rank, i in enumerate(idx):
            run = max(run, min(1.0, (m - rank) * self.fam[i]["p"]))
            self.fam[i]["adj"] = run
            self.fam[i]["surv"] = run < ALPHA
        self.nmerged = sum(len(f["claims"]) - 1 for f in self.fam)
        self.nneg = sum(1 for f in self.fam for j in f["claims"][1:] if self.claims[j]["vec"] != f["vec"])

    def csupp(self, i):
        c = self.claims[i]
        return supported(c["r"], c["code"])

    def csurv(self, i):
        c = self.claims[i]
        if c["status"] == "zero":
            return self.csupp(i)
        return self.members[c["key"]]["surv"] and self.csupp(i)

    def eval(self, node, adjusted):
        kind = node[0]
        if kind == "T":
            return True
        if kind == "F":
            return False
        if kind == "c":
            return self.csurv(node[1]) if adjusted else self.csupp(node[1])
        vals = [self.eval(n, adjusted) for n in node[1]]
        return all(vals) if kind == "and" else any(vals)

    def leaves(self, node):
        if node[0] == "c":
            return [node[1]]
        if node[0] in ("and", "or"):
            return [i for n in node[1] for i in self.leaves(n)]
        return []


# ------------------------------------------------------------------ campaign 14
def best_of(D, prefix, designs):
    key = lambda x: (st.fmean(D.metric(f"{prefix}_{x}", "cdr").values()), x)  # noqa: E731
    return min(designs, key=key)


def w_slot(C, D, prefix, target, designs, member):
    """Slot for 'target in W' (member=True) / 'target not in W' (False), N2."""
    best = best_of(D, prefix, designs)
    if target == best:
        return ("T",) if member else ("F",)
    return ("c", C.claim(f"{prefix}_{target}", f"{prefix}_{best}", "cdr", "ni" if member else "gt02"))


def campaign14():
    D = A14.Data(os.path.join(P1, "lab7_round14"), os.path.join(P1, "lab7_round14_attackwindow.csv"))
    reg = parse_registered(os.path.join(P1, "p1_round14_holm.txt"), 14)
    C = Camp(14, D, reg, "campaign 14")
    WD = A14.WD
    # R14-1: pablip beats each design without a per-source detector (rows tagged R14-1:p, cdr)
    for p in "uv":
        rows = [x for x in reg if f"R14-1:{p}" in x["tags"] and x["kind"] == "cdr" and design_of(x["a"]) == "pablip"
                and design_of(x["b"]) in A14.NOSRC]
        idx = [("c", C.claim(x["a"], x["b"], "cdr", "sup")) for x in rows]
        assert len(idx) == 7, (p, len(idx))
        C.verdict(f"R14-1:{p}", f"per-source attribution pays for population {p} (pablip beats all 7 designs without a per-source "
                  "detector)", p == "u", [("and", idx)], 1)
    # R14-2: outage(pablip) - outage(fqhost) CI above 0 (u)
    x = [x for x in reg if "R14-2" in x["tags"] and x["kind"] == "outage"]
    assert len(x) == 1
    C.verdict("R14-2", "Two-level trades a deeper outage for its CDR (u outage CI above 0)", True,
              [("c", C.claim(x[0]["a"], x[0]["b"], "outage", "gt0"))], 1)
    # R14-3: the 8 s best design is in W_s^0.02 at 30 s, >= 3 of 4 floods
    for p in "uv":
        slots = []
        for s in A14.FL4:
            b8 = best_of(D, f"r14t_{p}{s}", WD)
            b30 = best_of(D, f"r14t_{p}{s}_L30", WD)
            slots.append(("T",) if b8 == b30 else
                         ("c", C.claim(f"r14t_{p}{s}_L30_{b8}", f"r14t_{p}{s}_L30_{b30}", "cdr", "ni")))
        C.verdict(f"R14-3:{p}", f"the 8 s ranking holds at 30 s for {p} (8 s best in the 30 s W_s^0.02 in >= 3 of 4 floods)", True,
                  slots, 3)
    # R14-4a / 4b: fsany in / not in W_s^0.02 over w floods
    C.verdict("R14-4a", "size diversity alone does not remove the length rule's advantage (fsany in W_s^0.02 in >= 2 of 3)", True,
              [w_slot(C, D, f"r14s_w{s}", "fsany", WD, True) for s in A14.S_1024], 2)
    C.verdict("R14-4b", "the length rule fails against size-copying attackers (fsany not in W_s^0.02 in >= 2 of 3)", True,
              [w_slot(C, D, f"r14s_w{s}", "fsany", WD, False) for s in A14.S_COPY], 2)
    # R14-5: fsany_dN beats fqhost in >= 2 of 3 floods, per N (rows tagged R14-5:dN with B = fqhost)
    for n in A14.L_N:
        rows = [x for x in reg if f"R14-5:d{n}" in x["tags"] and x["kind"] == "cdr" and design_of(x["b"]) == "fqhost"]
        idx = [("c", C.claim(x["a"], x["b"], "cdr", "sup")) for x in rows]
        assert len(idx) == 3, (n, len(idx))
        C.verdict(f"R14-5:d{n}", f"fsany_d{n} beats fqhost in >= 2 of 3 floods (registered verdict for N >= 5: does not beat at any)",
                  n == 0, idx, 2)
    # R14-7: fsanyfq - fsany upper bound <= +0.02 in every flood (N5)
    rows = [x for x in reg if "R14-7" in x["tags"] and x["kind"] == "cdr"]
    idx = []
    for x in rows:
        pa, pb = design_of(x["a"]), design_of(x["b"])
        assert {pa, pb} == {"fsany", "fsanyfq"}, x
        pre = prefix_of(x["a"])
        idx.append(("c", C.claim(f"{pre}_fsanyfq", f"{pre}_fsany", "cdr", "ni")))
    C.verdict("R14-7", f"FQ-host behind the length rule costs nothing (upper bound <= +0.02 in all {len(idx)} floods)", True,
              [("and", idx)], 1)
    # R14-8: fsany in W_s^0.02 at dist, oog40, split15 (u, 8 s) and pablip - fqhost negative at distz (N4)
    sl = [w_slot(C, D, f"r14t_u{s}", "fsany", WD, True) for s in ("dist", "oog40", "split15")]
    sl.append(("c", C.claim("r14t_udistz_pablip", "r14t_udistz_fqhost", "cdr", "neg")))
    C.verdict("R14-8", "campaign-12 headline contrasts replicate (fsany in W_s^0.02 at dist, oog40, split15; pablip - fqhost "
              "negative at distz)", True, [("and", sl)], 1)
    return C


# ------------------------------------------------------------------ campaign 15
def campaign15():
    D = A15.Data(os.path.join(P1, "lab7_round15"), os.path.join(P1, "lab7_round15_attackwindow.csv"))
    reg = parse_registered(os.path.join(P1, "p1_round15_holm.txt"), 15)
    C = Camp(15, D, reg, "campaign 15")
    C.nreg_rows = len(reg)

    def rows(tag, kind="cdr", mode=None, adesign=None, bdesign=None):
        out = []
        for x in reg:
            if tag in x["tags"] and x["kind"] == kind and (mode is None or x["mode"] == mode):
                if adesign is not None and design_of(x["a"]) != adesign:
                    continue
                if bdesign is not None and (x["b"] is None or design_of(x["b"]) != bdesign):
                    continue
                out.append(x)
        return out

    def L(x):
        m = re.search(r"_L(\d+)_", x["a"] + "_")
        return int(m.group(1)) if m else 8

    # R15-1 u: pablip in W_s^0.02 at 8, 30, 120 s (membership of pablip - best; at 8 s pablip is best); v: fqhost in W at 8 s
    # (best) and not at 120 s (exclusion of fqhost - best at 120 s)
    ru = rows("R15-1:u", mode="ni", adesign="pablip")
    slots = [("T",)] + [("c", C.claim(x["a"], x["b"], "cdr", "ni")) for x in sorted(ru, key=L)]
    assert len(slots) == 3
    C.verdict("R15-1:u", "u: pablip in W_s^0.02 at 8, 30 and 120 s (winner does not depend on duration)", True, [("and", slots)], 1)
    rv = [x for x in rows("R15-1:v", mode="ni", adesign="fqhost") if L(x) == 120]
    assert len(rv) == 1
    C.verdict("R15-1:v", "v: fqhost in W_s^0.02 at 8 s and not at 120 s (winner depends on duration)", True,
              [("and", [("T",), ("c", C.claim(rv[0]["a"], rv[0]["b"], "cdr", "gt02"))])], 1)
    # R15-2: (a) flash-cell CDR upper bound <= +0.02 (6 cells); (b) fsanyfq - fqhost non-inferior in six crowd cells
    ra = rows("R15-2:a", mode="ni")
    C.verdict("R15-2:a", "flash crowds are spared (upper bound of the flash-cell CDR <= +0.02, all 6 cells)", False,
              [("and", [("c", C.claim(x["a"], x["b"], "cdr", "ni")) for x in ra])], 1)
    rb = rows("R15-2:b", mode="ni")
    C.verdict("R15-2:b", "the stack costs nothing over FQ-host in crowds (non-inferior in all 6 attack-in-crowd cells)", False,
              [("and", [("c", C.claim(x["a"], x["b"], "cdr", "ni")) for x in rb])], 1)
    # R15-3
    r3 = rows("R15-3", mode="ni")
    C.verdict("R15-3", "a trigger firing on all-UDP users costs the length rule nothing (v base fsany1k upper bound <= +0.02)", False,
              [("c", C.claim(r3[0]["a"], r3[0]["b"], "cdr", "ni"))], 1)

    # R15-4 / R15-5 (N3)
    def pf(x):
        """(pablip label, fqhost label) of a two-mode row, whatever its stored orientation."""
        da, db = design_of(x["a"]), design_of(x["b"])
        assert {da, db} == {"pablip", "fqhost"}, x
        return (x["a"], x["b"]) if da == "pablip" else (x["b"], x["a"])

    r4 = rows("R15-4", mode="two")
    assert len(r4) == 4
    C.verdict("R15-4:class", "the attribution ranking with TCP users is robust to MinRto and buffer (pablip beats fqhost in all "
              "four conditions)", False, [("and", [("c", C.claim(*pf(x), "cdr", "sup")) for x in r4])], 1)
    ro = rows("R15-4", kind="outage", mode="gt0")
    assert len(ro) == 1
    C.verdict("R15-4:outage", "the onset outage is not an artefact of the 1 s RTO (rto02 outage CI above 0)", True,
              [("c", C.claim(ro[0]["a"], ro[0]["b"], "outage", "gt0"))], 1)
    r5 = rows("R15-5", mode="two")
    assert len(r5) == 4
    s5 = []
    for x in r5:
        pa, fq = pf(x)
        s5.append(("c", C.claim(pa, fq, "cdr", "sup" if "_u" in pa else "gt02")))
    C.verdict("R15-5", "FQ-host's results do not depend on its larger default buffer (same classification under default and "
              "fq1000, u and v)", True, [("and", s5)], 1)
    # R15-6
    r6a = rows("R15-6a", mode="ni")
    sl = [("T",)] * 3 + [("c", C.claim(x["a"], x["b"], "cdr", "ni")) for x in r6a]
    assert len(sl) == 5
    C.verdict("R15-6a", "the layered stack holds as the bot count grows (fsanyfq in W_s^0.02 on >= 4 of 5 floods)", True, sl, 4)
    r6b = rows("R15-6b", mode="gt02")
    C.verdict("R15-6b", "FQ-host's protection falls with the bot-to-user ratio (b1000 - ood7 CI above +0.02)", True,
              [("c", C.claim(r6b[0]["a"], r6b[0]["b"], "cdr", "gt02"))], 1)
    # R15-7
    r7n = rows("R15-7ni", mode="ni")
    C.verdict("R15-7ni", "a static port allow-list in front of FQ-host is as good as the stack (portaclfq - fsanyfq non-inferior "
              "in >= 8 of 10)", False, [("c", C.claim(x["a"], x["b"], "cdr", "ni")) for x in r7n], 8)
    r7s = rows("R15-7sup", mode="sup")
    C.verdict("R15-7sup", "the layered stack beats the allow-list (fsanyfq - portaclfq beats in >= 5 of 10)", True,
              [("c", C.claim(x["a"], x["b"], "cdr", "sup")) for x in r7s], 5)
    # R15-8
    r8s, r8g = rows("R15-8", mode="sup"), rows("R15-8", mode="gt0")
    C.verdict("R15-8", "replication: pablip - fqhost beats in u and is beaten or worse in v", True,
              [("and", [("c", C.claim(r8s[0]["a"], r8s[0]["b"], "cdr", "sup")),
                        ("c", C.claim(r8g[0]["a"], r8g[0]["b"], "cdr", "gt0"))])], 1)
    return C


# ------------------------------------------------------------------ campaign 16
def campaign16():
    cap = {"C": None, "W": None}
    orig_flush, orig_cw = A16.Contrasts.flush, A16.compute_W

    def flush(self, commit):
        cap["C"] = self
        return orig_flush(self, commit)

    def cw(*a, **k):
        cap["W"] = orig_cw(*a, **k)
        return cap["W"]

    A16.Contrasts.flush, A16.compute_W = flush, cw
    argv = sys.argv
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            sys.argv = ["p1_round16_analysis.py", "--prefix", os.path.join(P1, "lab7_round16"), "--out-dir", tmp,
                        "--aw-csv", os.path.join(P1, "lab7_round16_attackwindow.csv")]
            A16.main()
    finally:
        sys.argv = argv
        A16.Contrasts.flush, A16.compute_W = orig_flush, orig_cw
    D, W = cap["C"].d, cap["W"]
    reg = parse_registered(os.path.join(P1, "p1_round16_holm.txt"), 16)
    C = Camp(16, D, reg, "campaign 16")

    def slot(sid, target, member):
        best = W[sid]["best"]
        x = target
        if x == best:
            return ("T",) if member else ("F",)
        return ("c", C.claim(A16.sl(sid, x), A16.sl(sid, best), "cdr", "ni" if member else "gt02"))

    # R16-1: per (cond, L in {30, 120}): fqhost not in W and (pablip or thrpps in W)
    slots = []
    for sid in A16.T_SIDS:
        if sid[2] == "":
            continue
        slots.append(("and", [slot(sid, "fqhost", False), ("or", [slot(sid, "pablip", True), slot(sid, "thrpps", True)])]))
    C.verdict("R16-1", "with TCP users a per-source detector wins long attacks under Linux-like TCP (both conditions, 30 and 120 s: "
              "pablip or thrpps in W_s^0.02 and fqhost not)", False, slots, 4)
    # R16-2: the staged gt02 / gt0 contrasts are used as staged
    a, b = A16.lab("h", "ub1000", "", "", "fqhost64k"), A16.lab("h", "uood7", "", "", "fqhost64k")
    C.verdict("R16-2a", "fqhost's fall with the number of hosts is not a hash-collision artefact (fqhost64k b1000 - ood7 CI above "
              "+0.02)", True, [("c", C.claim(a, b, "cdr", "gt02"))], 1)
    a, b = A16.lab("h", "ub1000", "", "", "fqhost64k"), A16.lab("h", "ub1000", "", "", "none")
    C.verdict("R16-2b", "fqhost is worse than no defence at 1000 hosts (fqhost64k - none CI above 0)", True,
              [("c", C.claim(a, b, "cdr", "gt0"))], 1)
    # R16-3: thrpps not in W at n60 and n100 (8 sets); pablip and thrpps both not in W at n100 (4 sets)
    s3a, s3b = [], []
    for sid in A16.N_SIDS:
        if not (sid[1][1:] in ("n60", "n100")):
            continue
        s3a.append(slot(sid, "thrpps", False))
        if sid[1][1:] == "n100":
            s3b.append(("and", [slot(sid, "pablip", False), slot(sid, "thrpps", False)]))
    assert len(s3a) == 8 and len(s3b) == 4
    C.verdict("R16-3a", "the per-source packet-rate threshold stops paying with many hosts (thrpps not in W_s^0.02 at n60 and "
              "n100, all 8 sets)", True, s3a, 8)
    C.verdict("R16-3b", "per-source attribution pays only above the per-host limit (pablip and thrpps both not in W_s^0.02 at "
              "n100, all 4 sets)", False, s3b, 4)
    # R16-4: 8 s u: pablip - fqhost beats; v: beaten or worse (N3); 30 s: fqhost not in W (u and v); v 30 s best = thrpps (no test)
    s4 = []
    for p, code in (("u", "sup"), ("v", "gt0")):
        sid = ("n", p + "distz", "", "")
        s4.append(("c", C.claim(A16.sl(sid, "pablip"), A16.sl(sid, "fqhost"), "cdr", code)))
    for p in "uv":
        s4.append(slot(("n", p + "distz", "_L30", ""), "fqhost", False))
    C.verdict("R16-4", "replication of campaign 15 at distz (u 8 s: pablip beats fqhost; v 8 s: beaten or worse; 30 s: fqhost not "
              "in W_s^0.02 in u and v)", True, [("and", s4)], 1)
    return C


# ------------------------------------------------------------------ reporting
def report(C, lines, stdout):
    C.build()
    m = len(C.fam)
    nsurv = sum(f["surv"] for f in C.fam)
    cid = lambda i: f"{C.claims[i]['a']}-{C.claims[i]['b']}" if C.claims[i]["b"] else C.claims[i]["a"]  # noqa: E731
    tagof = defaultdict(list)
    for v in C.verdicts:
        for sl_ in v["slots"]:
            for i in C.leaves(sl_):
                tagof[i].append(v["tag"])
    lines.append("")
    lines.append(f"=== CAMPAIGN {C.num} (POST HOC) ===")
    lines.append(f"family size: {len(C.claims)} claim contrasts -> {m} distinct tests after merging ({C.nmerged} duplicates merged, "
                 f"{C.nneg} of them negated orientations of the same contrast), {len(C.dropped)} all-zero dropped, "
                 f"{nsurv} of {m} survive Holm at 0.025 (one-sided); {C.checked} contrast estimates asserted equal to the "
                 "registered file")
    if hasattr(C, "nreg_rows"):
        lines.append(f"registered file had {C.nreg_rows} rows; contrasts no verdict rests on are outside the revised family (N1)")
    for i in C.dropped:
        lines.append(f"dropped (all-zero vector): {cid(i)} [{C.claims[i]['kind']}] claim {CLAIM_TXT[C.claims[i]['code']]} "
                     f"(verdicts {','.join(tagof[i])}); claim true by exact equality")
    lines.append("non-surviving contrasts (claim | estimate [95% CI] | one-sided p | Holm p | verdicts):")
    nonsurv = [f for f in C.fam if not f["surv"]]
    for f in sorted(nonsurv, key=lambda f: -f["adj"]):
        c = C.claims[f["first"]]
        tags = sorted({t for j in f["claims"] for t in tagof[j]})
        also = "".join(f" | same test as {cid(j)}" for j in f["claims"][1:])
        lines.append(f"  {cid(f['first'])} [{c['kind']}] | {CLAIM_TXT[c['code']]} | {c['r']['m']:+.5f} [{c['r']['lo']:+.5f}, "
                     f"{c['r']['hi']:+.5f}] | p={f['p']:.3g} | Holm p={f['adj']:.3g} | {','.join(tags)}{also}")
    if not nonsurv:
        lines.append("  (none)")
    lines.append("registered verdicts:")
    summ = []
    for v in C.verdicts:
        made = sum(C.eval(s, False) for s in v["slots"]) >= v["need"]
        rule_adj = sum(C.eval(s, True) for s in v["slots"]) >= v["need"]
        fam_claims = sorted({i for s in v["slots"] for i in C.leaves(s) if C.claims[i]["status"] == "family"})
        keys = {C.claims[i]["key"] for i in fam_claims}
        ns = sum(C.members[k]["surv"] for k in keys)
        every = ns == len(keys)
        holds = made and every
        warn = "" if made == v["expected"] else f"   WARNING: unadjusted verdict ({made}) differs from the registered rules file ({v['expected']})"
        lines.append(f"  {v['tag']}: {v['text']}")
        lines.append(f"      made unadjusted: {'yes' if made else 'no'}; contrasts it rests on: {len(keys)} distinct, {ns} survive; "
                     f"rule requirement recounted on survivors: {'yes' if rule_adj else 'no'}")
        lines.append(f"      {v['tag']} holds after Holm (revised definition): {'yes' if holds else 'no'}"
                     + ("" if made else " (claim not made unadjusted)")
                     + ("" if not made or every else f" ({ns} of {len(keys)} contrasts survive)") + warn)
        summ.append((v["tag"], made, holds, rule_adj, ns, len(keys), warn))
    stdout.append(f"campaign {C.num}: family {m} tests ({C.nmerged} merged, {len(C.dropped)} dropped), {nsurv} survive")
    for tag, made, holds, rule_adj, ns, nk, warn in summ:
        flag = "" if (not made or holds) else ("  <-- made, strict reading fails" + ("" if rule_adj else "; rule-level fails too"))
        stdout.append(f"   {tag:13s} made {'yes' if made else 'no ':3s} holds-after-Holm {'yes' if holds else 'no ':3s} "
                      f"({ns}/{nk} survive; rule-level {'yes' if rule_adj else 'no'}){flag}{warn}")
    return C


# ------------------------------------------------------------------ W_s^0.01 sensitivity
CT = re.compile(r"^\s+(.+?)\s+(\w+)-best\((\w+)\) ([+-]\d\.\d{4}) \[([+-]\d\.\d{4}), ([+-]\d\.\d{4})\]")
WL = re.compile(r"^W_s\^0\.02 \[(.+?)\] best = (\w+); W_s\^0\.02 = \{(.*?)\}")


def w01(num):
    sets, pend = [], []
    with open(os.path.join(P1, f"p1_round{num}_rules.txt"), encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.rstrip("\n")
            m = WL.match(ln)
            if m:
                name, best, mem = m.groups()
                w02 = [x for x in re.findall(r"(\w+) \(", mem)]
                cts = [(d, float(hi)) for _n, d, b, _e, _lo, hi in pend if b == best]
                # consistency: printed W_s^0.02 = best + designs with printed upper bound <= +0.02
                chk = {best} | {d for d, hi in cts if hi <= 0.02}
                if chk != set(w02):
                    raise SystemExit(f"[w01] campaign {num} {name}: printed W {sorted(w02)} != recomputed {sorted(chk)}")
                new = {best} | {d for d, hi in cts if hi <= 0.01}
                border = [(d, hi) for d, hi in cts if 0.0095 <= hi <= 0.0105]
                sets.append({"name": " ".join(name.split()), "best": best, "w02": w02, "w01": [d for d in w02 if d in new] +
                             [d for d in sorted(new) if d not in w02], "left": [d for d in w02 if d not in new], "border": border})
                pend = []
                continue
            m = CT.match(ln)
            if m:
                pend.append(m.groups())
    return sets


def main():
    lines = ["# POST HOC re-analysis of the Holm families of campaigns 14, 15 and 16 under the definition revised after review r17 "
             "(docs/plans/2026-12-06-p1-round17.md section 6). NOT registered; written after the campaign-14/15/16 verdicts. "
             "Every contrast a registered verdict rests on is tested one-sided at 0.025 in the direction of the registered claim "
             "(ni: membership / non-inferiority, H0 d >= +0.02; gt02: exclusion / CI above +0.02, H0 d <= +0.02; sup: beats, "
             "H0 d >= -0.02; gt0: CI above 0, H0 d <= 0; neg: negative, H0 d >= 0), failed claims stay in the family, "
             "identical or exactly negated per-seed vectors count once, all-zero vectors are dropped and listed, Holm "
             "step-down at familywise 0.025. Recomputed from results/p1/lab7_round1{4,5,6}_attackwindow.csv through "
             "tools/p1_round1{4,5,6}_analysis.py; registered verdicts and registered Holm files are unchanged.",
             "# direction choices where the rule text does not fix one are documented in the docstring of "
             "tools/p1_posthoc_holm_r17def.py (N1-N6)."]
    out = []
    for fn in (campaign14, campaign15, campaign16):
        report(fn(), lines, out)
    lines.append("")
    lines.append("=== W_s^0.01 sensitivity (POST HOC): membership with a 0.01 margin (upper bound of D - best <= +0.01) vs the "
                 "registered 0.02, every W_s^0.02 set printed in the rules files ===")
    lines.append("campaign | set | W^0.02 | W^0.01 | changed")
    nch, ntot = defaultdict(int), defaultdict(int)
    for num in (14, 15, 16):
        for s in w01(num):
            ch = bool(s["left"])
            ntot[num] += 1
            nch[num] += ch
            lines.append(f"{num} | {s['name']} | {{{', '.join(s['w02'])}}} | {{{', '.join(s['w01'])}}} | "
                         + (f"yes (leaves: {', '.join(s['left'])})" if ch else "no")
                         + (f" [borderline upper bound(s) within 0.0005 of 0.01: "
                            + ", ".join(f"{d} {hi:+.4f}" for d, hi in s["border"]) + "]" if s["border"] else ""))
    lines.append("sets changed: " + "; ".join(f"campaign {n}: {nch[n]} of {ntot[n]}" for n in (14, 15, 16)))
    out.append("W_s^0.01: sets whose membership changes: " + "; ".join(f"campaign {n}: {nch[n]} of {ntot[n]}" for n in (14, 15, 16)))
    for num in (14, 15, 16):
        for s in w01(num):
            if s["left"]:
                out.append(f"   {num} {s['name']}: leaves {', '.join(s['left'])}  (W^0.02 {{{', '.join(s['w02'])}}} -> "
                           f"W^0.01 {{{', '.join(s['w01'])}}})")
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print("[holm-r17def] POST HOC; wrote", OUT)
    print("\n".join(out))


if __name__ == "__main__":
    main()
