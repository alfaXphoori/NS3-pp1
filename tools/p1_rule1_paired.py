"""p1_rule1_paired.py - rule 1 of the round-3 decision rules re-run with seed-paired CDR (paper 1, Sec. VI-I).

Uses the frozen script tools/p1_round3_decision.py for everything except the CDR test, which here is a paired
non-inferiority test on per-seed CDR; prints the pass count for each comparator choice, frozen and paired.
Usage (repository root): python3 tools/p1_rule1_paired.py > results/p1/p1_rule1_paired.txt
"""
import sys, statistics as st
from scipy import stats
sys.path.insert(0, r"C:\Users\ASUS NUC\Desktop\NS3\tools")
import p1_round3_decision as d

rows, aw = d.load(r"C:\Users\ASUS NUC\Desktop\NS3\results\p1\lab7_round3")


def seeds(scen):
    return {r["seed"]: r for r in rows[scen]}


def cdr_paired(scen):
    ref = "r3_flash_none" if ("_fin" in scen or "_flash" in scen) else "r3_base"
    out = {}
    for s in seeds(scen):
        out[s] = 1 - float(aw[(scen, s)]["aw_legit_mbps"]) / float(aw[(ref, s)]["aw_legit_mbps"])
    return out


def noninf_paired(a, b, margin):
    """H1: mean(a - b) < margin, paired t, alpha 0.05."""
    ks = sorted(set(a) & set(b))
    diff = [a[k] - b[k] - margin for k in ks]
    if st.pvariance(diff) == 0:
        return st.mean(diff) < 0
    return stats.ttest_1samp(diff, 0, alternative="less").pvalue < 0.05


for mode in ("better-of", "aggrl", "fq"):
    for cdr_mode in ("frozen", "paired"):
        passes = []
        for s in d.ATTACK_SCEN:
            P = f"r3_{s}_twolevelcl"
            cands = [f"r3_{s}_aggrl", f"r3_{s}_fq"]
            B = min(cands, key=lambda c: st.mean(d.col(rows, aw, c, "aw_attack_mbps"))) if mode == "better-of" else f"r3_{s}_{mode}"
            pa, ba = d.col(rows, aw, P, "aw_attack_mbps"), d.col(rows, aw, B, "aw_attack_mbps")
            p, dd = d.welch(pa, ba)
            win = st.mean(pa) < st.mean(ba) and p < 1e-3 and abs(dd) >= 0.8 and st.mean(pa) + d.ci(pa) < st.mean(ba) - d.ci(ba)
            if cdr_mode == "frozen":
                cp, cb = d.cdr_aw(rows, aw, P), d.cdr_aw(rows, aw, B)
                cok = d.noninferior(cp, cb, d.MARGIN * abs(st.mean(cb)))
            else:
                cp, cb = cdr_paired(P), cdr_paired(B)
                cok = noninf_paired(cp, cb, d.MARGIN * abs(st.mean(cb.values())))
            dp, db = d.col(rows, aw, P, "legit_drops_by_mitigation"), d.col(rows, aw, B, "legit_drops_by_mitigation")
            dok = d.noninferior(dp, db, d.MARGIN * abs(st.mean(db)))
            if win and cok and dok:
                passes.append(s)
        print(f"comparator={mode:9s} cdr={cdr_mode:6s} -> {len(passes)}/5 pass: {passes}")
