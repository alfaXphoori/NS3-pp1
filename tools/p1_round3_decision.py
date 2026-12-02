"""p1_round3_decision.py - apply the pre-registered round-3 decision rules (paper 1, TNSM).

The rules were fixed before the campaign ran (scratchpad fable_plan/revision_plan.md §2,
copied below). This script only computes them; it must not be tuned after seeing results.

Inputs (seeds 1201-1230):
    results/p1/lab7_round3_{refs,agg,key,lam,thr,trig1000}_summary.csv
    results/p1/lab7_round3_attackwindow.csv   (tools/attack_window_metrics.py on the six timeseries)

Attack-window (10 < t <= 18 s) metrics are primary:
    aw attack throughput = mean attack_mbps over the window samples
    aw CDR = 1 - aw legit throughput / aw legit throughput of the no-attack, no-defense
             reference at the same legitimate load (r3_base, or r3_flash_none for the
             flash-crowd scenarios)

Rule 1 (framing A vs B): in at least 2 attacker scenarios, P (twolevelcl @3000) has lower aw
    attack throughput than the better of {aggrl, fq} with Welch p < 1e-3, |d| >= 0.8 and
    non-overlapping 95% CIs, while not worse on aw CDR and legit drops (one-sided
    non-inferiority at margin 10% of the baseline mean, alpha 0.05). Otherwise framing B.
Rule 2: if per-IP B2 has ESR <= 0.10 on evade, the "closes the surviving channel" claim is
    retired; a method claim then needs per-IP B2 ESR >= 0.5 on split15.
Rule 3: if P-abl @ lambda=1.0 is within the TOST margin (10%) of P, or better, on aw attack
    throughput and aw delay in both evade and dist, the loop is not a performance contribution.
Rule 4: if B1-2L (twolevelthr) is TOST-equivalent to P on every scenario including the
    attack-in-crowd legit drops, the forest is not a contribution.

Usage (container, ns-3 root):  python3 tools/p1_round3_decision.py [--out results/p1/lab7_round3_decision.txt]
"""
import argparse
import csv
import glob
import math
import statistics as st
from collections import defaultdict

from scipy import stats

MARGIN = 0.10
ATTACK_SCEN = ["evade", "dist", "split15", "finplain", "finevade"]


def load(prefix):
    rows = defaultdict(list)
    for f in sorted(glob.glob(prefix + "_*_summary.csv")):
        for r in csv.DictReader(open(f)):
            rows[r["scenario"]].append(r)
    aw = {}
    for r in csv.DictReader(open(prefix + "_attackwindow.csv")):
        aw[(r["scenario"], r["seed"])] = r
    return rows, aw


def col(rows, aw, scen, name):
    """Per-seed values of a summary column or an attack-window column (prefix 'aw_')."""
    out = []
    for r in rows[scen]:
        if name.startswith("aw_"):
            v = aw[(scen, r["seed"])][name]
            if v != "":
                out.append(float(v))
        else:
            out.append(float(r[name]))
    return out


def ci(v):
    return stats.t.ppf(0.975, len(v) - 1) * st.stdev(v) / math.sqrt(len(v)) if len(v) > 1 else 0.0


def welch(a, b):
    if st.pvariance(a) == 0 and st.pvariance(b) == 0:
        return (0.0 if st.mean(a) != st.mean(b) else 1.0), float("nan")
    p = stats.ttest_ind(a, b, equal_var=False).pvalue
    sp = math.sqrt((st.variance(a) + st.variance(b)) / 2)
    return p, (st.mean(a) - st.mean(b)) / sp if sp > 0 else float("nan")


def noninferior(a, b, margin):
    """One-sided: H1 mean(a) < mean(b) + margin. Returns True when shown at alpha 0.05."""
    margin = max(margin, 1e-9)  # a zero baseline (e.g. 0 legit drops) leaves no slack
    d = [x - margin for x in a]
    if st.pvariance(d) == 0 and st.pvariance(b) == 0:
        return st.mean(d) < st.mean(b)
    return stats.ttest_ind(d, b, equal_var=False, alternative="less").pvalue < 0.05


def tost(a, b, margin):
    return noninferior(a, b, margin) and noninferior(b, a, margin)


def cdr_aw(rows, aw, scen):
    """Per-seed attack-window CDR of a full scenario name (e.g. r3_finplain_twolevelcl)."""
    ref = "r3_flash_none" if ("_fin" in scen or "_flash" in scen) else "r3_base"
    base = st.mean(col(rows, aw, ref, "aw_legit_mbps"))
    return [1 - x / base for x in col(rows, aw, scen, "aw_legit_mbps")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="results/p1/lab7_round3")
    ap.add_argument("--out", default="results/p1/lab7_round3_decision.txt")
    a = ap.parse_args()
    rows, aw = load(a.prefix)
    lines = []
    say = lines.append

    def summ(scen, name):
        v = col(rows, aw, scen, name)
        return f"{st.mean(v):.3f}+-{ci(v):.3f}"

    # ---- Rule 1 ----
    say("== Rule 1: P vs better of {aggrl, fq} on attack-window attack throughput")
    passes = 0
    for s in ATTACK_SCEN:
        P = f"r3_{s}_twolevelcl"
        cands = [f"r3_{s}_aggrl", f"r3_{s}_fq"]
        best = min(cands, key=lambda c: st.mean(col(rows, aw, c, "aw_attack_mbps")))
        pa, ba = col(rows, aw, P, "aw_attack_mbps"), col(rows, aw, best, "aw_attack_mbps")
        p, d = welch(pa, ba)
        nonover = st.mean(pa) + ci(pa) < st.mean(ba) - ci(ba)
        win = st.mean(pa) < st.mean(ba) and p < 1e-3 and abs(d) >= 0.8 and nonover
        cp, cb = cdr_aw(rows, aw, P), cdr_aw(rows, aw, best)
        cdr_ok = noninferior(cp, cb, MARGIN * abs(st.mean(cb)))
        dp, db = col(rows, aw, P, "legit_drops_by_mitigation"), col(rows, aw, best, "legit_drops_by_mitigation")
        drop_ok = noninferior(dp, db, MARGIN * abs(st.mean(db)))
        ok = win and cdr_ok and drop_ok
        passes += ok
        say(f"{s:9s} best={best.split('_')[-1]:5s} atk P={summ(P,'aw_attack_mbps')} B={summ(best,'aw_attack_mbps')} "
            f"p={p:.2e} d={d:.2f} nonoverlap={nonover} | aw-CDR P={st.mean(cp):.3f} B={st.mean(cb):.3f} ok={cdr_ok} | "
            f"drops P={st.mean(dp):.0f} B={st.mean(db):.0f} ok={drop_ok} -> {'PASS' if ok else 'fail'}")
    say(f"Rule 1: {passes} of {len(ATTACK_SCEN)} scenarios pass -> {'FRAMING A' if passes >= 2 else 'FRAMING B'}")

    # ---- Rule 2 ----
    say("== Rule 2: per-IP decision key")
    def esr(scen):
        r = rows[scen]
        return sum(float(x["ids_alerts"]) == 0 for x in r) / len(r)
    e_ev, e_sp = esr("r3_evade_mladv_ip"), esr("r3_split15_mladv_ip")
    say(f"B2 per-IP ESR evade={e_ev:.2f} (srcport key: {esr('r3_evade_mladv'):.2f}); split15={e_sp:.2f} "
        f"(srcport: {esr('r3_split15_mladv'):.2f})")
    retire = e_ev <= 0.10
    say(f"Rule 2: retire 'closes the surviving channel' = {retire}; split15 method claim allowed = {e_sp >= 0.5}")

    # ---- Rule 3 ----
    say("== Rule 3: fixed lambda = 1.0 (P-abl) vs P")
    loop_not_contrib = True
    for s in ["evade", "dist"]:
        for m in ["aw_attack_mbps", "aw_legit_delay_ms"]:
            q, p_ = col(rows, aw, f"r3_{s}_twolevel_l1", m), col(rows, aw, f"r3_{s}_twolevelcl", m)
            ok = noninferior(q, p_, MARGIN * abs(st.mean(p_)))   # P-abl@1.0 not worse than P (or better)
            loop_not_contrib &= ok
            say(f"{s:6s} {m:18s} P-abl@1.0={summ(f'r3_{s}_twolevel_l1', m)} P={summ(f'r3_{s}_twolevelcl', m)} "
                f"P-abl@1.0 within margin or better={ok}")
    say(f"Rule 3: loop is NOT a performance contribution = {loop_not_contrib}")

    # ---- Rule 4 ----
    say("== Rule 4: non-ML two-level (twolevelthr) vs P")
    all_eq = True
    for s in ATTACK_SCEN:
        eq_atk = tost(col(rows, aw, f"r3_{s}_twolevelthr", "aw_attack_mbps"),
                      col(rows, aw, f"r3_{s}_twolevelcl", "aw_attack_mbps"),
                      MARGIN * abs(st.mean(col(rows, aw, f"r3_{s}_twolevelcl", "aw_attack_mbps"))))
        all_eq &= eq_atk
        say(f"{s:9s} atk thr={summ(f'r3_{s}_twolevelthr','aw_attack_mbps')} P={summ(f'r3_{s}_twolevelcl','aw_attack_mbps')} "
            f"TOST-equivalent={eq_atk} | ESR thr={esr(f'r3_{s}_twolevelthr'):.2f} P={esr(f'r3_{s}_twolevelcl'):.2f} | "
            f"drops thr={st.mean(col(rows, aw, f'r3_{s}_twolevelthr', 'legit_drops_by_mitigation')):.0f} "
            f"P={st.mean(col(rows, aw, f'r3_{s}_twolevelcl', 'legit_drops_by_mitigation')):.0f}")
    say(f"Rule 4: forest is NOT a contribution = {all_eq}")

    txt = "\n".join(lines)
    print(txt)
    open(a.out, "w").write(txt + "\n")


if __name__ == "__main__":
    main()
