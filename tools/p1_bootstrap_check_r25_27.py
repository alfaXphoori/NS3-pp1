"""p1_bootstrap_check_r25_27.py - post-hoc check: BCa seed bootstrap vs the t interval for the registered contrasts of
campaigns 25 to 27 (the delay campaigns). For each contrast: t interval (as registered) and BCa 95% interval of the
paired per-seed differences (10,000 resamples, fixed RNG seed); verdict agreement on the registered bound
(lt0: upper < 0; ni: upper <= +0.02).
Run from the repository root: python tools/p1_bootstrap_check_r25_27.py > results/p1/p1_bootstrap_check_r25_27.txt
"""
import importlib
import os
import sys

import numpy as np
from scipy import stats

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

CONTRASTS = {
    25: [("R25-1", "split15", "fsany_S_d1", "fsany_Pgh5", "lt0"),
         ("R25-2", "split15", "fsany_S_d2", "fsany_Pgh5", "lt0"),
         ("R25-3", "dist", "fsany_S_d1", "fsany_Pg", "ni")],
    26: [("R26-1", "split15", "fsany_S_d1", "fsany_Pgh5_d1", "lt0"),
         ("R26-2", "split15", "fsany_S_d2", "fsany_Pgh5_d2", "lt0"),
         ("R26-3", "dist", "fsany_S_d1", "fsany_Pgh5_d1", "ni")],
    27: [("R27-1", "split15", "fsany_S_d1", "fsany_Pgh5_r1", "lt0"),
         ("R27-2", "split15", "fsany_S_d2", "fsany_Pgh5_r2", "lt0"),
         ("R27-3", "dist", "fsany_S_d1", "fsany_Pgh5_r1", "ni")],
}
MARGIN = 0.02


def main():
    agree = total = 0
    for rnd, items in CONTRASTS.items():
        m = importlib.import_module(f"p1_round{rnd}_analysis")
        rows, aw, _ = m.load(f"results/p1/lab7_round{rnd}")
        print(f"== campaign {rnd}")
        for rule, flood, A, B, mode in items:
            for q in m.POPS:
                la, lb = m.L(q, flood, A), m.L(q, flood, B)
                ma, mb = m.metric(rows, aw, la, "cdr"), m.metric(rows, aw, lb, "cdr")
                d = np.array([ma[s] - mb[s] for s in m.SEEDS if s in ma and s in mb])
                mean, h = m.ci(d)
                t_hi = mean + h
                if np.all(d == d[0]):
                    b_lo = b_hi = float(d[0])
                else:
                    r = stats.bootstrap((d,), np.mean, n_resamples=10000, confidence_level=0.95, method="BCa",
                                        random_state=np.random.default_rng(20261209))
                    b_lo, b_hi = float(r.confidence_interval.low), float(r.confidence_interval.high)
                bound = MARGIN if mode == "ni" else 0.0
                t_ok = t_hi <= bound if mode == "ni" else t_hi < bound
                b_ok = b_hi <= bound if mode == "ni" else b_hi < bound
                total += 1
                agree += t_ok == b_ok
                print(f"   {rule} {q}{flood:8s} {A}-{B:14s} mean {mean:+.4f}  t [{mean - h:+.4f}, {t_hi:+.4f}]  "
                      f"BCa [{b_lo:+.4f}, {b_hi:+.4f}]  verdict t {'holds' if t_ok else 'fails'} / BCa "
                      f"{'holds' if b_ok else 'fails'}{'' if t_ok == b_ok else '  <== DIFFERS'}")
    print(f"== agreement: {agree} of {total} contrast verdicts")


if __name__ == "__main__":
    main()
