"""p1_boundary_model.py - closed-form boundary model of paper 1 (answers reviews r23 A-F1 and C-S4).

Every input is a rate measured on calibration seed 9001 (outside every seed block) or a flag of the harness; nothing is
fitted to a campaign's results. Inputs:
    scratch/r22_calib/out/c1_{u,v}base_feat.csv   per-source, per-1 s window feature rows of the 80 users alone (C1)
    scratch/r22_calib/out3/m_u<flood>.stdout       per-view packet rates of each flood with the users, even four-way split
    scratch/r22_calib/out/c3_*.stdout              per-view packet rates under the uneven splits of campaign 22
Model (C = 20 Mb/s bottleneck; theta = per-source limit; T = trigger level; N = sampling 1:N; w = window, s):
    M1 per-source limit: fires on a host iff its rate A / (N_a L) > theta, so it is inert above N* = A / (theta L);
       it blocks users iff a user's peak rate > theta.
    M2 length rule: CDR floor = users' byte share at the matched length (they are dropped with the attack).
    M3 FQ-host: max-min fair share of C over users (measured per-window demands) and N_a attacking hosts (demand A/N_a);
       predicted CDR = users' demand above their share / users' demand.
    M4 trigger: a detector fires iff the packet rate it sees exceeds T; a view sees its share of users and attack.
    M5 sampled count: the estimate is N X / w with X ~ Poisson(rate w / N); the trigger fires on the users alone with
       P(N X / w > T); a per-source stage flags a source on one sample whenever N / w > theta, so a user is flagged in a
       window with probability 1 - exp(-r_u w / N).
    M6 rate action: the matched class is admitted at R in total; users of that length keep about R x U_L / (U_L + A).
Output: stdout (model tables). Run: python tools/p1_boundary_model.py
"""
import csv
import glob
import math
import os
import re
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAL = os.path.join(ROOT, "scratch", "r22_calib")
C = 20e6
THETA = 82.0
T = 3000.0
VR = re.compile(r"\[view\] t=([\d.]+) k=(\d+) pkts_per_s=([\d.]+)")


def users(pop, users_only=False):
    """Per-window per-source non-attack demand (b/s) and packet rate, windows ending 3..38 s (no attack).

    Label 0 covers the 80 users (10.2/16) and the 4 background nodes (10.4/16, 540 B at 300 kb/s). Detector triggers see
    both; CDR and per-source user quantities use users_only=True (10.2/16 only)."""
    bps, pps = defaultdict(lambda: defaultdict(float)), defaultdict(lambda: defaultdict(float))
    size_bytes = defaultdict(float)
    with open(os.path.join(CAL, "out", f"c1_{pop}base_feat.csv"), encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["label"] != "0":
                continue
            if users_only and not r["src_ip"].startswith("10.2."):
                continue
            t = float(r["t_end"])
            if not 3 <= t <= 38:
                continue
            bps[t][r["src_ip"]] += float(r["byte_rate"]) * 8
            pps[t][r["src_ip"]] += float(r["pkt_rate"])
            if 320 <= float(r["mean_pkt_size"]) <= 336:
                size_bytes[t] += float(r["byte_rate"]) * 8
    return bps, pps, size_bytes


def maxmin_share(demands, cap):
    rem = cap
    ds = sorted(demands)
    for i, x in enumerate(ds):
        share = rem / (len(ds) - i)
        if x <= share:
            rem -= x
        else:
            return share
    return math.inf


def pois_tail(lam, k):
    """P(X >= k), X ~ Poisson(lam)."""
    if k <= 0:
        return 1.0
    s, t = 0.0, math.exp(-lam)
    for i in range(k):
        s += t
        t *= lam / (i + 1)
    return max(0.0, 1.0 - s)


def view_rates(path, lo, hi):
    rows = [(float(a), int(b), float(c)) for a, b, c in
            VR.findall(open(path, encoding="utf-8", errors="replace").read())]
    out = defaultdict(list)
    for t, k, c in rows:
        if lo <= t <= hi:
            out[k].append(c)
    return {k: (sum(v) / len(v), max(v)) for k, v in sorted(out.items())}


def main():
    U = {p: users(p) for p in "uv"}
    UO = {p: users(p, users_only=True) for p in "uv"}
    print("== Non-attack traffic alone (seed 9001, 80 users + 4 background nodes, windows 3-38 s); users = 10.2/16 only")
    for p in "uv":
        bps, pps, sz = U[p]
        per_u = [x for d in UO[p][1].values() for x in d.values()]
        print(f"  {p} users only: offered {sum(sum(d.values()) for d in UO[p][0].values()) / len(UO[p][0]) / 1e6:.2f} Mb/s; "
              f"per-source mean {sum(per_u) / len(per_u):.1f}, peak {max(per_u):.0f} pps")
        tot_b = [sum(d.values()) for d in bps.values()]
        tot_p = [sum(d.values()) for d in pps.values()]
        per = [x for d in pps.values() for x in d.values()]
        print(f"  {p}: offered {sum(tot_b) / len(tot_b) / 1e6:.2f} Mb/s; packet rate mean {sum(tot_p) / len(tot_p):.0f}, "
              f"max {max(tot_p):.0f} pps; per-source peak {max(per):.0f} pps; 328 B class "
              f"{sum(sz.values()) / len(sz) / 1e6:.2f} Mb/s mean, {max(sz.values()) / 1e6:.2f} max")

    print("\n== M1 per-source limit (theta = 82 pps; also 515 pps): host rate A / (N_a L) and N* = A / (theta L)")
    for A, L, lbl in [(60e6, 300, "60 Mb/s of 300 B payloads"), (60e6, 1024, "60 Mb/s of 1024 B payloads")]:  # --attackRate counts payload
        for th in (515.0, 82.0):
            nstar = A / (th * L * 8)
            rates = ", ".join(f"{n}: {A / (n * L * 8):.0f}" for n in (30, 60, 100, 300, 500, 1000))
            print(f"  {lbl}, theta {th:.0f}: N* = {nstar:.0f} hosts; pps per host {rates}")
    for p in "uv":
        per = [x for d in U[p][1].values() for x in d.values()]
        per_u = [x for d in UO[p][1].values() for x in d.values()]
        print(f"  {p}: non-attack peak {max(per):.0f} pps (theta = 1.1 x this, rounded up); users' peak {max(per_u):.0f} pps "
              f"-> users blocked iff speed-up x > {82.0 / max(per_u):.2f}")

    print("\n== M2 length rule floor: users' 328 B byte share (users only, as CDR)")
    for p in "uv":
        bps, _, sz = UO[p]
        tot = sum(sum(d.values()) for d in bps.values())
        print(f"  {p}: {sum(sz.values()) / tot:.3f}")

    print("\n== M3 FQ-host (max-min over measured user demands and N_a hosts at A / N_a, C = 20 Mb/s)")
    for p in "uv":
        bps = U[p][0]
        line = []
        for na in (15, 30, 40, 60, 100, 300, 500, 1000):
            lost = dem = 0.0
            for d in bps.values():
                u = list(d.values())
                f = maxmin_share(u + [60e6 / na] * na, C)
                lost += sum(max(0.0, x - f) for x in u)
                dem += sum(u)
            line.append(f"{na}: {lost / dem:.3f}")
        print(f"  {p}: " + ", ".join(line))

    print("\n== M4 trigger per view (even four-way split; mean / max pps per view over 12-18 s, flood + users)")
    for f in sorted(glob.glob(os.path.join(CAL, "out3", "m_u*.stdout"))):
        vr = view_rates(f, 12, 18)
        mx = max(m for _, m in vr.values())
        verdict = lambda th: "fires" if min(a for a, _ in vr.values()) > th else ("on peaks" if mx > th else "never")
        print(f"  {os.path.basename(f)[3:-7]:8s} views {[round(a) for a, _ in vr.values()]} (max {round(mx)}): "
              f"at 3000 {verdict(3000)}, at 750 {verdict(750)}")
    for f in sorted(glob.glob(os.path.join(CAL, "out", "c3_*.stdout"))):
        tag = os.path.basename(f)[3:-7]
        lo, hi = (3, 10) if "base" in tag else (12, 18)
        vr = view_rates(f, lo, hi)
        ths = {"S": None, "P": [3000] * 4, "Q": [750] * 4, "H": [1200, 900, 600, 300]}
        def fire(th):
            return "".join("F" if a > t else ("p" if m > t else "-") for (a, m), t in zip(vr.values(), th))
        print(f"  {tag:16s} per-view mean {[round(a) for a, _ in vr.values()]}, max {[round(m) for _, m in vr.values()]}; "
              f"views firing (F mean above, p peaks only, - never) P {fire(ths['P'])} Q {fire(ths['Q'])} H {fire(ths['H'])}")
    print("  share-scaled 1200/900/600/300 vs users' 4:3:2:1 peaks (u 1026/781/584/263, v 1028/721/528/252): "
          "headroom u " + ", ".join(f"{t / m - 1:+.0%}" for t, m in zip((1200, 900, 600, 300), (1026, 781, 584, 263))))

    print("\n== M5 sampled telemetry (users alone; trigger 3000 pps; per-source theta 82 pps)")
    for p in "uv":
        pps = U[p][1]
        ts = sorted(pps)
        tot = [sum(pps[t].values()) for t in ts]
        upps = UO[p][1]  # per-user flag probability: users only (10.2/16)
        rbar = sum(sum(d.values()) for d in upps.values()) / sum(len(d) for d in upps.values())
        for n, w in ((100, 1), (1000, 1), (1000, 5)):
            k = math.floor(T * w / n) + 1
            if w == 1:
                pw = [pois_tail(x / n, k) for x in tot]
                nwin = 30
            else:
                pw = [pois_tail(sum(tot[i:i + 5]) / n, k) for i in range(0, len(tot) - 4, 5)]
                nwin = 6
            pwin = sum(pw) / len(pw)
            pflag = 1 - math.exp(-rbar * w / n) if n / w > THETA else 0.0
            print(f"  {p} 1:{n} w={w}s: P(users fire the trigger) per window {pwin:.3f}, in a 30 s window "
                  f"{1 - (1 - pwin) ** nwin:.2f}; per-user flag probability per window {pflag:.3f} (mean user {rbar:.0f} pps)")
    for nm, ra in (("distz host (833 pps)", 833.0), ("n100 host (250 pps)", 250.0)):
        print(f"  {nm}: flagged per 1 s window at 1:100 {1 - math.exp(-ra / 100):.3f}, at 1:1000 {1 - math.exp(-ra / 1000):.3f}")

    print("\n== M6 rate action (R = 2.5 Mb/s on the 328 B class; users only, as CDR)")
    for p in "uv":
        bps, _, sz = UO[p]
        ul = sum(sz.values()) / len(sz)
        tot = sum(sum(d.values()) for d in bps.values()) / len(bps)
        for a in (60e6,):
            keep = 2.5e6 * ul / (ul + a)
            print(f"  {p}: users' 328 B class {ul / 1e6:.2f} Mb/s; kept {keep / 1e6:.3f} Mb/s; floor {(ul - keep) / tot:.3f} "
                  f"(discard {ul / tot:.3f})")


if __name__ == "__main__":
    main()
