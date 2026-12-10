"""Calibration summary for campaign 22 (seed 9001). Reads scratch/r22_calib/out/."""
import csv, glob, os, re, collections
O = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")

def ts(tag):
    f = os.path.join(O, tag + "_timeseries.csv")
    return [r for r in csv.DictReader(open(f))]

def summ(tag):
    return next(csv.DictReader(open(os.path.join(O, tag + "_summary.csv"))))

def aw(tag, lo, hi):
    v = [float(r["legit_mbps"]) for r in ts(tag) if lo < float(r["time_s"]) <= hi]
    return sum(v) / len(v)

# C1
print("== C1: users' traffic at 300 +- 8 B (feature rows; one 1 s window = one row per key)")
for p in "uv":
    by = collections.defaultdict(float)
    byall = collections.defaultdict(float)
    for r in csv.reader(open(os.path.join(O, f"c1_{p}base_feat.csv"))):
        if r[0] == "scenario":
            continue
        t = float(r[2]); br = float(r[6]); ms = float(r[7])
        byall[t] += br
        if 320 <= ms <= 336:
            by[t] += br
    vals = [by[t] * 8 / 1e6 for t in sorted(byall) if t > 2]
    print(f"  {p}: 300B-class Mb/s per window: mean {sum(vals)/len(vals):.3f} max {max(vals):.3f}  (all users mean {sum(byall[t] for t in byall if t>2)*8/1e6/len([t for t in byall if t>2]):.3f})")

# C2
print("== C2: sampled telemetry, 30 s attacks; CDR over (10,40] and onset (10,12] vs c2_<p>base_none")
for p in "uv":
    ref = aw(f"c2_{p}base_none", 10, 40); refo = aw(f"c2_{p}base_none", 10, 12)
    for f in ["dist", "oog40", "split15", "distz", "n100"]:
        line = []
        for d in ["none", "fqhost", "ppsaclc"] + [f"{x}_{m}" for x in ("fsany", "fsanyfq", "thrppsc") for m in ("n1", "n100", "n1000", "n1000w5")]:
            tag = f"c2_{p}{f}_{d}"
            cdr = 1 - aw(tag, 10, 40) / ref
            s = summ(tag)
            line.append(f"{d}={cdr:.3f}/ld{float(s.get('legit_drops_by_mitigation', 0) or 0):.0f}")
        print(f"  {p}{f}: " + "  ".join(line))
    for d in ["fsany", "thrppsc"]:
        for m in ("n100", "n1000", "n1000w5"):
            tag = f"c2_{p}base_{d}_{m}"
            s = summ(tag)
            cdr = 1 - aw(tag, 10, 40) / ref
            whole = 1 - float(s["legit_throughput_mbps"]) / float(summ(f"c2_{p}base_none")["legit_throughput_mbps"])
            print(f"  {p}base {d}_{m}: CDR(10,40] {cdr:.4f} whole-run {whole:.4f} mitigation_drops {s.get('mitigation_drops')} legit_drops {s.get('legit_drops_by_mitigation')}")

# C3
print("== C3: per-view pkts/s (views never fire)")
VR = re.compile(r"\[view\] t=([\d.]+) k=(\d+) pkts_per_s=([\d.]+)")
for tag in sorted(os.path.basename(x)[:-7] for x in glob.glob(os.path.join(O, "c3_*.stdout"))):
    pre = collections.defaultdict(float); dur = collections.defaultdict(float)
    for line in open(os.path.join(O, tag + ".stdout"), encoding="utf-8", errors="replace"):
        m = VR.search(line)
        if m:
            t, k, v = float(m[1]), int(m[2]), float(m[3])
            if t <= 10:
                pre[k] = max(pre[k], v)
            elif 10 < t <= 18:
                dur[k] = max(dur[k], v)
    acc = [l.strip() for l in open(os.path.join(O, tag + ".stdout"), encoding="utf-8", errors="replace") if "[access] hosts per access router" in l]
    print(f"  {tag}: pre-attack max {[round(pre[k]) for k in range(4)]}  attack max {[round(dur[k]) for k in range(4)]}  {acc[:1]}")
