"""Calibration part 2 summary (seed 9001): attack-window (10,18] CDR vs the matching attacker-free reference."""
import csv, glob, os
O = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out2")

def aw(tag, lo=10, hi=18):
    v = [float(r["legit_mbps"]) for r in csv.DictReader(open(os.path.join(O, tag + "_timeseries.csv")))
         if lo < float(r["time_s"]) <= hi]
    return sum(v) / len(v)

def summ(tag):
    return next(csv.DictReader(open(os.path.join(O, tag + "_summary.csv"))))

tags = sorted(os.path.basename(x)[:-12] for x in glob.glob(os.path.join(O, "*_summary.csv")))
for t in tags:
    grp, rest = t.split("_", 1)
    pop = rest[0]
    ref = f"{grp}_{pop}base_none"
    cdr = 1 - aw(t) / aw(ref)
    onset = 1 - aw(t, 10, 12) / aw(ref, 10, 12)
    s = summ(t)
    whole = 1 - float(s["legit_throughput_mbps"]) / float(summ(ref)["legit_throughput_mbps"])
    print(f"{t:28s} CDR {cdr:+.3f} onset {onset:+.3f} whole {whole:+.4f} mit_drops {s['mitigation_drops']:>7s} legit_drops {s['legit_drops_by_mitigation']:>6s}")
