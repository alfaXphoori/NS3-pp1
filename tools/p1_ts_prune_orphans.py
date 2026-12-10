"""Remove time-series rows whose (scenario, seed) has no summary row (a run killed mid-write).

Usage: python3 tools/p1_ts_prune_orphans.py <prefix> [<prefix> ...]
Keeps a backup <prefix>_timeseries.csv.bak and prints what was dropped. A trailing partial line is dropped too.
Used once in campaign 15 when group D was re-split across more cores (REPRODUCING.md).
"""
import csv
import shutil
import sys

for prefix in sys.argv[1:]:
    with open(prefix + "_summary.csv", newline="", encoding="utf-8") as fh:
        done = {(r["scenario"], r["seed"]) for r in csv.DictReader(fh)}
    ts = prefix + "_timeseries.csv"
    shutil.copyfile(ts, ts + ".bak")
    with open(ts, encoding="utf-8", newline="") as fh:
        lines = fh.read().split("\n")
    head, body = lines[0], lines[1:]
    ncol = head.count(",")
    keep, dropped = [head], {}
    for ln in body:
        if not ln:
            continue
        f = ln.split(",")
        if ln.count(",") != ncol or (f[0], f[1]) not in done:
            key = (f[0], f[1] if len(f) > 1 else "?")
            dropped[key] = dropped.get(key, 0) + 1
            continue
        keep.append(ln)
    with open(ts, "w", encoding="utf-8", newline="") as fh:
        fh.write("\n".join(keep) + "\n")
    print(prefix, "kept", len(keep) - 1, "dropped", dropped)
