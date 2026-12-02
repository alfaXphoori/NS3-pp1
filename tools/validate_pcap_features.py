#!/usr/bin/env python3
"""
validate_pcap_features.py - เทียบ pcap_features.py กับ featureCsv ของ lab7 (C++) บนรันเดียวกัน

lab7 --enablePcap=1 เขียน pcap ของทุก device บน point-to-point ไฟล์ของ router (node ที่มีหลาย
device) ที่ไม่ใช่ core คือ edge ขาเข้า ซึ่งเป็นจุดเดียวกับที่ FlowFeatureExtractor นับ สคริปต์นี้
รวม pcap เหล่านั้นตามเวลา สกัด feature ด้วย pcap_features.py แล้วเทียบทีละแถว (t_end, src, dport)

    python3 tools/validate_pcap_features.py --feature-csv f.csv --pcaps r-8-0.pcap ... r-8-7.pcap
"""
import argparse
import csv
import os
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcap_features import FEATURES, iter_pcap


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feature-csv", required=True)
    ap.add_argument("--pcaps", nargs="+", required=True)
    ap.add_argument("--window", type=float, default=1.0)
    a = ap.parse_args()

    frames = []
    for i, p in enumerate(a.pcaps):
        with open(p, "rb") as f:
            for k, (ts, lt, fr) in enumerate(iter_pcap(f)):
                frames.append((ts, i, k, lt, fr))
    frames.sort(key=lambda x: (x[0], x[1], x[2]))
    lts = {x[3] for x in frames}
    if len(lts) != 1:
        raise SystemExit(f"link type ไม่เหมือนกัน: {lts}")
    with tempfile.TemporaryDirectory() as d:
        merged = os.path.join(d, "m.pcap")
        with open(merged, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, lts.pop()))
            for ts, _i, _k, _lt, fr in frames:
                us = round(ts * 1e6)
                f.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(fr), len(fr)) + fr)
        out = os.path.join(d, "py.csv")
        subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "pcap_features.py"),
                        "--pcap", merged, "--out", out, "--t0", "0", "--window", str(a.window)], check=True)
        with open(out, encoding="utf-8") as f:
            py = {(round(float(r["t_end"]), 6), r["src_ip"], int(r["dst_port"])): r for r in csv.DictReader(f)}
    with open(a.feature_csv, encoding="utf-8") as f:
        cc = {(round(float(r["t_end"]), 6), r["src_ip"], int(r["dst_port"])): r for r in csv.DictReader(f)}

    both = cc.keys() & py.keys()
    print(f"rows: C++={len(cc)} python={len(py)} matched={len(both)} only_C++={len(cc.keys()-py.keys())} "
          f"only_python={len(py.keys()-cc.keys())}")
    for k in sorted(cc.keys() - py.keys())[:5]:
        print("  only C++:", k)
    for k in sorted(py.keys() - cc.keys())[:5]:
        print("  only python:", k)
    for feat in FEATURES:
        errs = []
        for k in both:
            x, y = float(cc[k][feat]), float(py[k][feat])
            errs.append(abs(x - y) / max(abs(x), 1e-12) if x != 0 else abs(y))
        errs.sort()
        exact = sum(e <= 1e-5 for e in errs)  # C++ เขียน 6 หลักนัยสำคัญ
        print(f"  {feat:17s} within 1e-5: {exact}/{len(errs)}  median={errs[len(errs)//2]:.1e}  max={errs[-1]:.1e}")


if __name__ == "__main__":
    main()
