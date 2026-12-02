#!/usr/bin/env python3
"""
bccc_label.py - ติด label ให้แถว feature จาก pcap ของ BCCC-cPacket-Cloud-DDoS-2024

แถว feature (จาก pcap_features.py) คือ (หน้าต่าง 1 วินาที, src, dst port) พร้อม top_dst_ip
flow ใน CSV ของ BCCC มี timestamp (เวลาท้องถิ่น), duration, src/dst ip, dst_port, label, activity

ขั้นตอน:
  1. แปลง timestamp ของ flow เป็น epoch ด้วยค่าชดเชยเขตเวลา (หาอัตโนมัติจากค่าที่จับคู่ได้มากสุด)
  2. กระจายแต่ละ flow ลงทุกหน้าต่างที่มันคาบเกี่ยว แล้ว join กับแถว feature ด้วย
     (หน้าต่าง, src, dst = top_dst_ip, dst_port)
  3. bccc_label ของแถว = Attack ถ้ามี flow Attack คาบเกี่ยว, รองลงมา Suspicious, แล้ว Benign
     แถวที่ไม่เจอ flow เลยได้ "Unmatched"

label ของ BCCC ให้ตามช่วงเวลาของการโจมตี (paper ของ dataset §4.5) ไม่ใช่ตามเครื่องที่โจมตี
การแก้ label ทำในขั้นถัดไป ไม่ใช่ที่นี่ ไฟล์นี้เก็บ label เดิมไว้ตรงตัว

    python3 tools/bccc_label.py --features monday_feat.csv --flows Monday_18_Dec_2023.csv --out monday_lab.csv
"""
import argparse
import sys

import numpy as np
import pandas as pd

PRIORITY = {"Attack": 3, "Suspicious": 2, "Benign": 1}


def load_flows(path):
    f = pd.read_csv(path, usecols=["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "duration",
                                   "label", "activity"])
    # หารด้วย Timedelta ไม่ใช่ astype(int64) เพราะ pandas 3 อาจเก็บเป็นไมโครวินาทีแทนนาโนวินาที
    f["t_local"] = (pd.to_datetime(f["timestamp"]) - pd.Timestamp(0)) / pd.Timedelta(seconds=1)
    f["duration"] = f["duration"].fillna(0.0).clip(lower=0.0)
    bad = f["t_local"].isna()
    if bad.any():
        print(f"[bccc_label] ทิ้ง flow ที่ timestamp อ่านไม่ได้ {int(bad.sum()):,} แถว", file=sys.stderr)
    return f[~bad].reset_index(drop=True)


def explode(flows, offset):
    start = flows["t_local"].to_numpy() + offset
    w0 = np.floor(start).astype(np.int64)
    w1 = np.floor(start + flows["duration"].to_numpy()).astype(np.int64)
    span = (w1 - w0 + 1)
    idx = np.repeat(np.arange(len(flows)), span)
    w = np.repeat(w0, span) + (np.arange(span.sum()) - np.repeat(np.cumsum(span) - span, span))
    out = flows.iloc[idx][["src_ip", "src_port", "dst_ip", "dst_port", "label", "activity"]].reset_index(drop=True)
    out["w"] = w
    # flow ของ BCCC เป็นสองทาง (src = ฝั่งที่เริ่ม) packet ขาเข้าที่เป็นการตอบกลับจะอยู่ในทิศกลับ
    # จึงเพิ่มทิศกลับเข้าไปด้วย: แถว feature (src, dport) ตรงกับ (dst_ip, src_port) ของ flow
    fwd = out[["w", "src_ip", "dst_ip", "dst_port", "label", "activity"]].assign(direction="fwd")
    rev = out.rename(columns={"src_ip": "dst_ip", "dst_ip": "src_ip"})
    rev = rev.assign(dst_port=rev["src_port"])[["w", "src_ip", "dst_ip", "dst_port", "label", "activity"]]
    return pd.concat([fwd, rev.assign(direction="rev")], ignore_index=True)


def match_rate(feat, flows, offset, n=200_000):
    sub = feat.sample(min(n, len(feat)), random_state=0)
    ex = explode(flows, offset)
    m = sub.merge(ex[["w", "src_ip", "dst_ip", "dst_port"]].drop_duplicates(),
                  left_on=["w", "src_ip", "top_dst_ip", "dst_port"], right_on=["w", "src_ip", "dst_ip", "dst_port"],
                  how="inner")
    return m[["w", "src_ip", "dst_port"]].drop_duplicates().shape[0] / len(sub)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--flows", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tz-hours", type=float, default=None, help="ชั่วโมงที่บวกเข้าเวลาท้องถิ่นให้เป็น UTC")
    a = ap.parse_args()

    feat = pd.read_csv(a.features)
    feat["w"] = np.round(feat["t_end"] - 1.0).astype(np.int64)
    flows = load_flows(a.flows)

    if a.tz_hours is None:
        rates = {h: match_rate(feat, flows, h * 3600.0) for h in range(-12, 13)}
        best = max(rates, key=rates.get)
        top = sorted(rates.items(), key=lambda kv: -kv[1])[:3]
        print(f"[bccc_label] เขตเวลา: อันดับต้น {[(h, round(r, 3)) for h, r in top]} เลือก {best:+d} ชม.",
              file=sys.stderr)
        offset = best * 3600.0
    else:
        offset = a.tz_hours * 3600.0

    ex = explode(flows, offset)
    ex["prio"] = ex["label"].map(PRIORITY).fillna(0).astype(int)
    ex = ex.sort_values(["prio", "direction"], ascending=[False, True]).drop_duplicates(
        ["w", "src_ip", "dst_ip", "dst_port"])
    m = feat.merge(ex[["w", "src_ip", "dst_ip", "dst_port", "label", "activity", "direction"]],
                   left_on=["w", "src_ip", "top_dst_ip", "dst_port"], right_on=["w", "src_ip", "dst_ip", "dst_port"],
                   how="left").drop(columns=["dst_ip", "w"])
    m = m.rename(columns={"label": "bccc_label", "activity": "bccc_activity", "direction": "bccc_direction"})
    m["bccc_label"] = m["bccc_label"].fillna("Unmatched")
    m.to_csv(a.out, index=False)
    print(f"[bccc_label] {len(m):,} แถว -> {a.out}", file=sys.stderr)
    print(m["bccc_label"].value_counts().to_string(), file=sys.stderr)


if __name__ == "__main__":
    main()
