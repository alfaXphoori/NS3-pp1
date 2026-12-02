#!/usr/bin/env python3
"""ทดสอบ attack_window_metrics.compute บน timeseries สังเคราะห์ (รัน: python3 tools/test_attack_window_metrics.py)"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_window_metrics as aw

HEADER = "scenario,seed,time_s,legit_mbps,attack_mbps,legit_delay_ms,alerts_cum,lambda_now,flagged_sources,legit_dropped_pkts\n"
# (time, legit, attack, delay) - ค่านอกช่วงตั้งให้เด่นเพื่อจับการรั่ว
ROWS_A = [
    (9.5, 99, 99, 999), (10.0, 99, 99, 999),      # 10.0 ต้องถูกตัดออก
    (10.5, 1.0, 4.0, 10.0),                        # รวม
    (11.0, 0.0, 6.0, 0.0),                         # legit=0 -> นับ throughput แต่ไม่นับ delay
    (18.0, 3.0, 2.0, 30.0),                        # 18.0 รวม
    (18.5, 99, 99, 999),                           # ตัดออก
]
ROWS_B = [(10.5, 0.0, 1.0, 0.0), (11.0, 0.0, 1.0, 0.0)]  # ไม่มี legit เลย -> delay ว่าง


def write(path):
    with open(path, "w") as f:
        f.write(HEADER)
        for t, l, a, d in ROWS_A:
            f.write(f"s1,1,{t},{l},{a},{d},0,0,0,0\n")
        for t, l, a, d in ROWS_B:
            f.write(f"s2,2,{t},{l},{a},{d},0,0,0,0\n")


def close(x, y):
    return abs(x - y) < 1e-12


def main():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "ts.csv")
        write(p)
        res = {(r["scenario"], r["seed"]): r for r in aw.compute([p])}
    a = res[("s1", 1)]
    assert a["n_samples"] == 3, a
    assert close(a["aw_legit_mbps"], (1.0 + 0.0 + 3.0) / 3), a
    assert close(a["aw_attack_mbps"], (4.0 + 6.0 + 2.0) / 3), a
    assert a["n_delay_samples"] == 2, a
    assert close(a["aw_legit_delay_ms"], 20.0), a
    # ถ่วงน้ำหนักด้วย legit_mbps: (1.0*10 + 3.0*30) / (1.0 + 3.0) = 25 (ไม่ถ่วง = 20); ตัวอย่าง lm=0 น้ำหนัก 0
    assert close(a["aw_legit_delay_bw_ms"], 25.0), a
    b = res[("s2", 2)]
    assert b["n_samples"] == 2 and b["aw_legit_delay_ms"] == "", b
    assert b["aw_legit_delay_bw_ms"] == "", b
    assert aw.in_window(10.5) and aw.in_window(18.0)
    assert not aw.in_window(10.0) and not aw.in_window(18.5)
    print("test_attack_window_metrics: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
