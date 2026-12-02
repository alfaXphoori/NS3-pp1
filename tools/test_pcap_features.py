#!/usr/bin/env python3
"""
test_pcap_features.py - เทียบ tools/pcap_features.py กับการคำนวณแบบ streaming ที่ลอกจาก
labs/ids/flow-feature-extractor.cc ทีละบรรทัด บน pcap สังเคราะห์ที่รู้คำตอบ

ครอบ: Ethernet, PPP ของ ns-3, VXLAN ซ้อน Ethernet (แบบ AWS Traffic Mirroring), pcapng,
TCP/UDP/ICMP, หลาย key ต่อ source (entropy), key ที่มี 1, 2 และหลาย packet, ตัวกรอง ingress

    python3 tools/test_pcap_features.py
"""
import csv
import math
import os
import random
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
W, S = 1.0, 10


def ipv4(src, dst, proto, dport, payload_len):
    l4 = b""
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", 40000, dport, 0, 0, 0x50, 0x02, 8192, 0, 0)
    elif proto == 17:
        l4 = struct.pack("!HHHH", 40000, dport, 8 + payload_len, 0)
    elif proto == 1:
        l4 = b"\x08\x00\x00\x00\x00\x00\x00\x00"
    body = l4 + b"\x00" * payload_len
    total = 20 + len(body)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                      bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return hdr + body, total


def eth(ip):
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip


def vxlan(inner_ip):
    inner = eth(inner_ip)
    vx = b"\x08\x00\x00\x00\x00\x00\x01\x00" + inner
    udp = struct.pack("!HHHH", 50000, 4789, 8 + len(vx), 0) + vx
    outer_len = 20 + len(udp)
    outer = struct.pack("!BBHHHBBH4s4s", 0x45, 0, outer_len, 0, 0, 64, 17, 0,
                        bytes([172, 31, 0, 1]), bytes([172, 31, 0, 2])) + udp
    return eth(outer)


def write_pcap(path, linktype, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, fr in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)) + fr)


def write_pcapng(path, linktype, frames):
    def block(t, body):
        pad = (-len(body)) % 4
        L = 12 + len(body) + pad
        return struct.pack("<II", t, L) + body + b"\x00" * pad + struct.pack("<I", L)
    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        f.write(block(1, struct.pack("<HHI", linktype, 0, 65535)))
        for ts, fr in frames:
            t = int(round(ts * 1e6))
            f.write(block(6, struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(fr), len(fr)) + fr))


def reference(pkts, t0):
    """ลอก OnIpv4Rx + CloseWindow ของ C++ แบบ streaming"""
    out = {}
    acc, wstart = {}, t0

    def close(wstart):
        tot = sum(v["n"] for v in acc.values())
        by_src = {}
        for (s, p), v in acc.items():
            by_src.setdefault(s, []).append(v["n"])
        ent = {}
        for s, cs in by_src.items():
            st = sum(cs)
            ent[s] = -sum(c / st * math.log2(c / st) for c in cs if c)
        for (s, p), v in acc.items():
            n = v["n"]
            mean = v["sb"] / n
            var = max(0.0, v["sb2"] / n - mean * mean)
            iat_mean = (v["tl"] - v["tf"]) / (n - 1) if n >= 2 else W
            if n >= 3 and iat_mean != 0:
                cv = math.sqrt(max(0.0, v["si2"] / (n - 1) - iat_mean * iat_mean)) / iat_mean
            else:
                cv = 0.0
            out[(round(wstart + W, 6), s, p)] = [n / W, v["sb"] / W, mean, 0.0 if n < 2 else math.sqrt(var),
                                                  iat_mean, cv, max(v["sub"]) * S / n, ent[s], n / tot]
        acc.clear()

    for ts, s, p, size in pkts:
        while ts >= wstart + W:
            close(wstart)
            wstart += W
        v = acc.get((s, p))
        if v is None:
            v = acc[(s, p)] = {"n": 0, "sb": 0.0, "sb2": 0.0, "si2": 0.0, "tf": ts, "tp": ts, "tl": ts, "sub": [0] * S}
        else:
            iat = ts - v["tp"]
            v["si2"] += iat * iat
        v["tp"] = v["tl"] = ts
        v["n"] += 1
        v["sb"] += size
        v["sb2"] += float(size) * size
        v["sub"][min(int((ts - wstart) / (W / S)), S - 1)] += 1
    close(wstart)
    return out


def run_case(name, linktype, wrap, writer, ingress):
    rng = random.Random(7)
    t0 = 1_700_000_000.0
    hosts = [("203.0.113.%d" % i) for i in range(1, 6)] + ["10.0.4.132"]
    frames, ref_pkts = [], []
    t = t0 + 0.0005
    while t < t0 + 3.5:
        src = rng.choice(hosts)
        dst = "10.0.6.142" if src != "10.0.4.132" else "198.51.100.9"
        proto = rng.choice([6, 6, 17, 1])
        dport = rng.choice([80, 443, 3389, 445]) if proto != 1 else 0
        ip, size = ipv4(src, dst, proto, dport, rng.randint(0, 1200))
        tq = round(t, 6)
        frames.append((tq, wrap(ip)))
        keep = (not ingress) or (dst.startswith("10.") and not src.startswith("10."))
        if keep:
            ref_pkts.append((tq, src, dport if proto != 1 else 0, size))
        t += rng.expovariate(400.0)
    # key ที่มี packet เดียว และสองตัว ในหน้าต่างสุดท้าย
    for k, tt in enumerate([t0 + 3.6, t0 + 3.7, t0 + 3.71]):
        ip, size = ipv4("192.0.2.%d" % (1 + (k > 0)), "10.0.6.142", 17, 53, 10)
        frames.append((round(tt, 6), wrap(ip)))
        ref_pkts.append((round(tt, 6), "192.0.2.%d" % (1 + (k > 0)), 53, size))

    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.pcap")
        writer(p, linktype, frames)
        out = os.path.join(d, "f.csv")
        args = [sys.executable, os.path.join(HERE, "pcap_features.py"), "--pcap", p, "--out", out, "--t0", str(t0)]
        if ingress:
            args += ["--dst-net", "10.0.0.0/8", "--src-not-net", "10.0.0.0/8"]
        r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        if r.returncode:
            print(r.stderr)
            return False
        with open(out, encoding="utf-8") as f:
            got = {(round(float(r["t_end"]), 6), r["src_ip"], int(r["dst_port"])):
                   [float(r[c]) for c in list(r)[3:12]] for r in csv.DictReader(f)}
    ref = reference(ref_pkts, t0)
    ok = set(got) == set(ref)
    worst = 0.0
    for k in ref.keys() & got.keys():
        for a, b in zip(ref[k], got[k]):
            worst = max(worst, abs(a - b) / max(1.0, abs(a)))
    ok = ok and worst < 1e-9
    print(f"{'PASS' if ok else 'FAIL'} {name}: keys ref={len(ref)} got={len(got)} worst_rel_err={worst:.2e}")
    return ok


def main():
    ppp = lambda ip: b"\x00\x21" + ip
    cases = [
        ("ethernet/pcap", 1, eth, write_pcap, False),
        ("ppp (ns-3)/pcap", 9, ppp, write_pcap, False),
        ("raw ip/pcapng", 101, lambda ip: ip, write_pcapng, False),
        ("vxlan/pcap + ingress filter", 1, vxlan, write_pcap, True),
    ]
    ok = all([run_case(*c) for c in cases])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
