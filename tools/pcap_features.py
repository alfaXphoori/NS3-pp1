#!/usr/bin/env python3
"""
pcap_features.py - สกัด feature 9 ตัวของ IDS จาก pcap จริง ด้วยนิยามเดียวกับ
labs/ids/flow-feature-extractor.cc ทุกบรรทัด (paper 1, การตรวจกับ traffic จริง)

นิยามที่ต้องตรงกับ C++:
  key      = (source IP, TCP/UDP destination port) อื่นๆ ใช้พอร์ต 0
  window   = W วินาที (ค่าเริ่มต้น 1.0) แบ่ง sub-window S ช่อง (ค่าเริ่มต้น 10) สำหรับ burstiness
  size     = ขนาดระดับ IP (IPv4 total length) เท่ากับ p->GetSize() ที่ Ipv4L3Protocol/Rx
  f0 pkt_rate = n/W                 f1 byte_rate = bytes/W
  f2 mean_pkt_size                  f3 std_pkt_size (population, 0 ถ้า n<2)
  f4 iat_mean = (tLast-tFirst)/(n-1) หรือ W ถ้า n<2
  f5 iat_cv = sqrt(max(0, sum(iat^2)/(n-1) - iat_mean^2))/iat_mean ถ้า n>=3 และ iat_mean != 0
  f6 burstiness = max(sub-window count) * S / n
  f7 dst_port_entropy ของ source (log2 ข้ามทุก key ของ source เดียวกันในหน้าต่าง)
  f8 share_of_total = n / จำนวน packet ทั้งหน้าต่าง (หลังกรอง ingress)

ข้อต่างที่ตั้งใจ: C++ ปิดหน้าต่างด้วย event ที่ wstart+W ส่วนที่นี่ใช้ [wstart, wstart+W)
ต่างกันเฉพาะ packet ที่มาถึงตรงขอบพอดี

รูปแบบที่อ่านได้: pcap แบบคลาสสิก (us/ns, ทั้งสอง endianness) และ pcapng
link type: Ethernet (1), PPP (9, ของ ns-3 point-to-point), raw IPv4 (101, 228), Linux SLL (113)
แกะ VLAN (802.1Q/802.1ad) และ VXLAN (UDP 4789, จาก AWS Traffic Mirroring ของ BCCC)
ได้ทีละชั้นจนถึง IPv4 ชั้นในสุด

ใช้:
    # ไฟล์ pcap ธรรมดา (เช่นจาก ns-3 --enablePcap)
    python3 tools/pcap_features.py --pcap a.pcap --out f.csv
    # สมาชิกใน zip โดยไม่แตกไฟล์ลงดิสก์ (BCCC-cPacket-Cloud-DDoS-2024)
    python3 tools/pcap_features.py --zip Monday.zip --out monday.csv --dst-net 10.0.0.0/8 --src-not-net 10.0.0.0/8
"""
import argparse
import csv
import ipaddress
import math
import os
import struct
import sys
import time
import zipfile
import zlib

import numpy as np

READ_ERRORS = (zlib.error, zipfile.BadZipFile, EOFError, OSError)

FEATURES = ["pkt_rate", "byte_rate", "mean_pkt_size", "std_pkt_size", "iat_mean", "iat_cv",
            "burstiness", "dst_port_entropy", "share_of_total"]


def die(msg):
    raise SystemExit(f"[pcap_features] ผิดพลาด: {msg}")


# ---------------------------------------------------------------------------
# อ่าน pcap / pcapng จาก stream ที่ไม่ seek ได้ (สมาชิกใน zip)
# ---------------------------------------------------------------------------
def read_exact(f, n):
    b = f.read(n)
    while len(b) < n:
        more = f.read(n - len(b))
        if not more:
            return b
        b += more
    return b


def iter_pcap(f):
    """yield (timestamp_seconds, linktype, frame_bytes)"""
    head = read_exact(f, 4)
    if len(head) < 4:
        return
    magic = head
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(f, head)
        return
    # ตัวหาร (หน่วยต่อวินาที) เป็นจำนวนเต็ม การหารให้ค่าที่ปัดเศษถูกต้อง ต่างจากการคูณด้วย 1e-6
    table = {b"\xd4\xc3\xb2\xa1": ("<", 10 ** 6), b"\xa1\xb2\xc3\xd4": (">", 10 ** 6),
             b"\x4d\x3c\xb2\xa1": ("<", 10 ** 9), b"\xa1\xb2\x3c\x4d": (">", 10 ** 9)}
    if magic not in table:
        die(f"ไม่รู้จัก magic ของ pcap: {magic.hex()}")
    end, frac = table[magic]
    rest = read_exact(f, 20)
    linktype = struct.unpack(end + "I", rest[16:20])[0] & 0x0FFFFFFF
    rec = struct.Struct(end + "IIII")
    while True:
        h = read_exact(f, 16)
        if len(h) < 16:
            return
        sec, sub, incl, _orig = rec.unpack(h)
        data = read_exact(f, incl)
        if len(data) < incl:
            return
        yield sec + sub / frac, linktype, data


def _iter_pcapng(f, first4):
    end = "<"
    linktypes, tsres = [], []
    block_type_bytes = first4
    while True:
        if block_type_bytes is None:
            block_type_bytes = read_exact(f, 4)
            if len(block_type_bytes) < 4:
                return
        lenb = read_exact(f, 4)
        if len(lenb) < 4:
            return
        if block_type_bytes == b"\x0a\x0d\x0d\x0a":  # SHB: ตั้ง endianness ใหม่
            bom = read_exact(f, 4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(end + "I", lenb)[0]
            read_exact(f, blen - 12)
            linktypes, tsres = [], []
            block_type_bytes = None
            continue
        btype = struct.unpack(end + "I", block_type_bytes)[0]
        blen = struct.unpack(end + "I", lenb)[0]
        body = read_exact(f, blen - 8)
        block_type_bytes = None
        if btype == 1:  # IDB
            lt = struct.unpack(end + "H", body[0:2])[0]
            res = 10 ** 6  # หน่วยต่อวินาที เก็บเป็นจำนวนเต็มแล้วหาร ไม่คูณด้วย 1e-6 ที่ปัดเศษ
            opts = body[8:-4]
            i = 0
            while i + 4 <= len(opts):
                code, olen = struct.unpack(end + "HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = opts[i + 4]
                    res = 2 ** (v & 0x7F) if v & 0x80 else 10 ** v
                i += 4 + ((olen + 3) & ~3)
            linktypes.append(lt)
            tsres.append(res)
        elif btype == 6:  # EPB
            iface, th, tl, cap, _orig = struct.unpack(end + "IIIII", body[0:20])
            yield ((th << 32) | tl) / tsres[iface], linktypes[iface], body[20:20 + cap]
        elif btype == 3:  # SPB ไม่มี timestamp ใช้ไม่ได้
            die("pcapng มี Simple Packet Block ซึ่งไม่มี timestamp")


# ---------------------------------------------------------------------------
# แกะ header จนถึง IPv4 ชั้นในสุด
# ---------------------------------------------------------------------------
def inner_ipv4(linktype, b):
    """คืน (offset ของ IPv4 header, bytes) หรือ None ถ้าไม่ใช่ IPv4"""
    if linktype == 1:
        off = 12
    elif linktype == 113:
        off = 14
    elif linktype == 9:  # PPP: protocol 2 ไบต์ (0x0021 = IPv4)
        if len(b) < 2 or b[0:2] != b"\x00\x21":
            return None
        return _ip_maybe_vxlan(b, 2)
    elif linktype in (101, 228):
        return _ip_maybe_vxlan(b, 0)
    else:
        die(f"link type {linktype} ยังไม่รองรับ")
    return _eth_payload(b, off)


def _eth_payload(b, off):
    # off ชี้ที่ ethertype
    while True:
        if len(b) < off + 2:
            return None
        et = (b[off] << 8) | b[off + 1]
        if et in (0x8100, 0x88A8):
            off += 4
            continue
        if et != 0x0800:
            return None
        return _ip_maybe_vxlan(b, off + 2)


def _ip_maybe_vxlan(b, ip):
    for _ in range(4):  # กันวนไม่รู้จบ
        if len(b) < ip + 20 or (b[ip] >> 4) != 4:
            return None
        ihl = (b[ip] & 0x0F) * 4
        proto = b[ip + 9]
        l4 = ip + ihl
        frag_off = ((b[ip + 6] & 0x1F) << 8) | b[ip + 7]
        if proto == 17 and frag_off == 0 and len(b) >= l4 + 8:
            dport = (b[l4 + 2] << 8) | b[l4 + 3]
            if dport == 4789 and len(b) >= l4 + 8 + 8 + 14:
                # VXLAN: UDP 8 ไบต์ + VXLAN 8 ไบต์ + Ethernet ชั้นใน
                inner = _eth_payload(b, l4 + 16 + 12)
                if inner is None:
                    return None
                ip = inner
                continue
        return ip
    return None


def parse_ipv4(b, ip):
    """คืน (src_u32, dst_u32, dport, size, proto)"""
    total_len = (b[ip + 2] << 8) | b[ip + 3]
    proto = b[ip + 9]
    src = int.from_bytes(b[ip + 12:ip + 16], "big")
    dst = int.from_bytes(b[ip + 16:ip + 20], "big")
    ihl = (b[ip] & 0x0F) * 4
    frag_off = ((b[ip + 6] & 0x1F) << 8) | b[ip + 7]
    dport = 0
    l4 = ip + ihl
    if proto in (6, 17) and frag_off == 0 and len(b) >= l4 + 4:
        dport = (b[l4 + 2] << 8) | b[l4 + 3]
    return src, dst, dport, total_len, proto


# ---------------------------------------------------------------------------
# คำนวณ feature ของหนึ่งหน้าต่าง (ด้วย numpy ทั้งหน้าต่างทีเดียว)
# ---------------------------------------------------------------------------
def close_window(wstart, W, S, ts, src, dst, dport, size, writer, ip_str):
    if not ts:
        return 0
    ts = np.asarray(ts, dtype=np.float64)
    src = np.asarray(src, dtype=np.uint32)
    dst = np.asarray(dst, dtype=np.uint32)
    dport = np.asarray(dport, dtype=np.uint32)
    size = np.asarray(size, dtype=np.float64)
    total = len(ts)

    # เรียงตาม key แล้วตามเวลา (stable) ให้ลำดับในแต่ละ key คือลำดับที่มาถึง
    key = (src.astype(np.uint64) << np.uint64(16)) | dport.astype(np.uint64)
    order = np.lexsort((ts, key))
    key, ts, src, dst, dport, size = key[order], ts[order], src[order], dst[order], dport[order], size[order]
    starts = np.flatnonzero(np.r_[True, key[1:] != key[:-1]])
    ends = np.r_[starts[1:], total]
    n = (ends - starts).astype(np.float64)

    sum_b = np.add.reduceat(size, starts)
    sum_b2 = np.add.reduceat(size * size, starts)
    iat = np.diff(ts)
    iat[starts[1:] - 1] = 0.0  # ตัดรอยต่อระหว่าง key
    iat2 = np.add.reduceat(np.r_[iat, 0.0] ** 2, starts)
    t_first, t_last = ts[starts], ts[ends - 1]

    sub_len = W / S
    sub_idx = np.minimum(((ts - wstart) / sub_len).astype(np.int64), S - 1)
    sub_counts = np.zeros((len(starts), S), dtype=np.int64)
    grp = np.repeat(np.arange(len(starts)), (ends - starts))
    np.add.at(sub_counts, (grp, sub_idx), 1)

    mean_size = sum_b / n
    var_size = np.maximum(0.0, sum_b2 / n - mean_size * mean_size)
    with np.errstate(divide="ignore", invalid="ignore"):
        iat_mean = np.where(n >= 2, (t_last - t_first) / np.maximum(n - 1, 1), W)
        iat_var = np.maximum(0.0, iat2 / np.maximum(n - 1, 1) - iat_mean * iat_mean)
        iat_cv = np.where((n >= 3) & (iat_mean != 0.0), np.sqrt(iat_var) / iat_mean, 0.0)
    burst = sub_counts.max(axis=1) * S / n

    # entropy ของพอร์ตต่อ source
    ksrc = src[starts]
    ent = np.zeros(len(starts))
    sorder = np.argsort(ksrc, kind="stable")
    s_sorted = ksrc[sorder]
    s_starts = np.flatnonzero(np.r_[True, s_sorted[1:] != s_sorted[:-1]])
    s_ends = np.r_[s_starts[1:], len(s_sorted)]
    for a, b in zip(s_starts, s_ends):
        idx = sorder[a:b]
        c = n[idx]
        p = c / c.sum()
        ent[idx] = -(p * np.log2(p)).sum() if len(c) > 1 else 0.0

    # dst ที่พบบ่อยสุดของแต่ละ key (ใช้ทำ label ภายหลัง ไม่ใช่ feature)
    top_dst = np.empty(len(starts), dtype=np.uint32)
    for i, (a, b) in enumerate(zip(starts, ends)):
        d = dst[a:b]
        if (d == d[0]).all():
            top_dst[i] = d[0]
        else:
            u, inv = np.unique(d, return_inverse=True)
            top_dst[i] = u[np.bincount(inv).argmax()]

    t_end = wstart + W
    for i in range(len(starts)):
        writer.writerow([f"{t_end:.6f}", ip_str(int(ksrc[i])), int(dport[starts[i]]),
                         n[i] / W, sum_b[i] / W, mean_size[i],
                         0.0 if n[i] < 2 else math.sqrt(var_size[i]),
                         iat_mean[i], iat_cv[i], burst[i], ent[i], n[i] / total,
                         int(n[i]), ip_str(int(top_dst[i]))])
    return len(starts)


def main():
    ap = argparse.ArgumentParser(description="สกัด feature 9 ตัวของ IDS จาก pcap")
    src_g = ap.add_mutually_exclusive_group(required=True)
    src_g.add_argument("--pcap", nargs="+", help="ไฟล์ pcap/pcapng เรียงตามเวลา")
    src_g.add_argument("--zip", help="zip ที่มี pcap หลายไฟล์ อ่านสมาชิกตามลำดับชื่อโดยไม่แตกลงดิสก์")
    ap.add_argument("--member-glob", default="*", help="เลือกสมาชิกใน zip (fnmatch)")
    ap.add_argument("--precheck", action="store_true",
                    help="แตกทุกสมาชิกใน zip หนึ่งรอบเพื่อตรวจ deflate/CRC ก่อน แล้วข้ามทั้งไฟล์ที่เสีย "
                         "(ไฟล์ที่เสียให้ frame ขยะก่อนเจอ error จึงอ่านถึงจุดที่เสียไม่ได้)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--window", type=float, default=1.0)
    ap.add_argument("--subwindows", type=int, default=10)
    ap.add_argument("--t0", type=float, default=None,
                    help="จุดเริ่มหน้าต่างแรก (epoch วินาที) ค่าเริ่มต้น floor ของ packet แรก")
    ap.add_argument("--dst-net", action="append", default=[], help="เก็บเฉพาะ dst ใน CIDR นี้ (ingress)")
    ap.add_argument("--src-not-net", action="append", default=[], help="ทิ้ง packet ที่ src อยู่ใน CIDR นี้")
    ap.add_argument("--late-tolerance", type=float, default=0.0,
                    help="วินาทีที่ยอมให้ packet มาช้ากว่าเวลาสูงสุดที่เห็น (pcap หลายไฟล์ที่เวลาซ้อนกัน)")
    a = ap.parse_args()

    nets_in = [ipaddress.ip_network(c) for c in a.dst_net]
    nets_out = [ipaddress.ip_network(c) for c in a.src_not_net]
    masks_in = [(int(n.network_address), int(n.netmask)) for n in nets_in]
    masks_out = [(int(n.network_address), int(n.netmask)) for n in nets_out]
    ip_cache = {}

    def ip_str(u):
        s = ip_cache.get(u)
        if s is None:
            s = str(ipaddress.IPv4Address(u))
            if len(ip_cache) < 1_000_000:
                ip_cache[u] = s
        return s

    def streams():
        if a.pcap:
            for p in a.pcap:
                with open(p, "rb") as f:
                    yield p, f
        else:
            import fnmatch
            z = zipfile.ZipFile(a.zip)
            names = sorted(n for n in z.namelist()
                           if not n.endswith("/") and fnmatch.fnmatch(os.path.basename(n), a.member_glob))
            if not names:
                die(f"ไม่มีสมาชิกที่ตรง {a.member_glob} ใน {a.zip}")
            # ไฟล์หมุนของ tcpdump ชื่อ x.pcap, x.pcap1, ..., x.pcap10 เรียงตามตัวอักษรผิดลำดับ
            # จึงเรียงตาม timestamp ของ packet แรกในแต่ละไฟล์แทน
            if a.precheck:
                good = []
                for n in names:
                    try:
                        with z.open(n) as f:
                            while f.read(1 << 24):
                                pass
                        good.append(n)
                    except READ_ERRORS as e:
                        member_log.append((n, "", "", 0, f"precheck: {e!r}"))
                        print(f"[pcap_features] ข้ามไฟล์ที่เสีย {n}: {e!r}", file=sys.stderr, flush=True)
                names = good
            first_ts = {}
            for n in names:
                try:
                    with z.open(n) as f:
                        first_ts[n] = next((ts for ts, _lt, _fr in iter_pcap(f)), math.inf)
                except READ_ERRORS:
                    first_ts[n] = math.inf  # header เสียจนอ่าน packet แรกไม่ได้ ไปไว้ท้ายสุด
            names.sort(key=lambda n: (first_ts[n], n))
            print(f"[pcap_features] {len(names)} ไฟล์ใน zip เรียงตามเวลาแล้ว", file=sys.stderr, flush=True)
            for n in names:
                try:
                    f = z.open(n)
                except READ_ERRORS as e:
                    member_log.append((n, "", "", 0, f"open: {e!r}"))
                    continue
                with f:
                    yield n, f

    member_log = []
    W, S = a.window, a.subwindows
    stats = {"frames": 0, "non_ipv4": 0, "filtered": 0, "kept": 0, "late": 0, "rows": 0}
    buf = ([], [], [], [], [])
    wstart = None
    t_max = -math.inf
    t_start = time.time()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["t_end", "src_ip", "dst_port"] + FEATURES + ["n_pkts", "top_dst_ip"])
        for name, f in streams():
            print(f"[pcap_features] อ่าน {name}", file=sys.stderr, flush=True)
            m_first, m_frames, m_err, ts = None, 0, "", None
            it = iter_pcap(f)
            while True:
                # ไฟล์ใน zip ต้นทางของ BCCC บางไฟล์เสีย (deflate หรือ CRC ผิด) อ่านได้ถึงจุดที่เสีย
                # แล้วข้ามไปไฟล์ถัดไป และบันทึกไว้ใน <out>.members.csv
                try:
                    ts, lt, frame = next(it)
                except StopIteration:
                    break
                except READ_ERRORS as e:
                    m_err = repr(e)
                    print(f"[pcap_features] เตือน: {name} เสียหลัง {m_frames:,} frame: {e!r}",
                          file=sys.stderr, flush=True)
                    break
                if m_first is None:
                    m_first = ts
                m_frames += 1
                stats["frames"] += 1
                ip = inner_ipv4(lt, frame)
                if ip is None:
                    stats["non_ipv4"] += 1
                    continue
                s, d, dp, sz, _proto = parse_ipv4(frame, ip)
                if masks_in and not any((d & m) == net for net, m in masks_in):
                    stats["filtered"] += 1
                    continue
                if masks_out and any((s & m) == net for net, m in masks_out):
                    stats["filtered"] += 1
                    continue
                if wstart is None:
                    wstart = math.floor(ts) if a.t0 is None else a.t0
                if ts < t_max - a.late_tolerance or ts < wstart:
                    stats["late"] += 1
                    continue
                t_max = max(t_max, ts)
                if ts >= wstart + W:
                    stats["rows"] += close_window(wstart, W, S, *buf, w, ip_str)
                    buf = ([], [], [], [], [])
                    # หน้าต่างที่ว่างไม่เขียนแถว จึงข้ามไปหน้าต่างของ ts ในขั้นเดียว
                    # (วนทีละ W จะค้างถ้า timestamp กระโดดไกล)
                    wstart += math.floor((ts - wstart) / W) * W
                buf[0].append(ts); buf[1].append(s); buf[2].append(d); buf[3].append(dp); buf[4].append(sz)
                stats["kept"] += 1
                if stats["frames"] % 5_000_000 == 0:
                    el = time.time() - t_start
                    print(f"[pcap_features] {stats['frames']:,} frames, {stats['frames']/el:,.0f}/s, "
                          f"window {wstart:.0f}", file=sys.stderr, flush=True)
            member_log.append((name, m_first if m_first is not None else "", ts if ts is not None else "",
                               m_frames, m_err))
        if wstart is not None:
            stats["rows"] += close_window(wstart, W, S, *buf, w, ip_str)
    with open(a.out + ".members.csv", "w", newline="", encoding="utf-8") as fm:
        wm = csv.writer(fm)
        wm.writerow(["member", "first_ts", "last_ts", "frames", "error"])
        wm.writerows(member_log)
    n_err = sum(1 for r in member_log if r[4])
    if n_err:
        print(f"[pcap_features] เตือน: {n_err} ไฟล์อ่านไม่ครบ ดู {a.out}.members.csv", file=sys.stderr)
    print(f"[pcap_features] เสร็จ: {stats}  ({time.time()-t_start:.0f}s) -> {a.out}", file=sys.stderr)
    if stats["late"]:
        print(f"[pcap_features] เตือน: ทิ้ง packet ที่มาช้า {stats['late']:,} ตัว "
              "(pcap ไม่เรียงตามเวลา พิจารณา --late-tolerance)", file=sys.stderr)


if __name__ == "__main__":
    main()
