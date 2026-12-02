#!/usr/bin/env python3
"""
bccc_score.py - ทดสอบการถ่ายโอน (transfer) ของ feature และ random forest ไปยังทราฟฟิกจริงของ BCCC

อ่านแถว feature ที่ติด label แล้ว (จาก pcap_features.py + bccc_label.py) ให้คะแนนด้วย
ids_score_tool (C++ ตัวเดียวกับที่ใช้ใน simulator ไม่เขียน forest ซ้ำใน Python) แล้วรายงาน
  - สัดส่วน key (src, dst_port) แบบ Benign ที่คะแนน >= tau_low / >= tau
  - สัดส่วน "หน้าต่าง" ที่มี Benign อย่างน้อยหนึ่ง key ถูกธง และหน้าต่าง Attack ที่ถูกธง
  - เทียบการกระจายของ feature ทั้ง 9 ระหว่าง Benign จริงกับ benign ที่ใช้ train (seed 101-120)

label ของ BCCC ให้ตามช่วงเวลา ไม่ใช่ตามเครื่อง จึงรายงานเป็นหน้าต่าง ไม่ใช่ recall รายเครื่อง
การทดสอบนี้อ้างได้เฉพาะการถ่ายโอนของ feature/โมเดลบนทราฟฟิกขาเข้าจริง ไม่ใช่ผล closed-loop

    python3 tools/bccc_score.py --features monday_lab.csv tuesday_lab.csv \
        --models results/p1/ids_model_adv.txt results/p1/ids_model_adv_noshare.txt \
        --train results/p1/lab7_train_features.csv \
        --score-tool build/scratch/labs/ns3-dev-ids_score_tool-default --out-prefix results/p1/bccc_t1

ผลลัพธ์: <prefix>_summary.csv, _summary.txt, _features.csv และ tableS_bccc.tex (ในโฟลเดอร์เดียวกับ prefix)
"""
import argparse
import csv
import os
import subprocess
import sys
import tempfile

import numpy as np
from scipy.stats import ks_2samp

FEATS = ["pkt_rate", "byte_rate", "mean_pkt_size", "std_pkt_size", "iat_mean", "iat_cv",
         "burstiness", "dst_port_entropy", "share_of_total"]


def fmt(x):
    if isinstance(x, (int, np.integer)):
        return str(int(x))
    return f"{float(x):.4g}"


def read_thresholds(path):
    th = {}
    with open(path) as f:
        for line in f:
            if line.startswith("threshold:"):
                th["tau"] = float(line.split(":")[1])
            elif line.startswith("threshold_low:"):
                th["tau_low"] = float(line.split(":")[1])
            elif line.startswith("tree "):
                break
    if "tau" not in th or "tau_low" not in th:
        sys.exit(f"[bccc_score] ไม่พบ threshold/threshold_low ใน {path}")
    return th


def load_rows(path, label_col, extra=None):
    """อ่าน CSV -> (X (n,9), t_end, labels, n_dropped) ทิ้งแถวที่ feature ไม่ finite"""
    xs, ts, labs = [], [], []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            if extra is not None and not extra(r):
                continue
            xs.append([r[c] for c in FEATS])
            ts.append(r["t_end"])
            labs.append(r[label_col] if label_col else "")
    n_all = len(xs)

    def to_f(v):
        try:
            return float(v)
        except ValueError:
            return np.nan

    X = np.array([[to_f(v) for v in row] for row in xs], dtype=float).reshape(-1, len(FEATS))
    t = np.array([to_f(v) for v in ts], dtype=float)
    ok = np.isfinite(X).all(axis=1) & np.isfinite(t)
    return X[ok], t[ok], np.array(labs)[ok], int(n_all - ok.sum())


def score(tool, model, X):
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        inp, outp = os.path.join(d, "in.csv"), os.path.join(d, "out.csv")
        with open(inp, "w") as f:
            f.write(",".join(FEATS) + "\n")
            np.savetxt(f, X, fmt="%.17g", delimiter=",")
        subprocess.run([tool, f"--model={model}", f"--in={inp}", f"--out={outp}"],
                       check=True, stdout=subprocess.DEVNULL)
        s = np.loadtxt(outp, delimiter=",", skiprows=1, ndmin=2)
    if s.shape[0] != len(X):
        sys.exit(f"[bccc_score] จำนวนคะแนน {s.shape[0]} != จำนวนแถว {len(X)}")
    return s[:, 1]


def frac(mask_num, n):
    return float(mask_num) / n if n else float("nan")


def window_flags(wid, sel, hit, nwin):
    """สำหรับหน้าต่างที่มีแถวใน sel: (จำนวนหน้าต่างนั้น, จำนวนที่มีแถวใน sel อย่างน้อยหนึ่งแถว hit)"""
    has = np.bincount(wid[sel], minlength=nwin) > 0
    flag = np.bincount(wid[sel & hit], minlength=nwin) > 0
    return int(has.sum()), int(flag.sum())


def summarise(wid, labs, sc, th):
    n = len(sc)
    nwin = int(wid.max()) + 1 if n else 0
    kpw = np.bincount(wid, minlength=nwin)
    kpw = kpw[kpw > 0]
    lo, hi = sc >= th["tau_low"], sc >= th["tau"]
    ben, att = labs == "Benign", labs == "Attack"
    nb, nbw = int(ben.sum()), None
    nbw, b_lo = window_flags(wid, ben, lo, nwin)
    _, b_hi = window_flags(wid, ben, hi, nwin)
    naw, a_hi = window_flags(wid, att, hi, nwin)
    _, a_lo = window_flags(wid, att, lo, nwin)
    return {
        "n_rows": n, "n_windows": int(len(kpw)),
        "keys_per_window_mean": kpw.mean(), "keys_per_window_median": np.median(kpw),
        "keys_per_window_p95": np.percentile(kpw, 95), "keys_per_window_max": int(kpw.max()),
        "benign_rows": nb,
        "benign_rows_frac_ge_tau_low": frac((lo & ben).sum(), nb),
        "benign_rows_frac_ge_tau": frac((hi & ben).sum(), nb),
        "benign_windows": nbw,
        "benign_windows_frac_flag_tau_low": frac(b_lo, nbw),
        "benign_windows_frac_flag_tau": frac(b_hi, nbw),
        "attack_windows": naw,
        "attack_windows_frac_flag_tau": frac(a_hi, naw),
        "attack_windows_frac_flag_tau_low": frac(a_lo, naw),
        "suspicious_rows": int((labs == "Suspicious").sum()),
        "unmatched_rows": int((labs == "Unmatched").sum()),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", nargs="+", required=True)
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--train", required=True)
    ap.add_argument("--score-tool", required=True)
    ap.add_argument("--out-prefix", required=True)
    a = ap.parse_args()

    days = {}
    woff = 0
    dropped = {}
    for p in a.features:
        name = os.path.basename(p).split("_")[0]
        X, t, labs, nd = load_rows(p, "bccc_label")
        dropped[name] = nd
        _, wid = np.unique(t, return_inverse=True)
        days[name] = {"X": X, "labs": labs, "wid": wid.astype(np.int64) + woff}
        woff += int(wid.max()) + 1
    day_names = sorted(days)

    Xtr, _, _, nd_tr = load_rows(a.train, None, extra=lambda r: r["label"] == "0" and 101 <= int(r["seed"]) <= 120)
    if len(Xtr) == 0:
        sys.exit("[bccc_score] ไม่พบแถว benign ของ training")

    model_names = [os.path.basename(m).replace("ids_model_", "").replace(".txt", "") for m in a.models]
    rows, train_lines = [], []
    for mname, mpath in zip(model_names, a.models):
        th = read_thresholds(mpath)
        sc = {d: score(a.score_tool, mpath, days[d]["X"]) for d in day_names}
        for d in day_names + ["pooled"]:
            ds = day_names if d == "pooled" else [d]
            wid = np.concatenate([days[x]["wid"] for x in ds])
            labs = np.concatenate([days[x]["labs"] for x in ds])
            s = np.concatenate([sc[x] for x in ds])
            r = {"day": d if d != "pooled" else "both_days", "model": mname,
                 "tau": th["tau"], "tau_low": th["tau_low"]}
            r.update(summarise(wid, labs, s, th))
            rows.append(r)
        st = score(a.score_tool, mpath, Xtr)
        train_lines.append(f"{mname}: training benign rows (seeds 101-120) n={len(st)}, "
                           f"frac >= tau_low {np.mean(st >= th['tau_low']):.4f}, "
                           f"frac >= tau {np.mean(st >= th['tau']):.4f}")

    out_dir = os.path.dirname(a.out_prefix)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    cols = list(rows[0].keys())
    with open(a.out_prefix + "_summary.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(cols)
        for r in rows:
            w.writerow([fmt(r[c]) if c not in ("day", "model") else r[c] for c in cols])

    # feature transfer: Benign จริง (ทั้งสองวัน) vs benign ของ training
    real = np.concatenate([days[d]["X"][days[d]["labs"] == "Benign"] for d in day_names])
    fcols = ["feature", "real_n", "real_median", "real_p5", "real_p95", "train_n", "train_median",
             "train_p5", "train_p95", "frac_real_outside_train_range", "ks_stat"]
    frows = []
    for j, fn in enumerate(FEATS):
        rv, tv = real[:, j], Xtr[:, j]
        outside = float(np.mean((rv < tv.min()) | (rv > tv.max()))) if len(rv) else float("nan")
        ks = float(ks_2samp(rv, tv).statistic) if len(rv) else float("nan")
        frows.append([fn, len(rv), *np.percentile(rv, [50, 5, 95]), len(tv), *np.percentile(tv, [50, 5, 95]),
                      outside, ks])
    with open(a.out_prefix + "_features.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(fcols)
        for r in frows:
            w.writerow([r[0]] + [fmt(v) for v in r[1:]])

    # รายงานข้อความ
    L = ["BCCC-cPacket-Cloud-DDoS-2024 feature/model transfer test (T1)", ""]
    L.append("Rows dropped for non-finite features: " +
             ", ".join(f"{d}={dropped[d]}" for d in day_names) + f", training={nd_tr}")
    L.append("")
    L.append("Sanity (training benign scored with the C++ tool):")
    L += ["  " + x for x in train_lines]
    L.append("")
    for r in rows:
        L.append(f"[{r['day']} | {r['model']}] tau={r['tau']:.4g} tau_low={r['tau_low']:.4g}")
        for c in cols[4:]:
            L.append(f"  {c}: {fmt(r[c])}")
        L.append("")
    L.append("Feature transfer, real Benign (both days) vs training benign:")
    for r in frows:
        L.append(f"  {r[0]}: real median {fmt(r[2])} [p5 {fmt(r[3])}, p95 {fmt(r[4])}], "
                 f"train median {fmt(r[6])} [p5 {fmt(r[7])}, p95 {fmt(r[8])}], "
                 f"outside train range {fmt(r[9])}, KS {fmt(r[10])}")
    L.append("")
    L.append("Scope: this is a transfer test of the 9 features and the trained forest on real ingress "
             "traffic. It makes no closed-loop claim (no mitigation outcomes, no legitimate-throughput "
             "effects) and no per-host recall, because BCCC labels are assigned by time interval, not by "
             "host, so attack results are reported as windows containing at least one Attack-labelled key. "
             "BCCC traffic is mostly TCP whereas the forest was trained on simulated UDP traffic, and "
             "link rates differ between the capture and the simulator, so rate and size features are not "
             "expected to match; a high benign flag rate would indicate feature/model shift, not a "
             "detector failure in the closed loop.")
    with open(a.out_prefix + "_summary.txt", "w") as f:
        f.write("\n".join(L) + "\n")

    # ตาราง LaTeX (pooled)
    pooled = [r for r in rows if r["day"] == "both_days"]
    label = {"adv": "Primary", "adv_noshare": "No share"}
    T = [f"% Table S-BCCC: model/feature transfer on BCCC-cPacket-Cloud-DDoS-2024, both days pooled; tools/bccc_score.py",
         "\\begin{tabular}{lrrrrrr}", "\\toprule",
         " & \\multicolumn{2}{c}{Benign keys $\\geq$} & \\multicolumn{2}{c}{Benign windows flagged} & "
         "Attack windows & Keys/window \\\\",
         "Model & $\\tau_{\\mathrm{low}}$ & $\\tau$ & $\\tau_{\\mathrm{low}}$ & $\\tau$ & flagged at $\\tau$ "
         "& median (p95) \\\\", "\\midrule"]
    for r in pooled:
        T.append(f"{label.get(r['model'], r['model'])} & {r['benign_rows_frac_ge_tau_low']:.4f} & "
                 f"{r['benign_rows_frac_ge_tau']:.4f} & {r['benign_windows_frac_flag_tau_low']:.4f} & "
                 f"{r['benign_windows_frac_flag_tau']:.4f} & {r['attack_windows_frac_flag_tau']:.4f} & "
                 f"{r['keys_per_window_median']:.0f} ({r['keys_per_window_p95']:.0f}) \\\\")
    T += ["\\bottomrule", "\\end{tabular}"]
    with open(os.path.join(out_dir, "tableS_bccc.tex"), "w") as f:
        f.write("\n".join(T) + "\n")


if __name__ == "__main__":
    main()
