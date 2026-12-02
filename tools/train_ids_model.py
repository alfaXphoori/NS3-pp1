#!/usr/bin/env python3
"""
train_ids_model.py - เทรน RandomForestClassifier จาก feature CSV ของ lab7 แล้ว export
เป็นไฟล์สเปกข้อความให้ C++ (labs/ids/ids-detector.cc::TreeEnsembleDetector) โหลดไป
Inference เอง โดยไม่ต้องรัน Python ระหว่างจำลอง (เอกสารออกแบบ §4.1, §4.3)

พร้อมเขียนชุด golden = แถว feature ของชุดทดสอบ + predict_proba ของ sklearn เอง
เพื่อให้ tools/test_model_roundtrip.py ใช้เทียบกับผล inference ฝั่ง C++

ใช้งาน:
    python3 tools/train_ids_model.py results/p1/lab7_features.csv \
        --out results/p1/ids_model.txt --golden results/p1/ids_model_golden.csv

ต้องมี scikit-learn และ numpy (รันในคอนเทนเนอร์ ns3_container ที่ติดตั้งไว้แล้ว
Python บนโฮสต์อาจไม่มี scikit-learn)
"""
import argparse
import csv

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

# ลำดับต้องตรงกับ labs/ids/ids-types.cc::kFeatureNames เป๊ะทั้งชุดและลำดับ - ห้ามสลับ
# มิฉะนั้น TreeEnsembleDetector::LoadFromFile จะปฏิเสธไฟล์สเปกที่ export ออกมาทันที
# (ด่านนี้กันทั้งบั๊กลำดับ feature สลับที่ไม่มีอาการ และกัน Label Leakage)
FEATURE_NAMES = [
    "pkt_rate",
    "byte_rate",
    "mean_pkt_size",
    "std_pkt_size",
    "iat_mean",
    "iat_cv",
    "burstiness",
    "dst_port_entropy",
    "share_of_total",
]

# คอลัมน์ที่ต้องตัดออกจาก input โดยชัดแจ้ง: src_ip และ label ต่างก็แอบบอกเฉลย
# (label ตรงๆ, src_ip บอกโดยอ้อมว่าต้นทางอยู่ในซับเน็ตผู้โจมตีหรือไม่) การปล่อยให้หลุด
# เข้าโมเดลคือ Label Leakage ซึ่งเป็นความผิดพลาดระดับที่ทำให้เปเปอร์ถูกถอน (retract)
EXCLUDED_COLUMNS = ["scenario", "seed", "t_end", "src_ip", "dst_port", "label"]


def parse_seed_range(spec):
    """แปลงสเปกช่วง seed เป็น set ของตัวเลข

    รองรับ: "1-20" (ช่วง), "5" (ตัวเดียว), และ "101-120,201-212" (หลายช่วงคั่นจุลภาค)

    ที่ต้องรับหลายช่วง: การเทรนแบบต้านผู้โจมตีที่ปรับตัว (Stage C) ต้องรวมข้อมูลจาก
    บล็อก seed หลายบล็อก (ของเดิม + ของการโจมตีอัตราต่ำที่เก็บเพิ่มทีหลัง) ถ้ารับได้
    ช่วงเดียวจะต้องเขียนเป็นช่วงเดียวคร่อมทั้งหมด ซึ่งกินบล็อก seed ทดสอบเข้าไปด้วย
    กลายเป็นการปนเปื้อนระหว่างชุดเทรนกับชุดทดสอบโดยไม่มีอาการให้จับได้
    """
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.update(range(int(lo), int(hi) + 1))
        else:
            out.add(int(part))
    if not out:
        raise ValueError(f"สเปกช่วง seed ว่างเปล่า: {spec!r}")
    return out


def load_rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def rows_to_xy(rows):
    """คืน (X, y) จาก rows - เลือก feature ด้วย "ชื่อคอลัมน์" ตาม FEATURE_NAMES เท่านั้น
    ไม่ใช่ตำแหน่ง เพื่อไม่ให้พังถ้าใครสลับลำดับคอลัมน์อื่นใน featureCsv"""
    X = np.array([[float(r[name]) for name in FEATURE_NAMES] for r in rows], dtype=float)
    y = np.array([int(r["label"]) for r in rows], dtype=int)
    return X, y


def warn_if_degenerate(name, y):
    """เตือนเมื่อชุดข้อมูลว่างเปล่าหรือมีคลาสเดียว - ตัวชี้วัดที่คำนวณได้จะไม่มีความหมาย"""
    if len(y) == 0:
        print(f"[warn] ชุด{name}ว่างเปล่า - ตรวจ --train-seeds/--test-seeds ว่าตรงกับ CSV จริง")
        return
    classes = sorted(set(y.tolist()))
    if len(classes) < 2:
        print(f"[warn] ชุด{name}มีคลาสเดียว (label={classes}) - ผลที่ได้จะไม่มีความหมาย")


def compute_weights(rows, scheme, w_max):
    """คืน (แถวที่เก็บไว้, น้ำหนัก) ตาม scheme ของ paper 2 (spec §4.3, §5.4)

    none: ทุกแถว น้ำหนัก None (fit แบบเดิมของ paper 1)
    ipw : ตัดแถว propensity <= 0 (positivity ใช้ไม่ได้) แล้ว w = min(1/p, w_max)
    est : ตัดแถว treated=1 แล้ว w = 1/(1 - p̂) โดย p̂ = score ของ model ที่ deploy อยู่
          clip ไว้ที่ 1 - 1/w_max ให้ w ไม่เกิน w_max เหมือน ipw
    ทั้ง ipw และ est normalize แยกตาม class ให้ผลรวมน้ำหนักของแต่ละ class เท่ากับจำนวนแถว
    เพื่อไม่ให้สัดส่วน class เปลี่ยน (ข้อมูลไม่สมดุลมาก: benign ราว 20 เท่าของ attack)
    """
    if scheme == "none":
        return rows, None
    if scheme == "ipw":
        kept = [r for r in rows if float(r["propensity"]) > 0.0]
        raw = np.array([min(1.0 / float(r["propensity"]), w_max) for r in kept], dtype=float)
    elif scheme == "est":
        kept = [r for r in rows if int(r["treated"]) == 0]
        cap = 1.0 - 1.0 / w_max
        p_hat = np.array([min(max(float(r["score"]), 0.0), cap) for r in kept], dtype=float)
        raw = 1.0 / (1.0 - p_hat)
    else:
        raise ValueError(f"weight scheme ไม่รู้จัก: {scheme!r}")
    y = np.array([int(r["label"]) for r in kept], dtype=int)
    w = raw.copy()
    for c in (0, 1):
        mask = y == c
        if mask.any():
            w[mask] = raw[mask] * (mask.sum() / raw[mask].sum())
    return kept, w


def effective_sample_size(w):
    """Kish effective sample size = (Σw)^2 / Σw^2 ใช้เป็น diagnostic ของ IPW (spec §4.3)"""
    w = np.asarray(w, dtype=float)
    return float(w.sum() ** 2 / (w ** 2).sum()) if (w ** 2).sum() > 0 else 0.0


def check_classes(y, min_rows):
    """หยุดถ้า class ใดเหลือน้อยกว่า min_rows หลังตัดแถว ห้ามได้ model ที่มี class เดียวออกมา"""
    for c in (0, 1):
        n = int((y == c).sum())
        if n < min_rows:
            raise SystemExit(f"train_ids_model: ชุดเทรนเหลือ label={c} เพียง {n} แถว "
                             f"(ต้องมีอย่างน้อย {min_rows}) - ตรวจ propensity/treated ของข้อมูลรอบนี้")


def export_model(path, forest, threshold, threshold_low, feature_index=None):
    """เดินอาร์เรย์ tree_ ของทุกต้นแล้วเขียนสเปกตามที่ TreeEnsembleDetector::LoadFromFile
    (labs/ids/ids-detector.cc) คาดหวังเป๊ะ: version/features/type/threshold/ntrees แล้วตามด้วย
    บล็อก "tree N" ที่มี node เรียง id 0..n-1 ต่อเนื่อง

    feature_index: ถ้า train ด้วย feature ย่อย ให้ส่ง list ที่แปลง index ของ sklearn (0..k-1)
    เป็น index ใน FEATURE_NAMES ทั้ง 9 ตัว เพราะตัวโหลดฝั่ง C++ รับเฉพาะบรรทัด features:
    ที่ตรงกับ kFeatureNames ครบทุกตัว (ids-detector.cc) บรรทัด features: จึงเขียนครบ 9 ตัวเสมอ
    """
    with open(path, "w", encoding="utf-8") as f:
        f.write("version: 1\n")
        f.write("features: " + ",".join(FEATURE_NAMES) + "\n")
        f.write("type: tree_ensemble\n")
        f.write(f"threshold: {threshold:.12g}\n")
        # เกณฑ์โหมดถูกโจมตีของตัวตรวจจับสองระดับ (Stage D) คำนวณจากการแจกแจงคะแนนของแถว
        # ที่ไม่ใช่การโจมตี "ในชุดเทรน" ไม่ใช่ค่าที่จูนมือจากชุดทดสอบ
        # ตัวโหลดฝั่ง C++ ถือว่าบรรทัดนี้เป็นตัวเลือก ไฟล์สเปกรุ่นก่อนที่ไม่มีบรรทัดนี้
        # จึงยังโหลดได้ และตัวตรวจจับสองระดับจะเสื่อมลงเป็นแบบรายต้นทางธรรมดา
        f.write(f"threshold_low: {threshold_low:.12g}\n")
        f.write(f"ntrees: {len(forest.estimators_)}\n")
        for tree_idx, est in enumerate(forest.estimators_):
            tree = est.tree_
            f.write(f"tree {tree_idx}\n")
            for node_id in range(tree.node_count):
                if tree.children_left[node_id] == -1:  # TREE_LEAF ของ sklearn (ไม่มีลูก)
                    # tree_.value[node][0] คือเวกเตอร์ค่าต่อคลาส - บางเวอร์ชันของ sklearn
                    # คืนสัดส่วนที่ normalize แล้ว บางเวอร์ชันคืนจำนวนแถวดิบ หารด้วยผลรวมของ
                    # ตัวมันเองได้ผลถูกต้องทั้งสองแบบ (ถ้า normalize แล้ว ผลรวม = 1 พอดี)
                    counts = tree.value[node_id][0]
                    p1 = float(counts[1] / counts.sum())
                    f.write(f"node {node_id} leaf {p1:.12g}\n")
                else:
                    feat_idx = int(tree.feature[node_id])
                    if feature_index is not None:
                        feat_idx = feature_index[feat_idx]
                    thresh = float(tree.threshold[node_id])
                    left = int(tree.children_left[node_id])
                    right = int(tree.children_right[node_id])
                    f.write(f"node {node_id} split {feat_idx} {thresh:.12g} {left} {right}\n")


def export_golden(path, X, sklearn_scores):
    """เขียนชุด golden = แถว feature ของชุดทดสอบ + predict_proba ของ sklearn เอง
    ให้ tools/test_model_roundtrip.py เทียบกับผล inference ฝั่ง C++"""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(FEATURE_NAMES + ["sklearn_score"])
        for row, score in zip(X, sklearn_scores):
            w.writerow(list(row) + [f"{float(score):.17g}"])


def main():
    ap = argparse.ArgumentParser(
        description="เทรน IDS แบบ RandomForest จาก feature CSV ของ lab7 แล้ว export "
        "เป็นสเปกให้ C++ อ่าน พร้อมชุด golden สำหรับทดสอบ round-trip")
    ap.add_argument("feature_csv", help="พาธไฟล์ featureCsv ที่ lab7 เขียนออกมา")
    ap.add_argument("--out", default="results/p1/ids_model.txt", help="พาธไฟล์สเปกโมเดลที่จะเขียน")
    ap.add_argument("--golden", default="results/p1/ids_model_golden.csv",
                    help="พาธไฟล์ golden (feature ของชุดทดสอบ + sklearn_score)")
    ap.add_argument("--train-seeds", default="1-20", help="ช่วง seed ที่ใช้เทรน เช่น 1-20")
    ap.add_argument("--test-seeds", default="21-30", help="ช่วง seed ที่ใช้ทดสอบ เช่น 21-30")
    ap.add_argument("--trees", type=int, default=50, help="n_estimators")
    ap.add_argument("--depth", type=int, default=6, help="max_depth")
    ap.add_argument("--random-state", type=int, default=1)
    ap.add_argument("--threshold", type=float, default=0.5,
                    help="เกณฑ์ตัดสินว่าเป็นการโจมตี (คะแนน >= threshold)")
    ap.add_argument("--margin", type=float, default=0.02,
                    help="ระยะกันชนเหนือคะแนนสูงสุดของแถวที่ไม่ใช่การโจมตีในชุดเทรน "
                         "ใช้คำนวณ threshold_low ของตัวตรวจจับสองระดับ (Stage D)")
    ap.add_argument("--weight-scheme", choices=["none", "ipw", "est"], default="none",
                    help="paper 2: none = paper 1, ipw = holdout + inverse propensity, "
                         "est = estimated propensity จากคอลัมน์ score")
    ap.add_argument("--w-max", type=float, default=20.0, help="เพดานน้ำหนักของ ipw/est")
    ap.add_argument("--features", default="",
                    help="ชุด feature ย่อยคั่นจุลภาค (ว่าง = ทั้ง 9 ตัว) export ในพื้นที่ index ทั้ง 9 ตัว")
    ap.add_argument("--min-class-rows", type=int, default=20,
                    help="จำนวนแถวขั้นต่ำต่อ class หลังตัดแถว (ใช้เมื่อ --weight-scheme ไม่ใช่ none)")
    args = ap.parse_args()

    rows = load_rows(args.feature_csv)

    train_seeds = parse_seed_range(args.train_seeds)
    test_seeds = parse_seed_range(args.test_seeds)

    # แบ่งตาม seed ไม่ใช่สุ่มรายแถว: แถวจากการรันเดียวกันสหสัมพันธ์กันสูง สุ่มรายแถว
    # จะทำให้ชุดทดสอบรั่วเข้าชุดเทรนโดยไม่รู้ตัวและได้คะแนนสูงเกินจริง (เอกสารออกแบบ §4.3)
    train_rows = [r for r in rows if int(r["seed"]) in train_seeds]
    test_rows = [r for r in rows if int(r["seed"]) in test_seeds]

    warn_if_degenerate("เทรน", np.array([int(r["label"]) for r in train_rows], dtype=int))
    warn_if_degenerate("ทดสอบ", np.array([int(r["label"]) for r in test_rows], dtype=int))

    if not train_rows:
        raise SystemExit("train_ids_model: ชุดเทรนว่างเปล่า เทรนต่อไม่ได้ - ตรวจ --train-seeds")

    train_rows, weights = compute_weights(train_rows, args.weight_scheme, args.w_max)
    X_train, y_train = rows_to_xy(train_rows)
    if args.weight_scheme != "none":
        check_classes(y_train, args.min_class_rows)
        for c in (0, 1):
            m = y_train == c
            print(f"[weights] label={c}: แถว={int(m.sum())} ESS={effective_sample_size(weights[m]):.1f}")

    if args.features:
        subset = [f.strip() for f in args.features.split(",") if f.strip()]
        unknown = [f for f in subset if f not in FEATURE_NAMES]
        if unknown:
            raise SystemExit(f"train_ids_model: feature ไม่รู้จัก: {unknown}")
        feature_index = [FEATURE_NAMES.index(f) for f in subset]
    else:
        feature_index = None
    cols = feature_index if feature_index is not None else list(range(len(FEATURE_NAMES)))

    forest = RandomForestClassifier(
        n_estimators=args.trees, max_depth=args.depth, random_state=args.random_state)
    if weights is None:
        forest.fit(X_train[:, cols], y_train)
    else:
        forest.fit(X_train[:, cols], y_train, sample_weight=weights)

    if test_rows:
        X_test, y_test = rows_to_xy(test_rows)
        proba_test = forest.predict_proba(X_test[:, cols])[:, 1]
        pred_test = (proba_test >= args.threshold).astype(int)

        # รายงานตัวชี้วัดบนชุดทดสอบ (seed 21-30 ตามค่าเริ่มต้น) เท่านั้น - ห้ามปนชุดเทรน
        print(f"จำนวนแถวเทรน = {len(y_train)}, ทดสอบ = {len(y_test)}")
        print(f"precision (test) = {precision_score(y_test, pred_test, zero_division=0):.4f}")
        print(f"recall    (test) = {recall_score(y_test, pred_test, zero_division=0):.4f}")
        print(f"f1        (test) = {f1_score(y_test, pred_test, zero_division=0):.4f}")
        cm = confusion_matrix(y_test, pred_test, labels=[0, 1])
        print("confusion matrix (test) แถว=จริง คอลัมน์=ทำนาย [[tn fp] [fn tp]]:")
        print(cm)
    else:
        print("[warn] ชุดทดสอบว่างเปล่า - ข้ามการรายงานตัวชี้วัดและการเขียนไฟล์ golden")
        X_test, proba_test = None, None

    # ---- คำนวณ threshold_low สำหรับตัวตรวจจับสองระดับ (Stage D) ----
    # หลักการ: ในโหมดถูกโจมตี เราลดเกณฑ์รายต้นทางลงเพื่อจับผู้โจมตีที่ดันคะแนนให้ลอด
    # ใต้เกณฑ์ปกติ แต่ต้องไม่ต่ำจนไปโดนทราฟฟิกสุจริต จึงตั้งไว้ "เหนือคะแนนสูงสุดของ
    # แถวที่ไม่ใช่การโจมตีในชุดเทรน" บวกระยะกันชน แล้ว clamp ไม่ให้เกินเกณฑ์ปกติ
    #
    # ต้องคำนวณจากชุดเทรนเท่านั้น ถ้าเอาชุดทดสอบมาเลือกค่านี้ ก็เท่ากับปรับโมเดลตาม
    # ชุดที่ใช้วัดผล ซึ่งเป็นการปนเปื้อนรูปหนึ่งและ Reviewer จับได้
    proba_train = forest.predict_proba(X_train[:, cols])[:, 1]
    benign_train = proba_train[y_train == 0]
    attack_train = proba_train[y_train == 1]
    benign_max = float(benign_train.max()) if benign_train.size else 0.0
    threshold_low = min(args.threshold, max(args.margin, benign_max + args.margin))

    print()
    print("--- เกณฑ์โหมดถูกโจมตีของตัวตรวจจับสองระดับ (คิดจากชุดเทรนเท่านั้น) ---")
    print(f"  คะแนนสูงสุดของแถวที่ไม่ใช่การโจมตี = {benign_max:.6f}")
    if attack_train.size:
        print(f"  คะแนนแถวการโจมตี: p05={np.percentile(attack_train, 5):.6f} "
              f"med={np.percentile(attack_train, 50):.6f} max={attack_train.max():.6f}")
    print(f"  margin ที่ใช้ = {args.margin:.6f}")
    print(f"  -> threshold_low = {threshold_low:.6f} (เกณฑ์ปกติ = {args.threshold:.6f})")
    if attack_train.size and threshold_low >= np.percentile(attack_train, 5):
        print("  [warn] threshold_low สูงกว่าเปอร์เซ็นไทล์ที่ 5 ของคะแนนการโจมตี "
              "-> โหมดถูกโจมตีจะยังพลาดผู้โจมตีที่คะแนนต่ำสุดอยู่")

    export_model(args.out, forest, args.threshold, threshold_low, feature_index=feature_index)
    print("เขียนสเปกโมเดลลง:", args.out)

    if X_test is not None:
        export_golden(args.golden, X_test, proba_test)
        print("เขียนชุด golden ลง:", args.golden)


if __name__ == "__main__":
    main()
