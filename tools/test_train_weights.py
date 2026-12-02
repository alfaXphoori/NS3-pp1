#!/usr/bin/env python3
"""
test_train_weights.py - เทสต์ส่วน IPW และ feature ย่อยของ train_ids_model.py (paper 2 spec §4.3, §4.5)

ไม่มี pytest ใน ns3_container จึงเป็นสคริปต์ assert ธรรมดา รัน:
    python3 tools/test_train_weights.py
"""
import os
import sys
import tempfile

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import train_ids_model as t  # noqa: E402


def row(label, p=1.0, treated=0, score=-1.0, seed=1):
    r = {name: "1.0" for name in t.FEATURE_NAMES}
    r.update({"label": str(label), "propensity": str(p), "treated": str(treated),
              "score": str(score), "seed": str(seed)})
    return r


def test_none_keeps_all():
    rows = [row(0), row(1, p=0.0)]
    kept, w = t.compute_weights(rows, "none", 20.0)
    assert kept == rows and w is None


def test_ipw_all_one_is_exactly_one():
    rows = [row(0), row(0), row(1)]
    kept, w = t.compute_weights(rows, "ipw", 20.0)
    assert len(kept) == 3
    assert w.tolist() == [1.0, 1.0, 1.0], w


def test_ipw_drops_zero_clips_and_normalizes_per_class():
    rows = [row(0, p=1.0), row(0, p=0.01), row(0, p=0.0), row(1, p=1.0), row(1, p=0.1)]
    kept, w = t.compute_weights(rows, "ipw", 20.0)
    assert len(kept) == 4  # ตัดแถว p=0
    y = np.array([int(r["label"]) for r in kept])
    # benign: raw = [1, 20 (clip จาก 100)] -> คูณ 2/21
    assert np.allclose(w[y == 0], [2 / 21, 40 / 21])
    # attack: raw = [1, 10] -> คูณ 2/11
    assert np.allclose(w[y == 1], [2 / 11, 20 / 11])
    for c in (0, 1):
        assert np.isclose(w[y == c].sum(), (y == c).sum())


def test_est_drops_treated_and_uses_score():
    rows = [row(0, treated=0, score=0.5), row(0, treated=1, score=0.9), row(1, treated=0, score=-1.0),
            row(1, treated=0, score=0.99)]
    kept, w = t.compute_weights(rows, "est", 20.0)
    assert len(kept) == 3
    y = np.array([int(r["label"]) for r in kept])
    # attack: score -1 -> p̂=0 -> raw 1; score 0.99 -> clip 0.95 -> raw 20 -> คูณ 2/21
    assert np.allclose(w[y == 1], [2 / 21, 40 / 21])
    assert np.allclose(w[y == 0], [1.0])


def test_ess():
    assert np.isclose(t.effective_sample_size(np.ones(10)), 10.0)
    assert np.isclose(t.effective_sample_size(np.array([1.0, 0.0])), 1.0)


def test_check_classes_rejects_missing_class():
    try:
        t.check_classes(np.array([0] * 50 + [1] * 3), 20)
    except SystemExit as e:
        assert "label=1" in str(e), str(e)
    else:
        raise AssertionError("ต้อง exit เมื่อ class 1 เหลือ 3 แถว")
    t.check_classes(np.array([0] * 50 + [1] * 30), 20)  # ต้องไม่ exit


def test_export_remaps_feature_index():
    from sklearn.ensemble import RandomForestClassifier
    rng = np.random.default_rng(1)
    subset = ["mean_pkt_size", "share_of_total"]
    idx = [t.FEATURE_NAMES.index(f) for f in subset]
    X = rng.normal(size=(200, 2))
    y = (X[:, 1] > 0).astype(int)
    forest = RandomForestClassifier(n_estimators=3, max_depth=3, random_state=1).fit(X, y)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "m.txt")
        t.export_model(path, forest, 0.5, 0.3, feature_index=idx)
        used = set()
        for line in open(path, encoding="utf-8"):
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "node" and parts[2] == "split":
                used.add(int(parts[3]))
        assert used and used <= set(idx), used
        head = open(path, encoding="utf-8").read().splitlines()[1]
        assert head == "features: " + ",".join(t.FEATURE_NAMES)


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print("FAIL", name, repr(e))
    sys.exit(1 if failed else 0)
