"""
Controlled CIC-IDS2017 9f Isolation Forest experiment:
  no transform vs log1p on ALL 9 features.

Strict split hygiene (zero window overlap across ALL 4 splits):
  - Outer hold-out val (20% of window groups, seed=42): UNTOUCHED until final one-shot report.
  - Remaining 80% training window groups split deterministically (seed=101) into:
      * fit_train (70% of train groups -> ~56% overall): benign-only scaler + IF fit
      * calib     (15% of train groups -> ~12% overall): benign-only threshold selection (<= 5% FPR)
      * tuning    (15% of train groups -> ~12% overall): pre-validation sanity check (benign + attacks)

Does NOT overwrite python/models/ or python/reports/models/.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

REPO = Path("/Users/shankarshivaramakrishnan/Downloads/KAIROS-main")
sys.path.insert(0, str(REPO / "python"))

from training.benchmark_cicids2017 import DATA_DIR, FEATURES_9F, _group_is_val, load_and_engineer_features

REPORT_OUT = REPO / "python" / "reports" / "if_log1p_experiment.json"

IF_PARAMS = {
    "n_estimators": 200,
    "contamination": 0.01,
    "max_samples": 1024,
    "random_state": 42,
    "bootstrap": False,
    "n_jobs": -1,
    "warm_start": False,
}


def _train_subsplit(group_key: str, seed: int = 101) -> str:
    digest = hashlib.blake2b(f"{seed}:{group_key}".encode("utf-8"), digest_size=8).digest()
    v = int.from_bytes(digest, "big") / float(1 << 64)
    if v < 0.70:
        return "fit_train"
    if v < 0.85:
        return "calib"
    return "tuning"


def _apply_transform(X: np.ndarray, use_log1p: bool) -> np.ndarray:
    if use_log1p:
        return np.log1p(np.maximum(X, 0.0))
    return X


def _per_label_stats(benign_raw: np.ndarray, attack_raw: np.ndarray, attack_labels: np.ndarray, thr_raw: float) -> dict:
    # Anomalous when raw_score < thr_raw (more negative = more anomalous)
    out = {}
    for lbl in sorted(np.unique(attack_labels)):
        mask = attack_labels == lbl
        r = attack_raw[mask]
        y = np.concatenate([np.zeros(len(benign_raw), dtype=np.int32), np.ones(int(mask.sum()), dtype=np.int32)])
        s = np.concatenate([-benign_raw, -r])
        out[str(lbl)] = {
            "support": int(mask.sum()),
            "detection_rate": round(float((r < thr_raw).mean()), 4),
            "roc_auc_vs_benign": round(float(roc_auc_score(y, s)), 4),
        }
    return out


def _binary_summary(benign_raw: np.ndarray, attack_raw: np.ndarray, thr_raw: float) -> dict:
    y = np.concatenate([np.zeros(len(benign_raw), dtype=np.int32), np.ones(len(attack_raw), dtype=np.int32)])
    pred = np.concatenate([(benign_raw < thr_raw).astype(np.int32), (attack_raw < thr_raw).astype(np.int32)])
    s = np.concatenate([-benign_raw, -attack_raw])
    cm = confusion_matrix(y, pred, labels=[0, 1]).tolist()
    return {
        "false_positive_rate": round(float((benign_raw < thr_raw).mean()), 4),
        "detection_rate": round(float((attack_raw < thr_raw).mean()), 4),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y, s)), 4),
        "pr_auc": round(float(average_precision_score(y, s)), 4),
        "confusion_matrix": {"labels": ["BENIGN", "ATTACK"], "matrix": cm},
    }


def run_variant(
    name: str,
    use_log1p: bool,
    X_fit_b: np.ndarray,
    X_calib_b: np.ndarray,
    X_tune_b: np.ndarray,
    X_tune_a: np.ndarray,
    lbl_tune_a: np.ndarray,
    X_val_b: np.ndarray,
    X_val_a: np.ndarray,
    lbl_val_a: np.ndarray,
    X_unseen: np.ndarray,
    lbl_unseen: np.ndarray,
) -> dict:
    t0 = time.perf_counter()

    # Exact same transform applied consistently to EVERY split
    scaler = StandardScaler()
    Z_fit_b = scaler.fit_transform(_apply_transform(X_fit_b, use_log1p))
    Z_calib_b = scaler.transform(_apply_transform(X_calib_b, use_log1p))
    Z_tune_b = scaler.transform(_apply_transform(X_tune_b, use_log1p))
    Z_tune_a = scaler.transform(_apply_transform(X_tune_a, use_log1p))
    Z_val_b = scaler.transform(_apply_transform(X_val_b, use_log1p))
    Z_val_a = scaler.transform(_apply_transform(X_val_a, use_log1p))
    Z_unseen = scaler.transform(_apply_transform(X_unseen, use_log1p))

    model = IsolationForest(**IF_PARAMS)
    model.fit(Z_fit_b)
    fit_s = round(time.perf_counter() - t0, 2)

    # Calibration split (benign only): choose threshold strictly guaranteeing <= 5% FPR
    r_calib_b = model.score_samples(Z_calib_b)
    thr_raw = float(np.quantile(r_calib_b, 0.05, method="lower"))
    calib_fpr = float((r_calib_b < thr_raw).mean())
    assert calib_fpr <= 0.05, f"Calibration FPR exceeded 5%: {calib_fpr}"

    # Check tuning split (pre-validation)
    r_tune_b = model.score_samples(Z_tune_b)
    r_tune_a = model.score_samples(Z_tune_a)
    tuning_metrics = _binary_summary(r_tune_b, r_tune_a, thr_raw)
    tuning_per_attack = _per_label_stats(r_tune_b, r_tune_a, lbl_tune_a, thr_raw)

    # ONE-SHOT validation report (plus unseen zero-day attacks)
    r_val_b = model.score_samples(Z_val_b)
    r_val_a = model.score_samples(Z_val_a)
    r_unseen = model.score_samples(Z_unseen)

    val_metrics = _binary_summary(r_val_b, r_val_a, thr_raw)
    val_per_attack = _per_label_stats(r_val_b, r_val_a, lbl_val_a, thr_raw)
    unseen_overall = _binary_summary(r_val_b, r_unseen, thr_raw)
    unseen_per_attack = _per_label_stats(r_val_b, r_unseen, lbl_unseen, thr_raw)

    # Measure artifact size & single-row scoring latency (temp dir only)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "if.pkl"
        joblib.dump(model, p)
        size_mb = round(p.stat().st_size / (1024 * 1024), 4)

    sample_row = Z_val_b[:1]
    for _ in range(10):
        model.score_samples(sample_row)
    lats = []
    for _ in range(200):
        s0 = time.perf_counter()
        model.score_samples(sample_row)
        lats.append((time.perf_counter() - s0) * 1000.0)
    lat_arr = np.array(lats)

    result = {
        "variant": name,
        "use_log1p": use_log1p,
        "if_params": IF_PARAMS,
        "fit_time_s": fit_s,
        "artifact_size_mb": size_mb,
        "latency_ms": {
            "median_ms": round(float(np.median(lat_arr)), 4),
            "p95_ms": round(float(np.percentile(lat_arr, 95)), 4),
            "p99_ms": round(float(np.percentile(lat_arr, 99)), 4),
        },
        "calibration": {
            "target_max_fpr": 0.05,
            "threshold_raw_score": round(thr_raw, 6),
            "score_median_calib": round(float(np.median(r_calib_b)), 6),
            "calib_benign_fpr": round(calib_fpr, 4),
            "rule": "predicted_anomaly = (raw_score < threshold_raw_score)",
        },
        "tuning_split": {
            **tuning_metrics,
            "per_attack": tuning_per_attack,
        },
        "validation_split_one_shot": {
            **val_metrics,
            "per_attack": val_per_attack,
            "unseen_zero_day_overall": unseen_overall,
            "unseen_zero_day_per_attack": unseen_per_attack,
        },
    }
    print(
        f"[{name}] fit={fit_s}s size={size_mb}MB lat={result['latency_ms']['median_ms']}ms "
        f"| calib_FPR={calib_fpr:.4f} (thr={thr_raw:.6f}) "
        f"| TUNE FPR={tuning_metrics['false_positive_rate']:.4f} DR={tuning_metrics['detection_rate']:.4f} AUC={tuning_metrics['roc_auc']:.4f} "
        f"| VAL FPR={val_metrics['false_positive_rate']:.4f} DR={val_metrics['detection_rate']:.4f} AUC={val_metrics['roc_auc']:.4f} PR-AUC={val_metrics['pr_auc']:.4f} "
        f"| UNSEEN DR={unseen_overall['detection_rate']:.4f} AUC={unseen_overall['roc_auc']:.4f}"
    )
    return result


def main():
    t_start = time.perf_counter()
    print("[exp] Loading CIC-IDS2017 TrafficLabelling 9f data...")
    known_df, unseen_df, _ = load_and_engineer_features(DATA_DIR)

    # Exact same outer 80/20 group split (seed=42)
    unique_groups = known_df["window_group"].unique()
    val_groups = {g for g in unique_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
    train_groups = [g for g in unique_groups if g not in val_groups]

    # Carve fit_train / calib / tuning out of train_groups ONLY (seed=101)
    fit_groups = set()
    calib_groups = set()
    tuning_groups = set()
    for g in train_groups:
        role = _train_subsplit(g, seed=101)
        if role == "fit_train":
            fit_groups.add(g)
        elif role == "calib":
            calib_groups.add(g)
        else:
            tuning_groups.add(g)

    # Verify ZERO window overlap across ALL 4 splits
    assert len(fit_groups & calib_groups) == 0
    assert len(fit_groups & tuning_groups) == 0
    assert len(calib_groups & tuning_groups) == 0
    assert len(fit_groups & val_groups) == 0
    assert len(calib_groups & val_groups) == 0
    assert len(tuning_groups & val_groups) == 0

    wg = known_df["window_group"]
    lbl = known_df["true_label"]

    fit_b = known_df.loc[wg.isin(fit_groups) & (lbl == "BENIGN")]
    calib_b = known_df.loc[wg.isin(calib_groups) & (lbl == "BENIGN")]
    tune_b = known_df.loc[wg.isin(tuning_groups) & (lbl == "BENIGN")]
    tune_a = known_df.loc[wg.isin(tuning_groups) & (lbl != "BENIGN")]
    val_b = known_df.loc[wg.isin(val_groups) & (lbl == "BENIGN")]
    val_a = known_df.loc[wg.isin(val_groups) & (lbl != "BENIGN")]

    split_counts = {
        "fit_train_windows": len(fit_groups),
        "fit_train_benign_rows": int(len(fit_b)),
        "calib_windows": len(calib_groups),
        "calib_benign_rows": int(len(calib_b)),
        "tuning_windows": len(tuning_groups),
        "tuning_benign_rows": int(len(tune_b)),
        "tuning_attack_rows": int(len(tune_a)),
        "tuning_attack_counts": {k: int(v) for k, v in tune_a["true_label"].value_counts().to_dict().items()},
        "val_windows": len(val_groups),
        "val_benign_rows": int(len(val_b)),
        "val_attack_rows": int(len(val_a)),
        "val_attack_counts": {k: int(v) for k, v in val_a["true_label"].value_counts().to_dict().items()},
        "unseen_zero_day_rows": int(len(unseen_df)),
        "unseen_counts": {k: int(v) for k, v in unseen_df["true_label"].value_counts().to_dict().items()},
        "all_four_splits_zero_window_overlap": True,
    }
    print("[exp] Split counts:", json.dumps(split_counts, indent=2))

    X_fit_b = fit_b[FEATURES_9F].to_numpy(dtype=np.float64)
    X_calib_b = calib_b[FEATURES_9F].to_numpy(dtype=np.float64)
    X_tune_b = tune_b[FEATURES_9F].to_numpy(dtype=np.float64)
    X_tune_a = tune_a[FEATURES_9F].to_numpy(dtype=np.float64)
    lbl_tune_a = tune_a["true_label"].to_numpy()
    X_val_b = val_b[FEATURES_9F].to_numpy(dtype=np.float64)
    X_val_a = val_a[FEATURES_9F].to_numpy(dtype=np.float64)
    lbl_val_a = val_a["true_label"].to_numpy()
    X_unseen = unseen_df[FEATURES_9F].to_numpy(dtype=np.float64)
    lbl_unseen = unseen_df["true_label"].to_numpy()

    res_raw = run_variant(
        "no_transform", False, X_fit_b, X_calib_b, X_tune_b, X_tune_a, lbl_tune_a, X_val_b, X_val_a, lbl_val_a, X_unseen, lbl_unseen
    )
    res_log = run_variant(
        "log1p_all_9f", True, X_fit_b, X_calib_b, X_tune_b, X_tune_a, lbl_tune_a, X_val_b, X_val_a, lbl_val_a, X_unseen, lbl_unseen
    )

    rv = res_raw["validation_split_one_shot"]
    lv = res_log["validation_split_one_shot"]
    delta = {
        "val_false_positive_rate": round(lv["false_positive_rate"] - rv["false_positive_rate"], 4),
        "val_detection_rate": round(lv["detection_rate"] - rv["detection_rate"], 4),
        "val_f1": round(lv["f1"] - rv["f1"], 4),
        "val_roc_auc": round(lv["roc_auc"] - rv["roc_auc"], 4),
        "val_pr_auc": round(lv["pr_auc"] - rv["pr_auc"], 4),
        "unseen_detection_rate": round(lv["unseen_zero_day_overall"]["detection_rate"] - rv["unseen_zero_day_overall"]["detection_rate"], 4),
        "unseen_roc_auc": round(lv["unseen_zero_day_overall"]["roc_auc"] - rv["unseen_zero_day_overall"]["roc_auc"], 4),
    }

    report = {
        "experiment": "cicids2017_9f_if_log1p_vs_raw",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runtime_seconds": round(time.perf_counter() - t_start, 2),
        "live_models_modified": False,
        "features": FEATURES_9F,
        "split_summary": split_counts,
        "variants": {
            "no_transform": res_raw,
            "log1p_all_9f": res_log,
        },
        "delta_log1p_minus_raw": delta,
    }

    REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[exp] Saved report to {REPORT_OUT}")
    print("[exp] Full delta (log1p - raw):", json.dumps(delta, indent=2))


if __name__ == "__main__":
    main()
