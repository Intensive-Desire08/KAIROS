"""
Reproducible real-world CIC-IDS2017 (TrafficLabelling) benchmark for KAIROS.

Design principles:
  - ZERO imputation: evaluates ONLY the 9 genuine KAIROS features derivable
    from UNB's 85-column TrafficLabelling CSVs (excludes packet_size_entropy,
    packet_iat_entropy, and failed_logins, which are absent from these CSVs).
  - ZERO IP/timestamp leakage: Source IP, Destination IP, Destination Port, and
    Timestamp are used ONLY to compute 1-minute window aggregates
    (destination_diversity, port_spread_count) and the group-split key, then
    dropped before model fitting.
  - ZERO train/val window leakage: 80/20 split is grouped by
    (day_file, Source IP, minute_bucket) strictly BEFORE fitting StandardScaler,
    IsolationForest, or XGBClassifier.
  - Leaves python/models/ completely untouched (live 12-feature Gateway models
    are preserved).
  - Saves:
      * python/reports/models/{6f,9f}/{isolation_forest.pkl,xgboost_model.ubj,scaler.pkl}
      * python/reports/predictions.csv
      * python/reports/results_summary.json
      * python/reports/cicids2017_benchmark.json

Usage:
    python/.venv/bin/python python/training/benchmark_cicids2017.py
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import resource
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ml_service.config import get_thresholds  # noqa: E402
from ml_service.constants import XGB_CLASSES  # noqa: E402
from training.evaluate import measure_latency_ms  # noqa: E402

DATA_DIR = ROOT / "data" / "TrafficLabelling "
REPORTS_DIR = ROOT / "reports"
MODELS_OUT_DIR = REPORTS_DIR / "models"
PREDICTIONS_CSV_PATH = REPORTS_DIR / "predictions.csv"
BENCHMARK_JSON_PATH = REPORTS_DIR / "cicids2017_benchmark.json"
SUMMARY_JSON_PATH = REPORTS_DIR / "results_summary.json"

REQUIRED_COLUMNS = [
    "Source IP",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Packets/s",
    "Average Packet Size",
    "Label",
]

FEATURES_6F = [
    "data_length",
    "packet_rate",
    "avg_packet_size",
    "session_duration",
    "total_packets",
    "bidirectional_byte_ratio",
]

FEATURES_9F = [
    "data_length",
    "protocol_encoded",
    "packet_rate",
    "avg_packet_size",
    "destination_diversity",
    "session_duration",
    "total_packets",
    "port_spread_count",
    "bidirectional_byte_ratio",
]

MISSING_FEATURES = [
    "packet_size_entropy",
    "packet_iat_entropy",
    "failed_logins",
]

# CIC-IDS2017 Protocol numeric code -> KAIROS encoding (websocket=0, tcp=1, udp=2, icmp/other=3)
PROTO_MAP = {6: 1, 17: 2, 0: 3}

IF_PARAMS = {
    "n_estimators": 100,
    "contamination": 0.01,
    "max_samples": "auto",
    "random_state": 42,
    "bootstrap": False,
    "n_jobs": -1,
    "warm_start": False,
}

XGB_PARAMS = {
    "n_estimators": 100,
    "max_depth": 6,
    "learning_rate": 0.1,
    "objective": "multi:softprob",
    "num_class": len(XGB_CLASSES),
    "eval_metric": "mlogloss",
    "random_state": 42,
    "n_jobs": -1,
}

# Rule-based fallback thresholds matching ml_service/constants.py
DOS_RATE_THRESHOLD = 1000.0
PORTSCAN_DIVERSITY_THRESHOLD = 50.0
LABEL_ACTIVATION_THRESHOLD = 0.50


def get_peak_rss_mb() -> Tuple[int, float]:
    """Return (raw ru_maxrss, peak RSS in MiB). macOS reports bytes; Linux reports KiB."""
    raw = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if sys.platform == "darwin":
        return raw, round(raw / (1024.0 * 1024.0), 2)
    return raw, round(raw / 1024.0, 2)


def normalize_label(raw: str) -> Tuple[str, bool]:
    """
    Map raw CIC-IDS2017 label string to (mapped_label, is_known_class).
    Handles the non-UTF-8 en-dash byte (\\x96) present in Web Attack labels.
    """
    text = str(raw).strip()
    upper = text.upper()
    if upper == "BENIGN":
        return "BENIGN", True
    if "DOS" in upper or "DDOS" in upper:
        return "DOS", True
    if "PORTSCAN" in upper:
        return "PORT_SCAN", True
    if "PATATOR" in upper or "BRUTE FORCE" in upper or "BRUTE_FORCE" in upper:
        return "BRUTE_FORCE", True
    cleaned = text.replace("\x96", "-").replace("  ", " ").strip()
    return cleaned, False


def _group_is_val(group_key: str, val_fraction: float = 0.20, seed: int = 42) -> bool:
    digest = hashlib.blake2b(f"{seed}:{group_key}".encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "big") / float(1 << 64)
    return value < val_fraction


def scores_to_levels(scores: np.ndarray, thresholds: Dict[str, float]) -> np.ndarray:
    """
    Vectorized equivalent of ml_service.model.map_score_to_level().
    Each threshold is an inclusive upper bound (`<=`), matching Section 8.2.
    """
    g = float(thresholds.get("green", 0.25))
    y = float(thresholds.get("yellow", 0.50))
    o = float(thresholds.get("orange", 0.75))
    return np.where(
        scores <= g,
        "green",
        np.where(scores <= y, "yellow", np.where(scores <= o, "orange", "red")),
    )


def compute_binary_metrics(y_true_bin: np.ndarray, y_pred_bin: np.ndarray) -> dict:
    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).tolist()
    return {
        "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 4),
        "confusion_matrix": {"labels": ["BENIGN", "ATTACK"], "matrix": cm},
    }


def load_and_engineer_features(data_dir: Path = DATA_DIR) -> Tuple[pd.DataFrame, pd.DataFrame, dict]:
    """
    Load all 8 TrafficLabelling CSVs, clean bad rows, compute 1-minute window
    features (destination_diversity, port_spread_count), drop raw IPs/timestamps,
    retain source_file for per-file reporting & predictions.csv, and split known
    classes vs unseen zero-day attacks.
    """
    files = sorted(glob.glob(str(data_dir / "*.csv")))
    if not files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")

    stats = {
        "files": [],
        "raw_non_blank_rows": 0,
        "blank_rows_dropped": 0,
        "bad_numeric_or_inf_dropped": 0,
        "negative_duration_or_rate_dropped": 0,
        "unmapped_protocol_dropped": 0,
        "raw_label_counts": {},
    }

    chunks: List[pd.DataFrame] = []
    for fpath in files:
        fname = os.path.basename(fpath)
        df = pd.read_csv(
            fpath,
            encoding="latin1",
            low_memory=False,
            usecols=lambda c: c.strip() in REQUIRED_COLUMNS,
        )
        df.columns = [c.strip() for c in df.columns]

        blank_count = int(df.isna().all(axis=1).sum())
        df = df.dropna(how="all").copy()
        n_non_blank = len(df)
        stats["blank_rows_dropped"] += blank_count
        stats["raw_non_blank_rows"] += n_non_blank

        parsed_ts = pd.to_datetime(
            df["Timestamp"].astype(str).str.strip(),
            dayfirst=True,
            format="mixed",
            errors="coerce",
        )
        minute_bucket = parsed_ts.dt.floor("min").dt.strftime("%Y-%m-%d %H:%M")

        num_cols = [
            "Destination Port",
            "Protocol",
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
            "Flow Packets/s",
            "Average Packet Size",
        ]
        for col in num_cols:
            df[col] = pd.to_numeric(df[col], errors="coerce")

        df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)
        bad_mask = (
            df[num_cols].isna().any(axis=1)
            | parsed_ts.isna()
            | df["Source IP"].isna()
            | df["Destination IP"].isna()
            | df["Label"].isna()
        )
        n_bad = int(bad_mask.sum())
        stats["bad_numeric_or_inf_dropped"] += n_bad
        df = df.loc[~bad_mask].copy()
        minute_bucket = minute_bucket.loc[~bad_mask]

        neg_mask = (df["Flow Duration"] < 0) | (df["Flow Packets/s"] < 0)
        n_neg = int(neg_mask.sum())
        stats["negative_duration_or_rate_dropped"] += n_neg
        df = df.loc[~neg_mask].copy()
        minute_bucket = minute_bucket.loc[~neg_mask]

        proto_int = df["Protocol"].astype(int)
        mapped_proto = proto_int.map(PROTO_MAP)
        unmapped_proto = mapped_proto.isna()
        stats["unmapped_protocol_dropped"] += int(unmapped_proto.sum())
        df = df.loc[~unmapped_proto].copy()
        minute_bucket = minute_bucket.loc[~unmapped_proto]
        mapped_proto = mapped_proto.loc[~unmapped_proto].astype(np.int32)

        src_ip = df["Source IP"].astype(str).str.strip()
        dst_ip = df["Destination IP"].astype(str).str.strip()
        dst_port = df["Destination Port"].astype(int)
        window_group = fname + "|" + src_ip + "|" + minute_bucket

        win_df = pd.DataFrame(
            {"window_group": window_group, "dst_ip": dst_ip, "dst_port": dst_port}
        )
        win_agg = win_df.groupby("window_group", sort=False).agg(
            destination_diversity=("dst_ip", "nunique"),
            port_spread_count=("dst_port", "nunique"),
        )
        dest_div = window_group.map(win_agg["destination_diversity"]).to_numpy(dtype=np.float64)
        port_spread = window_group.map(win_agg["port_spread_count"]).to_numpy(dtype=np.float64)

        fwd_bytes = df["Total Length of Fwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
        bwd_bytes = df["Total Length of Bwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
        with np.errstate(divide="ignore", invalid="ignore"):
            bidir_ratio = np.where(
                bwd_bytes > 0,
                fwd_bytes / bwd_bytes,
                np.where(fwd_bytes > 0, np.minimum(fwd_bytes, 100.0), 1.0),
            )

        raw_labels = df["Label"].astype(str).str.strip()
        for k, v in raw_labels.value_counts().to_dict().items():
            clean_k = k.replace("\x96", "-")
            stats["raw_label_counts"][clean_k] = stats["raw_label_counts"].get(clean_k, 0) + int(v)

        mapped = [normalize_label(lbl) for lbl in raw_labels.tolist()]
        mapped_labels = [m[0] for m in mapped]
        is_known = [m[1] for m in mapped]

        out = pd.DataFrame(
            {
                "data_length": np.clip(fwd_bytes + bwd_bytes, 0.0, 65535.0),
                "protocol_encoded": mapped_proto.to_numpy(dtype=np.float64),
                "packet_rate": df["Flow Packets/s"].to_numpy(dtype=np.float64),
                "avg_packet_size": np.clip(df["Average Packet Size"].to_numpy(dtype=np.float64), 0.0, 65535.0),
                "destination_diversity": np.clip(dest_div, 0.0, 255.0),
                "session_duration": np.clip(df["Flow Duration"].to_numpy(dtype=np.float64) / 1e6, 0.0, 3600.0),
                "total_packets": np.clip(
                    df["Total Fwd Packets"].to_numpy(dtype=np.float64)
                    + df["Total Backward Packets"].to_numpy(dtype=np.float64),
                    0.0,
                    None,
                ),
                "port_spread_count": np.clip(port_spread, 0.0, 65535.0),
                "bidirectional_byte_ratio": np.clip(bidir_ratio, 0.0, 100.0),
                "true_label": mapped_labels,
                "is_known": is_known,
                "window_group": window_group.to_numpy(),
                "source_file": fname,
            }
        )

        assert not any(c in out.columns for c in ["Source IP", "Destination IP", "Timestamp", "Flow ID"])
        chunks.append(out)
        stats["files"].append(
            {
                "file": fname,
                "non_blank_rows": n_non_blank,
                "blank_rows_dropped": blank_count,
                "retained_rows": len(out),
            }
        )
        print(f"[load] {fname}: retained={len(out):,} (blank={blank_count:,}, bad={n_bad:,}, neg={n_neg:,})")

    full = pd.concat(chunks, ignore_index=True)
    del chunks

    before_dedup = len(full)
    full = full.drop_duplicates(subset=FEATURES_9F + ["true_label"]).reset_index(drop=True)
    stats["duplicates_dropped"] = int(before_dedup - len(full))
    stats["total_retained_after_dedup"] = int(len(full))

    known_df = full.loc[full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    unseen_df = full.loc[~full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)

    stats["known_label_counts"] = {k: int(v) for k, v in known_df["true_label"].value_counts().to_dict().items()}
    stats["unseen_label_counts"] = {k: int(v) for k, v in unseen_df["true_label"].value_counts().to_dict().items()}
    return known_df, unseen_df, stats


def calibrate_scores(raw_scores: np.ndarray, floor_percentile: float = 0.05) -> Tuple[float, float]:
    return float(np.median(raw_scores)), float(np.percentile(raw_scores, floor_percentile))


def raw_to_threat_score(raw_scores: np.ndarray, median: float, floor: float) -> np.ndarray:
    spread = median - floor
    if spread <= 1e-9:
        return np.where(raw_scores < median, 1.0, 0.0)
    return np.clip((median - raw_scores) / spread, 0.0, 1.0)


def run_feature_set_experiment(
    short_tag: str,
    name: str,
    features: Sequence[str],
    train_known: pd.DataFrame,
    val_known: pd.DataFrame,
    unseen_df: pd.DataFrame,
    level_thresholds: Dict[str, float],
    csv_first_write: bool,
    include_latency: bool = True,
) -> dict:
    cols = list(features)
    train_benign = train_known.loc[train_known["true_label"] == "BENIGN"]
    val_benign = val_known.loc[val_known["true_label"] == "BENIGN"]
    val_attacks = val_known.loc[val_known["true_label"] != "BENIGN"]

    # Strict ordering: fit scaler ONLY on benign training flows
    scaler = StandardScaler()
    X_train_benign = scaler.fit_transform(train_benign[cols].to_numpy(dtype=np.float64))
    X_train_all = scaler.transform(train_known[cols].to_numpy(dtype=np.float64))
    X_val_benign = scaler.transform(val_benign[cols].to_numpy(dtype=np.float64))
    X_val_attacks = scaler.transform(val_attacks[cols].to_numpy(dtype=np.float64))
    X_val_all = scaler.transform(val_known[cols].to_numpy(dtype=np.float64))
    X_unseen = scaler.transform(unseen_df[cols].to_numpy(dtype=np.float64)) if len(unseen_df) else None

    # 1. Isolation Forest (unsupervised, benign-only)
    t0 = time.perf_counter()
    if_model = IsolationForest(**IF_PARAMS)
    if_model.fit(X_train_benign)
    if_train_s = round(time.perf_counter() - t0, 2)

    train_benign_raw = if_model.score_samples(X_train_benign)
    score_median, score_floor_p005 = calibrate_scores(train_benign_raw, floor_percentile=0.05)
    _, score_floor_p01 = calibrate_scores(train_benign_raw, floor_percentile=1.0)

    val_benign_raw = if_model.score_samples(X_val_benign)
    val_attacks_raw = if_model.score_samples(X_val_attacks)

    y_bin_ba = np.concatenate([np.zeros(len(val_benign_raw), dtype=np.int32), np.ones(len(val_attacks_raw), dtype=np.int32)])
    anom_score_ba = np.concatenate([-val_benign_raw, -val_attacks_raw])
    if_roc_auc = float(roc_auc_score(y_bin_ba, anom_score_ba))
    if_pr_auc = float(average_precision_score(y_bin_ba, anom_score_ba))

    ts_benign_p005 = raw_to_threat_score(val_benign_raw, score_median, score_floor_p005)
    ts_attacks_p005 = raw_to_threat_score(val_attacks_raw, score_median, score_floor_p005)
    pred_bin_p005 = np.concatenate([(ts_benign_p005 > 0.50).astype(np.int32), (ts_attacks_p005 > 0.50).astype(np.int32)])
    if_bin_p005 = compute_binary_metrics(y_bin_ba, pred_bin_p005)

    ts_benign_p01 = raw_to_threat_score(val_benign_raw, score_median, score_floor_p01)
    ts_attacks_p01 = raw_to_threat_score(val_attacks_raw, score_median, score_floor_p01)
    pred_bin_p01 = np.concatenate([(ts_benign_p01 > 0.50).astype(np.int32), (ts_attacks_p01 > 0.50).astype(np.int32)])
    if_bin_p01 = compute_binary_metrics(y_bin_ba, pred_bin_p01)

    if_per_attack: Dict[str, dict] = {}
    attack_labels_arr = val_attacks["true_label"].to_numpy()
    for lbl in ["DOS", "BRUTE_FORCE", "PORT_SCAN"]:
        mask = attack_labels_arr == lbl
        if mask.any():
            if_per_attack[lbl] = {
                "support": int(mask.sum()),
                "detection_rate_at_0.5_p005": round(float((ts_attacks_p005[mask] > 0.50).mean()), 4),
                "detection_rate_at_0.5_p01": round(float((ts_attacks_p01[mask] > 0.50).mean()), 4),
                "roc_auc_vs_benign": round(
                    float(
                        roc_auc_score(
                            np.concatenate([np.zeros(len(val_benign_raw)), np.ones(int(mask.sum()))]),
                            np.concatenate([-val_benign_raw, -val_attacks_raw[mask]]),
                        )
                    ),
                    4,
                ),
            }

    if_unseen: Dict[str, dict] = {}
    unseen_raw = None
    if X_unseen is not None and len(unseen_df):
        unseen_raw = if_model.score_samples(X_unseen)
        ts_unseen = raw_to_threat_score(unseen_raw, score_median, score_floor_p005)
        ts_unseen_p01 = raw_to_threat_score(unseen_raw, score_median, score_floor_p01)
        unseen_labels = unseen_df["true_label"].to_numpy()
        if_unseen["ALL_UNSEEN"] = {
            "support": int(len(unseen_df)),
            "detection_rate_at_0.5_p005": round(float((ts_unseen > 0.50).mean()), 4),
            "detection_rate_at_0.5_p01": round(float((ts_unseen_p01 > 0.50).mean()), 4),
            "roc_auc_vs_benign": round(
                float(
                    roc_auc_score(
                        np.concatenate([np.zeros(len(val_benign_raw)), np.ones(len(unseen_raw))]),
                        np.concatenate([-val_benign_raw, -unseen_raw]),
                    )
                ),
                4,
            ),
        }
        for lbl in sorted(np.unique(unseen_labels)):
            mask = unseen_labels == lbl
            if_unseen[lbl] = {
                "support": int(mask.sum()),
                "detection_rate_at_0.5_p005": round(float((ts_unseen[mask] > 0.50).mean()), 4),
                "detection_rate_at_0.5_p01": round(float((ts_unseen_p01[mask] > 0.50).mean()), 4),
                "roc_auc_vs_benign": round(
                    float(
                        roc_auc_score(
                            np.concatenate([np.zeros(len(val_benign_raw)), np.ones(int(mask.sum()))]),
                            np.concatenate([-val_benign_raw, -unseen_raw[mask]]),
                        )
                    ),
                    4,
                ),
            }

    if_metrics = {
        "feature_count": len(cols),
        "train_time_s": if_train_s,
        "roc_auc": round(if_roc_auc, 4),
        "pr_auc": round(if_pr_auc, 4),
        "precision": if_bin_p005["precision"],
        "recall": if_bin_p005["recall"],
        "f1": if_bin_p005["f1"],
        "confusion_matrix": if_bin_p005["confusion_matrix"],
        "calibration_p005": {
            "score_median": round(score_median, 6),
            "score_floor": round(score_floor_p005, 6),
            "false_positive_rate": round(float((ts_benign_p005 > 0.50).mean()), 4),
            "detection_rate": round(float((ts_attacks_p005 > 0.50).mean()), 4),
            **if_bin_p005,
        },
        "calibration_p01": {
            "score_median": round(score_median, 6),
            "score_floor": round(score_floor_p01, 6),
            "false_positive_rate": round(float((ts_benign_p01 > 0.50).mean()), 4),
            "detection_rate": round(float((ts_attacks_p01 > 0.50).mean()), 4),
            **if_bin_p01,
        },
        "per_attack": if_per_attack,
        "unseen_zero_day": if_unseen,
    }

    # 2. XGBoost (supervised 4-class)
    label_to_idx = {c: i for i, c in enumerate(XGB_CLASSES)}
    y_train = np.array([label_to_idx[c] for c in train_known["true_label"].tolist()], dtype=np.int32)
    y_val = np.array([label_to_idx[c] for c in val_known["true_label"].tolist()], dtype=np.int32)

    t0 = time.perf_counter()
    xgb_model = XGBClassifier(**XGB_PARAMS)
    xgb_model.fit(X_train_all, y_train)
    xgb_train_s = round(time.perf_counter() - t0, 2)

    y_proba = xgb_model.predict_proba(X_val_all)
    y_pred = np.argmax(y_proba, axis=1)
    max_probs = y_proba[np.arange(len(y_proba)), y_pred]

    labels_idx = list(range(len(XGB_CLASSES)))
    prec_per = precision_score(y_val, y_pred, labels=labels_idx, average=None, zero_division=0)
    rec_per = recall_score(y_val, y_pred, labels=labels_idx, average=None, zero_division=0)
    f1_per = f1_score(y_val, y_pred, labels=labels_idx, average=None, zero_division=0)
    cm = confusion_matrix(y_val, y_pred, labels=labels_idx).tolist()

    benign_idx = label_to_idx["BENIGN"]
    benign_mask = y_val == benign_idx
    attack_mask = ~benign_mask

    xgb_roc_auc_ovr_macro = float(roc_auc_score(y_val, y_proba, multi_class="ovr", average="macro"))
    xgb_roc_auc_ovr_weighted = float(roc_auc_score(y_val, y_proba, multi_class="ovr", average="weighted"))
    xgb_roc_auc_binary = float(roc_auc_score(attack_mask.astype(np.int32), 1.0 - y_proba[:, benign_idx]))

    xgb_metrics = {
        "feature_count": len(cols),
        "train_time_s": xgb_train_s,
        "accuracy": round(float(accuracy_score(y_val, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_val, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_val, y_pred, average="weighted", zero_division=0)), 4),
        "roc_auc": round(xgb_roc_auc_ovr_macro, 4),
        "roc_auc_ovr_macro": round(xgb_roc_auc_ovr_macro, 4),
        "roc_auc_ovr_weighted": round(xgb_roc_auc_ovr_weighted, 4),
        "roc_auc_binary_attack_vs_benign": round(xgb_roc_auc_binary, 4),
        "false_positive_rate": round(float((y_pred[benign_mask] != benign_idx).mean()), 4),
        "attack_detection_rate": round(float((y_pred[attack_mask] != benign_idx).mean()), 4),
        "per_class": {
            cls: {
                "precision": round(float(prec_per[i]), 4),
                "recall": round(float(rec_per[i]), 4),
                "f1": round(float(f1_per[i]), 4),
                "support": int((y_val == i).sum()),
            }
            for i, cls in enumerate(XGB_CLASSES)
        },
        "confusion_matrix": {"labels": list(XGB_CLASSES), "matrix": cm},
    }

    # 3. Vectorized Hybrid (IF + XGBoost + available rule fallback: DOS & PORT_SCAN only)
    all_raw = if_model.score_samples(X_val_all)
    if_ts_all = raw_to_threat_score(all_raw, score_median, score_floor_p005)
    if_anom_val = (if_ts_all > 0.50).astype(np.int32)
    is_xgb_attack = y_pred != benign_idx
    high_conf_xgb_attack = is_xgb_attack & (max_probs > 0.80)
    hybrid_ts = np.where(high_conf_xgb_attack, np.maximum(if_ts_all, max_probs), if_ts_all)
    hybrid_levels = scores_to_levels(hybrid_ts, level_thresholds)

    rule_label_idx = np.full(len(val_known), -1, dtype=np.int32)
    pkt_rate_all = val_known["packet_rate"].to_numpy(dtype=np.float64)
    rule_label_idx[pkt_rate_all > DOS_RATE_THRESHOLD] = label_to_idx["DOS"]
    if "destination_diversity" in cols:
        div_all = val_known["destination_diversity"].to_numpy(dtype=np.float64)
        mask_ps = (rule_label_idx == -1) & (div_all > PORTSCAN_DIVERSITY_THRESHOLD)
        rule_label_idx[mask_ps] = label_to_idx["PORT_SCAN"]
    rule_label_idx[if_ts_all <= LABEL_ACTIVATION_THRESHOLD] = -1

    final_label_idx = np.where(
        max_probs > 0.50,
        np.where(
            y_pred == benign_idx,
            -1,
            np.where(
                max_probs > 0.80,
                y_pred,
                np.where(if_ts_all < 0.25, -1, y_pred),
            ),
        ),
        rule_label_idx,
    )
    idx_to_label = np.array([""] + list(XGB_CLASSES), dtype=object)
    final_label_str = idx_to_label[final_label_idx + 1]

    hybrid_bin_true = attack_mask.astype(np.int32)
    hybrid_bin_pred = (hybrid_ts > 0.50).astype(np.int32)
    hybrid_bin_metrics = compute_binary_metrics(hybrid_bin_true, hybrid_bin_pred)
    hybrid_roc_auc = float(roc_auc_score(hybrid_bin_true, hybrid_ts))
    hybrid_pr_auc = float(average_precision_score(hybrid_bin_true, hybrid_ts))

    hybrid_label_precision = {}
    for cls in ["DOS", "BRUTE_FORCE", "PORT_SCAN"]:
        c_idx = label_to_idx[cls]
        pred_pos = final_label_idx == c_idx
        hybrid_label_precision[cls] = round(float((y_val[pred_pos] == c_idx).mean()), 4) if pred_pos.any() else 0.0

    level_counts_val = {
        lvl: int((hybrid_levels == lvl).sum()) for lvl in ["green", "yellow", "orange", "red"]
    }

    hybrid_metrics = {
        "roc_auc": round(hybrid_roc_auc, 4),
        "pr_auc": round(hybrid_pr_auc, 4),
        "false_positive_rate": round(float((hybrid_ts[benign_mask] > 0.50).mean()), 4),
        "detection_rate": round(float((hybrid_ts[attack_mask] > 0.50).mean()), 4),
        "precision": hybrid_bin_metrics["precision"],
        "recall": hybrid_bin_metrics["recall"],
        "f1": hybrid_bin_metrics["f1"],
        "confusion_matrix": hybrid_bin_metrics["confusion_matrix"],
        "benign_non_null_label_rate": round(float((final_label_idx[benign_mask] != -1).mean()), 4),
        "label_precision": hybrid_label_precision,
        "level_counts_val": level_counts_val,
    }

    # Unseen zero-day under hybrid + per-sample export
    u_if_ts = None
    u_hybrid_ts = None
    u_if_anom = None
    u_label_str = None
    u_levels = None
    if X_unseen is not None and unseen_raw is not None and len(unseen_df):
        u_proba = xgb_model.predict_proba(X_unseen)
        u_pred = np.argmax(u_proba, axis=1)
        u_max = u_proba[np.arange(len(u_proba)), u_pred]
        u_if_ts = raw_to_threat_score(unseen_raw, score_median, score_floor_p005)
        u_if_anom = (u_if_ts > 0.50).astype(np.int32)
        u_hybrid_ts = np.where((u_pred != benign_idx) & (u_max > 0.80), np.maximum(u_if_ts, u_max), u_if_ts)
        u_levels = scores_to_levels(u_hybrid_ts, level_thresholds)

        u_rule_idx = np.full(len(unseen_df), -1, dtype=np.int32)
        u_pkt_rate = unseen_df["packet_rate"].to_numpy(dtype=np.float64)
        u_rule_idx[u_pkt_rate > DOS_RATE_THRESHOLD] = label_to_idx["DOS"]
        if "destination_diversity" in cols:
            u_div = unseen_df["destination_diversity"].to_numpy(dtype=np.float64)
            u_rule_idx[(u_rule_idx == -1) & (u_div > PORTSCAN_DIVERSITY_THRESHOLD)] = label_to_idx["PORT_SCAN"]
        u_rule_idx[u_if_ts <= LABEL_ACTIVATION_THRESHOLD] = -1

        u_final_idx = np.where(
            u_max > 0.50,
            np.where(
                u_pred == benign_idx,
                -1,
                np.where(
                    u_max > 0.80,
                    u_pred,
                    np.where(u_if_ts < 0.25, -1, u_pred),
                ),
            ),
            u_rule_idx,
        )
        u_label_str = idx_to_label[u_final_idx + 1]

        hybrid_metrics["unseen_zero_day_detection_rate_at_0.5"] = round(float((u_hybrid_ts > 0.50).mean()), 4)
        hybrid_metrics["unseen_flagged_as_known_attack_rate"] = round(float(((u_pred != benign_idx) & (u_max > 0.50)).mean()), 4)
        hybrid_metrics["level_counts_unseen"] = {
            lvl: int((u_levels == lvl).sum()) for lvl in ["green", "yellow", "orange", "red"]
        }

    # Save trained models & scaler to python/reports/models/{short_tag}/
    exp_models_dir = MODELS_OUT_DIR / short_tag
    exp_models_dir.mkdir(parents=True, exist_ok=True)
    if_path = exp_models_dir / "isolation_forest.pkl"
    xgb_path = exp_models_dir / "xgboost_model.ubj"
    scaler_path = exp_models_dir / "scaler.pkl"
    joblib.dump(if_model, if_path)
    xgb_model.save_model(str(xgb_path))
    joblib.dump(scaler, scaler_path)
    sizes_mb = {
        "isolation_forest_mb": round(if_path.stat().st_size / (1024 * 1024), 4),
        "xgboost_mb": round(xgb_path.stat().st_size / (1024 * 1024), 4),
        "scaler_mb": round(scaler_path.stat().st_size / (1024 * 1024), 4),
    }

    # Write per-sample predictions to python/reports/predictions.csv
    PREDICTIONS_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if csv_first_write else "a"
    val_pred_df = pd.DataFrame(
        {
            "source_file": val_known["source_file"].to_numpy(),
            "split": "val",
            "feature_set": short_tag,
            "true_label": val_known["true_label"].to_numpy(),
            "if_predicted_anomaly": if_anom_val,
            "predicted_attack_label": final_label_str,
            "threat_score": np.round(hybrid_ts, 6),
            "raw_score": np.round(all_raw, 6),
            "level": hybrid_levels,
        }
    )
    val_pred_df.to_csv(PREDICTIONS_CSV_PATH, mode=mode, header=csv_first_write, index=False)
    del val_pred_df

    if u_hybrid_ts is not None and unseen_raw is not None:
        unseen_pred_df = pd.DataFrame(
            {
                "source_file": unseen_df["source_file"].to_numpy(),
                "split": "unseen_zero_day",
                "feature_set": short_tag,
                "true_label": unseen_df["true_label"].to_numpy(),
                "if_predicted_anomaly": u_if_anom,
                "predicted_attack_label": u_label_str,
                "threat_score": np.round(u_hybrid_ts, 6),
                "raw_score": np.round(unseen_raw, 6),
                "level": u_levels,
            }
        )
        unseen_pred_df.to_csv(PREDICTIONS_CSV_PATH, mode="a", header=False, index=False)
        del unseen_pred_df

    # Latency measurement
    latency = {}
    if include_latency:
        x_one = X_val_benign[:1]
        latency = {
            "isolation_forest": measure_latency_ms(lambda: if_model.score_samples(x_one)),
            "xgboost": measure_latency_ms(lambda: xgb_model.predict_proba(x_one)),
            "hybrid": measure_latency_ms(lambda: (if_model.score_samples(x_one), xgb_model.predict_proba(x_one))),
        }

    print(
        f"[{name}] IF ROC-AUC={if_metrics['roc_auc']:.4f} F1={if_metrics['f1']:.4f} "
        f"FPR={if_metrics['calibration_p005']['false_positive_rate']:.4f} DR={if_metrics['calibration_p005']['detection_rate']:.4f} | "
        f"XGB acc={xgb_metrics['accuracy']:.4f} macroF1={xgb_metrics['macro_f1']:.4f} ROC-AUC(OvR)={xgb_metrics['roc_auc_ovr_macro']:.4f} | "
        f"Hybrid F1={hybrid_metrics['f1']:.4f} DR={hybrid_metrics['detection_rate']:.4f} FPR={hybrid_metrics['false_positive_rate']:.4f}"
    )

    return {
        "features": cols,
        "models_dir": f"python/reports/models/{short_tag}/",
        "isolation_forest": if_metrics,
        "xgboost": xgb_metrics,
        "hybrid_if_xgb_rules": hybrid_metrics,
        "latency": latency,
        "artifact_sizes_mb": sizes_mb,
    }


def main():
    t_start = time.perf_counter()
    level_thresholds = dict(get_thresholds())
    print(f"[benchmark] Loaded ML service level thresholds: {level_thresholds}")
    print("[benchmark] Loading CIC-IDS2017 TrafficLabelling CSVs (9 real features, zero imputation)...")
    known_df, unseen_df, data_stats = load_and_engineer_features(DATA_DIR)
    print(f"[benchmark] Retained known={len(known_df):,} | unseen zero-day={len(unseen_df):,} | dups dropped={data_stats['duplicates_dropped']:,}")

    # Deterministic group-aware split on (day_file, Source IP, minute_bucket)
    unique_groups = known_df["window_group"].unique()
    val_group_set = {g for g in unique_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
    is_val = known_df["window_group"].isin(val_group_set)

    train_known = known_df.loc[~is_val].drop(columns=["window_group"]).reset_index(drop=True)
    val_known = known_df.loc[is_val].drop(columns=["window_group"]).reset_index(drop=True)
    unseen_clean = unseen_df.drop(columns=["window_group"]).reset_index(drop=True)

    train_groups = set(known_df.loc[~is_val, "window_group"].unique())
    assert len(train_groups & val_group_set) == 0, "Window leakage detected!"

    # Per-file split row counts (train / val / unseen_zero_day)
    train_file_counts = train_known["source_file"].value_counts().to_dict()
    val_file_counts = val_known["source_file"].value_counts().to_dict()
    unseen_file_counts = unseen_clean["source_file"].value_counts().to_dict()
    for fentry in data_stats["files"]:
        fn = fentry["file"]
        fentry["train_rows_after_split"] = int(train_file_counts.get(fn, 0))
        fentry["test_rows_after_split"] = int(val_file_counts.get(fn, 0))
        fentry["unseen_zero_day_rows"] = int(unseen_file_counts.get(fn, 0))

    print(
        f"[benchmark] Group split: {len(train_groups):,} train windows ({len(train_known):,} rows) | "
        f"{len(val_group_set):,} val windows ({len(val_known):,} rows) | zero overlap verified."
    )
    print(f"[benchmark] Train labels: {train_known['true_label'].value_counts().to_dict()}")
    print(f"[benchmark] Val labels  : {val_known['true_label'].value_counts().to_dict()}")

    res_6f = run_feature_set_experiment(
        "6f", "6f_base", FEATURES_6F, train_known, val_known, unseen_clean, level_thresholds, csv_first_write=True
    )
    res_9f = run_feature_set_experiment(
        "9f", "9f_expanded", FEATURES_9F, train_known, val_known, unseen_clean, level_thresholds, csv_first_write=False
    )

    ru_maxrss_raw, peak_rss_mb = get_peak_rss_mb()
    runtime_s = round(time.perf_counter() - t_start, 2)

    delta_9f_minus_6f = {
        "isolation_forest": {
            "roc_auc": round(res_9f["isolation_forest"]["roc_auc"] - res_6f["isolation_forest"]["roc_auc"], 4),
            "pr_auc": round(res_9f["isolation_forest"]["pr_auc"] - res_6f["isolation_forest"]["pr_auc"], 4),
            "fpr_p005": round(
                res_9f["isolation_forest"]["calibration_p005"]["false_positive_rate"]
                - res_6f["isolation_forest"]["calibration_p005"]["false_positive_rate"],
                4,
            ),
            "dr_p005": round(
                res_9f["isolation_forest"]["calibration_p005"]["detection_rate"]
                - res_6f["isolation_forest"]["calibration_p005"]["detection_rate"],
                4,
            ),
            "f1_p005": round(res_9f["isolation_forest"]["f1"] - res_6f["isolation_forest"]["f1"], 4),
        },
        "xgboost": {
            "accuracy": round(res_9f["xgboost"]["accuracy"] - res_6f["xgboost"]["accuracy"], 4),
            "macro_f1": round(res_9f["xgboost"]["macro_f1"] - res_6f["xgboost"]["macro_f1"], 4),
            "weighted_f1": round(res_9f["xgboost"]["weighted_f1"] - res_6f["xgboost"]["weighted_f1"], 4),
            "roc_auc_ovr_macro": round(res_9f["xgboost"]["roc_auc_ovr_macro"] - res_6f["xgboost"]["roc_auc_ovr_macro"], 4),
            "false_positive_rate": round(res_9f["xgboost"]["false_positive_rate"] - res_6f["xgboost"]["false_positive_rate"], 4),
            "attack_detection_rate": round(res_9f["xgboost"]["attack_detection_rate"] - res_6f["xgboost"]["attack_detection_rate"], 4),
        },
        "hybrid": {
            "roc_auc": round(res_9f["hybrid_if_xgb_rules"]["roc_auc"] - res_6f["hybrid_if_xgb_rules"]["roc_auc"], 4),
            "pr_auc": round(res_9f["hybrid_if_xgb_rules"]["pr_auc"] - res_6f["hybrid_if_xgb_rules"]["pr_auc"], 4),
            "f1": round(res_9f["hybrid_if_xgb_rules"]["f1"] - res_6f["hybrid_if_xgb_rules"]["f1"], 4),
            "false_positive_rate": round(
                res_9f["hybrid_if_xgb_rules"]["false_positive_rate"]
                - res_6f["hybrid_if_xgb_rules"]["false_positive_rate"],
                4,
            ),
            "detection_rate": round(
                res_9f["hybrid_if_xgb_rules"]["detection_rate"]
                - res_6f["hybrid_if_xgb_rules"]["detection_rate"],
                4,
            ),
        },
    }

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    methodology = {
        "source": "UNB CIC-IDS2017 TrafficLabelling (85-column flow CSVs)",
        "imputation": "none (excluded unavailable features instead of padding constants)",
        "excluded_features": MISSING_FEATURES,
        "excluded_reasons": {
            "packet_size_entropy": "Requires per-packet size sequences (raw PCAPs only).",
            "packet_iat_entropy": "Requires per-packet timestamp sequences (raw PCAPs only).",
            "failed_logins": "Not recorded in any CIC-IDS2017 release (even raw PCAPs).",
        },
        "window_aggregation": "1-minute bucket grouped by (day_file, Source IP, minute_bucket)",
        "split_strategy": "Group-aware deterministic hash split (80/20) on window_group BEFORE fitting scaler/models; zero window overlap verified.",
        "scaler_fitting": "StandardScaler fitted on benign training flows only.",
        "protocol_mapping": "6->1 (tcp), 17->2 (udp), 0->3 (icmp/other); no websocket in CIC-IDS2017.",
        "inactive_rules": ["failed_logins > 10 -> BRUTE_FORCE (failed_logins absent in dataset)"],
    }

    benchmark_report = {
        "benchmark": "cicids2017_trafficlabelling_9f_zero_imputation",
        "generated_at": generated_at,
        "runtime_seconds": runtime_s,
        "peak_rss_mb": peak_rss_mb,
        "ru_maxrss_raw": ru_maxrss_raw,
        "live_models_modified": False,
        "saved_models_dir": "python/reports/models/",
        "predictions_csv": "python/reports/predictions.csv",
        "level_thresholds": level_thresholds,
        "methodology": methodology,
        "data_summary": data_stats,
        "split_summary": {
            "train_windows": len(train_groups),
            "val_windows": len(val_group_set),
            "window_overlap": 0,
            "train_rows": int(len(train_known)),
            "val_rows": int(len(val_known)),
            "train_label_counts": {k: int(v) for k, v in train_known["true_label"].value_counts().to_dict().items()},
            "val_label_counts": {k: int(v) for k, v in val_known["true_label"].value_counts().to_dict().items()},
            "unseen_zero_day_rows": int(len(unseen_clean)),
        },
        "experiments": {"6f_base": res_6f, "9f_expanded": res_9f},
        "delta_9f_minus_6f": delta_9f_minus_6f,
        "tier_2_caveats": (
            "CIC-IDS2017 is a 2017 enterprise testbed dataset, not live edge IoT traffic. "
            "Known literature caveats include flow-level aggregation limits and CICFlowMeter quirks "
            "(DistriNet/KU Leuven WTMC 2021). Do not make unsupported direct numerical comparisons "
            "with datacenter-class TRE (Elhajj, SECRYPT 2026)."
        ),
    }

    def _format_summary_exp(ex: dict) -> dict:
        ifm = ex["isolation_forest"]
        xgm = ex["xgboost"]
        hym = ex["hybrid_if_xgb_rules"]
        return {
            "features_used": ex["features"],
            "models_dir": ex["models_dir"],
            "isolation_forest": {
                "roc_auc": ifm["roc_auc"],
                "pr_auc": ifm["pr_auc"],
                "false_positive_rate_p005": ifm["calibration_p005"]["false_positive_rate"],
                "detection_rate_p005": ifm["calibration_p005"]["detection_rate"],
                "false_positive_rate_p01": ifm["calibration_p01"]["false_positive_rate"],
                "detection_rate_p01": ifm["calibration_p01"]["detection_rate"],
                "precision": ifm["precision"],
                "recall": ifm["recall"],
                "f1": ifm["f1"],
                "calibration_p005": ifm["calibration_p005"],
                "calibration_p01": ifm["calibration_p01"],
                "per_attack_detection_rate": ifm["per_attack"],
                "unseen_zero_day_detection_rate": ifm["unseen_zero_day"],
                "confusion_matrix": ifm["confusion_matrix"],
                "train_time_s": ifm["train_time_s"],
            },
            "xgboost": {
                "accuracy": xgm["accuracy"],
                "macro_f1": xgm["macro_f1"],
                "weighted_f1": xgm["weighted_f1"],
                "false_positive_rate": xgm["false_positive_rate"],
                "attack_detection_rate": xgm["attack_detection_rate"],
                "roc_auc": xgm["roc_auc"],
                "roc_auc_ovr_macro": xgm["roc_auc_ovr_macro"],
                "roc_auc_ovr_weighted": xgm["roc_auc_ovr_weighted"],
                "roc_auc_binary_attack_vs_benign": xgm["roc_auc_binary_attack_vs_benign"],
                "per_class_precision_recall_f1": xgm["per_class"],
                "confusion_matrix": xgm["confusion_matrix"],
                "train_time_s": xgm["train_time_s"],
            },
            "hybrid_if_xgb_rules": {
                "roc_auc": hym["roc_auc"],
                "pr_auc": hym["pr_auc"],
                "false_positive_rate": hym["false_positive_rate"],
                "detection_rate": hym["detection_rate"],
                "overall_precision": hym["precision"],
                "overall_f1": hym["f1"],
                "recall": hym["recall"],
                "benign_non_null_label_rate": hym["benign_non_null_label_rate"],
                "label_precision": hym["label_precision"],
                "unseen_zero_day_detection_rate_at_0.5": hym.get("unseen_zero_day_detection_rate_at_0.5"),
                "unseen_flagged_as_known_attack_rate": hym.get("unseen_flagged_as_known_attack_rate"),
                "confusion_matrix": hym["confusion_matrix"],
                "level_counts_val": hym["level_counts_val"],
                "level_counts_unseen": hym.get("level_counts_unseen"),
            },
            "inference_latency_ms": ex["latency"],
            "artifact_sizes_mb": ex["artifact_sizes_mb"],
            "memory_use_mb": peak_rss_mb,
        }

    results_summary = {
        "source_report": "python/reports/cicids2017_benchmark.json",
        "generated_at": generated_at,
        "retrained_for_export": True,
        "predictions_csv_exported": True,
        "predictions_csv_path": "python/reports/predictions.csv",
        "predictions_csv_rows": int(2 * (len(val_known) + len(unseen_clean))),
        "saved_models_dir": "python/reports/models/",
        "live_models_modified": False,
        "models_tested": {
            "isolation_forest": {
                "library": "sklearn.ensemble.IsolationForest",
                "parameters": IF_PARAMS,
                "scaler": "sklearn.preprocessing.StandardScaler (fitted on benign training flows only)",
            },
            "xgboost": {
                "library": "xgboost.XGBClassifier",
                "parameters": XGB_PARAMS,
                "classes": list(XGB_CLASSES),
                "scaler": "shared StandardScaler fitted on benign training flows only",
            },
            "rule_based_fallback": {
                "active_rules": [
                    "packet_rate > 1000.0 -> DOS (when IF threat_score > 0.50)",
                    "destination_diversity > 50.0 -> PORT_SCAN (in 9f only; when IF threat_score > 0.50)",
                ],
                "inactive_rules": [
                    "failed_logins > 10 -> BRUTE_FORCE (failed_logins absent in CIC-IDS2017)",
                ],
            },
        },
        "feature_schema": {
            "kairos_full_12f_order": [
                "data_length", "protocol_encoded", "packet_rate", "avg_packet_size",
                "destination_diversity", "failed_logins", "session_duration", "total_packets",
                "packet_size_entropy", "port_spread_count", "bidirectional_byte_ratio", "packet_iat_entropy",
            ],
            "experiment_6f_features_used": FEATURES_6F,
            "experiment_9f_features_used": FEATURES_9F,
            "missing_features_excluded_not_filled": [
                {"feature": f, "filled_with": None, "reason": methodology["excluded_reasons"][f]}
                for f in MISSING_FEATURES
            ],
            "imputation_performed": False,
            "protocol_mapping": methodology["protocol_mapping"],
            "window_aggregation": methodology["window_aggregation"],
        },
        "files_and_splits": {
            "dataset_directory": "python/data/TrafficLabelling /",
            "split_strategy": methodology["split_strategy"],
            "per_file_ingestion_counts": [
                {
                    "file": f["file"],
                    "non_blank_rows": f["non_blank_rows"],
                    "blank_rows_dropped": f["blank_rows_dropped"],
                    "retained_rows_before_dedup": f["retained_rows"],
                    "train_rows_after_split": f["train_rows_after_split"],
                    "test_rows_after_split": f["test_rows_after_split"],
                    "unseen_zero_day_rows": f["unseen_zero_day_rows"],
                }
                for f in data_stats["files"]
            ],
            "overall_split_counts": {
                "train_windows": len(train_groups),
                "val_windows": len(val_group_set),
                "window_overlap": 0,
                "train_rows": int(len(train_known)),
                "test_val_rows": int(len(val_known)),
                "unseen_zero_day_test_rows": int(len(unseen_clean)),
                "train_label_counts": {k: int(v) for k, v in train_known["true_label"].value_counts().to_dict().items()},
                "test_val_label_counts": {k: int(v) for k, v in val_known["true_label"].value_counts().to_dict().items()},
                "unseen_zero_day_label_counts": data_stats["unseen_label_counts"],
            },
            "raw_label_counts_before_dedup": data_stats["raw_label_counts"],
            "known_label_counts_after_dedup": data_stats["known_label_counts"],
        },
        "rows_dropped_during_cleaning": {
            "raw_non_blank_rows": data_stats["raw_non_blank_rows"],
            "blank_rows_dropped": data_stats["blank_rows_dropped"],
            "bad_numeric_or_inf_dropped": data_stats["bad_numeric_or_inf_dropped"],
            "negative_duration_or_rate_dropped": data_stats["negative_duration_or_rate_dropped"],
            "unmapped_protocol_dropped": data_stats["unmapped_protocol_dropped"],
            "duplicates_dropped": data_stats["duplicates_dropped"],
            "total_retained_after_dedup": data_stats["total_retained_after_dedup"],
        },
        "threat_score_formula_and_thresholds": {
            "isolation_forest_formula": "clip((score_median - raw_score) / (score_median - score_floor), 0.0, 1.0)",
            "hybrid_override_formula": "max(if_threat_score, xgb_max_prob) when xgb_pred != BENIGN and xgb_max_prob > 0.80; else if_threat_score",
            "calibration_percentiles_evaluated": {
                "primary_p005": "score_floor = np.percentile(train_benign_raw_scores, 0.05)",
                "sensitivity_p01": "score_floor = np.percentile(train_benign_raw_scores, 1.0)",
            },
            "anomaly_binary_threshold": 0.50,
            "attack_label_thresholds": {
                "dos_packet_rate": DOS_RATE_THRESHOLD,
                "portscan_destination_diversity": PORTSCAN_DIVERSITY_THRESHOLD,
                "bruteforce_failed_logins": None,
                "rule_activation_threshold": LABEL_ACTIVATION_THRESHOLD,
                "xgb_label_confidence_threshold": 0.50,
                "xgb_score_override_threshold": 0.80,
                "mid_confidence_min_threat_score": 0.25,
            },
            "level_thresholds_configured_in_service": level_thresholds,
            "level_boundary_rule": "inclusive upper bound (<=) matching ml_service.model.map_score_to_level()",
        },
        "results": {
            "6f_base": _format_summary_exp(res_6f),
            "9f_expanded": _format_summary_exp(res_9f),
        },
        "delta_9f_minus_6f": delta_9f_minus_6f,
        "memory_use_mb": peak_rss_mb,
        "ru_maxrss_raw": ru_maxrss_raw,
        "memory_platform_unit": "bytes" if sys.platform == "darwin" else "KiB",
        "runtime_seconds": runtime_s,
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    BENCHMARK_JSON_PATH.write_text(json.dumps(benchmark_report, indent=2), encoding="utf-8")
    SUMMARY_JSON_PATH.write_text(json.dumps(results_summary, indent=2), encoding="utf-8")
    print(f"[benchmark] Saved models to {MODELS_OUT_DIR}")
    print(f"[benchmark] Saved predictions to {PREDICTIONS_CSV_PATH}")
    print(f"[benchmark] Saved reports to {BENCHMARK_JSON_PATH} and {SUMMARY_JSON_PATH}")
    print(f"[benchmark] Peak RSS: {peak_rss_mb} MiB (raw ru_maxrss={ru_maxrss_raw}) | Runtime: {runtime_s:.2f}s")


if __name__ == "__main__":
    main()
