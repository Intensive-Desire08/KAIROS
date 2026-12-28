"""
Model evaluation for the KAIROS ML Threat Detection Service.
Covers:
  - Tier 1 (Within-KAIROS): Isolation Forest, XGBoost, Hybrid, latency, artifact size
  - Tier 2 (Qualified external anchors): Contextual reference metadata with caveats
  - 8-feature vs 12-feature ablation comparison on identical held-out splits

See Technical Specification — Module 3, Section 4.1, 4.4, 4.7, 12.4.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml_service.constants import FEATURE_ORDER, XGB_CLASSES
from ml_service.features import apply_feature_transform
from ml_service.model import (
    apply_label_activation_threshold,
    calculate_confidence,
    combine_hybrid_prediction,
    identify_attack_label,
    score_to_threat_score,
)

_REVERSE_PROTOCOL = {0: "websocket", 1: "tcp", 2: "udp", 3: "icmp"}


def _make_features(row):
    """Build a ThreatFeatures (or lightweight duck-typed holder) with all 12 fields."""
    proto = _REVERSE_PROTOCOL.get(int(row.get("protocol_encoded", 0)), "websocket")
    kwargs = {
        "data_length": int(round(float(row.get("data_length", 0)))),
        "protocol": proto,
        "packet_rate": float(row.get("packet_rate", 0.0)),
        "avg_packet_size": float(row.get("avg_packet_size", 0.0)),
        "destination_diversity": int(round(float(row.get("destination_diversity", 0)))),
        "failed_logins": int(round(float(row.get("failed_logins", 0)))),
        "session_duration": float(row.get("session_duration", 0.0)),
        "total_packets": int(round(float(row.get("total_packets", 0)))),
        "packet_size_entropy": float(row.get("packet_size_entropy", 0.0)),
        "port_spread_count": int(round(float(row.get("port_spread_count", 0)))),
        "bidirectional_byte_ratio": float(row.get("bidirectional_byte_ratio", 1.0)),
        "packet_iat_entropy": float(row.get("packet_iat_entropy", 0.0)),
    }
    try:
        from ml_service.schemas import ThreatFeatures

        return ThreatFeatures(**kwargs)
    except ImportError:
        class _SimpleFeatures:
            def __init__(self, data):
                for k, v in data.items():
                    setattr(self, k, v)

        return _SimpleFeatures(kwargs)


def measure_latency_ms(fn: Callable[[], object], n_runs: int = 200, warmup: int = 10) -> Dict[str, float]:
    """Measure per-call inference latency (median, P95, P99) in milliseconds."""
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(n_runs):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    arr = np.array(samples, dtype=np.float64)
    return {
        "median_ms": round(float(np.median(arr)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
        "n_runs": n_runs,
    }


def _file_size_mb(path: Path) -> Optional[float]:
    if path.is_file():
        return round(path.stat().st_size / (1024.0 * 1024.0), 4)
    return None


def calculate_fpr(
    model,
    scaler,
    benign_val_df: pd.DataFrame,
    threshold: float = 0.50,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = "none",
) -> float:
    """
    False positive rate on held-out benign validation data.
    Target per Section 4.3: < 5%.
    """
    X = scaler.transform(apply_feature_transform(benign_val_df[list(feature_order)].values, feature_transform))
    raw_scores = model.score_samples(X)
    threat_scores = np.array([score_to_threat_score(r) for r in raw_scores])
    false_positives = (threat_scores > threshold).sum()
    return float(false_positives / len(threat_scores))


def calculate_detection_rate(
    model,
    scaler,
    attack_df: pd.DataFrame,
    threshold: float = 0.50,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = "none",
) -> float:
    """
    Anomaly detection rate on synthetic/labeled attack traffic.
    Target per Section 12.4: > 90%.
    """
    X = scaler.transform(apply_feature_transform(attack_df[list(feature_order)].values, feature_transform))
    raw_scores = model.score_samples(X)
    threat_scores = np.array([score_to_threat_score(r) for r in raw_scores])
    detected = (threat_scores > threshold).sum()
    return float(detected / len(threat_scores))


def evaluate_confidence_distribution(
    model,
    scaler,
    attack_df: pd.DataFrame,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = "none",
) -> Dict[str, float]:
    """Sanity-check that confidence is generally high (>0.5) for detected anomalies."""
    X = scaler.transform(apply_feature_transform(attack_df[list(feature_order)].values, feature_transform))
    raw_scores = model.score_samples(X)
    confidences = np.array([calculate_confidence(r) for r in raw_scores])
    return {
        "mean_confidence": float(confidences.mean()),
        "median_confidence": float(np.median(confidences)),
        "pct_above_0.5": float((confidences > 0.5).mean()),
    }


def evaluate_attack_label_precision(true_labels: pd.Series, predicted_labels: pd.Series) -> Dict[str, float]:
    """
    Precision per attack type for the rule-based labeling engine.
    Targets per Section 12.4: DOS > 0.90, BRUTE_FORCE > 0.85, PORT_SCAN > 0.80.
    """
    results = {}
    for label in ["DOS", "BRUTE_FORCE", "PORT_SCAN"]:
        predicted_positive = predicted_labels == label
        if predicted_positive.sum() == 0:
            results[label] = 0.0
            continue
        true_positive = ((predicted_labels == label) & (true_labels == label)).sum()
        results[label] = float(true_positive / predicted_positive.sum())
    return results


def evaluate_isolation_forest(
    model,
    scaler,
    benign_val_df: pd.DataFrame,
    attack_df: pd.DataFrame,
    feature_order: Sequence[str] = FEATURE_ORDER,
    threshold: float = 0.50,
    include_latency: bool = True,
    feature_transform: str = "none",
) -> Dict:
    """Comprehensive held-out metrics for Isolation Forest."""
    cols = list(feature_order)
    X_benign = scaler.transform(apply_feature_transform(benign_val_df[cols].values, feature_transform))
    X_attack = scaler.transform(apply_feature_transform(attack_df[cols].values, feature_transform))

    benign_raw = model.score_samples(X_benign)
    attack_raw = model.score_samples(X_attack)
    benign_scores = np.array([score_to_threat_score(r) for r in benign_raw])
    attack_scores = np.array([score_to_threat_score(r) for r in attack_raw])

    y_true = np.concatenate([np.zeros(len(benign_scores)), np.ones(len(attack_scores))])
    y_score = np.concatenate([benign_scores, attack_scores])

    per_attack_dr: Dict[str, float] = {}
    if "true_label" in attack_df.columns:
        for label in ["DOS", "BRUTE_FORCE", "PORT_SCAN"]:
            mask = (attack_df["true_label"] == label).values
            if mask.any():
                per_attack_dr[label] = round(float((attack_scores[mask] > threshold).mean()), 4)

    fpr = float((benign_scores > threshold).mean())
    detection_rate = float((attack_scores > threshold).mean())
    result = {
        "false_positive_rate": round(fpr, 4),
        "detection_rate": round(detection_rate, 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "per_attack_detection_rate": per_attack_dr,
        "confidence": evaluate_confidence_distribution(
            model, scaler, attack_df, feature_order=cols, feature_transform=feature_transform
        ),
        "passes_fpr_target": fpr < 0.05,
    }
    if include_latency:
        sample_row = X_benign[:1]
        result["latency"] = measure_latency_ms(lambda: model.score_samples(sample_row))
    return result


def evaluate_xgboost(
    xgb_model,
    scaler,
    labeled_val_df: pd.DataFrame,
    classes: Sequence[str] = XGB_CLASSES,
    feature_order: Sequence[str] = FEATURE_ORDER,
    include_latency: bool = True,
    feature_transform: str = "none",
) -> Dict:
    """Comprehensive held-out multiclass metrics for XGBoost."""
    cols = list(feature_order)
    class_list = list(classes)
    label_to_idx = {c: i for i, c in enumerate(class_list)}

    X_val = scaler.transform(apply_feature_transform(labeled_val_df[cols].values, feature_transform))
    y_true = np.array([label_to_idx[lbl] for lbl in labeled_val_df["true_label"].values])
    y_proba = xgb_model.predict_proba(X_val)
    y_pred = np.argmax(y_proba, axis=1)

    labels_idx = list(range(len(class_list)))
    prec_per = precision_score(y_true, y_pred, labels=labels_idx, average=None, zero_division=0)
    rec_per = recall_score(y_true, y_pred, labels=labels_idx, average=None, zero_division=0)
    f1_per = f1_score(y_true, y_pred, labels=labels_idx, average=None, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=labels_idx).tolist()

    per_class = {
        cls: {
            "precision": round(float(prec_per[i]), 4),
            "recall": round(float(rec_per[i]), 4),
            "f1": round(float(f1_per[i]), 4),
            "support": int((y_true == i).sum()),
        }
        for i, cls in enumerate(class_list)
    }

    benign_idx = label_to_idx.get("BENIGN", 0)
    benign_mask = y_true == benign_idx
    attack_mask = ~benign_mask
    fpr = float((y_pred[benign_mask] != benign_idx).mean()) if benign_mask.any() else 0.0
    detection_rate = float((y_pred[attack_mask] != benign_idx).mean()) if attack_mask.any() else 0.0

    result = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "attack_detection_rate": round(detection_rate, 4),
        "per_class": per_class,
        "confusion_matrix": {"labels": class_list, "matrix": cm},
    }
    if include_latency:
        sample_row = X_val[:1]
        result["latency"] = measure_latency_ms(lambda: xgb_model.predict_proba(sample_row))
    return result


def evaluate_hybrid(
    if_model,
    xgb_model,
    scaler,
    benign_val_df: pd.DataFrame,
    attack_df: pd.DataFrame,
    classes: Sequence[str] = XGB_CLASSES,
    feature_order: Sequence[str] = FEATURE_ORDER,
    threshold: float = 0.50,
    include_latency: bool = True,
    feature_transform: str = "none",
) -> Dict:
    """Evaluate the combined IF + XGBoost + rule-fallback pipeline (Section 4.7)."""
    cols = list(feature_order)
    class_list = list(classes)

    def _run_batch(df: pd.DataFrame):
        X = scaler.transform(apply_feature_transform(df[cols].values, feature_transform))
        raw_scores = if_model.score_samples(X)
        probs = xgb_model.predict_proba(X)
        pred_indices = np.argmax(probs, axis=1)
        max_probs = probs[np.arange(len(probs)), pred_indices]

        threat_scores = []
        pred_labels = []
        for i, (_, row) in enumerate(df.iterrows()):
            ts = score_to_threat_score(float(raw_scores[i]))
            if_conf = calculate_confidence(float(raw_scores[i]))
            rule_lbl = identify_attack_label(_make_features(row))
            rule_lbl = apply_label_activation_threshold(rule_lbl, ts)
            xgb_cls = class_list[int(pred_indices[i])]
            final_ts, _, final_lbl = combine_hybrid_prediction(
                threat_score=ts,
                if_confidence=if_conf,
                rule_label=rule_lbl,
                xgb_class=xgb_cls,
                xgb_prob=float(max_probs[i]),
            )
            threat_scores.append(final_ts)
            pred_labels.append(final_lbl)
        return np.array(threat_scores), pred_labels

    benign_scores, benign_labels = _run_batch(benign_val_df)
    attack_scores, attack_labels = _run_batch(attack_df)

    fpr = float((benign_scores > threshold).mean())
    detection_rate = float((attack_scores > threshold).mean())

    y_true = np.concatenate([np.zeros(len(benign_scores)), np.ones(len(attack_scores))])
    y_score = np.concatenate([benign_scores, attack_scores])

    result = {
        "false_positive_rate": round(fpr, 4),
        "detection_rate": round(detection_rate, 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "benign_non_null_label_rate": round(float(sum(lbl is not None for lbl in benign_labels) / len(benign_labels)), 4),
        "passes_fpr_target": fpr < 0.05,
    }
    if "true_label" in attack_df.columns:
        result["label_precision"] = evaluate_attack_label_precision(
            attack_df["true_label"].reset_index(drop=True),
            pd.Series(attack_labels),
        )
    if include_latency:
        X_one = scaler.transform(apply_feature_transform(benign_val_df[cols].iloc[:1].values, feature_transform))
        result["latency"] = measure_latency_ms(
            lambda: (if_model.score_samples(X_one), xgb_model.predict_proba(X_one))
        )
    return result


def build_two_tier_report(
    if_metrics: Dict,
    xgb_metrics: Optional[Dict],
    hybrid_metrics: Optional[Dict],
    ablation_summary: Optional[Dict],
    models_dir: Optional[Path] = None,
    dataset_name: str = "synthetic-benign-dev",
) -> Dict:
    """
    Assemble the two-tier evaluation report required by Section 4.4:
      - Tier 1: Direct within-KAIROS held-out measurements & resource profile.
      - Tier 2: Qualified external anchors with explicit comparability caveats.
    """
    artifact_sizes: Dict[str, Optional[float]] = {}
    if models_dir is not None:
        artifact_sizes = {
            "isolation_forest_mb": _file_size_mb(models_dir / "isolation_forest.pkl"),
            "scaler_mb": _file_size_mb(models_dir / "scaler.pkl"),
            "xgboost_model_mb": _file_size_mb(models_dir / "xgboost_model.ubj"),
        }

    return {
        "tier_1_within_kairos": {
            "dataset": dataset_name,
            "isolation_forest": if_metrics,
            "xgboost": xgb_metrics,
            "hybrid_if_xgb_rules": hybrid_metrics,
            "artifact_sizes_mb": artifact_sizes,
            "feature_ablation_8_vs_12": ablation_summary,
        },
        "tier_2_external_anchors": {
            "comparability_notice": (
                "External reference anchors provide qualitative context only. "
                "Do not make unsupported direct numerical comparisons across systems "
                "due to differences in datasets, traffic generators, hardware class "
                "(commodity edge ESP32 + laptop vs. datacenter HSM/TEE), and methodology."
            ),
            "references": [
                {
                    "system": "TRE (Elhajj, SECRYPT 2026)",
                    "context": "Datacenter-class adaptive threat-response encryption counterpart",
                    "direct_numerical_comparison": False,
                    "caveat": (
                        "TRE assumes datacenter-class hardware/infrastructure (not commodity edge); "
                        "KAIROS evaluates edge-appropriate latency, memory, and entropy throughput."
                    ),
                },
                {
                    "system": "CIC-IDS2017 benchmark literature",
                    "context": "Reference intrusion detection dataset target",
                    "direct_numerical_comparison": False,
                    "caveat": (
                        "Current dev-mode run uses synthetic traffic when CIC-IDS2017 CSVs are not "
                        "supplied locally via --data. Re-run evaluation on real CIC-IDS2017/TON_IoT "
                        "before publishing benchmark claims."
                    ),
                },
            ],
        },
    }


def full_evaluation_report(
    model,
    scaler,
    benign_val_df: pd.DataFrame,
    attack_df: pd.DataFrame,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = "none",
) -> Dict:
    report = {
        "false_positive_rate": calculate_fpr(
            model, scaler, benign_val_df, feature_order=feature_order, feature_transform=feature_transform
        ),
        "detection_rate": calculate_detection_rate(
            model, scaler, attack_df, feature_order=feature_order, feature_transform=feature_transform
        ),
        "confidence": evaluate_confidence_distribution(
            model, scaler, attack_df, feature_order=feature_order, feature_transform=feature_transform
        ),
    }
    if "true_label" in attack_df.columns:
        predicted = [identify_attack_label(_make_features(row)) for _, row in attack_df.iterrows()]
        report["label_precision"] = evaluate_attack_label_precision(
            attack_df["true_label"].reset_index(drop=True), pd.Series(predicted)
        )
    report["passes_fpr_target"] = report["false_positive_rate"] < 0.05
    return report
