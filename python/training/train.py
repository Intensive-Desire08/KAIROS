"""
Model training script for the KAIROS ML Threat Detection Service.
Trains and evaluates BOTH Isolation Forest (unsupervised, benign-only) and
XGBoost (supervised hybrid classifier) on the expanded 12-feature schema,
including an 8-vs-12 feature ablation check on identical held-out splits and
a two-tier evaluation report.

See Technical Specification — Module 3, Section 4.1, 4.2, 4.3, 4.4, 4.7, 4.8.

Usage:
    python training/train.py                          # synthetic data (dev)
    python training/train.py --data ./data/benign.csv # real CIC-IDS2017 CSV
    python training/train.py --no-xgboost             # IF-only escape hatch
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # allow `import ml_service`

from ml_service.constants import (  # noqa: E402
    FEATURE_ORDER,
    FEATURE_SCHEMA_VERSION,
    LEGACY_FEATURE_ORDER,
    MODEL_VERSION,
    XGB_CLASSES,
)
from ml_service.features import apply_feature_transform  # noqa: E402
from ml_service.model import get_runtime_environment, load_calibration  # noqa: E402
from training.data_loader import (  # noqa: E402
    generate_synthetic_attacks,
    generate_synthetic_benign,
    load_csv,
    train_val_split,
)
from training.evaluate import (  # noqa: E402
    build_two_tier_report,
    evaluate_hybrid,
    evaluate_isolation_forest,
    evaluate_xgboost,
    full_evaluation_report,
)
from training.preprocess import preprocess_labeled_pipeline, preprocess_pipeline  # noqa: E402

MODEL_PARAMS = {
    "n_estimators": 200,
    "contamination": 0.01,
    "max_samples": 1024,
    "random_state": 42,
    "bootstrap": False,
    "n_jobs": -1,
    "warm_start": False,
}

DEFAULT_TARGET_FPR = 0.04
DEFAULT_FEATURE_TRANSFORM = "none"
CALIB_FRACTION = 0.15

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

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"


def train_model(
    train_df: pd.DataFrame,
    params: dict = MODEL_PARAMS,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = DEFAULT_FEATURE_TRANSFORM,
):
    """Fit StandardScaler + IsolationForest on benign-only training data using shared transform."""
    scaler = StandardScaler()
    X_raw = train_df[list(feature_order)].values
    X_train = scaler.fit_transform(apply_feature_transform(X_raw, feature_transform))

    model = IsolationForest(**params)
    model.fit(X_train)
    return model, scaler


def train_xgboost(
    train_labeled_df: pd.DataFrame,
    scaler: StandardScaler,
    params: dict = XGB_PARAMS,
    classes: Sequence[str] = XGB_CLASSES,
    feature_order: Sequence[str] = FEATURE_ORDER,
    feature_transform: str = DEFAULT_FEATURE_TRANSFORM,
):
    """
    Fit supervised XGBoost classifier on labeled training data using the
    benign-fitted StandardScaler and shared feature transform.
    """
    from xgboost import XGBClassifier

    label_to_idx = {c: i for i, c in enumerate(classes)}
    X_raw = train_labeled_df[list(feature_order)].values
    X_train = scaler.transform(apply_feature_transform(X_raw, feature_transform))
    y_train = np.array([label_to_idx[lbl] for lbl in train_labeled_df["true_label"].values])

    xgb_model = XGBClassifier(**params)
    xgb_model.fit(X_train, y_train)
    return xgb_model


def compute_score_calibration(
    model,
    scaler,
    benign_calib_df: pd.DataFrame,
    feature_order: Sequence[str] = FEATURE_ORDER,
    target_fpr: float = DEFAULT_TARGET_FPR,
    feature_transform: str = DEFAULT_FEATURE_TRANSFORM,
) -> dict:
    """
    Compute quantile-calibrated score reference points from a DISJOINT benign
    calibration split using the shared feature transform.

    Uses `np.quantile(..., target_fpr, method="lower")` so calibration-split FPR
    is strictly <= target_fpr under `< threshold`, and derives
    `score_p01 = 2 * score_threshold_05 - score_median` for backwards compatibility
    with ml_service/model.py.
    """
    X_raw = benign_calib_df[list(feature_order)].values
    X = scaler.transform(apply_feature_transform(X_raw, feature_transform))
    raw_scores = model.score_samples(X)
    score_median = float(np.median(raw_scores))
    score_threshold_05 = float(np.quantile(raw_scores, target_fpr, method="lower"))
    calib_fpr = float((raw_scores < score_threshold_05).mean())
    if score_median - score_threshold_05 <= 1e-9:
        score_p01 = float(np.percentile(raw_scores, 0.05))
    else:
        score_p01 = 2.0 * score_threshold_05 - score_median
    return {
        "method": "benign_quantile_target_disjoint_calib",
        "target_fpr": float(target_fpr),
        "calib_benign_fpr": round(calib_fpr, 4),
        "calib_rows": int(len(benign_calib_df)),
        "score_median": score_median,
        "score_threshold_05": score_threshold_05,
        "score_p01": float(score_p01),
    }


def save_model(
    model,
    scaler,
    metadata: dict,
    models_dir: Path = MODELS_DIR,
    xgb_model=None,
) -> None:
    """Persist Isolation Forest, scaler, optional XGBoost model (UBJSON), and metadata.json."""
    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, models_dir / "isolation_forest.pkl")
    joblib.dump(scaler, models_dir / "scaler.pkl")
    if xgb_model is not None:
        xgb_ubj = models_dir / "xgboost_model.ubj"
        xgb_model.save_model(str(xgb_ubj))
        legacy_xgb_pkl = models_dir / "xgboost_model.pkl"
        if legacy_xgb_pkl.exists():
            legacy_xgb_pkl.unlink()
    with open(models_dir / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    print(f"[train] Saved model artifacts and metadata to {models_dir}")


def _run_ablation_8_vs_12(
    fit_benign: pd.DataFrame,
    calib_benign: pd.DataFrame,
    val_benign: pd.DataFrame,
    train_attacks: pd.DataFrame,
    val_attacks: pd.DataFrame,
    if_12_metrics: Dict,
    xgb_12_metrics: Optional[Dict],
    train_xgb: bool,
    feature_transform: str,
    target_fpr: float,
) -> Dict:
    """
    Measure 8-feature baseline vs 12-feature expanded schema on the EXACT same
    fit/calibration/validation splits (Section 4.1 & 4.4).
    """
    if_8, scaler_8 = train_model(
        fit_benign, MODEL_PARAMS, feature_order=LEGACY_FEATURE_ORDER, feature_transform=feature_transform
    )
    cal_8 = compute_score_calibration(
        if_8,
        scaler_8,
        calib_benign,
        feature_order=LEGACY_FEATURE_ORDER,
        target_fpr=target_fpr,
        feature_transform=feature_transform,
    )
    load_calibration({"score_calibration": cal_8})
    if_8_metrics = evaluate_isolation_forest(
        if_8,
        scaler_8,
        val_benign,
        val_attacks,
        feature_order=LEGACY_FEATURE_ORDER,
        include_latency=False,
        feature_transform=feature_transform,
    )

    summary: Dict = {
        "isolation_forest_8f": {
            "feature_count": len(LEGACY_FEATURE_ORDER),
            "false_positive_rate": if_8_metrics["false_positive_rate"],
            "detection_rate": if_8_metrics["detection_rate"],
            "roc_auc": if_8_metrics["roc_auc"],
            "pr_auc": if_8_metrics["pr_auc"],
        },
        "isolation_forest_12f": {
            "feature_count": len(FEATURE_ORDER),
            "false_positive_rate": if_12_metrics["false_positive_rate"],
            "detection_rate": if_12_metrics["detection_rate"],
            "roc_auc": if_12_metrics["roc_auc"],
            "pr_auc": if_12_metrics["pr_auc"],
        },
        "delta_if_12f_minus_8f": {
            "false_positive_rate": round(
                if_12_metrics["false_positive_rate"] - if_8_metrics["false_positive_rate"], 4
            ),
            "detection_rate": round(if_12_metrics["detection_rate"] - if_8_metrics["detection_rate"], 4),
            "roc_auc": round(if_12_metrics["roc_auc"] - if_8_metrics["roc_auc"], 4),
            "pr_auc": round(if_12_metrics["pr_auc"] - if_8_metrics["pr_auc"], 4),
        },
    }

    if train_xgb and xgb_12_metrics is not None:
        train_labeled = pd.concat(
            [fit_benign.assign(true_label="BENIGN"), calib_benign.assign(true_label="BENIGN"), train_attacks],
            ignore_index=True,
        )
        val_labeled = pd.concat(
            [val_benign.assign(true_label="BENIGN"), val_attacks], ignore_index=True
        )
        xgb_8 = train_xgboost(
            train_labeled,
            scaler_8,
            XGB_PARAMS,
            classes=XGB_CLASSES,
            feature_order=LEGACY_FEATURE_ORDER,
            feature_transform=feature_transform,
        )
        xgb_8_metrics = evaluate_xgboost(
            xgb_8,
            scaler_8,
            val_labeled,
            classes=XGB_CLASSES,
            feature_order=LEGACY_FEATURE_ORDER,
            include_latency=False,
            feature_transform=feature_transform,
        )
        summary["xgboost_8f"] = {
            "feature_count": len(LEGACY_FEATURE_ORDER),
            "accuracy": xgb_8_metrics["accuracy"],
            "macro_f1": xgb_8_metrics["macro_f1"],
            "false_positive_rate": xgb_8_metrics["false_positive_rate"],
            "attack_detection_rate": xgb_8_metrics["attack_detection_rate"],
        }
        summary["xgboost_12f"] = {
            "feature_count": len(FEATURE_ORDER),
            "accuracy": xgb_12_metrics["accuracy"],
            "macro_f1": xgb_12_metrics["macro_f1"],
            "false_positive_rate": xgb_12_metrics["false_positive_rate"],
            "attack_detection_rate": xgb_12_metrics["attack_detection_rate"],
        }
        summary["delta_xgb_12f_minus_8f"] = {
            "accuracy": round(xgb_12_metrics["accuracy"] - xgb_8_metrics["accuracy"], 4),
            "macro_f1": round(xgb_12_metrics["macro_f1"] - xgb_8_metrics["macro_f1"], 4),
            "false_positive_rate": round(
                xgb_12_metrics["false_positive_rate"] - xgb_8_metrics["false_positive_rate"], 4
            ),
            "attack_detection_rate": round(
                xgb_12_metrics["attack_detection_rate"] - xgb_8_metrics["attack_detection_rate"], 4
            ),
        }

    return summary


def run_training(
    data_path: Optional[str] = None,
    label_col: str = "Label",
    n_synthetic: int = 50_000,
    n_attacks: int = 12_000,
    out_dir: Path = MODELS_DIR,
    include_xgboost: bool = True,
    run_ablation: bool = True,
    target_fpr: float = DEFAULT_TARGET_FPR,
    feature_transform: str = DEFAULT_FEATURE_TRANSFORM,
) -> Tuple[dict, dict]:
    """
    Full V1 training & evaluation pipeline shared by CLI and ml_menu.py.
    Uses strict 3-way benign splitting (fit_benign / calib_benign / val_benign)
    BEFORE fitting scaler, models, or calibration thresholds.
    """
    labeled_source = False
    if data_path:
        print(f"[train] Loading dataset from {data_path}")
        raw_df = load_csv(data_path) if _has_only_feature_cols(data_path) else _load_raw(data_path)
        if label_col in raw_df.columns:
            labeled_df = preprocess_labeled_pipeline(raw_df, label_col=label_col)
            benign_df = labeled_df[labeled_df["true_label"] == "BENIGN"][FEATURE_ORDER].reset_index(drop=True)
            attacks_df = labeled_df[labeled_df["true_label"] != "BENIGN"].reset_index(drop=True)
            labeled_source = len(attacks_df) > 0
        else:
            benign_df = preprocess_pipeline(raw_df, label_col=label_col)
            attacks_df = generate_synthetic_attacks(n_attacks)
        dataset_name = Path(data_path).stem
    else:
        print(f"[train] No --data provided; generating {n_synthetic} synthetic benign + {n_attacks} attack samples (dev mode)")
        benign_df = generate_synthetic_benign(n_synthetic)
        attacks_df = generate_synthetic_attacks(n_attacks)
        dataset_name = "synthetic-dev-v2"

    # Strict ordering: outer 80/20 split BEFORE fitting scaler, models, or calibration.
    train_benign_all, val_benign = train_val_split(benign_df, val_fraction=0.20)
    fit_benign, calib_benign = train_val_split(train_benign_all, val_fraction=CALIB_FRACTION, seed=101)
    train_attacks, val_attacks = train_val_split(attacks_df, val_fraction=0.20)
    print(
        f"[train] Transform={feature_transform} | target_fpr={target_fpr:.2%} | "
        f"Benign fit/calib/val: {len(fit_benign)}/{len(calib_benign)}/{len(val_benign)} | "
        f"Attack train/val: {len(train_attacks)}/{len(val_attacks)}"
    )

    model, scaler = train_model(
        fit_benign, MODEL_PARAMS, feature_order=FEATURE_ORDER, feature_transform=feature_transform
    )
    score_calibration = compute_score_calibration(
        model,
        scaler,
        calib_benign,
        feature_order=FEATURE_ORDER,
        target_fpr=target_fpr,
        feature_transform=feature_transform,
    )
    load_calibration({"score_calibration": score_calibration})
    print(
        f"[train] Isolation Forest (12f, {feature_transform}) trained; "
        f"calib FPR={score_calibration['calib_benign_fpr']:.4f} (target <= {target_fpr:.2%})."
    )

    if_metrics = evaluate_isolation_forest(
        model, scaler, val_benign, val_attacks, feature_order=FEATURE_ORDER, feature_transform=feature_transform
    )
    legacy_report = full_evaluation_report(
        model, scaler, val_benign, val_attacks, feature_order=FEATURE_ORDER, feature_transform=feature_transform
    )

    xgb_model = None
    xgb_metrics = None
    hybrid_metrics = None
    if include_xgboost:
        train_labeled = pd.concat(
            [train_benign_all.assign(true_label="BENIGN"), train_attacks], ignore_index=True
        ).sample(frac=1.0, random_state=42).reset_index(drop=True)
        val_labeled = pd.concat(
            [val_benign.assign(true_label="BENIGN"), val_attacks], ignore_index=True
        ).sample(frac=1.0, random_state=42).reset_index(drop=True)

        xgb_model = train_xgboost(
            train_labeled,
            scaler,
            XGB_PARAMS,
            classes=XGB_CLASSES,
            feature_order=FEATURE_ORDER,
            feature_transform=feature_transform,
        )
        print(f"[train] XGBoost hybrid classifier (12f, {feature_transform}) trained.")
        xgb_metrics = evaluate_xgboost(
            xgb_model,
            scaler,
            val_labeled,
            classes=XGB_CLASSES,
            feature_order=FEATURE_ORDER,
            feature_transform=feature_transform,
        )
        hybrid_metrics = evaluate_hybrid(
            model,
            xgb_model,
            scaler,
            val_benign,
            val_attacks,
            classes=XGB_CLASSES,
            feature_order=FEATURE_ORDER,
            feature_transform=feature_transform,
        )

    ablation_summary = None
    if run_ablation:
        print("[train] Running 8-feature vs 12-feature ablation benchmark...")
        ablation_summary = _run_ablation_8_vs_12(
            fit_benign,
            calib_benign,
            val_benign,
            train_attacks,
            val_attacks,
            if_metrics,
            xgb_metrics,
            include_xgboost,
            feature_transform,
            target_fpr,
        )
        # Restore 12-feature calibration after ablation helper temporarily loaded 8f calibration
        load_calibration({"score_calibration": score_calibration})

    # Persist artifacts first so two-tier report records exact on-disk artifact sizes.
    prelim_metadata = {
        "version": MODEL_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_transform": feature_transform,
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset": dataset_name,
        "real_labeled_attacks": labeled_source,
        "features": FEATURE_ORDER,
        "architecture": {
            "mode": "centralized_v1",
            "federated_learning": "v3_future_possibility",
        },
        "training_environment": get_runtime_environment(),
        "parameters": MODEL_PARAMS,
        "models": {
            "isolation_forest": {
                "file": "isolation_forest.pkl",
                "parameters": MODEL_PARAMS,
                "metrics": if_metrics,
            },
            "xgboost": {
                "file": "xgboost_model.ubj" if xgb_model is not None else None,
                "format": "ubjson" if xgb_model is not None else None,
                "trained": xgb_model is not None,
                "classes": list(XGB_CLASSES),
                "parameters": XGB_PARAMS if xgb_model is not None else None,
                "metrics": xgb_metrics,
            },
        },
        "validation": {
            "false_positive_rate": legacy_report["false_positive_rate"],
            "detection_rate": legacy_report["detection_rate"],
            "test_size": 0.20,
        },
        "score_calibration": score_calibration,
        "training_data": {
            "benign_fit_samples": len(fit_benign),
            "benign_calib_samples": len(calib_benign),
            "benign_samples": len(train_benign_all),
            "attack_samples": len(train_attacks) if xgb_model is not None else 0,
            "samples": len(fit_benign),
            "features": len(FEATURE_ORDER),
        },
    }
    save_model(model, scaler, prelim_metadata, models_dir=out_dir, xgb_model=xgb_model)

    two_tier_report = build_two_tier_report(
        if_metrics=if_metrics,
        xgb_metrics=xgb_metrics,
        hybrid_metrics=hybrid_metrics,
        ablation_summary=ablation_summary,
        models_dir=out_dir,
        dataset_name=dataset_name,
    )
    prelim_metadata["two_tier_evaluation"] = two_tier_report
    with open(out_dir / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(prelim_metadata, f, indent=2)

    if not legacy_report["passes_fpr_target"]:
        print(
            f"[train] WARNING: false_positive_rate={legacy_report['false_positive_rate']:.4f} "
            "exceeds the 5% target (Section 4.3)."
        )

    return prelim_metadata, two_tier_report


def main():
    parser = argparse.ArgumentParser(description="Train KAIROS Isolation Forest + XGBoost threat models")
    parser.add_argument("--data", type=str, default=None, help="Path to CIC-IDS2017-derived CSV")
    parser.add_argument("--label-col", type=str, default="Label", help="Label column name if filtering raw CSV")
    parser.add_argument("--n-synthetic", type=int, default=50_000, help="Synthetic benign sample count (dev mode)")
    parser.add_argument("--n-attacks", type=int, default=12_000, help="Synthetic attack sample count (dev mode)")
    parser.add_argument("--out", type=str, default=str(MODELS_DIR), help="Output directory for model artifacts")
    parser.add_argument("--no-xgboost", action="store_true", help="Train Isolation Forest only")
    parser.add_argument("--no-ablation", action="store_true", help="Skip 8-vs-12 feature ablation comparison")
    parser.add_argument(
        "--target-fpr",
        type=float,
        default=DEFAULT_TARGET_FPR,
        help="Target benign FPR quantile on disjoint calibration split (default: 0.04)",
    )
    parser.add_argument(
        "--feature-transform",
        type=str,
        choices=["none", "log1p"],
        default=DEFAULT_FEATURE_TRANSFORM,
        help="Shared preprocessing transform for training and live scoring (default: none)",
    )
    args = parser.parse_args()

    _, two_tier = run_training(
        data_path=args.data,
        label_col=args.label_col,
        n_synthetic=args.n_synthetic,
        n_attacks=args.n_attacks,
        out_dir=Path(args.out),
        include_xgboost=not args.no_xgboost,
        run_ablation=not args.no_ablation,
        target_fpr=args.target_fpr,
        feature_transform=args.feature_transform,
    )
    print("[train] Two-tier evaluation summary:")
    print(json.dumps(two_tier, indent=2))


def _has_only_feature_cols(path: str) -> bool:
    header = pd.read_csv(path, nrows=0).columns.tolist()
    return set(FEATURE_ORDER).issubset(set(header)) and "Label" not in header


def _load_raw(path: str):
    return pd.read_csv(path)


if __name__ == "__main__":
    main()
