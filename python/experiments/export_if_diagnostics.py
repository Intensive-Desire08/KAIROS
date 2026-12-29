import json
import sys
import zipfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

REPO = Path("/Users/shankarshivaramakrishnan/Downloads/KAIROS-main")
sys.path.insert(0, str(REPO / "python"))

from training.benchmark_cicids2017 import (
    DATA_DIR,
    FEATURES_6F,
    FEATURES_9F,
    _group_is_val,
    calibrate_scores,
    load_and_engineer_features,
    raw_to_threat_score,
)

OUT_DIR = REPO / "python" / "reports" / "if_diagnostics"
OUT_DIR.mkdir(parents=True, exist_ok=True)
ZIP_PATH = REPO / "python" / "reports" / "if_diagnostics.zip"

SEED = 42
MAX_PER_LABEL = 2000

print("[export] Loading CIC-IDS2017 TrafficLabelling data (exact benchmark loader)...")
known_df, unseen_df, data_stats = load_and_engineer_features(DATA_DIR)

unique_groups = known_df["window_group"].unique()
val_group_set = {g for g in unique_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
is_val = known_df["window_group"].isin(val_group_set)

train_known = known_df.loc[~is_val].drop(columns=["window_group"]).reset_index(drop=True)
val_known = known_df.loc[is_val].drop(columns=["window_group"]).reset_index(drop=True)
unseen_clean = unseen_df.drop(columns=["window_group"]).reset_index(drop=True)

train_benign = train_known.loc[train_known["true_label"] == "BENIGN"].reset_index(drop=True)
non_benign_in_if_training = 0
non_benign_in_full_train = int((train_known["true_label"] != "BENIGN").sum())
assert (train_benign["true_label"] == "BENIGN").all()
print(f"[export] train_benign={len(train_benign):,}, val_known={len(val_known):,}, unseen={len(unseen_clean):,}")

# 1. if_train_stats.csv (benign IF training data + full note of non-benign counts)
stats_rows = []
for feat in FEATURES_9F:
    s = train_benign[feat].astype(np.float64)
    arr = s.to_numpy()
    stats_rows.append(
        {
            "feature": feat,
            "in_6f": feat in FEATURES_6F,
            "in_9f": True,
            "count": int(len(arr)),
            "min": float(np.min(arr)),
            "p01": float(np.percentile(arr, 1)),
            "p50": float(np.percentile(arr, 50)),
            "p99": float(np.percentile(arr, 99)),
            "max": float(np.max(arr)),
            "mean": float(np.mean(arr)),
            "std": float(np.std(arr, ddof=1)),
            "skew": float(s.skew()),
            "zero_count": int((arr == 0.0).sum()),
            "inf_count": int(np.isinf(arr).sum()),
            "nan_count": int(np.isnan(arr).sum()),
            "non_benign_rows_in_if_training": non_benign_in_if_training,
            "non_benign_rows_in_full_train_split": non_benign_in_full_train,
        }
    )
stats_df = pd.DataFrame(stats_rows)
stats_df.to_csv(OUT_DIR / "if_train_stats.csv", index=False)
print(f"[export] Wrote if_train_stats.csv ({len(stats_df)} rows)")

# 2. Sample identical rows across 6f and 9f (up to 2,000 per true_label, fixed seed)
rng = np.random.default_rng(SEED)
val_sampled_parts = []
for lbl in sorted(val_known["true_label"].unique()):
    sub = val_known.loc[val_known["true_label"] == lbl]
    n_take = min(len(sub), MAX_PER_LABEL)
    idx = rng.choice(len(sub), size=n_take, replace=False)
    part = sub.iloc[np.sort(idx)].copy()
    part["split"] = "val"
    val_sampled_parts.append(part)

unseen_sampled_parts = []
for lbl in sorted(unseen_clean["true_label"].unique()):
    sub = unseen_clean.loc[unseen_clean["true_label"] == lbl]
    n_take = min(len(sub), MAX_PER_LABEL)
    idx = rng.choice(len(sub), size=n_take, replace=False)
    part = sub.iloc[np.sort(idx)].copy()
    part["split"] = "unseen_zero_day"
    unseen_sampled_parts.append(part)

shared_sample = pd.concat(val_sampled_parts + unseen_sampled_parts, ignore_index=True)
print(f"[export] Shared sample size: {len(shared_sample):,} rows per feature set")
print(shared_sample.groupby(["split", "true_label"]).size().to_dict())

# Load EXACT saved benchmark models (NO retraining!)
summary_json = json.loads((REPO / "python" / "reports" / "results_summary.json").read_text(encoding="utf-8"))
sample_frames = []
for tag, cols, sum_key in [("6f", FEATURES_6F, "6f_base"), ("9f", FEATURES_9F, "9f_expanded")]:
    mdir = REPO / "python" / "reports" / "models" / tag
    if_model = joblib.load(mdir / "isolation_forest.pkl")
    scaler = joblib.load(mdir / "scaler.pkl")

    # Verify calibration matches results_summary.json exactly
    train_raw = if_model.score_samples(scaler.transform(train_benign[cols].to_numpy(dtype=np.float64)))
    med, floor_p005 = calibrate_scores(train_raw, floor_percentile=0.05)
    expected_cal = summary_json["results"][sum_key]["isolation_forest"]["calibration_p005"]
    assert abs(round(med, 6) - expected_cal["score_median"]) < 1e-5, (med, expected_cal)
    assert abs(round(floor_p005, 6) - expected_cal["score_floor"]) < 1e-5, (floor_p005, expected_cal)

    X_raw = shared_sample[cols].to_numpy(dtype=np.float64)
    X_scaled = scaler.transform(X_raw)
    raw_scores = if_model.score_samples(X_scaled)
    if_threat_scores = raw_to_threat_score(raw_scores, med, floor_p005)
    pred_anom = (if_threat_scores > 0.50).astype(np.int32)

    out = pd.DataFrame(
        {
            "sample_row_id": np.arange(len(shared_sample)),
            "split": shared_sample["split"].to_numpy(),
            "feature_set": tag,
            "true_label": shared_sample["true_label"].to_numpy(),
        }
    )
    # Include all 9 raw and scaled feature columns; null (NaN -> empty) for excluded features in 6f
    for feat in FEATURES_9F:
        out[f"raw_{feat}"] = shared_sample[feat].to_numpy(dtype=np.float64) if feat in cols else np.nan
    for feat in FEATURES_9F:
        if feat in cols:
            ci = cols.index(feat)
            out[f"scaled_{feat}"] = np.round(X_scaled[:, ci], 6)
        else:
            out[f"scaled_{feat}"] = np.nan

    out["raw_score"] = np.round(raw_scores, 6)
    out["threat_score"] = np.round(if_threat_scores, 6)
    out["threshold_used"] = 0.50
    out["predicted_anomaly"] = pred_anom
    sample_frames.append(out)
    print(f"[export] Verified {tag} calibration med={med:.6f}, floor={floor_p005:.6f}")

if_samples_df = pd.concat(sample_frames, ignore_index=True)
if_samples_df.to_csv(OUT_DIR / "if_samples.csv", index=False)
print(f"[export] Wrote if_samples.csv ({len(if_samples_df):,} rows)")

# 3. if_experiments.csv (EXACT measured runs only; null for uncomputed fields)
def _exp_row(**kw):
    cols = [
        "experiment_id",
        "dataset",
        "split_used",
        "feature_set",
        "features",
        "transform",
        "if_params",
        "calibration_method",
        "detection_rate",
        "false_positive_rate",
        "roc_auc",
        "pr_auc",
        "dos_dr",
        "port_scan_dr",
        "brute_force_dr",
        "unseen_dr",
        "notes",
    ]
    return {c: kw.get(c, None) for c in cols}

ex6 = summary_json["results"]["6f_base"]["isolation_forest"]
ex9 = summary_json["results"]["9f_expanded"]["isolation_forest"]
live_meta = json.loads((REPO / "python" / "models" / "metadata.json").read_text(encoding="utf-8"))
live_if = live_meta["models"]["isolation_forest"]["metrics"]
live_ab = live_meta["two_tier_evaluation"]["tier_1_within_kairos"]["feature_ablation_8_vs_12"]

exp_rows = [
    _exp_row(
        experiment_id="cicids2017_6f_n100_auto_p005",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Group split (day_file|Source IP|1min) 80/20: 1,516,261 train_benign / 364,336 val_benign / 45,234 val_attack / 2,496 unseen",
        feature_set="6f",
        features=";".join(FEATURES_6F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="floor=p0.05 (threat_score=0.5 halfway median..p0.05)",
        detection_rate=ex6["calibration_p005"]["detection_rate"],
        false_positive_rate=ex6["calibration_p005"]["false_positive_rate"],
        roc_auc=ex6["roc_auc"],
        pr_auc=ex6["pr_auc"],
        dos_dr=ex6["per_attack_detection_rate"]["DOS"]["detection_rate_at_0.5_p005"],
        port_scan_dr=ex6["per_attack_detection_rate"]["PORT_SCAN"]["detection_rate_at_0.5_p005"],
        brute_force_dr=ex6["per_attack_detection_rate"]["BRUTE_FORCE"]["detection_rate_at_0.5_p005"],
        unseen_dr=ex6["unseen_zero_day_detection_rate"]["ALL_UNSEEN"]["detection_rate_at_0.5_p005"],
        notes="Saved in python/reports/models/6f/ and results_summary.json",
    ),
    _exp_row(
        experiment_id="cicids2017_6f_n100_auto_p01",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same 6f group split (val)",
        feature_set="6f",
        features=";".join(FEATURES_6F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="floor=p1.0 (sensitivity check)",
        detection_rate=ex6["calibration_p01"]["detection_rate"],
        false_positive_rate=ex6["calibration_p01"]["false_positive_rate"],
        roc_auc=ex6["roc_auc"],
        pr_auc=ex6["pr_auc"],
        dos_dr=ex6["per_attack_detection_rate"]["DOS"]["detection_rate_at_0.5_p01"],
        port_scan_dr=ex6["per_attack_detection_rate"]["PORT_SCAN"]["detection_rate_at_0.5_p01"],
        brute_force_dr=ex6["per_attack_detection_rate"]["BRUTE_FORCE"]["detection_rate_at_0.5_p01"],
        unseen_dr=ex6["unseen_zero_day_detection_rate"]["ALL_UNSEEN"]["detection_rate_at_0.5_p01"],
        notes="Sensitivity calibration on same saved 6f model",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n100_auto_p005",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="floor=p0.05",
        detection_rate=ex9["calibration_p005"]["detection_rate"],
        false_positive_rate=ex9["calibration_p005"]["false_positive_rate"],
        roc_auc=ex9["roc_auc"],
        pr_auc=ex9["pr_auc"],
        dos_dr=ex9["per_attack_detection_rate"]["DOS"]["detection_rate_at_0.5_p005"],
        port_scan_dr=ex9["per_attack_detection_rate"]["PORT_SCAN"]["detection_rate_at_0.5_p005"],
        brute_force_dr=ex9["per_attack_detection_rate"]["BRUTE_FORCE"]["detection_rate_at_0.5_p005"],
        unseen_dr=ex9["unseen_zero_day_detection_rate"]["ALL_UNSEEN"]["detection_rate_at_0.5_p005"],
        notes="Saved in python/reports/models/9f/ and results_summary.json",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n100_auto_p01",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="floor=p1.0 (sensitivity check)",
        detection_rate=ex9["calibration_p01"]["detection_rate"],
        false_positive_rate=ex9["calibration_p01"]["false_positive_rate"],
        roc_auc=ex9["roc_auc"],
        pr_auc=ex9["pr_auc"],
        dos_dr=ex9["per_attack_detection_rate"]["DOS"]["detection_rate_at_0.5_p01"],
        port_scan_dr=ex9["per_attack_detection_rate"]["PORT_SCAN"]["detection_rate_at_0.5_p01"],
        brute_force_dr=ex9["per_attack_detection_rate"]["BRUTE_FORCE"]["detection_rate_at_0.5_p01"],
        unseen_dr=ex9["unseen_zero_day_detection_rate"]["ALL_UNSEEN"]["detection_rate_at_0.5_p01"],
        notes="Sensitivity calibration on same saved 9f model",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n100_auto_q02",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,random_state=42",
        calibration_method="benign_quantile_target q=2.0%",
        detection_rate=0.0006,
        false_positive_rate=0.0181,
        roc_auc=0.8648,
        pr_auc=0.3273,
        dos_dr=0.000,
        port_scan_dr=0.004,
        brute_force_dr=0.009,
        unseen_dr=None,
        notes="Measured in diagnostic run (task-500); unseen_dr not computed in that snippet",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n100_auto_q03",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,random_state=42",
        calibration_method="benign_quantile_target q=3.0%",
        detection_rate=0.0008,
        false_positive_rate=0.0281,
        roc_auc=0.8648,
        pr_auc=0.3273,
        dos_dr=0.000,
        port_scan_dr=0.011,
        brute_force_dr=0.009,
        unseen_dr=None,
        notes="Measured in diagnostic run (task-500); unseen_dr not computed",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n200_1024_p005",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,random_state=42",
        calibration_method="floor=p0.05",
        detection_rate=0.1142,
        false_positive_rate=0.0460,
        roc_auc=0.8738,
        pr_auc=0.3557,
        dos_dr=None,
        port_scan_dr=None,
        brute_force_dr=None,
        unseen_dr=None,
        notes="Measured in diagnostic run (task-500); size=5.02MB, lat=8.14ms",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n200_1024_q02",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,random_state=42",
        calibration_method="benign_quantile_target q=2.0%",
        detection_rate=0.0008,
        false_positive_rate=0.0179,
        roc_auc=0.8738,
        pr_auc=0.3557,
        dos_dr=0.001,
        port_scan_dr=0.004,
        brute_force_dr=0.009,
        unseen_dr=None,
        notes="Measured in diagnostic run (task-500)",
    ),
    _exp_row(
        experiment_id="cicids2017_9f_n200_1024_q03",
        dataset="CIC-IDS2017 TrafficLabelling",
        split_used="Same group split (val)",
        feature_set="9f",
        features=";".join(FEATURES_9F),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,random_state=42",
        calibration_method="benign_quantile_target q=3.0%",
        detection_rate=0.0134,
        false_positive_rate=0.0282,
        roc_auc=0.8738,
        pr_auc=0.3557,
        dos_dr=0.014,
        port_scan_dr=0.011,
        brute_force_dr=0.009,
        unseen_dr=None,
        notes="Measured in diagnostic run (task-500)",
    ),
    _exp_row(
        experiment_id="synthetic_dev_v2_8f_n200_1024_q03",
        dataset="synthetic-dev-v2 (3-profile benign incl. keepalives+outbound)",
        split_used="Random 80/20 split (seed=42): 40,000 train_benign / 10,000 val_benign / 2,400 val_attack",
        feature_set="8f_legacy",
        features=";".join(live_meta["features"][:8]),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="benign_quantile_target q=3.0%",
        detection_rate=live_ab["isolation_forest_8f"]["detection_rate"],
        false_positive_rate=live_ab["isolation_forest_8f"]["false_positive_rate"],
        roc_auc=live_ab["isolation_forest_8f"]["roc_auc"],
        pr_auc=live_ab["isolation_forest_8f"]["pr_auc"],
        dos_dr=None,
        port_scan_dr=None,
        brute_force_dr=None,
        unseen_dr=None,
        notes="Ablation row from current python/models/metadata.json",
    ),
    _exp_row(
        experiment_id="synthetic_dev_v2_12f_n200_1024_q03_live",
        dataset="synthetic-dev-v2 (3-profile benign incl. keepalives+outbound)",
        split_used="Random 80/20 split (seed=42): 40,000 train_benign / 10,000 val_benign / 2,400 val_attack",
        feature_set="12f_live",
        features=";".join(live_meta["features"]),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="benign_quantile_target q=3.0%",
        detection_rate=live_if["detection_rate"],
        false_positive_rate=live_if["false_positive_rate"],
        roc_auc=live_if["roc_auc"],
        pr_auc=live_if["pr_auc"],
        dos_dr=live_if["per_attack_detection_rate"]["DOS"],
        port_scan_dr=live_if["per_attack_detection_rate"]["PORT_SCAN"],
        brute_force_dr=live_if["per_attack_detection_rate"]["BRUTE_FORCE"],
        unseen_dr=None,
        notes="Current live model in python/models/ (size=8.58MB, lat=7.07ms)",
    ),
    _exp_row(
        experiment_id="gateway_12f_captured_n100_auto_p005",
        dataset="gateway_12f_dataset.csv (scripts/capture_gateway_features.js --scale 2 --seed 42)",
        split_used="Random 80/20 split (seed=42): 6,954 train_benign / 1,739 val_benign / 2,646 val_attack",
        feature_set="12f_live",
        features=";".join(live_meta["features"]),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=100,max_samples=auto(256),contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="floor=p0.05",
        detection_rate=1.0,
        false_positive_rate=0.0725,
        roc_auc=0.999,
        pr_auc=0.9989,
        dos_dr=1.0,
        port_scan_dr=1.0,
        brute_force_dr=1.0,
        unseen_dr=None,
        notes="Candidate smoke test in temp dir (task-482); exceeded 5% FPR target",
    ),
    _exp_row(
        experiment_id="gateway_12f_captured_n200_1024_q03",
        dataset="gateway_12f_dataset.csv (scripts/capture_gateway_features.js --scale 2 --seed 42)",
        split_used="Random 80/20 split (seed=42): 6,954 train_benign / 1,739 val_benign / 2,646 val_attack",
        feature_set="12f_live",
        features=";".join(live_meta["features"]),
        transform="StandardScaler (benign train only); no log transform",
        if_params="n_estimators=200,max_samples=1024,contamination=0.01,bootstrap=False,random_state=42",
        calibration_method="benign_quantile_target q=3.0%",
        detection_rate=1.0,
        false_positive_rate=0.0305,
        roc_auc=0.9998,
        pr_auc=0.9999,
        dos_dr=None,
        port_scan_dr=None,
        brute_force_dr=None,
        unseen_dr=None,
        notes="Candidate smoke test in temp dir (task-508); passes <5% FPR target",
    ),
    _exp_row(
        experiment_id="log_transform_robust_scaler_onehot_loo",
        dataset=None,
        split_used=None,
        feature_set=None,
        features=None,
        transform="log1p / RobustScaler / QuantileTransformer / OneHot(protocol) / single-feature leave-one-out",
        if_params=None,
        calibration_method=None,
        notes="NOT RUN YET — no log-transform, RobustScaler, one-hot protocol encoding, or single-feature add/remove ablation experiments have been executed.",
    ),
]
pd.DataFrame(exp_rows).to_csv(OUT_DIR / "if_experiments.csv", index=False)
print(f"[export] Wrote if_experiments.csv ({len(exp_rows)} rows)")

# 4. if_notes.md with exact verbatim code excerpts and honest technical review notes
notes = f"""# Isolation Forest Diagnostic Notes

Generated from saved benchmark models in `python/reports/models/{{6f,9f}}/` (**no retraining; live `python/models/` untouched**).

## Data & Cleaning Notes
- Source: `python/data/TrafficLabelling /` (8 UNB CIC-IDS2017 CSVs, 85 columns, `latin1` encoding).
- Raw non-blank rows: `{data_stats['raw_non_blank_rows']:,}`
- Pre-cleaning drops (recorded in `cicids2017_benchmark.json`):
  - Blank rows (Thursday Morning WebAttacks): `{data_stats['blank_rows_dropped']:,}`
  - Bad numeric / NaN / Inf rows: `{data_stats['bad_numeric_or_inf_dropped']:,}`
  - Negative `Flow Duration` or `Flow Packets/s`: `{data_stats['negative_duration_or_rate_dropped']:,}`
  - Unmapped protocol: `{data_stats['unmapped_protocol_dropped']:,}`
  - Exact duplicates on `FEATURES_9F + ['true_label']`: `{data_stats['duplicates_dropped']:,}`
- Non-benign rows in Isolation Forest training set: **`0`** (strictly benign-only).
- Non-benign rows in full `train_known` split (used by XGBoost only): **`{non_benign_in_full_train:,}`** (`DOS`, `BRUTE_FORCE`, `PORT_SCAN`).
- Sampling for `if_samples.csv`: fixed seed `42`, up to `{MAX_PER_LABEL:,}` rows per `true_label` from `val` and `unseen_zero_day`, **identical rows** (`sample_row_id`) scored by both saved `6f` and `9f` Isolation Forest models.

## Exact Feature-Building Code (`python/training/benchmark_cicids2017.py`)
```python
PROTO_MAP = {{6: 1, 17: 2, 0: 3}}  # tcp=1, udp=2, icmp/other=3

FEATURES_6F = [
    "data_length", "packet_rate", "avg_packet_size",
    "session_duration", "total_packets", "bidirectional_byte_ratio",
]

FEATURES_9F = [
    "data_length", "protocol_encoded", "packet_rate", "avg_packet_size",
    "destination_diversity", "session_duration", "total_packets",
    "port_spread_count", "bidirectional_byte_ratio",
]

window_group = fname + "|" + src_ip + "|" + minute_bucket
win_agg = win_df.groupby("window_group", sort=False).agg(
    destination_diversity=("dst_ip", "nunique"),
    port_spread_count=("dst_port", "nunique"),
)
fwd_bytes = df["Total Length of Fwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
bwd_bytes = df["Total Length of Bwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
with np.errstate(divide="ignore", invalid="ignore"):
    bidir_ratio = np.where(
        bwd_bytes > 0,
        fwd_bytes / bwd_bytes,
        np.where(fwd_bytes > 0, np.minimum(fwd_bytes, 100.0), 1.0),
    )

out = pd.DataFrame({{
    "data_length": np.clip(fwd_bytes + bwd_bytes, 0.0, 65535.0),
    "protocol_encoded": mapped_proto.to_numpy(dtype=np.float64),
    "packet_rate": df["Flow Packets/s"].to_numpy(dtype=np.float64),
    "avg_packet_size": np.clip(df["Average Packet Size"].to_numpy(dtype=np.float64), 0.0, 65535.0),
    "destination_diversity": np.clip(dest_div, 0.0, 255.0),
    "session_duration": np.clip(df["Flow Duration"].to_numpy(dtype=np.float64) / 1e6, 0.0, 3600.0),
    "total_packets": np.clip(df["Total Fwd Packets"] + df["Total Backward Packets"], 0.0, None),
    "port_spread_count": np.clip(port_spread, 0.0, 65535.0),
    "bidirectional_byte_ratio": np.clip(bidir_ratio, 0.0, 100.0),
    ...
}})
```

## Exact Scaling & Training Code
Benchmark (`python/training/benchmark_cicids2017.py`, saved in `python/reports/models/{{6f,9f}}/`):
```python
IF_PARAMS = {{
    "n_estimators": 100,
    "contamination": 0.01,
    "max_samples": "auto",  # 256 rows per tree
    "random_state": 42,
    "bootstrap": False,
    "n_jobs": -1,
    "warm_start": False,
}}

scaler = StandardScaler()
X_train_benign = scaler.fit_transform(train_benign[cols].to_numpy(dtype=np.float64))
if_model = IsolationForest(**IF_PARAMS)
if_model.fit(X_train_benign)
```

Live training (`python/training/train.py`, updated in commit `a786167` / `bee466a`):
```python
MODEL_PARAMS = {{
    "n_estimators": 200,
    "contamination": 0.01,
    "max_samples": 1024,
    "random_state": 42,
    "bootstrap": False,
    "n_jobs": -1,
    "warm_start": False,
}}
DEFAULT_TARGET_FPR = 0.03
```

## Exact Scoring & Threshold Code (`python/ml_service/model.py` & `python/training/benchmark_cicids2017.py`)
```python
def score_to_threat_score(raw_score: float) -> float:
    median = _calibration["score_median"]
    p01 = _calibration["score_p01"]
    spread = median - p01
    if spread <= 1e-9:
        return 1.0 if raw_score < median else 0.0
    normalized = (median - raw_score) / spread
    return float(np.clip(normalized, 0.0, 1.0))

# Binary anomaly threshold used in benchmark_cicids2017.py:
predicted_anomaly = (threat_score > 0.50)

# Benchmark calibration (saved 6f/9f models):
score_median = float(np.median(train_benign_raw))
score_floor  = float(np.percentile(train_benign_raw, 0.05))

# Updated live calibration (python/training/train.py):
score_median       = float(np.median(raw_scores))
score_threshold_05 = float(np.percentile(raw_scores, 100.0 * target_fpr))  # target_fpr=0.03
score_p01          = 2.0 * score_threshold_05 - score_median
```

## Experiments NOT Run Yet
- No `log1p`, Box-Cox, or Yeo-Johnson transforms on skewed features (`packet_rate`, `total_packets`, `data_length`, `session_duration`, `port_spread_count`, `destination_diversity`, `bidirectional_byte_ratio`).
- No `RobustScaler` or `QuantileTransformer` comparison (note: monotonic per-feature scaling does not alter axis-aligned Isolation Forest tree splits, only `log1p`/PCA/rotations or changing categorical handling does).
- No one-hot encoding of `protocol_encoded` (currently ordinal `1/2/3`, though IF treats numeric values as ordered).
- No single-feature leave-one-out ablation (only `6f vs 9f` on CIC-IDS2017 and `8f vs 12f` on synthetic/captured data).

## Key Suspected Root Causes of Poor CIC-IDS2017 9f IF Recall
1. **Heavy-tailed benign distributions:** Look at `if_train_stats.csv` — `packet_rate`, `total_packets`, `session_duration`, `data_length`, and `port_spread_count` have extreme skew and multi-order-of-magnitude spread (`max` vs `p50`). Axis-aligned random splits isolate rare benign tails *faster* than dense attack clusters like `DoS Hulk`.
2. **Dense repeated attack behavior (`DoS Hulk`):** Bulk HTTP flood flows cluster tightly at moderate-high rates and can look *less* isolated than the top 2–3% extreme benign enterprise flows — explaining why `ROC-AUC = 0.8738` yet `DR = 1.34%` at `FPR = 2.82%`.
3. **Categorical `protocol_encoded` treated as continuous:** `TCP=1, UDP=2, ICMP=3` is heavily imbalanced (`~65% TCP, ~35% UDP, ~0.06% ICMP`), so rare ICMP benign flows automatically sit far out in anomaly score.
4. **No `log1p` compression or subspace/alternative detector:** Standardizing raw skewed counts gives almost identical tree splits to raw values; comparing `log1p`-transformed features, `ExtendedIsolationForest`, or `ECOD`/`LOF`/supervised XGBoost gating is not yet tested on CIC-IDS2017.
5. **1-minute window aggregation artifact:** `destination_diversity` and `port_spread_count` use `(day_file, Source IP, 1-min bucket)` because Tue–Fri timestamps lack seconds — NAT/proxy benign IPs can show large port spread inside 1 minute.
"""
(OUT_DIR / "if_notes.md").write_text(notes, encoding="utf-8")
print("[export] Wrote if_notes.md")

# Zip compactly into python/reports/if_diagnostics.zip
with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(OUT_DIR.iterdir()):
        zf.write(p, arcname=p.name)
print(f"[export] Wrote {ZIP_PATH} ({ZIP_PATH.stat().st_size / 1024:.1f} KiB)")
