# KAIROS ML Models

This directory holds the versioned V1 12-feature artifacts (`version: "2.0.0"`,
`feature_schema_version: "2.0.0"`) loaded by the ML Service at startup
(`ml_service/model.py :: ModelState.load()`):

| File | Description |
|---|---|
| `isolation_forest.pkl` | Trained `sklearn.ensemble.IsolationForest` (unsupervised, benign-only) |
| `scaler.pkl` | Fitted `sklearn.preprocessing.StandardScaler` (12 features) |
| `xgboost_model.ubj` | Trained `xgboost.XGBClassifier` in native cross-platform UBJSON format (`BENIGN`, `DOS`, `BRUTE_FORCE`, `PORT_SCAN`) |
| `metadata.json` | Model/schema version, `training_environment`, `features` order, hyperparameters, calibration, two-tier evaluation, and 8-vs-12 feature ablation |

## Schema compatibility check

At startup, `ModelState.load()` verifies that:
- `scaler.n_features_in_` matches `len(ml_service.constants.FEATURE_ORDER)` (12).
- `metadata.json["features"]` matches `ml_service.constants.FEATURE_ORDER` in exact order.
- `xgboost_model.n_features_in_` (if present) matches `len(FEATURE_ORDER)` (12).

If the scaler or metadata feature schema disagrees with the service, startup fails
closed (`model_loaded: false`) with an explicit error in `/health`.

## Regenerating

```bash
cd python
python training/train.py                      # synthetic dev data (IF + XGBoost + 8-vs-12 ablation)
python training/train.py --data path/to.csv   # real CIC-IDS2017 CSV (benign-only or labeled)
python training/train.py --no-xgboost         # optional IF-only escape hatch
```

Both `training/train.py` and `python/ml_menu.py` (`[6] Train / Retrain Model`)
call the same `run_training()` pipeline so `metadata.json` stays consistent.

## Score calibration

`metadata.json` includes a `score_calibration` block (`score_median`, `score_p01`)
computed from the benign training set's own Isolation Forest scores. `ml_service/model.py`
uses these to convert `score_samples()` output into the 0.0–1.0 `threat_score` —
see the docstring on `score_to_threat_score()` for why a plain sigmoid on the raw
score doesn't work in practice and this calibrated approach is used instead.

**Do not delete `metadata.json` without retraining** — without it the service falls
back to uncalibrated defaults and threat scores will be meaningless.

## Architecture scope

- **V1 (current):** Centralized ML inference service combining Isolation Forest,
  XGBoost hybrid classification, and rule-based fallback (`centralized_v1`).
- **V3 (future possibility only):** Federated learning across multiple independent
  sites; not implemented in V1.

## Evaluation caveats

The shipped `metadata.json` contains **Tier 1 (within-KAIROS)** metrics measured on
`synthetic-dev-v2` (40,000 benign / 9,600 attack train; 10,000 benign / 2,400 attack
held-out validation) and a **Tier 2 (external anchors)** block with explicit
comparability caveats (TRE, Elhajj SECRYPT 2026; CIC-IDS2017). Synthetic dev data
cleanly separates attack classes (yielding 1.00 XGBoost accuracy/F1); retrain and
reevaluate on real labeled CIC-IDS2017 / TON_IoT datasets before publishing
benchmark claims.
