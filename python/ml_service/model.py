"""
Model loading and inference for the KAIROS ML Threat Detection Service.
See Technical Specification — Module 3, Section 4, 5.4, 5.5, 5.6.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Optional, Tuple

import joblib
import numpy as np

from .config import get_attack_label_config, get_thresholds
from .constants import AttackLabel, FEATURE_ORDER, SecurityLevel, XGB_CLASSES
from .features import SUPPORTED_FEATURE_TRANSFORMS

if TYPE_CHECKING:
    # Only needed for type hints; avoids a hard pydantic dependency for
    # non-API consumers of this module (e.g. training/evaluate.py).
    from .schemas import ThreatFeatures

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
MODEL_PATH = MODELS_DIR / "isolation_forest.pkl"
SCALER_PATH = MODELS_DIR / "scaler.pkl"
XGB_MODEL_PATH = MODELS_DIR / "xgboost_model.ubj"


def get_runtime_environment() -> dict:
    """Return installed library versions for compatibility checks against metadata.json."""
    import platform
    import sys

    def _ver(mod_name: str) -> Optional[str]:
        try:
            return getattr(__import__(mod_name), "__version__", None)
        except Exception:
            return None

    return {
        "python": platform.python_version(),
        "platform": sys.platform,
        "scikit_learn": _ver("sklearn"),
        "xgboost": _ver("xgboost"),
        "numpy": _ver("numpy"),
        "scipy": _ver("scipy"),
        "joblib": _ver("joblib"),
        "pandas": _ver("pandas"),
    }


def _check_environment_compatibility(metadata: dict) -> list[str]:
    """Compare metadata.json training_environment against runtime library versions."""
    trained_env = metadata.get("training_environment")
    if not isinstance(trained_env, dict):
        return []
    runtime_env = get_runtime_environment()
    warnings: list[str] = []
    for key in ("scikit_learn", "numpy", "xgboost", "joblib"):
        expected = trained_env.get(key)
        actual = runtime_env.get(key)
        if expected and actual and str(expected) != str(actual):
            warnings.append(f"{key}: trained={expected}, runtime={actual}")
    return warnings


def _load_xgboost_model(xgb_path: Path):
    """Load an XGBClassifier from native cross-platform UBJSON (.ubj) format."""
    from xgboost import XGBClassifier

    clf = XGBClassifier()
    clf.load_model(str(xgb_path))
    return clf


class ModelState:
    """Holds the loaded models + scaler as process-wide state (Section 5.9 startup)."""

    def __init__(self) -> None:
        self.model = None
        self.scaler = None
        self.xgb_model = None
        self.xgb_classes: list[str] = list(XGB_CLASSES)
        self.metadata: dict = {}
        self.model_loaded: bool = False
        self.xgb_loaded: bool = False
        self.feature_transform: str = "none"
        self.environment_warnings: list[str] = []
        self.load_error: Optional[str] = None

    @property
    def components(self) -> dict:
        return {
            "isolation_forest": self.model is not None,
            "scaler": self.scaler is not None,
            "xgboost": self.xgb_loaded,
            "rules": self.model_loaded,
        }

    @property
    def detection_mode(self) -> str:
        if not self.model_loaded:
            return "unavailable"
        return "if_xgb_rules" if self.xgb_loaded else "if_rules_only"

    def load(
        self,
        model_path: Path = MODEL_PATH,
        scaler_path: Path = SCALER_PATH,
        xgb_model_path: Optional[Path] = None,
    ) -> None:
        import json

        self.model = None
        self.scaler = None
        self.xgb_model = None
        self.xgb_classes = list(XGB_CLASSES)
        self.metadata = {}
        self.model_loaded = False
        self.xgb_loaded = False
        self.feature_transform = "none"
        self.environment_warnings = []
        self.load_error = None

        try:
            loaded_model = joblib.load(model_path)
            loaded_scaler = joblib.load(scaler_path)

            scaler_features = getattr(loaded_scaler, "n_features_in_", None)
            if scaler_features is not None and scaler_features != len(FEATURE_ORDER):
                raise ValueError(
                    f"Scaler feature count mismatch: expected {len(FEATURE_ORDER)}, got {scaler_features}"
                )

            metadata: dict = {}
            metadata_path = model_path.parent / "metadata.json"
            if metadata_path.is_file():
                with open(metadata_path, "r", encoding="utf-8") as f:
                    metadata = json.load(f)

                meta_features = metadata.get("features")
                if meta_features is not None and list(meta_features) != list(FEATURE_ORDER):
                    raise ValueError(
                        f"Metadata feature schema mismatch: artifact has {meta_features}, "
                        f"service expects {FEATURE_ORDER}"
                    )

                meta_transform = str(metadata.get("feature_transform", "none") or "none").lower()
                if meta_transform not in SUPPORTED_FEATURE_TRANSFORMS:
                    raise ValueError(
                        f"Unsupported metadata feature_transform '{meta_transform}'. "
                        f"Expected one of {sorted(SUPPORTED_FEATURE_TRANSFORMS)}."
                    )
                self.feature_transform = meta_transform

                self.environment_warnings = _check_environment_compatibility(metadata)
                load_calibration(metadata)

            self.model = loaded_model
            self.scaler = loaded_scaler
            self.metadata = metadata
            self.model_loaded = True

            # Load optional supervised XGBoost hybrid classifier from native UBJSON (Section 4.1 / 4.7)
            xgb_path = xgb_model_path if xgb_model_path is not None else model_path.parent / "xgboost_model.ubj"
            if xgb_path.is_file():
                try:
                    loaded_xgb = _load_xgboost_model(xgb_path)
                    xgb_features = getattr(loaded_xgb, "n_features_in_", None)
                    if xgb_features is None:
                        try:
                            xgb_features = loaded_xgb.get_booster().num_features()
                        except Exception:
                            xgb_features = None
                    if xgb_features is not None and xgb_features != len(FEATURE_ORDER):
                        raise ValueError(
                            f"XGBoost feature count mismatch: expected {len(FEATURE_ORDER)}, got {xgb_features}"
                        )
                    xgb_meta = metadata.get("models", {}).get("xgboost", {})
                    if xgb_meta.get("classes"):
                        self.xgb_classes = list(xgb_meta["classes"])
                    self.xgb_model = loaded_xgb
                    self.xgb_loaded = True
                except Exception as xgb_exc:
                    self.xgb_model = None
                    self.xgb_loaded = False
                    self.load_error = f"XGBoost load warning (running IF + rules): {xgb_exc}"
            elif self.environment_warnings:
                self.load_error = (
                    "Runtime environment differs from training_environment: "
                    + "; ".join(self.environment_warnings)
                )
        except FileNotFoundError as exc:
            self.model_loaded = False
            self.load_error = f"Model file not found: {exc}"
        except Exception as exc:  # pickle errors, schema mismatch, incompatible sklearn version, etc.
            self.model_loaded = False
            self.load_error = f"Model load failed: {exc}"


# Process-wide singleton, populated by FastAPI startup event in app.py
model_state = ModelState()


def raw_anomaly_score(features_scaled: np.ndarray) -> float:
    """
    Returns the raw Isolation Forest anomaly score via score_samples().
    More negative = more anomalous (Section 5.4).
    """
    if model_state.model is None:
        raise RuntimeError("Model is not loaded")
    return float(model_state.model.score_samples(features_scaled)[0])


# Calibration reference points, populated from training/metadata.json at
# startup (see load_calibration()). Falls back to empirical dev baseline if
# unavailable so the service can still start without saturation.
_calibration = {"score_median": -0.4287, "score_p01": -0.6850}


def load_calibration(metadata: dict) -> None:
    """Load score calibration reference points written by training/train.py or ml_menu.py."""
    cal = metadata.get("score_calibration") or metadata.get("calibration")
    if cal and "score_median" in cal and "score_p01" in cal:
        _calibration["score_median"] = float(cal["score_median"])
        _calibration["score_p01"] = float(cal["score_p01"])


def score_to_threat_score(raw_score: float) -> float:
    """
    Convert the raw Isolation Forest anomaly score to a calibrated 0.0-1.0
    threat_score (Section 5.5 step 4).

    RATIONALE (deviation from the spec's literal pseudocode formula):
    Isolation Forest's score_samples() output is not naturally centered at
    0 or bounded the way a plain sigmoid assumes — for a given dataset it
    typically clusters in a narrow band (e.g. -0.7 to -0.3), so applying
    `1/(1+exp(raw_score))` directly saturates every point toward the same
    threat_score regardless of how anomalous it actually is. Instead we
    calibrate against the training set's own score distribution:

      normalized = (score_median - raw_score) / (score_median - score_p01)

    where `score_median` is the median raw score of benign training data
    (normalized -> 0) and `score_p01` is its 1st percentile (normalized ->
    1, i.e. roughly the contamination-rate boundary). Scores more anomalous
    than the 1st percentile naturally push normalized above 1 and clip to
    a maximum threat_score of 1.0.
    """
    median = _calibration["score_median"]
    p01 = _calibration["score_p01"]
    spread = median - p01
    if spread <= 1e-9:
        # Degenerate calibration (e.g. no variance in training scores) —
        # fall back to a simple sign-based heuristic rather than dividing
        # by ~zero.
        return 1.0 if raw_score < median else 0.0
    normalized = (median - raw_score) / spread
    return float(np.clip(normalized, 0.0, 1.0))


def calculate_confidence(raw_score: float) -> float:
    """
    Confidence per Section 4.6: the model's certainty in its anomaly
    assessment, derived from the raw Isolation Forest score.

    Calibrated the same way as score_to_threat_score(): confidence grows
    with how far raw_score sits from the training set's typical (median)
    benign score, relative to the same spread used for threat scoring.
    A point right at the median (perfectly typical traffic) yields low
    confidence-of-anomaly; a point far into anomalous territory yields
    confidence approaching 1.0. This keeps confidence meaningful for the
    DTRE's low-confidence RED override (Section 4.6 / 6.4).
    """
    median = _calibration["score_median"]
    p01 = _calibration["score_p01"]
    spread = median - p01
    if spread <= 1e-9:
        return 0.0
    confidence = abs(median - raw_score) / spread
    return float(np.clip(confidence, 0.0, 1.0))


def map_score_to_level(threat_score: float) -> SecurityLevel:
    """
    Map threat_score to green/yellow/orange/red using configured thresholds
    (Section 5.4).

    AMBIGUITY NOTE: the spec itself is inconsistent at the boundaries.
    Section 5.4's display table shows discrete ranges ("0.50 - 0.74 orange",
    "0.75 - 1.00 red"), which would put a score of exactly 0.75 in RED.
    But Section 8.2's config schema describes `orange: 0.75` as the
    "Upper bound for ORANGE level", which would put 0.75 in ORANGE.
    This implementation follows the Section 8.2 config description (each
    threshold is an inclusive upper bound via `<=`), since the 5.4 table's
    two-decimal ranges read as a rounded/illustrative display rather than
    an exact boundary spec. In practice this only matters for a score of
    exactly 0.75 (vanishingly unlikely with a continuous float score) —
    flagging it here for the same reason Section 5.6 flags the
    failed_logins ambiguity: so the resolution is visible, not silent.
    """
    thresholds = get_thresholds()
    if threat_score <= thresholds.get("green", 0.25):
        return SecurityLevel.GREEN
    if threat_score <= thresholds.get("yellow", 0.50):
        return SecurityLevel.YELLOW
    if threat_score <= thresholds.get("orange", 0.75):
        return SecurityLevel.ORANGE
    return SecurityLevel.RED


def identify_attack_label(features: ThreatFeatures) -> Optional[str]:
    """
    Rule-based attack labeling (Section 4.5 / 5.6).
    Execution order: DOS -> BRUTE_FORCE -> PORT_SCAN -> None.
    """
    cfg = get_attack_label_config()
    if features.packet_rate > cfg.get("dos_threshold", 1000):
        return AttackLabel.DOS.value
    if features.failed_logins > cfg.get("bruteforce_threshold", 10):
        return AttackLabel.BRUTE_FORCE.value
    if features.destination_diversity > cfg.get("portscan_threshold", 50):
        return AttackLabel.PORT_SCAN.value
    return None


def apply_label_activation_threshold(label: Optional[str], threat_score: float) -> Optional[str]:
    """
    Section 4.5: labels only apply if threat_score > activation_threshold (default 0.5).
    Prevents false labels from triggering attack-specific actions.
    """
    cfg = get_attack_label_config()
    activation_threshold = cfg.get("activation_threshold", 0.50)
    if threat_score <= activation_threshold:
        return None
    return label


def predict_xgboost(feature_vector_scaled: np.ndarray) -> Tuple[Optional[str], float]:
    """
    Run the optional supervised XGBoost classifier (Section 4.7).

    Returns: (predicted_class, max_probability). When XGBoost is not loaded,
    returns (None, 0.0).
    """
    if not model_state.xgb_loaded or model_state.xgb_model is None:
        return None, 0.0
    probs = model_state.xgb_model.predict_proba(feature_vector_scaled)[0]
    best_idx = int(np.argmax(probs))
    max_prob = float(probs[best_idx])
    classes = model_state.xgb_classes
    if best_idx >= len(classes):
        return None, max_prob
    return str(classes[best_idx]), max_prob


def combine_hybrid_prediction(
    threat_score: float,
    if_confidence: float,
    rule_label: Optional[str],
    xgb_class: Optional[str],
    xgb_prob: float,
) -> Tuple[float, float, Optional[str]]:
    """
    Combine Isolation Forest, XGBoost, and rule-based fallback outputs per
    Technical Specification Section 4.7:

      - If XGBoost confidence > 0.5:
          * "BENIGN" -> override label to None (suppress false positive)
          * attack class with threat_score < 0.25 -> override label to None
          * otherwise -> use XGBoost label
      - If XGBoost confidence <= 0.5 (or unavailable):
          * fall back to rule-based label (already gated by activation_threshold)
      - If XGBoost confidence > 0.8 and class != "BENIGN":
          * threat_score = max(threat_score, xgb_prob)
    """
    if xgb_class is None:
        return threat_score, if_confidence, rule_label

    if xgb_prob > 0.5:
        if xgb_class == "BENIGN":
            label: Optional[str] = None
        elif xgb_prob > 0.8:
            threat_score = max(threat_score, xgb_prob)
            label = xgb_class
        elif threat_score < 0.25:
            label = None
        else:
            label = xgb_class
        confidence = xgb_prob
    else:
        label = rule_label
        confidence = if_confidence

    return float(np.clip(threat_score, 0.0, 1.0)), float(np.clip(confidence, 0.0, 1.0)), label


def analyze(features: ThreatFeatures, feature_vector_scaled: np.ndarray) -> Tuple[float, SecurityLevel, float, Optional[str]]:
    """
    Full inference pipeline (Section 4.7 / 5.5):
      1. Isolation Forest inference -> calibrated threat_score & confidence
      2. Rule-based attack labeling + activation threshold (fallback)
      3. Optional XGBoost hybrid classification + override rules
      4. Level mapping

    Returns: (threat_score, level, confidence, attack_label)
    """
    raw_score = raw_anomaly_score(feature_vector_scaled)
    threat_score = score_to_threat_score(raw_score)
    if_confidence = calculate_confidence(raw_score)

    rule_label = identify_attack_label(features)
    rule_label = apply_label_activation_threshold(rule_label, threat_score)

    xgb_class, xgb_prob = predict_xgboost(feature_vector_scaled)
    threat_score, confidence, label = combine_hybrid_prediction(
        threat_score=threat_score,
        if_confidence=if_confidence,
        rule_label=rule_label,
        xgb_class=xgb_class,
        xgb_prob=xgb_prob,
    )

    level = map_score_to_level(threat_score)

    return threat_score, level, confidence, label
