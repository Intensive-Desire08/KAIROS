import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ml_service import model as model_module
from ml_service.constants import SecurityLevel


class DummyFeatures:
    def __init__(self, packet_rate=10.0, failed_logins=0, destination_diversity=1):
        self.packet_rate = packet_rate
        self.failed_logins = failed_logins
        self.destination_diversity = destination_diversity


@pytest.fixture(autouse=True)
def reset_calibration():
    """Ensure a known calibration for deterministic threat-score tests."""
    saved_calib = model_module._calibration.copy()
    model_module.load_calibration({"score_calibration": {"score_median": -0.4, "score_p01": -0.8}})
    yield
    model_module.load_calibration({"score_calibration": saved_calib})


def test_score_to_threat_score_at_median_is_zero():
    assert model_module.score_to_threat_score(-0.4) == pytest.approx(0.0, abs=1e-6)


def test_score_to_threat_score_at_floor_is_one():
    assert model_module.score_to_threat_score(-0.8) == pytest.approx(1.0, abs=1e-6)


def test_score_to_threat_score_beyond_floor_clips_to_one():
    assert model_module.score_to_threat_score(-1.5) == 1.0


def test_score_to_threat_score_above_median_clips_to_zero():
    assert model_module.score_to_threat_score(0.2) == 0.0


def test_calculate_confidence_at_median_is_low():
    assert model_module.calculate_confidence(-0.4) == pytest.approx(0.0, abs=1e-6)


def test_calculate_confidence_far_from_median_is_high():
    assert model_module.calculate_confidence(-0.8) == pytest.approx(1.0, abs=1e-6)


# --- Level mapping (Section 5.4) ---

def test_map_score_to_level_green():
    assert model_module.map_score_to_level(0.10) == SecurityLevel.GREEN


def test_map_score_to_level_yellow():
    assert model_module.map_score_to_level(0.40) == SecurityLevel.YELLOW


def test_map_score_to_level_orange():
    assert model_module.map_score_to_level(0.60) == SecurityLevel.ORANGE


def test_map_score_to_level_red():
    assert model_module.map_score_to_level(0.90) == SecurityLevel.RED


# --- Attack labeling (Section 4.5 / 5.6) ---

def test_identify_attack_label_dos():
    features = DummyFeatures(packet_rate=1500)
    assert model_module.identify_attack_label(features) == "DOS"


def test_identify_attack_label_bruteforce():
    features = DummyFeatures(packet_rate=10, failed_logins=15)
    assert model_module.identify_attack_label(features) == "BRUTE_FORCE"


def test_identify_attack_label_portscan():
    features = DummyFeatures(packet_rate=10, failed_logins=0, destination_diversity=60)
    assert model_module.identify_attack_label(features) == "PORT_SCAN"


def test_identify_attack_label_none():
    features = DummyFeatures(packet_rate=10, failed_logins=0, destination_diversity=1)
    assert model_module.identify_attack_label(features) is None


def test_dos_takes_priority_over_bruteforce_and_portscan():
    """Execution order per Section 4.5: DOS checked first."""
    features = DummyFeatures(packet_rate=1500, failed_logins=20, destination_diversity=100)
    assert model_module.identify_attack_label(features) == "DOS"


def test_label_activation_threshold_suppresses_label_below_0_5():
    """Section 4.5: labels only apply if threat_score > 0.5."""
    result = model_module.apply_label_activation_threshold("DOS", threat_score=0.3)
    assert result is None


def test_label_activation_threshold_allows_label_above_0_5():
    result = model_module.apply_label_activation_threshold("DOS", threat_score=0.6)
    assert result == "DOS"


# --- Hybrid IF + XGBoost combination rules (Section 4.7) ---

def test_combine_hybrid_falls_back_to_rules_when_xgb_missing():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.65, if_confidence=0.70, rule_label="DOS", xgb_class=None, xgb_prob=0.0
    )
    assert ts == 0.65
    assert conf == 0.70
    assert lbl == "DOS"


def test_combine_hybrid_uses_xgb_label_when_confident():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.55, if_confidence=0.40, rule_label=None, xgb_class="PORT_SCAN", xgb_prob=0.72
    )
    assert ts == 0.55
    assert conf == 0.72
    assert lbl == "PORT_SCAN"


def test_combine_hybrid_overrides_score_when_xgb_high_confidence_attack():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.40, if_confidence=0.35, rule_label=None, xgb_class="BRUTE_FORCE", xgb_prob=0.92
    )
    assert ts == pytest.approx(0.92)
    assert conf == pytest.approx(0.92)
    assert lbl == "BRUTE_FORCE"


def test_combine_hybrid_benign_override_suppresses_false_positive_label():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.62, if_confidence=0.55, rule_label="PORT_SCAN", xgb_class="BENIGN", xgb_prob=0.88
    )
    assert ts == 0.62
    assert conf == 0.88
    assert lbl is None


def test_combine_hybrid_low_threat_score_suppresses_mid_confidence_xgb_label():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.10, if_confidence=0.10, rule_label=None, xgb_class="DOS", xgb_prob=0.65
    )
    assert lbl is None


def test_combine_hybrid_low_confidence_xgb_falls_back_to_rules():
    ts, conf, lbl = model_module.combine_hybrid_prediction(
        threat_score=0.70, if_confidence=0.68, rule_label="DOS", xgb_class="PORT_SCAN", xgb_prob=0.40
    )
    assert ts == 0.70
    assert conf == 0.68
    assert lbl == "DOS"


def test_model_state_rejects_mismatched_metadata_schema(tmp_path):
    import json
    import joblib
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    import numpy as np

    X = np.random.default_rng(0).normal(size=(20, 12))
    scaler = StandardScaler().fit(X)
    iso = IsolationForest(n_estimators=5, random_state=0).fit(scaler.transform(X))
    joblib.dump(iso, tmp_path / "isolation_forest.pkl")
    joblib.dump(scaler, tmp_path / "scaler.pkl")
    (tmp_path / "metadata.json").write_text(json.dumps({"features": ["data_length"] * 8}))

    state = model_module.ModelState()
    state.load(tmp_path / "isolation_forest.pkl", tmp_path / "scaler.pkl")
    assert state.model_loaded is False
    assert state.detection_mode == "unavailable"
    assert "mismatch" in (state.load_error or "").lower()


def test_model_state_loads_native_ubjson_xgboost_and_checks_env(tmp_path):
    import json
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    from xgboost import XGBClassifier
    from ml_service.constants import FEATURE_ORDER

    rng = np.random.default_rng(7)
    X = rng.normal(size=(40, len(FEATURE_ORDER)))
    y = rng.integers(0, 4, size=40)
    scaler = StandardScaler().fit(X)
    Xs = scaler.transform(X)
    iso = IsolationForest(n_estimators=5, random_state=7).fit(Xs)
    xgb = XGBClassifier(
        n_estimators=5, max_depth=2, objective="multi:softprob", num_class=4, random_state=7
    ).fit(Xs, y)

    joblib.dump(iso, tmp_path / "isolation_forest.pkl")
    joblib.dump(scaler, tmp_path / "scaler.pkl")
    xgb.save_model(str(tmp_path / "xgboost_model.ubj"))
    (tmp_path / "metadata.json").write_text(
        json.dumps(
            {
                "features": FEATURE_ORDER,
                "training_environment": {"scikit_learn": "0.0.0-test"},
            }
        )
    )

    state = model_module.ModelState()
    state.load(tmp_path / "isolation_forest.pkl", tmp_path / "scaler.pkl")
    assert state.model_loaded is True
    assert state.xgb_loaded is True
    assert state.detection_mode == "if_xgb_rules"
    assert state.components == {
        "isolation_forest": True,
        "scaler": True,
        "xgboost": True,
        "rules": True,
    }
    assert any("scikit_learn" in w for w in state.environment_warnings)
    probs = state.xgb_model.predict_proba(Xs[:2])
    assert probs.shape == (2, 4)


def test_model_state_reads_feature_transform_and_rejects_unknown(tmp_path):
    import json
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    from ml_service.constants import FEATURE_ORDER

    X = np.random.default_rng(1).normal(size=(20, len(FEATURE_ORDER)))
    scaler = StandardScaler().fit(X)
    iso = IsolationForest(n_estimators=5, random_state=1).fit(scaler.transform(X))
    joblib.dump(iso, tmp_path / "isolation_forest.pkl")
    joblib.dump(scaler, tmp_path / "scaler.pkl")

    (tmp_path / "metadata.json").write_text(
        json.dumps({"features": FEATURE_ORDER, "feature_transform": "log1p"})
    )
    state = model_module.ModelState()
    state.load(tmp_path / "isolation_forest.pkl", tmp_path / "scaler.pkl")
    assert state.model_loaded is True
    assert state.feature_transform == "log1p"

    (tmp_path / "metadata.json").write_text(
        json.dumps({"features": FEATURE_ORDER, "feature_transform": "bogus"})
    )
    state.load(tmp_path / "isolation_forest.pkl", tmp_path / "scaler.pkl")
    assert state.model_loaded is False
    assert "unsupported metadata feature_transform" in (state.load_error or "").lower()
