import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ml_service.constants import FEATURE_ORDER
from ml_service.features import (
    apply_feature_transform,
    apply_log1p_transform,
    build_feature_vector,
    encode_protocol,
    normalize_features,
)


class DummyFeatures:
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


def test_encode_protocol_known_values():
    assert encode_protocol("websocket") == 0
    assert encode_protocol("tcp") == 1
    assert encode_protocol("udp") == 2
    assert encode_protocol("icmp") == 3


def test_encode_protocol_case_insensitive():
    assert encode_protocol("WebSocket") == 0
    assert encode_protocol("TCP") == 1


def test_encode_protocol_unknown_raises():
    with pytest.raises(ValueError):
        encode_protocol("http")


def test_build_feature_vector_order_and_shape():
    features = DummyFeatures(
        data_length=100,
        protocol="tcp",
        packet_rate=5.0,
        avg_packet_size=200.0,
        destination_diversity=2,
        failed_logins=0,
    )
    vector = build_feature_vector(features)
    assert vector.shape == (1, len(FEATURE_ORDER))
    # protocol_encoded should be at index 1 (Section 4.4)
    assert vector[0][FEATURE_ORDER.index("protocol_encoded")] == 1.0
    assert vector[0][FEATURE_ORDER.index("data_length")] == 100.0
    # session_duration and total_packets default to 0.0 when omitted
    assert vector[0][FEATURE_ORDER.index("session_duration")] == 0.0
    assert vector[0][FEATURE_ORDER.index("total_packets")] == 0.0


def test_build_feature_vector_with_session_metrics():
    features = DummyFeatures(
        data_length=100,
        protocol="tcp",
        packet_rate=5.0,
        avg_packet_size=200.0,
        destination_diversity=2,
        failed_logins=0,
        session_duration=45.5,
        total_packets=120,
        packet_size_entropy=3.1,
        port_spread_count=7,
        bidirectional_byte_ratio=2.5,
        packet_iat_entropy=2.2,
    )
    vector = build_feature_vector(features)
    assert len(FEATURE_ORDER) == 12
    assert vector[0][FEATURE_ORDER.index("session_duration")] == 45.5
    assert vector[0][FEATURE_ORDER.index("total_packets")] == 120.0
    assert vector[0][FEATURE_ORDER.index("packet_size_entropy")] == 3.1
    assert vector[0][FEATURE_ORDER.index("port_spread_count")] == 7.0
    assert vector[0][FEATURE_ORDER.index("bidirectional_byte_ratio")] == 2.5
    assert vector[0][FEATURE_ORDER.index("packet_iat_entropy")] == 2.2


def test_build_feature_vector_v1_defaults():
    features = DummyFeatures(
        data_length=50,
        protocol="websocket",
        packet_rate=2.0,
        avg_packet_size=64.0,
        destination_diversity=1,
        failed_logins=0,
    )
    vector = build_feature_vector(features)
    assert vector[0][FEATURE_ORDER.index("packet_size_entropy")] == 0.0
    assert vector[0][FEATURE_ORDER.index("port_spread_count")] == 0.0
    assert vector[0][FEATURE_ORDER.index("bidirectional_byte_ratio")] == 1.0
    assert vector[0][FEATURE_ORDER.index("packet_iat_entropy")] == 0.0


class DummyScaler:
    def transform(self, X):
        return X * 2  # trivial deterministic transform for testing


def test_normalize_features_dimension_mismatch():
    bad_vector = np.zeros((1, len(FEATURE_ORDER) - 1))
    with pytest.raises(ValueError):
        normalize_features(bad_vector, DummyScaler())


def test_normalize_features_applies_scaler():
    vector = np.ones((1, len(FEATURE_ORDER)))
    result = normalize_features(vector, DummyScaler())
    assert np.allclose(result, vector * 2)


def test_normalize_features_scaler_n_features_mismatch():
    class MismatchedScaler:
        n_features_in_ = 8

        def transform(self, X):
            return X

    vector = np.ones((1, len(FEATURE_ORDER)))
    with pytest.raises(ValueError, match="Scaler feature dimension mismatch"):
        normalize_features(vector, MismatchedScaler())


def test_shared_log1p_transform_training_and_live_scoring_identical():
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    rng = np.random.default_rng(42)
    X_train = np.abs(rng.lognormal(mean=2.0, sigma=1.5, size=(60, len(FEATURE_ORDER))))

    # Training path: shared apply_log1p_transform -> StandardScaler -> IsolationForest
    X_train_log = apply_log1p_transform(X_train)
    scaler = StandardScaler().fit(X_train_log)
    model = IsolationForest(n_estimators=20, max_samples=32, random_state=42).fit(scaler.transform(X_train_log))

    # Build a raw live-style request matching skewed real values
    live_features = DummyFeatures(
        data_length=4096,
        protocol="tcp",
        packet_rate=1234.5,
        avg_packet_size=512.25,
        destination_diversity=42,
        failed_logins=3,
        session_duration=17.75,
        total_packets=9876,
        packet_size_entropy=3.4,
        port_spread_count=128,
        bidirectional_byte_ratio=12.5,
        packet_iat_entropy=2.1,
    )

    # Live path: build_feature_vector -> normalize_features(..., feature_transform="log1p")
    raw_vec = build_feature_vector(live_features)
    live_scaled = normalize_features(raw_vec, scaler, feature_transform="log1p")

    # Direct training-style transform on the exact same raw row
    train_style_scaled = scaler.transform(apply_feature_transform(raw_vec, "log1p"))

    assert np.array_equal(live_scaled, train_style_scaled)
    assert np.isclose(
        model.score_samples(live_scaled)[0],
        model.score_samples(train_style_scaled)[0],
        atol=1e-12,
    )


def test_apply_feature_transform_rejects_unknown():
    with pytest.raises(ValueError, match="Unsupported feature_transform"):
        apply_feature_transform(np.ones((1, len(FEATURE_ORDER))), "unknown_tx")
