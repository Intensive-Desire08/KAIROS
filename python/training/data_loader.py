"""
Dataset loading for KAIROS ML Service training.
See Technical Specification — Module 3, Section 4.3.

Primary dataset: CIC-IDS2017 (benign traffic only).
Since that dataset must be downloaded separately (see README in
python/data/cic_ids_2017/), this loader also provides a synthetic benign
traffic generator so the pipeline is runnable out-of-the-box for
development/testing. Swap in the real CSV via --data to train on
CIC-IDS2017 for production.
"""

from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

from ml_service.constants import FEATURE_ORDER

RNG_SEED = 42


def load_csv(path: str) -> pd.DataFrame:
    """Load a preprocessed benign-only traffic CSV with FEATURE_ORDER columns."""
    df = pd.read_csv(path)
    missing = set(FEATURE_ORDER) - set(df.columns)
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")
    return df[FEATURE_ORDER].copy()


def generate_synthetic_benign(n_samples: int = 50_000, seed: int = RNG_SEED) -> pd.DataFrame:
    """
    Generate synthetic "benign" network traffic consistent with the 12-feature
    schema (Section 4.4), for development/testing when real traffic is not
    available locally.

    Mixes three realistic benign IoT profiles so normal low-entropy keepalives,
    repeated short messages (e.g. "Hello"), one-way telemetry, and early-session
    packets are not falsely scored as high-severity anomalies:
      - 65% standard varied bidirectional session traffic
      - 20% periodic keepalives / repeated short messages (low entropy, small payload)
      - 15% early-session / short-burst legitimate traffic (2-12 packets)
    """
    rng = np.random.default_rng(seed)

    n_std = int(round(n_samples * 0.65))
    n_keep = int(round(n_samples * 0.20))
    n_early = n_samples - n_std - n_keep

    # Profile A: standard varied bidirectional session traffic
    std_rate = rng.gamma(shape=2.0, scale=8.0, size=n_std).clip(0, 300)
    std_dur = rng.exponential(scale=180, size=n_std).clip(0, 3600)
    std_df = pd.DataFrame(
        {
            "data_length": rng.normal(loc=300, scale=120, size=n_std).clip(1, 2000),
            "protocol_encoded": rng.choice([0, 1, 2, 3], size=n_std, p=[0.55, 0.30, 0.10, 0.05]),
            "packet_rate": std_rate,
            "avg_packet_size": rng.normal(loc=256, scale=80, size=n_std).clip(1, 1500),
            "destination_diversity": rng.poisson(lam=1.5, size=n_std).clip(0, 15),
            "failed_logins": rng.poisson(lam=0.1, size=n_std).clip(0, 5),
            "session_duration": std_dur,
            "total_packets": (std_rate * std_dur / 10).clip(0, 100_000),
            "packet_size_entropy": rng.normal(loc=3.2, scale=0.6, size=n_std).clip(0.0, 8.0),
            "port_spread_count": rng.poisson(lam=2.0, size=n_std).clip(0, 65535),
            "bidirectional_byte_ratio": rng.lognormal(mean=0.0, sigma=0.4, size=n_std).clip(0.0, 100.0),
            "packet_iat_entropy": rng.normal(loc=2.5, scale=0.5, size=n_std).clip(0.0, 8.0),
        }
    )

    # Profile B: periodic keepalives / repeated short messages (e.g. "Hello", sensor ticks)
    keep_rate = rng.uniform(0.05, 15.0, size=n_keep)
    keep_dur = rng.uniform(0.5, 600.0, size=n_keep)
    keep_size = rng.uniform(1, 220, size=n_keep)
    keep_one_way_in = rng.random(n_keep) < 0.35
    keep_one_way_out = (~keep_one_way_in) & (rng.random(n_keep) < 0.35)
    keep_bidir = np.where(
        keep_one_way_in,
        0.0,
        np.where(keep_one_way_out, np.minimum(keep_size * 2.0, 100.0), rng.uniform(0.2, 2.0, size=n_keep)),
    )
    keep_size_ent = np.where(rng.random(n_keep) < 0.45, 0.0, rng.uniform(0.0, 1.5, size=n_keep))
    keep_iat_ent = np.where(rng.random(n_keep) < 0.45, 0.0, rng.uniform(0.0, 1.2, size=n_keep))
    keep_df = pd.DataFrame(
        {
            "data_length": keep_size,
            "protocol_encoded": rng.choice([0, 1, 2], size=n_keep, p=[0.75, 0.20, 0.05]),
            "packet_rate": keep_rate,
            "avg_packet_size": keep_size + rng.normal(0, 5, size=n_keep).clip(-keep_size + 1, 50),
            "destination_diversity": rng.choice([1, 2], size=n_keep, p=[0.90, 0.10]),
            "failed_logins": np.zeros(n_keep, dtype=np.float64),
            "session_duration": keep_dur,
            "total_packets": np.maximum(2, np.round(keep_rate * keep_dur)).clip(2, 5000),
            "packet_size_entropy": keep_size_ent,
            "port_spread_count": rng.choice([0, 1, 2], size=n_keep, p=[0.40, 0.50, 0.10]),
            "bidirectional_byte_ratio": keep_bidir,
            "packet_iat_entropy": keep_iat_ent,
        }
    )

    # Profile C: early-session / short-burst legitimate traffic (low packet count)
    early_pkts = rng.integers(2, 16, size=n_early).astype(np.float64)
    early_dur = rng.uniform(0.2, 30.0, size=n_early)
    early_rate = (early_pkts / early_dur).clip(0.05, 25.0)
    early_size = rng.uniform(1, 380, size=n_early)
    early_one_way_in = rng.random(n_early) < 0.35
    early_one_way_out = (~early_one_way_in) & (rng.random(n_early) < 0.35)
    early_bidir = np.where(
        early_one_way_in,
        0.0,
        np.where(early_one_way_out, np.minimum(early_size * early_pkts, 100.0), rng.uniform(0.3, 2.5, size=n_early)),
    )
    early_size_ent = np.where(rng.random(n_early) < 0.35, 0.0, rng.uniform(0.0, 2.0, size=n_early))
    early_iat_ent = np.where(rng.random(n_early) < 0.45, 0.0, rng.uniform(0.0, 1.5, size=n_early))
    early_df = pd.DataFrame(
        {
            "data_length": early_size,
            "protocol_encoded": rng.choice([0, 1, 2], size=n_early, p=[0.70, 0.25, 0.05]),
            "packet_rate": early_rate,
            "avg_packet_size": early_size,
            "destination_diversity": rng.choice([1, 2, 3], size=n_early, p=[0.85, 0.12, 0.03]),
            "failed_logins": np.zeros(n_early, dtype=np.float64),
            "session_duration": early_dur,
            "total_packets": early_pkts,
            "packet_size_entropy": early_size_ent,
            "port_spread_count": rng.choice([0, 1, 2, 3], size=n_early, p=[0.35, 0.45, 0.15, 0.05]),
            "bidirectional_byte_ratio": early_bidir,
            "packet_iat_entropy": early_iat_ent,
        }
    )

    df = pd.concat([std_df, keep_df, early_df], ignore_index=True)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df[FEATURE_ORDER]


def generate_synthetic_attacks(n_samples: int = 3000, seed: int = RNG_SEED + 1) -> pd.DataFrame:
    """
    Generate synthetic attack traffic (DOS / BRUTE_FORCE / PORT_SCAN) for
    validation of the rule-based labeling logic and for the Isolation
    Forest's detection-rate sanity checks. Not used for unsupervised
    training (Section 4.3: training is benign-only).
    """
    rng = np.random.default_rng(seed)
    n_each = n_samples // 3

    # DOS: extreme packet_rate
    dos = generate_synthetic_benign(n_each, seed=seed)
    dos["packet_rate"] = rng.uniform(1200, 5000, size=n_each)
    dos["total_packets"] = dos["packet_rate"] * dos["session_duration"] / 10
    dos["bidirectional_byte_ratio"] = rng.uniform(5.0, 50.0, size=n_each)
    dos["packet_iat_entropy"] = rng.uniform(0.0, 0.5, size=n_each)

    # BRUTE_FORCE: high failed_logins
    brute = generate_synthetic_benign(n_each, seed=seed + 1)
    brute["failed_logins"] = rng.integers(11, 50, size=n_each)

    # PORT_SCAN: high destination_diversity
    scan = generate_synthetic_benign(n_each, seed=seed + 2)
    scan["destination_diversity"] = rng.integers(51, 200, size=n_each)
    scan["port_spread_count"] = rng.integers(30, 500, size=n_each)

    labels = (["DOS"] * n_each) + (["BRUTE_FORCE"] * n_each) + (["PORT_SCAN"] * n_each)
    df = pd.concat([dos, brute, scan], ignore_index=True)
    df["true_label"] = labels
    return df


def normalize_cic_label(raw_label: str) -> Optional[str]:
    """Map raw CIC-IDS2017 label strings into KAIROS XGB_CLASSES (or None if unmapped)."""
    value = str(raw_label).strip().upper()
    if not value:
        return None
    if "BENIGN" in value:
        return "BENIGN"
    if "DOS" in value or "DDOS" in value:
        return "DOS"
    if "PATATOR" in value or "BRUTE" in value:
        return "BRUTE_FORCE"
    if "PORTSCAN" in value or "PORT SCAN" in value or "PORT_SCAN" in value:
        return "PORT_SCAN"
    return None


def generate_synthetic_labeled_dataset(
    n_benign: int = 40_000,
    n_attacks: int = 12_000,
    seed: int = RNG_SEED,
) -> pd.DataFrame:
    """
    Generate a labeled synthetic dataset (BENIGN, DOS, BRUTE_FORCE, PORT_SCAN)
    with FEATURE_ORDER columns + `true_label` for supervised XGBoost dev/CI
    training and hybrid evaluation when labeled CIC-IDS2017 is unavailable.
    """
    benign = generate_synthetic_benign(n_benign, seed=seed)
    benign["true_label"] = "BENIGN"
    attacks = generate_synthetic_attacks(n_attacks, seed=seed + 100)
    combined = pd.concat([benign, attacks], ignore_index=True)
    return combined.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def train_val_split(df: pd.DataFrame, val_fraction: float = 0.20, seed: int = RNG_SEED):
    """80/20 split per Section 4.3."""
    shuffled = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    split_idx = int(len(shuffled) * (1 - val_fraction))
    return shuffled.iloc[:split_idx].reset_index(drop=True), shuffled.iloc[split_idx:].reset_index(drop=True)
