"""
Comprehensive, leak-free CIC-IDS2017 9f Hybrid (IF + XGBoost + Rules) evaluation suite.

Covers all requested experiments without touching live models (`python/models/` or `python/reports/models/`):
  0. Strict split hygiene:
       - Excludes previously inspected `old_val` (seed=42, 20% of window groups).
       - Partitions remaining ~80% pool (seed=2026) into 4 disjoint window-group splits:
           fit_train (60%), calib (15%, benign-only), tuning (12.5%), fresh_final_test (12.5%).
       - All model/feature choices are made strictly on `tuning`.
       - `fresh_final_test` is evaluated ONCE at the end.
  1. Full hybrid (IF + XGBoost + rules) with `no_log1p` vs `log1p` IF (`ml_service.features.apply_log1p_transform`).
       - Threshold calibrated on benign `calib` ONLY so combined FPR (hybrid_threat_score > 0.50) <= 4.5%.
       - Reports known (macro + per-tool) and unseen zero-day detection per attack type.
  2. Harder generalization tests (using winning IF transform chosen on `tuning`):
       - Whole time-block A: Morning (08:42-12:59) -> Afternoon (13:00-17:10) across all 5 days.
       - Whole time-block B: Mon-Thu -> Friday (2017-07-07) cross-day holdout.
       - Leave-One-Attack-Tool-Out (LOTO) for all 9 known attack tools.
  3. Trailing strictly-past (causal) 1-minute and 5-minute per-source feature groups, one group at a time:
       - Same 24h-corrected day and Source IP, STRICTLY past minutes ([t-1, t-1] and [t-5, t-1]).
       - Zero same-minute or future rows used.
       - Evaluated one group at a time on `tuning`, then winning group (if any beats baseline) evaluated ONCE on `fresh_final_test`.

Outputs:
  python/reports/cicids2017_hybrid_suite.json
"""

from __future__ import annotations

import gc
import glob
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

REPO = Path("/Users/shankarshivaramakrishnan/Downloads/KAIROS-main")
sys.path.insert(0, str(REPO / "python"))

from ml_service.constants import XGB_CLASSES  # noqa: E402
from ml_service.features import apply_log1p_transform  # noqa: E402
from training.benchmark_cicids2017 import (  # noqa: E402
    DATA_DIR,
    DOS_RATE_THRESHOLD,
    FEATURES_9F,
    PORTSCAN_DIVERSITY_THRESHOLD,
    PROTO_MAP,
    REQUIRED_COLUMNS,
    _group_is_val,
    normalize_label,
)

REPORT_OUT = REPO / "python" / "reports" / "cicids2017_hybrid_suite.json"

MAX_CALIB_FPR = 0.045
DEFAULT_XGB_OVERRIDE_THR = 0.80
LABEL_ACTIVATION_THR = 0.50

IF_PARAMS = {
    "n_estimators": 200,
    "contamination": 0.01,
    "max_samples": 1024,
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

TRAILING_GROUPS: Dict[str, List[str]] = {
    "t1m_volume": ["src_prev1m_flow_count", "src_prev1m_total_packets", "src_prev1m_total_bytes"],
    "t1m_spread": ["src_prev1m_unique_dst_ips", "src_prev1m_unique_dst_ports"],
    "t5m_volume": ["src_prev5m_flow_count", "src_prev5m_total_packets", "src_prev5m_total_bytes"],
    "t5m_spread": ["src_prev5m_unique_dst_ips", "src_prev5m_unique_dst_ports"],
}

ALL_TRAILING_COLS = [c for cols in TRAILING_GROUPS.values() for c in cols]
KNOWN_TOOLS = [
    "DDoS",
    "DoS Hulk",
    "DoS GoldenEye",
    "DoS slowloris",
    "DoS Slowhttptest",
    "FTP-Patator",
    "SSH-Patator",
    "Web Attack - Brute Force",
    "PortScan",
]
CLASS_TO_IDX = {c: i for i, c in enumerate(XGB_CLASSES)}
IDX_TO_CLASS = np.array(XGB_CLASSES, dtype=object)


def _hash_u01(key: str, seed: int) -> float:
    digest = hashlib.blake2b(f"{seed}:{key}".encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") / float(1 << 64)


def _assign_pool_split(group_key: str, seed: int = 2026) -> str:
    v = _hash_u01(group_key, seed)
    if v < 0.60:
        return "fit_train"
    if v < 0.75:
        return "calib"
    if v < 0.875:
        return "tuning"
    return "fresh_final_test"


def _fix_24h(ts: pd.Series) -> pd.Series:
    # CIC-IDS2017 TrafficLabelling encodes 13:00-17:59 as 01:00-05:59 without AM/PM.
    return ts + pd.to_timedelta(np.where(ts.dt.hour < 8, 12, 0), unit="h")


def _compute_strict_past_trailing(raw_stream: pd.DataFrame) -> pd.DataFrame:
    """
    Compute strictly past-only per-(day, src_ip) trailing 1m ([t-1, t-1]) and 5m ([t-5, t-1]) features.
    NEVER includes same-minute (t) or future (> t) rows.

    Returns a DataFrame indexed by unique (day, src_ip, minute_idx) with columns ALL_TRAILING_COLS.
    Note: for unique_dst_ips / unique_dst_ports over [t-5, t-1], exact set-union across the 5 prior
    minutes is computed per (day, src_ip) only for active minutes (fast using minute-keyed Python sets).
    """
    t0 = time.perf_counter()
    # Aggregate per-minute basics (count, packets, bytes, dst_ip set, dst_port set)
    grouped = raw_stream.groupby(["day", "src_ip", "minute_idx"], sort=True)
    agg_df = grouped.agg(
        flow_count=("total_packets", "size"),
        total_packets=("total_packets", "sum"),
        total_bytes=("data_length", "sum"),
        dst_ips=("dst_ip", lambda s: frozenset(s.values)),
        dst_ports=("dst_port", lambda s: frozenset(s.values)),
    ).reset_index()

    n = len(agg_df)
    p1_cnt = np.zeros(n, dtype=np.float64)
    p1_pkt = np.zeros(n, dtype=np.float64)
    p1_byt = np.zeros(n, dtype=np.float64)
    p1_uip = np.zeros(n, dtype=np.float64)
    p1_upt = np.zeros(n, dtype=np.float64)

    p5_cnt = np.zeros(n, dtype=np.float64)
    p5_pkt = np.zeros(n, dtype=np.float64)
    p5_byt = np.zeros(n, dtype=np.float64)
    p5_uip = np.zeros(n, dtype=np.float64)
    p5_upt = np.zeros(n, dtype=np.float64)

    days = agg_df["day"].to_numpy()
    srcs = agg_df["src_ip"].to_numpy()
    mins = agg_df["minute_idx"].to_numpy(dtype=np.int64)
    cnts = agg_df["flow_count"].to_numpy(dtype=np.float64)
    pkts = agg_df["total_packets"].to_numpy(dtype=np.float64)
    byts = agg_df["total_bytes"].to_numpy(dtype=np.float64)
    uips = agg_df["dst_ips"].tolist()
    upts = agg_df["dst_ports"].tolist()

    # Walk sorted by (day, src_ip, minute_idx) with sliding strict-past pointer [left, i)
    left = 0
    for i in range(n):
        if i == 0 or days[i] != days[i - 1] or srcs[i] != srcs[i - 1]:
            left = i
            continue
        cur_m = mins[i]
        # Advance left until mins[left] >= cur_m - 5 (strictly past because left < i and sorted)
        while left < i and mins[left] < cur_m - 5:
            left += 1
        if left >= i:
            continue

        # Check strict 1-minute predecessor: minute == cur_m - 1
        if mins[i - 1] == cur_m - 1:
            p1_cnt[i] = cnts[i - 1]
            p1_pkt[i] = pkts[i - 1]
            p1_byt[i] = byts[i - 1]
            p1_uip[i] = float(len(uips[i - 1]))
            p1_upt[i] = float(len(upts[i - 1]))

        # Exact trailing 5-minute window [cur_m - 5, cur_m - 1]
        if i - left == 1:
            p5_cnt[i] = cnts[left]
            p5_pkt[i] = pkts[left]
            p5_byt[i] = byts[left]
            p5_uip[i] = float(len(uips[left]))
            p5_upt[i] = float(len(upts[left]))
        else:
            c_sum = 0.0
            k_sum = 0.0
            b_sum = 0.0
            ip_union = set()
            pt_union = set()
            for j in range(left, i):
                c_sum += cnts[j]
                k_sum += pkts[j]
                b_sum += byts[j]
                ip_union.update(uips[j])
                pt_union.update(upts[j])
            p5_cnt[i] = c_sum
            p5_pkt[i] = k_sum
            p5_byt[i] = b_sum
            p5_uip[i] = float(len(ip_union))
            p5_upt[i] = float(len(pt_union))

    out = pd.DataFrame(
        {
            "src_min_key": agg_df["day"].astype(str) + "|" + agg_df["src_ip"].astype(str) + "|" + agg_df["minute_idx"].astype(str),
            "src_prev1m_flow_count": p1_cnt,
            "src_prev1m_total_packets": p1_pkt,
            "src_prev1m_total_bytes": p1_byt,
            "src_prev1m_unique_dst_ips": p1_uip,
            "src_prev1m_unique_dst_ports": p1_upt,
            "src_prev5m_flow_count": p5_cnt,
            "src_prev5m_total_packets": p5_pkt,
            "src_prev5m_total_bytes": p5_byt,
            "src_prev5m_unique_dst_ips": p5_uip,
            "src_prev5m_unique_dst_ports": p5_upt,
        }
    )
    print(f"[trailing] Computed strict-past 1m/5m stats for {n:,} (day,src,min) keys in {time.perf_counter()-t0:.2f}s")
    return out


def load_full_dataset(data_dir: Path = DATA_DIR) -> Tuple[pd.DataFrame, pd.DataFrame, dict]:
    files = sorted(glob.glob(str(data_dir / "*.csv")))
    if not files:
        raise FileNotFoundError(f"No CSV files in {data_dir}")

    chunks: List[pd.DataFrame] = []
    stream_parts: List[pd.DataFrame] = []
    stats = {"blank_rows_dropped": 0, "bad_rows_dropped": 0, "neg_rows_dropped": 0, "unmapped_proto_dropped": 0}

    for fpath in files:
        fname = os.path.basename(fpath)
        df = pd.read_csv(
            fpath,
            encoding="latin1",
            low_memory=False,
            usecols=lambda c: c.strip() in REQUIRED_COLUMNS,
        )
        df.columns = [c.strip() for c in df.columns]
        blank = int(df.isna().all(axis=1).sum())
        df = df.dropna(how="all").copy()
        stats["blank_rows_dropped"] += blank

        parsed_ts = pd.to_datetime(
            df["Timestamp"].astype(str).str.strip(), dayfirst=True, format="mixed", errors="coerce"
        )
        ts24 = _fix_24h(parsed_ts)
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
        stats["bad_rows_dropped"] += int(bad_mask.sum())
        df = df.loc[~bad_mask].copy()
        ts24 = ts24.loc[~bad_mask]
        minute_bucket = minute_bucket.loc[~bad_mask]

        neg_mask = (df["Flow Duration"] < 0) | (df["Flow Packets/s"] < 0)
        stats["neg_rows_dropped"] += int(neg_mask.sum())
        df = df.loc[~neg_mask].copy()
        ts24 = ts24.loc[~neg_mask]
        minute_bucket = minute_bucket.loc[~neg_mask]

        proto_int = df["Protocol"].astype(int)
        mapped_proto = proto_int.map(PROTO_MAP)
        unmapped = mapped_proto.isna()
        stats["unmapped_proto_dropped"] += int(unmapped.sum())
        df = df.loc[~unmapped].copy()
        ts24 = ts24.loc[~unmapped]
        minute_bucket = minute_bucket.loc[~unmapped]
        mapped_proto = mapped_proto.loc[~unmapped].astype(np.int32)

        src_ip = df["Source IP"].astype(str).str.strip()
        dst_ip = df["Destination IP"].astype(str).str.strip()
        dst_port = df["Destination Port"].astype(int)
        window_group = fname + "|" + src_ip + "|" + minute_bucket

        win_agg = (
            pd.DataFrame({"window_group": window_group, "dst_ip": dst_ip, "dst_port": dst_port})
            .groupby("window_group", sort=False)
            .agg(destination_diversity=("dst_ip", "nunique"), port_spread_count=("dst_port", "nunique"))
        )
        dest_div = window_group.map(win_agg["destination_diversity"]).to_numpy(dtype=np.float64)
        port_spread = window_group.map(win_agg["port_spread_count"]).to_numpy(dtype=np.float64)

        fwd_bytes = df["Total Length of Fwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
        bwd_bytes = df["Total Length of Bwd Packets"].clip(lower=0).to_numpy(dtype=np.float64)
        data_len = np.clip(fwd_bytes + bwd_bytes, 0.0, 65535.0)
        tot_pkts = np.clip(
            df["Total Fwd Packets"].to_numpy(dtype=np.float64)
            + df["Total Backward Packets"].to_numpy(dtype=np.float64),
            0.0,
            None,
        )
        with np.errstate(divide="ignore", invalid="ignore"):
            bidir_ratio = np.where(
                bwd_bytes > 0,
                fwd_bytes / bwd_bytes,
                np.where(fwd_bytes > 0, np.minimum(fwd_bytes, 100.0), 1.0),
            )

        raw_labels_clean = (
            df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False).str.replace("  ", " ", regex=False)
        )
        mapped = [normalize_label(lbl) for lbl in raw_labels_clean.tolist()]
        day_str = ts24.dt.strftime("%Y-%m-%d").to_numpy()
        minute_idx = (ts24.dt.hour * 60 + ts24.dt.minute).to_numpy(dtype=np.int64)
        src_min_key = pd.Series(day_str) + "|" + src_ip.reset_index(drop=True) + "|" + pd.Series(minute_idx).astype(str)

        # Keep minimal stream columns for strictly-past trailing features (pre-dedup!)
        stream_parts.append(
            pd.DataFrame(
                {
                    "day": day_str,
                    "src_ip": src_ip.to_numpy(),
                    "minute_idx": minute_idx,
                    "dst_ip": dst_ip.to_numpy(),
                    "dst_port": dst_port.to_numpy(dtype=np.int32),
                    "total_packets": tot_pkts,
                    "data_length": data_len,
                }
            )
        )

        chunks.append(
            pd.DataFrame(
                {
                    "data_length": data_len,
                    "protocol_encoded": mapped_proto.to_numpy(dtype=np.float64),
                    "packet_rate": df["Flow Packets/s"].to_numpy(dtype=np.float64),
                    "avg_packet_size": np.clip(df["Average Packet Size"].to_numpy(dtype=np.float64), 0.0, 65535.0),
                    "destination_diversity": np.clip(dest_div, 0.0, 255.0),
                    "session_duration": np.clip(df["Flow Duration"].to_numpy(dtype=np.float64) / 1e6, 0.0, 3600.0),
                    "total_packets": tot_pkts,
                    "port_spread_count": np.clip(port_spread, 0.0, 65535.0),
                    "bidirectional_byte_ratio": np.clip(bidir_ratio, 0.0, 100.0),
                    "true_label": [m[0] for m in mapped],
                    "raw_label": raw_labels_clean.to_numpy(),
                    "is_known": [m[1] for m in mapped],
                    "window_group": window_group.to_numpy(),
                    "day": day_str,
                    "hour24": ts24.dt.hour.to_numpy(dtype=np.int32),
                    "minute_idx": minute_idx,
                    "src_min_key": src_min_key.to_numpy(),
                    "source_file": fname,
                }
            )
        )
        print(f"[load] {fname}: retained={len(df):,}")

    raw_stream = pd.concat(stream_parts, ignore_index=True)
    del stream_parts
    trailing_table = _compute_strict_past_trailing(raw_stream)
    del raw_stream
    gc.collect()

    full = pd.concat(chunks, ignore_index=True)
    del chunks

    # Deduplicate on exact same 9f + true_label key as benchmark_cicids2017.py for apples-to-apples comparison
    before_dedup = len(full)
    full = full.drop_duplicates(subset=FEATURES_9F + ["true_label"]).reset_index(drop=True)
    stats["duplicates_dropped"] = int(before_dedup - len(full))
    stats["retained_after_dedup"] = int(len(full))

    # Merge strictly past-only trailing features (lookup key dropped before model fitting)
    full = full.merge(trailing_table, on="src_min_key", how="left")
    del trailing_table
    assert not full[ALL_TRAILING_COLS].isna().any().any(), "Unexpected NaN in trailing features"
    full = full.drop(columns=["src_min_key"])

    # Verify raw IP / timestamp columns are NOT present
    for forbidden in ("Source IP", "Destination IP", "Destination Port", "Timestamp", "Flow ID"):
        assert forbidden not in full.columns

    known_df = full.loc[full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    unseen_df = full.loc[~full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    return known_df, unseen_df, stats


def _transform_for_if(X: np.ndarray, use_log1p: bool) -> np.ndarray:
    return apply_log1p_transform(X) if use_log1p else X


def _apply_rules(packet_rate: np.ndarray, dest_div: np.ndarray, if_ts: np.ndarray) -> np.ndarray:
    """Exact rule fallback matching ml_service/model.py (failed_logins unavailable in 9f)."""
    lbl = np.full(len(packet_rate), None, dtype=object)
    active = if_ts > LABEL_ACTIVATION_THR
    ps = active & (dest_div > PORTSCAN_DIVERSITY_THRESHOLD)
    ds = active & (packet_rate > DOS_RATE_THRESHOLD)
    lbl[ps] = "PORT_SCAN"
    lbl[ds] = "DOS"
    return lbl


def _combine_hybrid(
    if_ts: np.ndarray,
    rule_lbl: np.ndarray,
    xgb_cls: np.ndarray,
    xgb_prob: np.ndarray,
    xgb_override_thr: float = DEFAULT_XGB_OVERRIDE_THR,
) -> Tuple[np.ndarray, np.ndarray]:
    """Exact vectorized equivalent of ml_service/model.py::combine_hybrid_prediction."""
    h_ts = if_ts.copy()
    h_lbl = rule_lbl.copy()

    hi = xgb_prob > 0.50
    is_ben = xgb_cls == "BENIGN"

    # High confidence benign -> suppress label
    m_ben = hi & is_ben
    h_lbl[m_ben] = None

    # Very high confidence attack (> override_thr) -> max(if_ts, xgb_prob) + xgb label
    m_ovr = hi & (~is_ben) & (xgb_prob > xgb_override_thr)
    h_ts[m_ovr] = np.maximum(h_ts[m_ovr], xgb_prob[m_ovr])
    h_lbl[m_ovr] = xgb_cls[m_ovr]

    # Mid confidence attack (0.50 < prob <= override_thr) -> suppress label if if_ts < 0.25 else xgb label
    m_mid = hi & (~is_ben) & (xgb_prob <= xgb_override_thr)
    h_lbl[m_mid & (if_ts < 0.25)] = None
    h_lbl[m_mid & (if_ts >= 0.25)] = xgb_cls[m_mid & (if_ts >= 0.25)]

    return np.clip(h_ts, 0.0, 1.0), h_lbl


def _raw_to_threat_score(raw: np.ndarray, median: float, floor: float) -> np.ndarray:
    spread = median - floor
    if spread <= 1e-9:
        return np.where(raw < median, 1.0, 0.0)
    return np.clip((median - raw) / spread, 0.0, 1.0)


def _calibrate_hybrid_on_benign(
    r_calib_b: np.ndarray,
    xgb_cls_cb: np.ndarray,
    xgb_prob_cb: np.ndarray,
    pkt_rate_cb: np.ndarray,
    dest_div_cb: np.ndarray,
    max_fpr: float = MAX_CALIB_FPR,
) -> dict:
    """
    Choose IF raw threshold (and tighten xgb_override_thr only if XGB alone exceeds max_fpr)
    STRICTLY on benign calibration data so combined FPR (hybrid_threat_score > 0.50) <= max_fpr.
    """
    n_cb = len(r_calib_b)
    max_fps = int(np.floor(max_fpr * n_cb))
    score_median = float(np.median(r_calib_b))

    xgb_ovr = DEFAULT_XGB_OVERRIDE_THR
    xgb_fp_mask = (xgb_cls_cb != "BENIGN") & (xgb_prob_cb > xgb_ovr)
    n_xgb_fp = int(xgb_fp_mask.sum())

    if n_xgb_fp > max_fps:
        # Rare fallback: tighten XGB override threshold strictly on benign calib
        for cand_ovr in [0.85, 0.90, 0.92, 0.95, 0.97, 0.98, 0.99, 0.995, 1.0]:
            m = (xgb_cls_cb != "BENIGN") & (xgb_prob_cb > cand_ovr)
            if int(m.sum()) <= max_fps:
                xgb_ovr = cand_ovr
                xgb_fp_mask = m
                n_xgb_fp = int(m.sum())
                break

    rem_budget = max(0, max_fps - n_xgb_fp)
    pool = r_calib_b[~xgb_fp_mask]
    if rem_budget <= 0 or len(pool) == 0:
        if_raw_thr = float(np.min(r_calib_b) - 1e-6)
    else:
        q = min(1.0, rem_budget / float(len(pool)))
        if_raw_thr = float(np.quantile(pool, q, method="lower"))

    # Guarantee combined calib FPR <= max_fpr exactly under float rounding
    spread_half = max(score_median - if_raw_thr, 1e-6)
    score_floor = score_median - 2.0 * spread_half

    if_ts_cb = _raw_to_threat_score(r_calib_b, score_median, score_floor)
    rule_cb = _apply_rules(pkt_rate_cb, dest_div_cb, if_ts_cb)
    h_ts_cb, h_lbl_cb = _combine_hybrid(if_ts_cb, rule_cb, xgb_cls_cb, xgb_prob_cb, xgb_ovr)
    cb_alert = h_ts_cb > 0.50
    while cb_alert.sum() > max_fps:
        if_raw_thr -= 1e-5
        spread_half = max(score_median - if_raw_thr, 1e-6)
        score_floor = score_median - 2.0 * spread_half
        if_ts_cb = _raw_to_threat_score(r_calib_b, score_median, score_floor)
        rule_cb = _apply_rules(pkt_rate_cb, dest_div_cb, if_ts_cb)
        h_ts_cb, h_lbl_cb = _combine_hybrid(if_ts_cb, rule_cb, xgb_cls_cb, xgb_prob_cb, xgb_ovr)
        cb_alert = h_ts_cb > 0.50

    cb_if_fpr = float((if_ts_cb > 0.50).mean())
    cb_xgb_fpr = float(xgb_fp_mask.mean())
    cb_comb_fpr = float(cb_alert.mean())
    cb_any_flag_fpr = float((cb_alert | pd.notna(h_lbl_cb)).mean())
    assert cb_comb_fpr <= max_fpr + 1e-12, f"Calibration FPR exceeded {max_fpr}: {cb_comb_fpr}"

    return {
        "max_target_fpr": max_fpr,
        "xgb_override_thr": round(xgb_ovr, 4),
        "if_raw_threshold": round(if_raw_thr, 6),
        "score_median_calib": round(score_median, 6),
        "score_floor_calib": round(score_floor, 6),
        "calib_rows": int(n_cb),
        "calib_if_only_fpr": round(cb_if_fpr, 4),
        "calib_xgb_override_fpr": round(cb_xgb_fpr, 4),
        "calib_combined_alert_fpr": round(cb_comb_fpr, 4),
        "calib_any_flag_fpr": round(cb_any_flag_fpr, 4),
    }


def _binary_metrics(y_true: np.ndarray, y_pred: np.ndarray, score: np.ndarray) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()
    ben_m = y_true == 0
    atk_m = y_true == 1
    roc = float(roc_auc_score(y_true, score)) if ben_m.any() and atk_m.any() else None
    pr = float(average_precision_score(y_true, score)) if ben_m.any() and atk_m.any() else None
    return {
        "fpr": round(float(y_pred[ben_m].mean()), 4) if ben_m.any() else None,
        "dr": round(float(y_pred[atk_m].mean()), 4) if atk_m.any() else None,
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc, 4) if roc is not None else None,
        "pr_auc": round(pr, 4) if pr is not None else None,
        "confusion_matrix": cm,
    }


def _per_group_breakdown(
    labels_arr: np.ndarray,
    if_alert: np.ndarray,
    xgb_alert: np.ndarray,
    h_alert: np.ndarray,
    h_any_flag: np.ndarray,
    h_lbl: np.ndarray,
    if_ts: np.ndarray,
    h_ts: np.ndarray,
    ben_if_ts: np.ndarray,
    ben_h_ts: np.ndarray,
) -> dict:
    out = {}
    for name in sorted(np.unique(labels_arr)):
        m = labels_arr == name
        sup = int(m.sum())
        if sup == 0:
            continue
        if len(ben_h_ts) > 0:
            y = np.concatenate([np.zeros(len(ben_h_ts), dtype=np.int32), np.ones(sup, dtype=np.int32)])
            if_auc = round(float(roc_auc_score(y, np.concatenate([ben_if_ts, if_ts[m]]))), 4)
            h_auc = round(float(roc_auc_score(y, np.concatenate([ben_h_ts, h_ts[m]]))), 4)
        else:
            if_auc = None
            h_auc = None
        out[str(name)] = {
            "support": sup,
            "if_dr": round(float(if_alert[m].mean()), 4),
            "xgb_dr": round(float(xgb_alert[m].mean()), 4),
            "hybrid_dr": round(float(h_alert[m].mean()), 4),
            "hybrid_any_flag_dr": round(float(h_any_flag[m].mean()), 4),
            "hybrid_detected": int(h_alert[m].sum()),
            "if_roc_auc": if_auc,
            "hybrid_roc_auc": h_auc,
            "top_label": pd.Series(h_lbl[m]).fillna("NONE").value_counts().index[0],
        }
    return out


class FittedHybrid:
    def __init__(self, feature_cols: List[str], use_log1p_if: bool):
        self.feature_cols = feature_cols
        self.use_log1p_if = use_log1p_if
        self.if_scaler: Optional[StandardScaler] = None
        self.xgb_scaler: Optional[StandardScaler] = None
        self.if_model: Optional[IsolationForest] = None
        self.xgb_model: Optional[XGBClassifier] = None
        self.xgb_present_classes: List[str] = []
        self.cal: dict = {}

    def fit_if(self, fit_benign: pd.DataFrame) -> float:
        t0 = time.perf_counter()
        X_raw = fit_benign[self.feature_cols].to_numpy(dtype=np.float64)
        self.if_scaler = StandardScaler()
        Z = self.if_scaler.fit_transform(_transform_for_if(X_raw, self.use_log1p_if))
        self.if_model = IsolationForest(**IF_PARAMS)
        self.if_model.fit(Z)
        return round(time.perf_counter() - t0, 2)

    def fit_xgb_and_calibrate(self, fit_known: pd.DataFrame, calib_benign: pd.DataFrame) -> float:
        t0 = time.perf_counter()
        fit_benign = fit_known.loc[fit_known["true_label"] == "BENIGN"]
        self.xgb_scaler = StandardScaler()
        self.xgb_scaler.fit(fit_benign[self.feature_cols].to_numpy(dtype=np.float64))

        X_tr = self.xgb_scaler.transform(fit_known[self.feature_cols].to_numpy(dtype=np.float64))
        present = sorted(fit_known["true_label"].unique().tolist(), key=lambda c: CLASS_TO_IDX[c])
        self.xgb_present_classes = present
        local_map = {c: i for i, c in enumerate(present)}
        y_tr = np.array([local_map[lbl] for lbl in fit_known["true_label"].values], dtype=np.int32)

        params = dict(XGB_PARAMS)
        params["num_class"] = len(present)
        if len(present) == 2:
            params["objective"] = "binary:logistic"
            params["eval_metric"] = "logloss"
            params.pop("num_class", None)
        self.xgb_model = XGBClassifier(**params)
        self.xgb_model.fit(X_tr, y_tr)

        r_cb = self.score_if_raw(calib_benign)
        xc_cb, xp_cb = self.score_xgb(calib_benign)
        self.cal = _calibrate_hybrid_on_benign(
            r_cb,
            xc_cb,
            xp_cb,
            calib_benign["packet_rate"].to_numpy(dtype=np.float64),
            calib_benign["destination_diversity"].to_numpy(dtype=np.float64),
            MAX_CALIB_FPR,
        )
        return round(time.perf_counter() - t0, 2)

    def score_if_raw(self, df: pd.DataFrame) -> np.ndarray:
        Z = self.if_scaler.transform(_transform_for_if(df[self.feature_cols].to_numpy(dtype=np.float64), self.use_log1p_if))
        return self.if_model.score_samples(Z)

    def score_xgb(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        Z = self.xgb_scaler.transform(df[self.feature_cols].to_numpy(dtype=np.float64))
        probs = self.xgb_model.predict_proba(Z)
        idx_map = np.array(self.xgb_present_classes, dtype=object)
        best = np.argmax(probs, axis=1)
        return idx_map[best], probs[np.arange(len(df)), best]

    def evaluate(self, benign_df: pd.DataFrame, attack_df: pd.DataFrame, label_col: str = "true_label") -> dict:
        r_b = self.score_if_raw(benign_df)
        r_a = self.score_if_raw(attack_df)
        xc_b, xp_b = self.score_xgb(benign_df)
        xc_a, xp_a = self.score_xgb(attack_df)

        med = self.cal["score_median_calib"]
        flr = self.cal["score_floor_calib"]
        ovr = self.cal["xgb_override_thr"]

        if_ts_b = _raw_to_threat_score(r_b, med, flr)
        if_ts_a = _raw_to_threat_score(r_a, med, flr)

        rule_b = _apply_rules(
            benign_df["packet_rate"].to_numpy(dtype=np.float64),
            benign_df["destination_diversity"].to_numpy(dtype=np.float64),
            if_ts_b,
        )
        rule_a = _apply_rules(
            attack_df["packet_rate"].to_numpy(dtype=np.float64),
            attack_df["destination_diversity"].to_numpy(dtype=np.float64),
            if_ts_a,
        )

        h_ts_b, h_lbl_b = _combine_hybrid(if_ts_b, rule_b, xc_b, xp_b, ovr)
        h_ts_a, h_lbl_a = _combine_hybrid(if_ts_a, rule_a, xc_a, xp_a, ovr)

        if_al_b = (if_ts_b > 0.50).astype(np.int32)
        if_al_a = (if_ts_a > 0.50).astype(np.int32)
        xgb_al_b = ((xc_b != "BENIGN") & (xp_b > ovr)).astype(np.int32)
        xgb_al_a = ((xc_a != "BENIGN") & (xp_a > ovr)).astype(np.int32)
        h_al_b = (h_ts_b > 0.50).astype(np.int32)
        h_al_a = (h_ts_a > 0.50).astype(np.int32)
        h_flag_b = ((h_ts_b > 0.50) | pd.notna(h_lbl_b)).astype(np.int32)
        h_flag_a = ((h_ts_a > 0.50) | pd.notna(h_lbl_a)).astype(np.int32)

        y = np.concatenate([np.zeros(len(benign_df), dtype=np.int32), np.ones(len(attack_df), dtype=np.int32)])
        xgb_atk_score_b = np.where(xc_b == "BENIGN", 1.0 - xp_b, xp_b)
        xgb_atk_score_a = np.where(xc_a == "BENIGN", 1.0 - xp_a, xp_a)

        out = {
            "benign_rows": int(len(benign_df)),
            "attack_rows": int(len(attack_df)),
            "if_only": _binary_metrics(y, np.concatenate([if_al_b, if_al_a]), np.concatenate([if_ts_b, if_ts_a])),
            "xgb_only": _binary_metrics(
                y, np.concatenate([xgb_al_b, xgb_al_a]), np.concatenate([xgb_atk_score_b, xgb_atk_score_a])
            ),
            "hybrid": {
                **_binary_metrics(y, np.concatenate([h_al_b, h_al_a]), np.concatenate([h_ts_b, h_ts_a])),
                "any_flag_fpr": round(float(h_flag_b.mean()), 4),
                "any_flag_dr": round(float(h_flag_a.mean()), 4),
                "benign_non_null_label_rate": round(float(pd.notna(h_lbl_b).mean()), 4),
            },
            "per_group": _per_group_breakdown(
                attack_df[label_col].to_numpy(),
                if_al_a,
                xgb_al_a,
                h_al_a,
                h_flag_a,
                h_lbl_a,
                if_ts_a,
                h_ts_a,
                if_ts_b,
                h_ts_b,
            ),
        }
        return out


def _select_best(cands: Dict[str, dict], metric_key: str = "hybrid") -> str:
    """Select best variant strictly on TUNING split: prioritize FPR<=0.045, then highest F1, then DR, then unseen DR."""
    def score_tuple(item):
        name, d = item
        m = d["tuning_known"][metric_key]
        u = d["tuning_unseen"]["hybrid"]["dr"] if d.get("tuning_unseen") else 0.0
        fpr_ok = 1 if (m["fpr"] is not None and m["fpr"] <= MAX_CALIB_FPR + 0.005) else 0
        return (fpr_ok, m["f1"] or 0.0, m["dr"] or 0.0, u or 0.0)
    return max(cands.items(), key=score_tuple)[0]


def main():
    t_start = time.perf_counter()
    print("[suite] Loading CIC-IDS2017 TrafficLabelling + computing strict-past 1m/5m per-source features...")
    known_df, unseen_df, load_stats = load_full_dataset(DATA_DIR)

    # ---- Step 0: Strict split excluding previously inspected old_val (seed=42, 20%) ----
    unique_groups = known_df["window_group"].unique()
    old_val_groups = {g for g in unique_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
    pool_groups = [g for g in unique_groups if g not in old_val_groups]

    fit_g, calib_g, tune_g, test_g = set(), set(), set(), set()
    for g in pool_groups:
        role = _assign_pool_split(g, seed=2026)
        if role == "fit_train":
            fit_g.add(g)
        elif role == "calib":
            calib_g.add(g)
        elif role == "tuning":
            tune_g.add(g)
        else:
            test_g.add(g)

    # Zero overlap assertions across ALL 5 window-group sets
    sets = [old_val_groups, fit_g, calib_g, tune_g, test_g]
    for i in range(len(sets)):
        for j in range(i + 1, len(sets)):
            assert len(sets[i] & sets[j]) == 0, f"Overlap between split {i} and {j}"

    wg = known_df["window_group"]
    lbl = known_df["true_label"]
    fit_known = known_df.loc[wg.isin(fit_g)].reset_index(drop=True)
    fit_benign = fit_known.loc[fit_known["true_label"] == "BENIGN"].reset_index(drop=True)
    calib_benign = known_df.loc[wg.isin(calib_g) & (lbl == "BENIGN")].reset_index(drop=True)
    tune_b = known_df.loc[wg.isin(tune_g) & (lbl == "BENIGN")].reset_index(drop=True)
    tune_a = known_df.loc[wg.isin(tune_g) & (lbl != "BENIGN")].reset_index(drop=True)
    test_b = known_df.loc[wg.isin(test_g) & (lbl == "BENIGN")].reset_index(drop=True)
    test_a = known_df.loc[wg.isin(test_g) & (lbl != "BENIGN")].reset_index(drop=True)

    # Split unseen zero-day rows deterministically so tuning checks unseen too?
    # Note: unseen zero-day attacks are NEVER trained on; we report them in full on fresh_final_test (and full set once).
    split_summary = {
        "old_val_excluded_windows": len(old_val_groups),
        "fit_train_windows": len(fit_g),
        "fit_train_benign_rows": int(len(fit_benign)),
        "fit_train_attack_counts": {k: int(v) for k, v in fit_known.loc[fit_known["true_label"] != "BENIGN", "raw_label"].value_counts().items()},
        "calib_windows": len(calib_g),
        "calib_benign_rows": int(len(calib_benign)),
        "tuning_windows": len(tune_g),
        "tuning_benign_rows": int(len(tune_b)),
        "tuning_attack_macro": {k: int(v) for k, v in tune_a["true_label"].value_counts().items()},
        "tuning_attack_tools": {k: int(v) for k, v in tune_a["raw_label"].value_counts().items()},
        "fresh_final_test_windows": len(test_g),
        "fresh_final_test_benign_rows": int(len(test_b)),
        "fresh_final_test_attack_macro": {k: int(v) for k, v in test_a["true_label"].value_counts().items()},
        "fresh_final_test_attack_tools": {k: int(v) for k, v in test_a["raw_label"].value_counts().items()},
        "unseen_zero_day_counts": {k: int(v) for k, v in unseen_df["raw_label"].value_counts().items()},
        "zero_window_overlap_verified": True,
    }
    print("[suite] Split summary:", json.dumps(split_summary, indent=2))

    # ---- Step 1: Hybrid 9f — no_log1p vs log1p IF (choices on TUNING only!) ----
    print("\n=== STEP 1: Hybrid 9f (no_log1p IF vs log1p IF) on TUNING ===")
    part1_models: Dict[str, FittedHybrid] = {}
    part1_tuning: Dict[str, dict] = {}

    for vname, use_log in [("no_log1p", False), ("log1p", True)]:
        m = FittedHybrid(FEATURES_9F, use_log1p_if=use_log)
        if_s = m.fit_if(fit_benign)
        xgb_s = m.fit_xgb_and_calibrate(fit_known, calib_benign)
        tune_macro = m.evaluate(tune_b, tune_a, label_col="true_label")
        tune_tools = m.evaluate(tune_b, tune_a, label_col="raw_label")
        part1_models[vname] = m
        part1_tuning[vname] = {
            "use_log1p_if": use_log,
            "if_fit_s": if_s,
            "xgb_calib_s": xgb_s,
            "calibration": m.cal,
            "tuning_known": tune_macro,
            "tuning_known_per_tool": tune_tools["per_group"],
        }
        print(
            f"[part1:{vname}] calib_FPR={m.cal['calib_combined_alert_fpr']:.4f} (IF={m.cal['calib_if_only_fpr']:.4f}, XGB_ovr={m.cal['calib_xgb_override_fpr']:.4f}, thr={m.cal['if_raw_threshold']:.5f}) "
            f"| TUNE IF FPR={tune_macro['if_only']['fpr']} DR={tune_macro['if_only']['dr']} "
            f"| TUNE HYB FPR={tune_macro['hybrid']['fpr']} DR={tune_macro['hybrid']['dr']} F1={tune_macro['hybrid']['f1']} AUC={tune_macro['hybrid']['roc_auc']} "
            f"| any_flag_FPR={tune_macro['hybrid']['any_flag_fpr']}"
        )

    # Select winning IF transform STRICTLY on tuning split
    def _rank_p1(item):
        _, d = item
        h = d["tuning_known"]["hybrid"]
        i_m = d["tuning_known"]["if_only"]
        return (h["f1"] or 0.0, i_m["roc_auc"] or 0.0, h["dr"] or 0.0)

    # Note: if hybrid F1 ties within 0.002 on known attacks, prefer higher IF ROC-AUC (zero-day sensitivity)
    p1_no = part1_tuning["no_log1p"]["tuning_known"]
    p1_lg = part1_tuning["log1p"]["tuning_known"]
    if abs((p1_lg["hybrid"]["f1"] or 0.0) - (p1_no["hybrid"]["f1"] or 0.0)) <= 0.002:
        chosen_if = "log1p" if (p1_lg["if_only"]["roc_auc"] or 0.0) >= (p1_no["if_only"]["roc_auc"] or 0.0) else "no_log1p"
        chosen_reason = "Hybrid F1 within 0.002 on tuning; broke tie by higher IF ROC-AUC (unseen-attack sensitivity)."
    else:
        chosen_if = max(part1_tuning.items(), key=_rank_p1)[0]
        chosen_reason = "Selected strictly by highest hybrid F1 on tuning split."

    print(f"[suite] CHOSEN IF TRANSFORM (from tuning): {chosen_if} — {chosen_reason}")
    use_log_win = chosen_if == "log1p"

    # ---- Step 2: Harder Tests (Time-Block Holdouts + Leave-One-Attack-Tool-Out) ----
    print(f"\n=== STEP 2A: Whole Time-Block Holdouts (IF={chosen_if}) ===")
    time_block_results: Dict[str, dict] = {}

    # 2A-1: Morning (hour24 < 13) -> Afternoon (hour24 >= 13) across ALL 5 days
    morn_known = known_df.loc[known_df["hour24"] < 13].reset_index(drop=True)
    aft_b = known_df.loc[(known_df["hour24"] >= 13) & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)
    aft_a = known_df.loc[(known_df["hour24"] >= 13) & (known_df["true_label"] != "BENIGN")].reset_index(drop=True)
    aft_unseen = unseen_df.loc[unseen_df["hour24"] >= 13].reset_index(drop=True)

    # Calib = latest 15% of morning benign minutes (strictly chronological before afternoon!)
    morn_ben_mask = morn_known["true_label"] == "BENIGN"
    morn_min_thresh = int(np.quantile(morn_known.loc[morn_ben_mask, "minute_idx"].to_numpy(), 0.85))
    tb_m_calib = morn_known.loc[morn_ben_mask & (morn_known["minute_idx"] >= morn_min_thresh)].reset_index(drop=True)
    tb_m_fit = morn_known.loc[~(morn_ben_mask & (morn_known["minute_idx"] >= morn_min_thresh))].reset_index(drop=True)
    tb_m_fit_b = tb_m_fit.loc[tb_m_fit["true_label"] == "BENIGN"].reset_index(drop=True)

    mm_tb = FittedHybrid(FEATURES_9F, use_log1p_if=use_log_win)
    mm_tb.fit_if(tb_m_fit_b)
    mm_tb.fit_xgb_and_calibrate(tb_m_fit, tb_m_calib)
    tb_aft_macro = mm_tb.evaluate(aft_b, aft_a, label_col="true_label")
    tb_aft_tools = mm_tb.evaluate(aft_b, aft_a, label_col="raw_label")
    tb_aft_unseen = mm_tb.evaluate(aft_b, aft_unseen, label_col="raw_label") if len(aft_unseen) else None
    time_block_results["morning_to_afternoon"] = {
        "train_rule": "hour24 < 13 (calib = benign minute_idx >= 85th pct of morning)",
        "test_rule": "hour24 >= 13 (all 5 days)",
        "train_attack_tools": {k: int(v) for k, v in tb_m_fit.loc[tb_m_fit["true_label"] != "BENIGN", "raw_label"].value_counts().items()},
        "test_attack_tools": {k: int(v) for k, v in aft_a["raw_label"].value_counts().items()},
        "calibration": mm_tb.cal,
        "test_known": tb_aft_macro,
        "test_known_per_tool": tb_aft_tools["per_group"],
        "test_unseen_afternoon": tb_aft_unseen,
    }
    print(
        f"[time:morn->aft] calib_FPR={mm_tb.cal['calib_combined_alert_fpr']:.4f} "
        f"| TEST FPR={tb_aft_macro['hybrid']['fpr']} DR={tb_aft_macro['hybrid']['dr']} F1={tb_aft_macro['hybrid']['f1']} "
        f"| IF DR={tb_aft_macro['if_only']['dr']} AUC={tb_aft_macro['if_only']['roc_auc']} "
        f"| UNSEEN DR={tb_aft_unseen['hybrid']['dr'] if tb_aft_unseen else None}"
    )

    # 2A-2: Cross-day holdout: Mon-Thu -> Friday (2017-07-07)
    mon_thu_known = known_df.loc[known_df["day"] < "2017-07-07"].reset_index(drop=True)
    fri_b = known_df.loc[(known_df["day"] == "2017-07-07") & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)
    fri_a = known_df.loc[(known_df["day"] == "2017-07-07") & (known_df["true_label"] != "BENIGN")].reset_index(drop=True)
    fri_unseen = unseen_df.loc[unseen_df["day"] == "2017-07-07"].reset_index(drop=True)

    # Calib = Thursday afternoon benign (latest contiguous day block before Friday)
    mt_ben_mask = mon_thu_known["true_label"] == "BENIGN"
    mt_cal_mask = mt_ben_mask & (mon_thu_known["day"] == "2017-07-06") & (mon_thu_known["hour24"] >= 13)
    tb_f_calib = mon_thu_known.loc[mt_cal_mask].reset_index(drop=True)
    tb_f_fit = mon_thu_known.loc[~mt_cal_mask].reset_index(drop=True)
    tb_f_fit_b = tb_f_fit.loc[tb_f_fit["true_label"] == "BENIGN"].reset_index(drop=True)

    mf_tb = FittedHybrid(FEATURES_9F, use_log1p_if=use_log_win)
    mf_tb.fit_if(tb_f_fit_b)
    mf_tb.fit_xgb_and_calibrate(tb_f_fit, tb_f_calib)
    tb_fri_macro = mf_tb.evaluate(fri_b, fri_a, label_col="true_label")
    tb_fri_tools = mf_tb.evaluate(fri_b, fri_a, label_col="raw_label")
    tb_fri_unseen = mf_tb.evaluate(fri_b, fri_unseen, label_col="raw_label") if len(fri_unseen) else None
    time_block_results["mon_thu_to_friday"] = {
        "train_rule": "day < 2017-07-07 (calib = Thu 2017-07-06 afternoon benign)",
        "test_rule": "day == 2017-07-07 (Friday: PortScan, DDoS, Bot, benign)",
        "train_attack_tools": {k: int(v) for k, v in tb_f_fit.loc[tb_f_fit["true_label"] != "BENIGN", "raw_label"].value_counts().items()},
        "test_attack_tools": {k: int(v) for k, v in fri_a["raw_label"].value_counts().items()},
        "calibration": mf_tb.cal,
        "test_known": tb_fri_macro,
        "test_known_per_tool": tb_fri_tools["per_group"],
        "test_unseen_friday": tb_fri_unseen,
    }
    print(
        f"[time:mon_thu->fri] calib_FPR={mf_tb.cal['calib_combined_alert_fpr']:.4f} "
        f"| TEST FPR={tb_fri_macro['hybrid']['fpr']} DR={tb_fri_macro['hybrid']['dr']} F1={tb_fri_macro['hybrid']['f1']} "
        f"| IF DR={tb_fri_macro['if_only']['dr']} AUC={tb_fri_macro['if_only']['roc_auc']} "
        f"| UNSEEN(Bot) DR={tb_fri_unseen['hybrid']['dr'] if tb_fri_unseen else None}"
    )

    # 2B: Leave-One-Attack-Tool-Out (LOTO) — reuse benign-only IF from winning Part 1 model!
    print(f"\n=== STEP 2B: Leave-One-Attack-Tool-Out (IF={chosen_if}, benign-only IF reused from fit_train) ===")
    loto_results: Dict[str, dict] = {}
    base_if_model = part1_models[chosen_if]
    for tool in KNOWN_TOOLS:
        sub_fit = fit_known.loc[fit_known["raw_label"] != tool].reset_index(drop=True)
        tool_holdout = known_df.loc[known_df["raw_label"] == tool].reset_index(drop=True)
        # Note: benign eval uses tuning benign (NEVER fresh_final_test!)
        ml = FittedHybrid(FEATURES_9F, use_log1p_if=use_log_win)
        ml.if_scaler = base_if_model.if_scaler
        ml.if_model = base_if_model.if_model
        ml.fit_xgb_and_calibrate(sub_fit, calib_benign)
        ev = ml.evaluate(tune_b, tool_holdout, label_col="raw_label")
        row = ev["per_group"][tool]
        loto_results[tool] = {
            "macro_class": str(tool_holdout["true_label"].iloc[0]),
            "support_all_rows_of_tool": int(len(tool_holdout)),
            "calibration": ml.cal,
            "tuning_benign_fpr_if": ev["if_only"]["fpr"],
            "tuning_benign_fpr_hybrid": ev["hybrid"]["fpr"],
            "tuning_benign_any_flag_fpr": ev["hybrid"]["any_flag_fpr"],
            "held_out_tool": row,
        }
        print(
            f"[loto:{tool:<24}] n={len(tool_holdout):>6,} | tune_ben_FPR={ev['hybrid']['fpr']:.4f} "
            f"| IF_DR={row['if_dr']:.4f} XGB_DR={row['xgb_dr']:.4f} HYB_DR={row['hybrid_dr']:.4f} "
            f"any_flag={row['hybrid_any_flag_dr']:.4f} top={row['top_label']}"
        )

    # ---- Step 3: Trailing 1m and 5m causal per-source feature groups (ONE group at a time on TUNING!) ----
    print(f"\n=== STEP 3: Trailing 1m/5m strictly-past feature groups on TUNING (IF={chosen_if}) ===")
    trailing_tuning: Dict[str, dict] = {
        "base_9f": part1_tuning[chosen_if],
    }
    trailing_models: Dict[str, FittedHybrid] = {
        "base_9f": part1_models[chosen_if],
    }
    for gname, extra_cols in TRAILING_GROUPS.items():
        cols = FEATURES_9F + extra_cols
        mg = FittedHybrid(cols, use_log1p_if=use_log_win)
        if_s = mg.fit_if(fit_benign)
        xgb_s = mg.fit_xgb_and_calibrate(fit_known, calib_benign)
        tune_macro = mg.evaluate(tune_b, tune_a, label_col="true_label")
        tune_tools = mg.evaluate(tune_b, tune_a, label_col="raw_label")
        trailing_models[gname] = mg
        trailing_tuning[gname] = {
            "added_features": extra_cols,
            "feature_count": len(cols),
            "if_fit_s": if_s,
            "xgb_calib_s": xgb_s,
            "calibration": mg.cal,
            "tuning_known": tune_macro,
            "tuning_known_per_tool": tune_tools["per_group"],
        }
        print(
            f"[trail:{gname:<12}] ({len(cols):2d}f) calib_FPR={mg.cal['calib_combined_alert_fpr']:.4f} "
            f"| TUNE IF FPR={tune_macro['if_only']['fpr']} DR={tune_macro['if_only']['dr']} AUC={tune_macro['if_only']['roc_auc']} "
            f"| TUNE HYB FPR={tune_macro['hybrid']['fpr']} DR={tune_macro['hybrid']['dr']} F1={tune_macro['hybrid']['f1']} AUC={tune_macro['hybrid']['roc_auc']}"
        )

    # Choose best trailing group STRICTLY on tuning split
    def _rank_trail(item):
        name, d = item
        h = d["tuning_known"]["hybrid"]
        i_m = d["tuning_known"]["if_only"]
        return (h["f1"] or 0.0, h["roc_auc"] or 0.0, i_m["roc_auc"] or 0.0, 1 if name == "base_9f" else 0)

    best_trailing = max(trailing_tuning.items(), key=_rank_trail)[0]
    print(f"[suite] CHOSEN FEATURE CONFIG (from tuning): {best_trailing}")

    # ---- Step 4: ONE-SHOT FRESH FINAL TEST EVALUATION ----
    print("\n=== STEP 4: ONE-SHOT FRESH FINAL TEST (NEVER USED FOR TUNING OR OLD VAL) ===")
    final_test_results: Dict[str, dict] = {}
    eval_list = [("base_9f_no_log1p", part1_models["no_log1p"]), ("base_9f_log1p", part1_models["log1p"])]
    if best_trailing != "base_9f":
        eval_list.append((f"{best_trailing}_{chosen_if}", trailing_models[best_trailing]))

    for tag, mod in eval_list:
        tk_macro = mod.evaluate(test_b, test_a, label_col="true_label")
        tk_tools = mod.evaluate(test_b, test_a, label_col="raw_label")
        tu_all = mod.evaluate(test_b, unseen_df, label_col="raw_label")
        final_test_results[tag] = {
            "feature_count": len(mod.feature_cols),
            "use_log1p_if": mod.use_log1p_if,
            "calibration": mod.cal,
            "known_macro": tk_macro,
            "known_per_tool": tk_tools["per_group"],
            "unseen_zero_day": tu_all,
        }
        print(
            f"[FINAL:{tag:<20}] IF FPR={tk_macro['if_only']['fpr']} DR={tk_macro['if_only']['dr']} AUC={tk_macro['if_only']['roc_auc']} "
            f"| HYB FPR={tk_macro['hybrid']['fpr']} DR={tk_macro['hybrid']['dr']} F1={tk_macro['hybrid']['f1']} AUC={tk_macro['hybrid']['roc_auc']} "
            f"| any_flag_FPR={tk_macro['hybrid']['any_flag_fpr']} "
            f"| UNSEEN IF_DR={tu_all['if_only']['dr']} HYB_DR={tu_all['hybrid']['dr']} HYB_AUC={tu_all['hybrid']['roc_auc']}"
        )

    report = {
        "experiment": "cicids2017_9f_hybrid_suite",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runtime_seconds": round(time.perf_counter() - t_start, 2),
        "live_models_modified": False,
        "dataset": "CIC-IDS2017 TrafficLabelling (REAL traffic, 9f zero imputation)",
        "load_stats": load_stats,
        "split_summary": split_summary,
        "part1_tuning_if_comparison": part1_tuning,
        "part1_choice_made_on_tuning": {"chosen_if_transform": chosen_if, "reason": chosen_reason},
        "part2_time_block_holdouts": time_block_results,
        "part2_leave_one_tool_out": loto_results,
        "part3_trailing_tuning_ablation": trailing_tuning,
        "part3_choice_made_on_tuning": {"chosen_feature_config": best_trailing},
        "part4_fresh_final_test_one_shot": final_test_results,
        "not_run": [
            "Combining multiple trailing feature groups simultaneously (user asked one group at a time).",
            "Re-running all LOTO / time-block tests with non-winning IF transform or trailing features.",
            "Training/evaluating live 12f Gateway models (missing packet_size_entropy, packet_iat_entropy, failed_logins in CIC-IDS2017 TrafficLabelling CSVs).",
            "Within-minute sub-second causal trailing features (Tue-Fri timestamps in TrafficLabelling are rounded to whole minutes).",
        ],
        "caveats": [
            "CIC-IDS2017 TrafficLabelling stores 13:00-17:59 as 01:00-05:59 without AM/PM; fixed by adding 12h when hour < 8.",
            "Most attack tools originate from a single Source IP (except Bot=8, DDoS=2), so trailing per-source features strongly reflect sustained single-IP attack campaigns.",
            "Base 9f destination_diversity and port_spread_count remain same-minute aggregates for comparability with prior benchmark reports; added trailing 1m/5m features use strictly past minutes only ([t-1, t-1] and [t-5, t-1]).",
            "failed_logins is unavailable in TrafficLabelling, so the BRUTE_FORCE rule fallback (>10 failed logins) never fires.",
        ],
    }

    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[suite] Saved full report to {REPORT_OUT} in {report['runtime_seconds']}s")


if __name__ == "__main__":
    main()
