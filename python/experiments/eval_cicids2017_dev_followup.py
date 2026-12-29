"""
DEVELOPMENT TESTS ONLY — does NOT modify live models and EXCLUDES `fresh_final_test`
(`seed=2026`, `pool_80` final 12.5% window groups outside `old_val`) from ALL training,
calibration, and evaluation.

Covers:
  1. Morning->Afternoon, Mon-Thu->Friday, and Leave-One-Tool-Out (all 9 known tools)
     for:
       - base_9f_log1p  (9f)
       - t1m_volume     (12f: 9f + src_prev1m_flow_count/total_packets/total_bytes)
       - t5m_spread     (11f: 9f + src_prev5m_unique_dst_ips/unique_dst_ports)
       - src_dstport    (11f: 9f + src_dstport_prev1m_count/src_dstport_prev5m_count)
     Using the exact same KAIROS rules for all feature sets (packet_rate > 1000 -> DOS,
     destination_diversity > 50 -> PORT_SCAN, activation_threshold=0.50, xgb_override_thr=0.80,
     log1p IF with n_estimators=200, max_samples=1024, random_state=42).
  2. Causal trailing connection counts from one source to the SAME destination port
     (strictly past minutes [t-1, t-1] and [t-5, t-1], same 24h-corrected day),
     with distribution diagnostics focused on brute-force tools.
  3. Threshold calibration comparison (max combined alert FPR <= 4.5% on benign calib ONLY,
     NEVER calibrating on the test period):
       - Mon-Thu -> Friday: one_period_thu_pm, one_day_thu, one_day_wed,
                            multi_day_mon_thu, worst_day_mon_thu
       - Morning -> Afternoon: one_period_late_morn, one_day_mon_morn,
                               multi_day_all_morn, worst_day_morn

Outputs:
  python/reports/cicids2017_dev_followup.json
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
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

REPO = Path("/Users/shankarshivaramakrishnan/Downloads/KAIROS-main")
sys.path.insert(0, str(REPO / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from eval_cicids2017_hybrid_suite import (  # noqa: E402
    DEFAULT_XGB_OVERRIDE_THR,
    FittedHybrid,
    KNOWN_TOOLS,
    MAX_CALIB_FPR,
    _apply_rules,
    _assign_pool_split,
    _binary_metrics,
    _calibrate_hybrid_on_benign,
    _combine_hybrid,
    _fix_24h,
    _hash_u01,
    _raw_to_threat_score,
)
from training.benchmark_cicids2017 import (  # noqa: E402
    DATA_DIR,
    FEATURES_9F,
    PROTO_MAP,
    REQUIRED_COLUMNS,
    _group_is_val,
    normalize_label,
)

REPORT_OUT = REPO / "python" / "reports" / "cicids2017_dev_followup.json"

FEATURE_SETS: Dict[str, List[str]] = {
    "base_9f_log1p": list(FEATURES_9F),
    "t1m_volume": list(FEATURES_9F) + [
        "src_prev1m_flow_count",
        "src_prev1m_total_packets",
        "src_prev1m_total_bytes",
    ],
    "t5m_spread": list(FEATURES_9F) + [
        "src_prev5m_unique_dst_ips",
        "src_prev5m_unique_dst_ports",
    ],
    "src_dstport": list(FEATURES_9F) + [
        "src_dstport_prev1m_count",
        "src_dstport_prev5m_count",
    ],
}

ALL_EXTRA_COLS = [
    "src_prev1m_flow_count",
    "src_prev1m_total_packets",
    "src_prev1m_total_bytes",
    "src_prev5m_unique_dst_ips",
    "src_prev5m_unique_dst_ports",
    "src_dstport_prev1m_count",
    "src_dstport_prev5m_count",
]


def _compute_src_trailing(stream: pd.DataFrame) -> pd.DataFrame:
    """Strictly past-only per-(day, src_ip) t1m volume and t5m spread."""
    t0 = time.perf_counter()
    agg = stream.groupby(["day", "src_ip", "minute_idx"], sort=True).agg(
        flow_count=("total_packets", "size"),
        total_packets=("total_packets", "sum"),
        total_bytes=("data_length", "sum"),
        dst_ips=("dst_ip", lambda s: frozenset(s.values)),
        dst_ports=("dst_port", lambda s: frozenset(s.values)),
    ).reset_index()

    n = len(agg)
    p1_cnt = np.zeros(n, dtype=np.float64)
    p1_pkt = np.zeros(n, dtype=np.float64)
    p1_byt = np.zeros(n, dtype=np.float64)
    p5_uip = np.zeros(n, dtype=np.float64)
    p5_upt = np.zeros(n, dtype=np.float64)

    days = agg["day"].to_numpy()
    srcs = agg["src_ip"].to_numpy()
    mins = agg["minute_idx"].to_numpy(dtype=np.int64)
    cnts = agg["flow_count"].to_numpy(dtype=np.float64)
    pkts = agg["total_packets"].to_numpy(dtype=np.float64)
    byts = agg["total_bytes"].to_numpy(dtype=np.float64)
    uips = agg["dst_ips"].tolist()
    upts = agg["dst_ports"].tolist()

    left = 0
    for i in range(n):
        if i == 0 or days[i] != days[i - 1] or srcs[i] != srcs[i - 1]:
            left = i
            continue
        cur_m = mins[i]
        while left < i and mins[left] < cur_m - 5:
            left += 1
        if left >= i:
            continue
        if mins[i - 1] == cur_m - 1:
            p1_cnt[i] = cnts[i - 1]
            p1_pkt[i] = pkts[i - 1]
            p1_byt[i] = byts[i - 1]
        if i - left == 1:
            p5_uip[i] = float(len(uips[left]))
            p5_upt[i] = float(len(upts[left]))
        else:
            ip_u = set()
            pt_u = set()
            for j in range(left, i):
                ip_u.update(uips[j])
                pt_u.update(upts[j])
            p5_uip[i] = float(len(ip_u))
            p5_upt[i] = float(len(pt_u))

    out = pd.DataFrame(
        {
            "src_min_key": agg["day"].astype(str) + "|" + agg["src_ip"].astype(str) + "|" + agg["minute_idx"].astype(str),
            "src_prev1m_flow_count": p1_cnt,
            "src_prev1m_total_packets": p1_pkt,
            "src_prev1m_total_bytes": p1_byt,
            "src_prev5m_unique_dst_ips": p5_uip,
            "src_prev5m_unique_dst_ports": p5_upt,
        }
    )
    print(f"[trailing:src] {n:,} keys in {time.perf_counter()-t0:.2f}s")
    return out


def _compute_src_dstport_trailing(stream: pd.DataFrame) -> pd.DataFrame:
    """
    Strictly past-only connection counts from ONE source IP to the SAME destination port:
      - src_dstport_prev1m_count: flows in minute [t-1, t-1]
      - src_dstport_prev5m_count: flows in minutes [t-5, t-1]
    Zero same-minute (t) or future (> t) rows included.
    """
    t0 = time.perf_counter()
    agg = (
        stream.groupby(["day", "src_ip", "dst_port", "minute_idx"], sort=True)
        .size()
        .reset_index(name="conn_count")
    )
    n = len(agg)
    p1 = np.zeros(n, dtype=np.float64)
    p5 = np.zeros(n, dtype=np.float64)

    days = agg["day"].to_numpy()
    srcs = agg["src_ip"].to_numpy()
    prts = agg["dst_port"].to_numpy(dtype=np.int32)
    mins = agg["minute_idx"].to_numpy(dtype=np.int64)
    cnts = agg["conn_count"].to_numpy(dtype=np.float64)

    left = 0
    for i in range(n):
        if i == 0 or days[i] != days[i - 1] or srcs[i] != srcs[i - 1] or prts[i] != prts[i - 1]:
            left = i
            continue
        cur_m = mins[i]
        while left < i and mins[left] < cur_m - 5:
            left += 1
        if left >= i:
            continue
        if mins[i - 1] == cur_m - 1:
            p1[i] = cnts[i - 1]
        s = 0.0
        for j in range(left, i):
            s += cnts[j]
        p5[i] = s

    out = pd.DataFrame(
        {
            "sdp_min_key": (
                agg["day"].astype(str)
                + "|"
                + agg["src_ip"].astype(str)
                + "|"
                + agg["dst_port"].astype(str)
                + "|"
                + agg["minute_idx"].astype(str)
            ),
            "src_dstport_prev1m_count": p1,
            "src_dstport_prev5m_count": p5,
        }
    )
    print(f"[trailing:src_dstport] {n:,} keys in {time.perf_counter()-t0:.2f}s")
    return out


def load_dev_dataset() -> Tuple[pd.DataFrame, pd.DataFrame, dict]:
    files = sorted(glob.glob(str(DATA_DIR / "*.csv")))
    chunks: List[pd.DataFrame] = []
    stream_parts: List[pd.DataFrame] = []

    for fpath in files:
        fname = os.path.basename(fpath)
        df = pd.read_csv(
            fpath,
            encoding="latin1",
            low_memory=False,
            usecols=lambda c: c.strip() in REQUIRED_COLUMNS,
        )
        df.columns = [c.strip() for c in df.columns]
        df = df.dropna(how="all").copy()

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

        bad = (
            df[num_cols].isna().any(axis=1)
            | parsed_ts.isna()
            | df["Source IP"].isna()
            | df["Destination IP"].isna()
            | df["Label"].isna()
        )
        df = df.loc[~bad].copy()
        ts24 = ts24.loc[~bad]
        minute_bucket = minute_bucket.loc[~bad]

        neg = (df["Flow Duration"] < 0) | (df["Flow Packets/s"] < 0)
        df = df.loc[~neg].copy()
        ts24 = ts24.loc[~neg]
        minute_bucket = minute_bucket.loc[~neg]

        mapped_proto = df["Protocol"].astype(int).map(PROTO_MAP)
        unm = mapped_proto.isna()
        df = df.loc[~unm].copy()
        ts24 = ts24.loc[~unm]
        minute_bucket = minute_bucket.loc[~unm]
        mapped_proto = mapped_proto.loc[~unm].astype(np.int32)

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

        raw_lbl = (
            df["Label"].astype(str).str.strip().str.replace("\x96", "-", regex=False).str.replace("  ", " ", regex=False)
        )
        mapped = [normalize_label(lbl) for lbl in raw_lbl.tolist()]
        day_str = ts24.dt.strftime("%Y-%m-%d").to_numpy()
        min_idx = (ts24.dt.hour * 60 + ts24.dt.minute).to_numpy(dtype=np.int64)
        src_s = src_ip.reset_index(drop=True)
        prt_s = dst_port.reset_index(drop=True).astype(np.int32)
        day_s = pd.Series(day_str)
        min_s = pd.Series(min_idx).astype(str)

        stream_parts.append(
            pd.DataFrame(
                {
                    "day": day_str,
                    "src_ip": src_ip.to_numpy(),
                    "dst_ip": dst_ip.to_numpy(),
                    "dst_port": prt_s.to_numpy(),
                    "minute_idx": min_idx,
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
                    "raw_label": raw_lbl.to_numpy(),
                    "is_known": [m[1] for m in mapped],
                    "window_group": window_group.to_numpy(),
                    "day": day_str,
                    "hour24": ts24.dt.hour.to_numpy(dtype=np.int32),
                    "minute_idx": min_idx,
                    "src_min_key": (day_s + "|" + src_s + "|" + min_s).to_numpy(),
                    "sdp_min_key": (day_s + "|" + src_s + "|" + prt_s.astype(str) + "|" + min_s).to_numpy(),
                }
            )
        )
        print(f"[load] {fname}: retained={len(df):,}")

    stream = pd.concat(stream_parts, ignore_index=True)
    del stream_parts
    src_tbl = _compute_src_trailing(stream)
    sdp_tbl = _compute_src_dstport_trailing(stream)
    del stream
    gc.collect()

    full = pd.concat(chunks, ignore_index=True)
    del chunks

    full = full.drop_duplicates(subset=FEATURES_9F + ["true_label"]).reset_index(drop=True)
    full = full.merge(src_tbl, on="src_min_key", how="left")
    full = full.merge(sdp_tbl, on="sdp_min_key", how="left")
    del src_tbl, sdp_tbl
    assert not full[ALL_EXTRA_COLS].isna().any().any()
    full = full.drop(columns=["src_min_key", "sdp_min_key"])

    # HARD EXCLUSION of fresh_final_test (zero leakage into any dev test!)
    all_groups = full.loc[full["is_known"], "window_group"].unique()
    old_val_g = {g for g in all_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
    fresh_final_g = {
        g for g in all_groups if (g not in old_val_g) and (_assign_pool_split(g, seed=2026) == "fresh_final_test")
    }
    n_before = len(full)
    full = full.loc[~full["window_group"].isin(fresh_final_g)].reset_index(drop=True)
    assert len(set(full["window_group"].unique()) & fresh_final_g) == 0, "fresh_final_test leaked!"

    known_df = full.loc[full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    unseen_df = full.loc[~full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)

    meta = {
        "fresh_final_test_windows_excluded": len(fresh_final_g),
        "rows_excluded_as_fresh_final_test": int(n_before - len(full)),
        "dev_known_rows": int(len(known_df)),
        "dev_unseen_rows": int(len(unseen_df)),
    }
    return known_df, unseen_df, meta


def _eval_with_cal(
    mod: FittedHybrid,
    cal: dict,
    b_raw: np.ndarray,
    b_xc: np.ndarray,
    b_xp: np.ndarray,
    b_pr: np.ndarray,
    b_dd: np.ndarray,
    a_raw: np.ndarray,
    a_xc: np.ndarray,
    a_xp: np.ndarray,
    a_pr: np.ndarray,
    a_dd: np.ndarray,
    a_labels: np.ndarray,
) -> dict:
    med = cal["score_median_calib"]
    flr = cal["score_floor_calib"]
    ovr = cal["xgb_override_thr"]

    if_b = _raw_to_threat_score(b_raw, med, flr)
    if_a = _raw_to_threat_score(a_raw, med, flr)
    rb = _apply_rules(b_pr, b_dd, if_b)
    ra = _apply_rules(a_pr, a_dd, if_a)
    hb, hlb = _combine_hybrid(if_b, rb, b_xc, b_xp, ovr)
    ha, hla = _combine_hybrid(if_a, ra, a_xc, a_xp, ovr)

    if_al_b = (if_b > 0.50).astype(np.int32)
    if_al_a = (if_a > 0.50).astype(np.int32)
    x_al_b = ((b_xc != "BENIGN") & (b_xp > ovr)).astype(np.int32)
    x_al_a = ((a_xc != "BENIGN") & (a_xp > ovr)).astype(np.int32)
    h_al_b = (hb > 0.50).astype(np.int32)
    h_al_a = (ha > 0.50).astype(np.int32)
    hf_b = ((hb > 0.50) | pd.notna(hlb)).astype(np.int32)
    hf_a = ((ha > 0.50) | pd.notna(hla)).astype(np.int32)

    y = np.concatenate([np.zeros(len(b_raw), dtype=np.int32), np.ones(len(a_raw), dtype=np.int32)])
    per_tool = {}
    for name in sorted(np.unique(a_labels)):
        m = a_labels == name
        per_tool[str(name)] = {
            "support": int(m.sum()),
            "if_dr": round(float(if_al_a[m].mean()), 4),
            "xgb_dr": round(float(x_al_a[m].mean()), 4),
            "hybrid_dr": round(float(h_al_a[m].mean()), 4),
            "any_flag_dr": round(float(hf_a[m].mean()), 4),
            "top_label": pd.Series(hla[m]).fillna("NONE").value_counts().index[0],
        }

    return {
        "if_only": _binary_metrics(y, np.concatenate([if_al_b, if_al_a]), np.concatenate([if_b, if_a])),
        "hybrid": {
            **_binary_metrics(y, np.concatenate([h_al_b, h_al_a]), np.concatenate([hb, ha])),
            "any_flag_fpr": round(float(hf_b.mean()), 4),
            "any_flag_dr": round(float(hf_a.mean()), 4),
        },
        "xgb_only_fpr": round(float(x_al_b.mean()), 4),
        "xgb_only_dr": round(float(x_al_a.mean()), 4),
        "per_tool": per_tool,
    }


def _worst_day_calibration(
    calib_df: pd.DataFrame,
    r_cb: np.ndarray,
    xc_cb: np.ndarray,
    xp_cb: np.ndarray,
    pr_cb: np.ndarray,
    dd_cb: np.ndarray,
    day_col: str = "day",
) -> dict:
    """
    Robust multi-day calibration: compute <= 4.5% FPR threshold on EACH earlier day
    individually, then take the MOST CONSERVATIVE (lowest) if_raw_threshold (and
    highest xgb_override_thr) so EVERY earlier day individually stays <= 4.5% FPR.
    """
    per_day = {}
    worst_raw = None
    worst_ovr = DEFAULT_XGB_OVERRIDE_THR
    worst_day = None
    for d in sorted(calib_df[day_col].unique()):
        m = (calib_df[day_col] == d).to_numpy()
        if m.sum() < 100:
            continue
        c = _calibrate_hybrid_on_benign(r_cb[m], xc_cb[m], xp_cb[m], pr_cb[m], dd_cb[m], MAX_CALIB_FPR)
        per_day[str(d)] = c["if_raw_threshold"]
        if worst_raw is None or c["if_raw_threshold"] < worst_raw:
            worst_raw = c["if_raw_threshold"]
            worst_day = str(d)
        worst_ovr = max(worst_ovr, c["xgb_override_thr"])

    med = float(np.median(r_cb))
    spread_half = max(med - worst_raw, 1e-6)
    flr = med - 2.0 * spread_half
    if_ts = _raw_to_threat_score(r_cb, med, flr)
    rb = _apply_rules(pr_cb, dd_cb, if_ts)
    hb, hlb = _combine_hybrid(if_ts, rb, xc_cb, xp_cb, worst_ovr)

    return {
        "max_target_fpr": MAX_CALIB_FPR,
        "xgb_override_thr": round(worst_ovr, 4),
        "if_raw_threshold": round(worst_raw, 6),
        "score_median_calib": round(med, 6),
        "score_floor_calib": round(flr, 6),
        "calib_rows": int(len(r_cb)),
        "calib_combined_alert_fpr": round(float((hb > 0.50).mean()), 4),
        "calib_any_flag_fpr": round(float(((hb > 0.50) | pd.notna(hlb)).mean()), 4),
        "worst_day": worst_day,
        "per_day_if_raw_thresholds": per_day,
    }


def _sdp_stats(df: pd.DataFrame) -> dict:
    out = {}
    for lbl in ["BENIGN", "FTP-Patator", "SSH-Patator", "Web Attack - Brute Force", "PortScan", "DDoS", "DoS Hulk", "DoS Slowhttptest", "DoS slowloris", "DoS GoldenEye"]:
        sub = df.loc[df["raw_label"] == lbl]
        if len(sub) == 0:
            continue
        c1 = sub["src_dstport_prev1m_count"].to_numpy()
        c5 = sub["src_dstport_prev5m_count"].to_numpy()
        out[lbl] = {
            "n": int(len(sub)),
            "prev1m_pct_gt0": round(float((c1 > 0).mean()), 4),
            "prev1m_p50": round(float(np.percentile(c1, 50)), 2),
            "prev1m_p90": round(float(np.percentile(c1, 90)), 2),
            "prev1m_p99": round(float(np.percentile(c1, 99)), 2),
            "prev5m_pct_gt0": round(float((c5 > 0).mean()), 4),
            "prev5m_p50": round(float(np.percentile(c5, 50)), 2),
            "prev5m_p90": round(float(np.percentile(c5, 90)), 2),
            "prev5m_p99": round(float(np.percentile(c5, 99)), 2),
        }
    return out


def main():
    t_start = time.perf_counter()
    print("[dev] Loading CIC-IDS2017 (EXCLUDING fresh_final_test completely)...")
    known_df, unseen_df, meta = load_dev_dataset()
    print("[dev] Dataset meta:", json.dumps(meta))

    sdp_dist = _sdp_stats(known_df)
    print("[dev] src->dst_port trailing count stats:", json.dumps({k: sdp_dist[k] for k in ["BENIGN", "FTP-Patator", "SSH-Patator", "Web Attack - Brute Force", "PortScan"] if k in sdp_dist}, indent=2))

    # Build LOTO dev pool (same non-old_val, non-fresh_final_test pool: fit_train + calib + tuning)
    uniq_g = known_df["window_group"].unique()
    old_val_g = {g for g in uniq_g if _group_is_val(g, val_fraction=0.20, seed=42)}
    pool_g = [g for g in uniq_g if g not in old_val_g]
    fit_g, calib_g, tune_g = set(), set(), set()
    for g in pool_g:
        role = _assign_pool_split(g, seed=2026)
        assert role != "fresh_final_test", "fresh_final_test must be excluded!"
        if role == "fit_train":
            fit_g.add(g)
        elif role == "calib":
            calib_g.add(g)
        elif role == "tuning":
            tune_g.add(g)

    wg = known_df["window_group"]
    loto_fit_all = known_df.loc[wg.isin(fit_g)].reset_index(drop=True)
    loto_fit_b = loto_fit_all.loc[loto_fit_all["true_label"] == "BENIGN"].reset_index(drop=True)
    loto_calib_b = known_df.loc[wg.isin(calib_g) & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)
    loto_tune_b = known_df.loc[wg.isin(tune_g) & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)

    # Pre-split Time-Block A: Morning (hour24 < 13) -> Afternoon (hour24 >= 13)
    # Disjoint calibration pool = 20% of morning benign windows across ALL 5 days (never seen by IF/XGB!)
    morn_all = known_df.loc[known_df["hour24"] < 13].reset_index(drop=True)
    morn_b_wgs = morn_all.loc[morn_all["true_label"] == "BENIGN", "window_group"].unique()
    morn_cal_g = {g for g in morn_b_wgs if _hash_u01(g, 777) < 0.20}
    morn_cal_pool = morn_all.loc[(morn_all["true_label"] == "BENIGN") & morn_all["window_group"].isin(morn_cal_g)].reset_index(drop=True)
    morn_fit_all = morn_all.loc[~((morn_all["true_label"] == "BENIGN") & morn_all["window_group"].isin(morn_cal_g))].reset_index(drop=True)
    morn_fit_b = morn_fit_all.loc[morn_fit_all["true_label"] == "BENIGN"].reset_index(drop=True)
    aft_b = known_df.loc[(known_df["hour24"] >= 13) & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)
    aft_a = known_df.loc[(known_df["hour24"] >= 13) & (known_df["true_label"] != "BENIGN")].reset_index(drop=True)
    aft_u = unseen_df.loc[unseen_df["hour24"] >= 13].reset_index(drop=True)

    # Pre-split Time-Block B: Mon-Thu -> Friday (2017-07-07)
    # Disjoint calibration pool = 20% of Mon-Thu benign windows across ALL 4 days (never seen by IF/XGB!)
    mt_all = known_df.loc[known_df["day"] < "2017-07-07"].reset_index(drop=True)
    mt_b_wgs = mt_all.loc[mt_all["true_label"] == "BENIGN", "window_group"].unique()
    mt_cal_g = {g for g in mt_b_wgs if _hash_u01(g, 888) < 0.20}
    mt_cal_pool = mt_all.loc[(mt_all["true_label"] == "BENIGN") & mt_all["window_group"].isin(mt_cal_g)].reset_index(drop=True)
    mt_fit_all = mt_all.loc[~((mt_all["true_label"] == "BENIGN") & mt_all["window_group"].isin(mt_cal_g))].reset_index(drop=True)
    mt_fit_b = mt_fit_all.loc[mt_fit_all["true_label"] == "BENIGN"].reset_index(drop=True)
    fri_b = known_df.loc[(known_df["day"] == "2017-07-07") & (known_df["true_label"] == "BENIGN")].reset_index(drop=True)
    fri_a = known_df.loc[(known_df["day"] == "2017-07-07") & (known_df["true_label"] != "BENIGN")].reset_index(drop=True)
    fri_u = unseen_df.loc[unseen_df["day"] == "2017-07-07"].reset_index(drop=True)

    results = {}

    for fname, cols in FEATURE_SETS.items():
        print(f"\n================ FEATURE SET: {fname} ({len(cols)}f) ================")
        fs_res = {"features": cols, "feature_count": len(cols)}

        # --- A. Morning -> Afternoon + Calibration Policy Comparison ---
        mm = FittedHybrid(cols, use_log1p_if=True)
        mm.fit_if(morn_fit_b)
        mm.fit_xgb_and_calibrate(morn_fit_all, morn_cal_pool)

        rc = mm.score_if_raw(morn_cal_pool)
        xc, xp = mm.score_xgb(morn_cal_pool)
        prc = morn_cal_pool["packet_rate"].to_numpy(dtype=np.float64)
        ddc = morn_cal_pool["destination_diversity"].to_numpy(dtype=np.float64)

        rb_aft = mm.score_if_raw(aft_b)
        xcb_aft, xpb_aft = mm.score_xgb(aft_b)
        prb_aft = aft_b["packet_rate"].to_numpy(dtype=np.float64)
        ddb_aft = aft_b["destination_diversity"].to_numpy(dtype=np.float64)

        ra_aft = mm.score_if_raw(aft_a)
        xca_aft, xpa_aft = mm.score_xgb(aft_a)
        pra_aft = aft_a["packet_rate"].to_numpy(dtype=np.float64)
        dda_aft = aft_a["destination_diversity"].to_numpy(dtype=np.float64)
        lbl_aft = aft_a["raw_label"].to_numpy()

        ru_aft = mm.score_if_raw(aft_u)
        xcu_aft, xpu_aft = mm.score_xgb(aft_u)
        pru_aft = aft_u["packet_rate"].to_numpy(dtype=np.float64)
        ddu_aft = aft_u["destination_diversity"].to_numpy(dtype=np.float64)
        lbl_aft_u = aft_u["raw_label"].to_numpy()

        morn_late_mask = (morn_cal_pool["hour24"] >= 12).to_numpy()
        morn_mon_mask = (morn_cal_pool["day"] == "2017-07-03").to_numpy()

        morn_cals = {
            "one_period_late_morn": _calibrate_hybrid_on_benign(rc[morn_late_mask], xc[morn_late_mask], xp[morn_late_mask], prc[morn_late_mask], ddc[morn_late_mask]),
            "one_day_mon_morn": _calibrate_hybrid_on_benign(rc[morn_mon_mask], xc[morn_mon_mask], xp[morn_mon_mask], prc[morn_mon_mask], ddc[morn_mon_mask]),
            "multi_day_all_morn": _calibrate_hybrid_on_benign(rc, xc, xp, prc, ddc),
            "worst_day_all_morn": _worst_day_calibration(morn_cal_pool, rc, xc, xp, prc, ddc),
        }
        morn_eval = {}
        for cname, cal in morn_cals.items():
            ev_k = _eval_with_cal(mm, cal, rb_aft, xcb_aft, xpb_aft, prb_aft, ddb_aft, ra_aft, xca_aft, xpa_aft, pra_aft, dda_aft, lbl_aft)
            ev_u = _eval_with_cal(mm, cal, rb_aft, xcb_aft, xpb_aft, prb_aft, ddb_aft, ru_aft, xcu_aft, xpu_aft, pru_aft, ddu_aft, lbl_aft_u)
            morn_eval[cname] = {
                "calibration": cal,
                "known": ev_k,
                "unseen_afternoon": ev_u["per_tool"],
                "unseen_dr": ev_u["hybrid"]["dr"],
            }
            print(
                f"  [Morn->Aft | {cname:<21}] thr={cal['if_raw_threshold']:.5f} "
                f"| IF FPR={ev_k['if_only']['fpr']} DR={ev_k['if_only']['dr']} "
                f"| HYB FPR={ev_k['hybrid']['fpr']} DR={ev_k['hybrid']['dr']} F1={ev_k['hybrid']['f1']} "
                f"| UNSEEN={ev_u['hybrid']['dr']}"
            )
        fs_res["morning_to_afternoon"] = morn_eval

        # --- B. Mon-Thu -> Friday + Calibration Policy Comparison ---
        mf = FittedHybrid(cols, use_log1p_if=True)
        mf.fit_if(mt_fit_b)
        mf.fit_xgb_and_calibrate(mt_fit_all, mt_cal_pool)

        rc = mf.score_if_raw(mt_cal_pool)
        xc, xp = mf.score_xgb(mt_cal_pool)
        prc = mt_cal_pool["packet_rate"].to_numpy(dtype=np.float64)
        ddc = mt_cal_pool["destination_diversity"].to_numpy(dtype=np.float64)

        rb_fri = mf.score_if_raw(fri_b)
        xcb_fri, xpb_fri = mf.score_xgb(fri_b)
        prb_fri = fri_b["packet_rate"].to_numpy(dtype=np.float64)
        ddb_fri = fri_b["destination_diversity"].to_numpy(dtype=np.float64)

        ra_fri = mf.score_if_raw(fri_a)
        xca_fri, xpa_fri = mf.score_xgb(fri_a)
        pra_fri = fri_a["packet_rate"].to_numpy(dtype=np.float64)
        dda_fri = fri_a["destination_diversity"].to_numpy(dtype=np.float64)
        lbl_fri = fri_a["raw_label"].to_numpy()

        ru_fri = mf.score_if_raw(fri_u)
        xcu_fri, xpu_fri = mf.score_xgb(fri_u)
        pru_fri = fri_u["packet_rate"].to_numpy(dtype=np.float64)
        ddu_fri = fri_u["destination_diversity"].to_numpy(dtype=np.float64)
        lbl_fri_u = fri_u["raw_label"].to_numpy()

        thu_pm_m = ((mt_cal_pool["day"] == "2017-07-06") & (mt_cal_pool["hour24"] >= 13)).to_numpy()
        thu_m = (mt_cal_pool["day"] == "2017-07-06").to_numpy()
        wed_m = (mt_cal_pool["day"] == "2017-07-05").to_numpy()
        mon_m = (mt_cal_pool["day"] == "2017-07-03").to_numpy()

        fri_cals = {
            "one_period_thu_pm": _calibrate_hybrid_on_benign(rc[thu_pm_m], xc[thu_pm_m], xp[thu_pm_m], prc[thu_pm_m], ddc[thu_pm_m]),
            "one_day_thu": _calibrate_hybrid_on_benign(rc[thu_m], xc[thu_m], xp[thu_m], prc[thu_m], ddc[thu_m]),
            "one_day_wed": _calibrate_hybrid_on_benign(rc[wed_m], xc[wed_m], xp[wed_m], prc[wed_m], ddc[wed_m]),
            "one_day_mon": _calibrate_hybrid_on_benign(rc[mon_m], xc[mon_m], xp[mon_m], prc[mon_m], ddc[mon_m]),
            "multi_day_mon_thu": _calibrate_hybrid_on_benign(rc, xc, xp, prc, ddc),
            "worst_day_mon_thu": _worst_day_calibration(mt_cal_pool, rc, xc, xp, prc, ddc),
        }
        fri_eval = {}
        for cname, cal in fri_cals.items():
            ev_k = _eval_with_cal(mf, cal, rb_fri, xcb_fri, xpb_fri, prb_fri, ddb_fri, ra_fri, xca_fri, xpa_fri, pra_fri, dda_fri, lbl_fri)
            ev_u = _eval_with_cal(mf, cal, rb_fri, xcb_fri, xpb_fri, prb_fri, ddb_fri, ru_fri, xcu_fri, xpu_fri, pru_fri, ddu_fri, lbl_fri_u)
            fri_eval[cname] = {
                "calibration": cal,
                "known": ev_k,
                "unseen_friday_bot": ev_u["per_tool"],
                "unseen_dr": ev_u["hybrid"]["dr"],
            }
            print(
                f"  [MonThu->Fri | {cname:<18}] thr={cal['if_raw_threshold']:.5f} "
                f"| IF FPR={ev_k['if_only']['fpr']} DR={ev_k['if_only']['dr']} "
                f"| HYB FPR={ev_k['hybrid']['fpr']} DR={ev_k['hybrid']['dr']} F1={ev_k['hybrid']['f1']} "
                f"| Bot={ev_u['hybrid']['dr']}"
            )
        fs_res["mon_thu_to_friday"] = fri_eval

        # --- C. Leave-One-Attack-Tool-Out (all 9 tools, excluding fresh_final_test!) ---
        print(f"  [LOTO] Fitting benign-only IF once for {fname}...")
        base_if = FittedHybrid(cols, use_log1p_if=True)
        base_if.fit_if(loto_fit_b)
        loto_out = {}
        for tool in KNOWN_TOOLS:
            sub_fit = loto_fit_all.loc[loto_fit_all["raw_label"] != tool].reset_index(drop=True)
            hold = known_df.loc[known_df["raw_label"] == tool].reset_index(drop=True)
            ml = FittedHybrid(cols, use_log1p_if=True)
            ml.if_scaler = base_if.if_scaler
            ml.if_model = base_if.if_model
            ml.fit_xgb_and_calibrate(sub_fit, loto_calib_b)
            ev = ml.evaluate(loto_tune_b, hold, label_col="raw_label")
            row = ev["per_group"][tool]
            loto_out[tool] = {
                "macro_class": str(hold["true_label"].iloc[0]),
                "support_excl_fresh_final": int(len(hold)),
                "tune_ben_fpr_if": ev["if_only"]["fpr"],
                "tune_ben_fpr_hybrid": ev["hybrid"]["fpr"],
                "tune_ben_any_flag_fpr": ev["hybrid"]["any_flag_fpr"],
                "held_out_tool": row,
            }
            print(
                f"    [LOTO:{tool:<24}] n={len(hold):>6,} | FPR={ev['hybrid']['fpr']:.4f} "
                f"| IF={row['if_dr']:.4f} XGB={row['xgb_dr']:.4f} HYB={row['hybrid_dr']:.4f} any={row['hybrid_any_flag_dr']:.4f}"
            )
        fs_res["loto"] = loto_out
        results[fname] = fs_res

    report = {
        "experiment": "cicids2017_dev_followup_suite",
        "label": "DEVELOPMENT TESTS ONLY — fresh_final_test strictly excluded",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runtime_seconds": round(time.perf_counter() - t_start, 2),
        "live_models_modified": False,
        "fresh_final_test_used": False,
        "dataset_meta": meta,
        "src_dstport_trailing_distributions": sdp_dist,
        "rules": {
            "dos_packet_rate_gt": 1000.0,
            "portscan_destination_diversity_gt": 50.0,
            "failed_logins_available": False,
            "activation_threshold": 0.50,
            "xgb_override_thr": DEFAULT_XGB_OVERRIDE_THR,
            "max_calib_fpr": MAX_CALIB_FPR,
        },
        "results_by_feature_set": results,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[dev] Saved report to {REPORT_OUT} in {report['runtime_seconds']}s")


if __name__ == "__main__":
    main()
