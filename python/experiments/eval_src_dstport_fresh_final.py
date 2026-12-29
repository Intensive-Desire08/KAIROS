"""
Frozen one-shot evaluation of src_dstport_log1p (11f) on `fresh_final_test`,
using the EXACT same splits, IF params, XGB params, rules, and benign calibration
policy (<= 4.5% combined alert FPR on `calib`) as `eval_cicids2017_hybrid_suite.py`.

NOTE: `fresh_final_test` had already been used for `base_9f_no_log1p`,
`base_9f_log1p`, and `t5m_spread_log1p` prior to this run.
Does NOT modify live models.

Output:
  python/reports/src_dstport_fresh_final_test.json
"""

from __future__ import annotations

import gc
import glob
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

import numpy as np
import pandas as pd

REPO = Path("/Users/shankarshivaramakrishnan/Downloads/KAIROS-main")
sys.path.insert(0, str(REPO / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from eval_cicids2017_dev_followup import _compute_src_dstport_trailing  # noqa: E402
from eval_cicids2017_hybrid_suite import (  # noqa: E402
    DEFAULT_XGB_OVERRIDE_THR,
    FittedHybrid,
    IF_PARAMS,
    MAX_CALIB_FPR,
    XGB_PARAMS,
    _assign_pool_split,
    _fix_24h,
)
from training.benchmark_cicids2017 import (  # noqa: E402
    DATA_DIR,
    FEATURES_9F,
    PROTO_MAP,
    REQUIRED_COLUMNS,
    _group_is_val,
    normalize_label,
)

REPORT_OUT = REPO / "python" / "reports" / "src_dstport_fresh_final_test.json"
FROZEN_FEATURES = list(FEATURES_9F) + ["src_dstport_prev1m_count", "src_dstport_prev5m_count"]


def load_with_src_dstport() -> Tuple[pd.DataFrame, pd.DataFrame]:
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
                    "dst_port": prt_s.to_numpy(),
                    "minute_idx": min_idx,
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
                    "sdp_min_key": (day_s + "|" + src_s + "|" + prt_s.astype(str) + "|" + min_s).to_numpy(),
                }
            )
        )

    stream = pd.concat(stream_parts, ignore_index=True)
    del stream_parts
    sdp_tbl = _compute_src_dstport_trailing(stream)
    del stream
    gc.collect()

    full = pd.concat(chunks, ignore_index=True)
    del chunks
    full = full.drop_duplicates(subset=FEATURES_9F + ["true_label"]).reset_index(drop=True)
    full = full.merge(sdp_tbl, on="sdp_min_key", how="left")
    del sdp_tbl
    assert not full[["src_dstport_prev1m_count", "src_dstport_prev5m_count"]].isna().any().any()
    full = full.drop(columns=["sdp_min_key"])

    known_df = full.loc[full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    unseen_df = full.loc[~full["is_known"]].drop(columns=["is_known"]).reset_index(drop=True)
    return known_df, unseen_df


def main():
    t0 = time.perf_counter()
    known_df, unseen_df = load_with_src_dstport()

    unique_groups = known_df["window_group"].unique()
    old_val_g = {g for g in unique_groups if _group_is_val(g, val_fraction=0.20, seed=42)}
    pool_groups = [g for g in unique_groups if g not in old_val_g]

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

    wg = known_df["window_group"]
    lbl = known_df["true_label"]
    fit_known = known_df.loc[wg.isin(fit_g)].reset_index(drop=True)
    fit_benign = fit_known.loc[fit_known["true_label"] == "BENIGN"].reset_index(drop=True)
    calib_benign = known_df.loc[wg.isin(calib_g) & (lbl == "BENIGN")].reset_index(drop=True)
    test_b = known_df.loc[wg.isin(test_g) & (lbl == "BENIGN")].reset_index(drop=True)
    test_a = known_df.loc[wg.isin(test_g) & (lbl != "BENIGN")].reset_index(drop=True)

    # Exact parity checks against cicids2017_hybrid_suite.json
    assert len(fit_benign) == 910695, f"fit_benign mismatch: {len(fit_benign)}"
    assert len(calib_benign) == 214526, f"calib_benign mismatch: {len(calib_benign)}"
    assert len(test_b) == 193946, f"test_b mismatch: {len(test_b)}"
    assert len(test_a) == 50343, f"test_a mismatch: {len(test_a)}"
    assert len(unseen_df) == 2496, f"unseen mismatch: {len(unseen_df)}"

    mod = FittedHybrid(FROZEN_FEATURES, use_log1p_if=True)
    if_fit_s = mod.fit_if(fit_benign)
    xgb_calib_s = mod.fit_xgb_and_calibrate(fit_known, calib_benign)

    tk_macro = mod.evaluate(test_b, test_a, label_col="true_label")
    tk_tools = mod.evaluate(test_b, test_a, label_col="raw_label")
    tu_all = mod.evaluate(test_b, unseen_df, label_col="raw_label")

    report = {
        "experiment": "src_dstport_log1p_fresh_final_test",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runtime_seconds": round(time.perf_counter() - t0, 2),
        "live_models_modified": False,
        "fresh_final_test_prior_use_notice": (
            "fresh_final_test had already been used for base_9f_no_log1p, "
            "base_9f_log1p, and t5m_spread_log1p prior to this frozen run."
        ),
        "config": {
            "name": "src_dstport_log1p",
            "features": FROZEN_FEATURES,
            "feature_count": len(FROZEN_FEATURES),
            "use_log1p_if": True,
            "if_params": IF_PARAMS,
            "xgb_params": XGB_PARAMS,
            "max_calib_fpr": MAX_CALIB_FPR,
            "xgb_override_thr": DEFAULT_XGB_OVERRIDE_THR,
        },
        "if_fit_s": if_fit_s,
        "xgb_calib_s": xgb_calib_s,
        "calibration": mod.cal,
        "known_macro": tk_macro,
        "known_per_tool": tk_tools["per_group"],
        "unseen_zero_day": tu_all,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"DONE in {report['runtime_seconds']}s | calib_FPR={mod.cal['calib_combined_alert_fpr']:.4f} "
        f"| IF FPR={tk_macro['if_only']['fpr']} DR={tk_macro['if_only']['dr']} "
        f"| HYB FPR={tk_macro['hybrid']['fpr']} DR={tk_macro['hybrid']['dr']} "
        f"| UNSEEN HYB={tu_all['hybrid']['dr']} IF={tu_all['if_only']['dr']}"
    )


if __name__ == "__main__":
    main()
