# CIC-IDS2017 Dataset

Per Technical Specification Section 4.3, the primary training dataset is
**CIC-IDS2017** (benign traffic only for Isolation Forest; labeled traffic for
the V1 XGBoost hybrid classifier).

## Getting the dataset

1. Download from the Canadian Institute for Cybersecurity:
   https://www.unb.ca/cic/datasets/ids-2017.html
2. Extract the CSVs and concatenate the days you want to use.
3. Run preprocessing to map columns onto the 12-feature KAIROS schema
   (`ml_service.constants.FEATURE_ORDER`, schema version `2.0.0`):
   - `data_length`, `protocol_encoded`, `packet_rate`, `avg_packet_size`,
     `destination_diversity`, `failed_logins`, `session_duration`,
     `total_packets`, `packet_size_entropy`, `port_spread_count`,
     `bidirectional_byte_ratio`, `packet_iat_entropy`
4. Save the result as `benign_only.csv` (for IF-only) or a labeled CSV with a
   `Label` column (for IF + XGBoost) in this directory. Raw CIC-IDS2017 labels
   are mapped via `training.data_loader.normalize_cic_label()` into
   `BENIGN`, `DOS`, `BRUTE_FORCE`, and `PORT_SCAN`.
5. Train: `python training/train.py --data ./data/cic_ids_2017/benign_only.csv`

## Development without the real dataset

`training/data_loader.py :: generate_synthetic_benign()` and
`generate_synthetic_attacks()` generate synthetic benign and labeled attack
traffic matching the 12-feature schema, so the full
train → ablate (8f vs 12f) → validate → deploy pipeline is runnable without
downloading anything. This is what `python training/train.py` uses by default
(no `--data` flag). Swap in real CIC-IDS2017 data before production deployment —
synthetic data is for pipeline development and CI only.
