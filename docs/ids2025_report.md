# IDS2025 Dataset Inspection Report

Generated: 2026-12-26T07:32:05
Raw directory: `data/raw/IDS2025`
Processed parquet directory: `data/processed/ids2025/raw_parquet`

## Summary

- Files inspected: **10**
- Total rows (after removing embedded repeated headers): **9,332,770**
- Raw bytes: **2.99 GB**
- Duplicate rows (features + label): **2,300,350** (24.65%)
- Missing values: **78,364**; inf values: **53,560**
- Impossible negative values: **106**
- Repeated header rows inside CSVs: **0**
- Label column: `Label`; timestamp column: `Timestamp`
- Columns (80): `Dst Port, Protocol, Timestamp, Flow Duration, Tot Fwd Pkts, Tot Bwd Pkts, TotLen Fwd Pkts, TotLen Bwd Pkts, Fwd Pkt Len Max, Fwd Pkt Len Min, Fwd Pkt Len Mean, Fwd Pkt Len Std, Bwd Pkt Len Max, Bwd Pkt Len Min, Bwd Pkt Len Mean, Bwd Pkt Len Std, Flow Byts/s, Flow Pkts/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min, Fwd IAT Tot, Fwd IAT Mean, Fwd IAT Std, Fwd IAT Max, Fwd IAT Min, Bwd IAT Tot, Bwd IAT Mean, Bwd IAT Std, Bwd IAT Max, Bwd IAT Min, Fwd PSH Flags, Bwd PSH Flags, Fwd URG Flags, Bwd URG Flags, Fwd Header Len, Bwd Header Len, Fwd Pkts/s, Bwd Pkts/s, Pkt Len Min, Pkt Len Max, Pkt Len Mean, Pkt Len Std, Pkt Len Var, FIN Flag Cnt, SYN Flag Cnt, RST Flag Cnt, PSH Flag Cnt, ACK Flag Cnt, URG Flag Cnt, CWE Flag Count, ECE Flag Cnt, Down/Up Ratio, Pkt Size Avg, Fwd Seg Size Avg, Bwd Seg Size Avg, Fwd Byts/b Avg, Fwd Pkts/b Avg, Fwd Blk Rate Avg, Bwd Byts/b Avg, Bwd Pkts/b Avg, Bwd Blk Rate Avg, Subflow Fwd Pkts, Subflow Fwd Byts, Subflow Bwd Pkts, Subflow Bwd Byts, Init Fwd Win Byts, Init Bwd Win Byts, Fwd Act Data Pkts, Fwd Seg Size Min, Active Mean, Active Std, Active Max, Active Min, Idle Mean, Idle Std, Idle Max, Idle Min, Label`

## Files

| File | Size MB | Rows | Cols | Duplicate rate | Missing | Inf | Impossible neg | Repeated headers | Capture range (valid) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Botnet-Friday-02-03-2018.csv | 336.04 | 1,048,575 | 80 | 21.47% | 8,100 | 5,542 | 0 | 0 | 2018-03-02T01:00:00 → 2018-03-02T12:59:59 |
| Bruteforce-Wednesday-14-02-2018.csv | 341.63 | 1,048,575 | 80 | 35.68% | 7,648 | 5,371 | 39 | 0 | 2018-02-14T01:00:00 → 2018-02-14T12:59:59 |
| DDoS1-Tuesday-20-02-2018.csv | 366.24 | 1,048,575 | 80 | 5.74% | 5,750 | 3,900 | 0 | 0 | 2018-02-20T01:00:00 → 2018-02-20T12:59:59 |
| DDoS2-Wednesday-21-02-2018.csv | 313.66 | 1,048,575 | 80 | 46.46% | 0 | 0 | 0 | 0 | 2018-02-21T01:55:46 → 2018-02-21T10:43:21 |
| DoS1-Thursday-15-02-2018.csv | 358.53 | 1,048,575 | 80 | 15.70% | 16,054 | 11,133 | 0 | 0 | 2018-02-15T01:00:00 → 2018-02-15T12:59:59 |
| DoS2-Friday-16-02-2018.csv | 318.26 | 1,048,574 | 80 | 43.55% | 0 | 0 | 0 | 0 | 2018-02-16T01:00:32 → 2018-02-16T12:58:24 |
| Infil1-Wednesday-28-02-2018.csv | 199.52 | 613,071 | 80 | 34.47% | 12,338 | 8,297 | 0 | 0 | 2018-02-28T01:00:00 → 2018-02-28T12:59:59 |
| Infil2-Thursday-01-03-2018.csv | 102.82 | 331,100 | 80 | 12.18% | 5,838 | 4,004 | 0 | 0 | 2018-03-01T01:00:00 → 2018-03-01T12:59:59 |
| Web1-Thursday-22-02-2018.csv | 364.91 | 1,048,575 | 80 | 13.57% | 11,220 | 7,651 | 65 | 0 | 2018-02-22T01:00:00 → 2018-02-22T12:59:59 |
| Web2-Friday-23-02-2018.csv | 365.11 | 1,048,575 | 80 | 13.21% | 11,416 | 7,662 | 2 | 0 | 2018-02-23T01:00:00 → 2018-02-23T12:59:59 |

## Columns and dtypes (after downcast)

| Column | Stored dtype | Missing | Inf | Negative values | Impossible negative | Constant? |
|---|---|---:|---:|---:|---:|---|
| Dst Port | float32 | 0 | 0 | 0 | 0 | no |
| Protocol | float32 | 0 | 0 | 0 | 0 | no |
| Timestamp | datetime64[ns] | 0 | 0 | 0 | 0 | no |
| Flow Duration | float32 | 0 | 0 | 14 | 14 | no |
| Tot Fwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| Tot Bwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| TotLen Fwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| TotLen Bwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Pkt Len Max | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Pkt Len Min | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Pkt Len Mean | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Pkt Len Std | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Pkt Len Max | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Pkt Len Min | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Pkt Len Mean | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Pkt Len Std | float32 | 0 | 0 | 0 | 0 | no |
| Flow Byts/s | float32 | 39,182 | 14,378 | 0 | 0 | no |
| Flow Pkts/s | float32 | 39,182 | 39,182 | 14 | 14 | no |
| Flow IAT Mean | float32 | 0 | 0 | 14 | 14 | no |
| Flow IAT Std | float32 | 0 | 0 | 0 | 0 | no |
| Flow IAT Max | float32 | 0 | 0 | 3 | 3 | no |
| Flow IAT Min | float32 | 0 | 0 | 15 | 15 | no |
| Fwd IAT Tot | float32 | 0 | 0 | 14 | 14 | no |
| Fwd IAT Mean | float32 | 0 | 0 | 14 | 14 | no |
| Fwd IAT Std | float32 | 0 | 0 | 0 | 0 | no |
| Fwd IAT Max | float32 | 0 | 0 | 3 | 3 | no |
| Fwd IAT Min | float32 | 0 | 0 | 15 | 15 | no |
| Bwd IAT Tot | float32 | 0 | 0 | 0 | 0 | no |
| Bwd IAT Mean | float32 | 0 | 0 | 0 | 0 | no |
| Bwd IAT Std | float32 | 0 | 0 | 0 | 0 | no |
| Bwd IAT Max | float32 | 0 | 0 | 0 | 0 | no |
| Bwd IAT Min | float32 | 0 | 0 | 0 | 0 | no |
| Fwd PSH Flags | float32 | 0 | 0 | 0 | 0 | no |
| Bwd PSH Flags | float32 | 0 | 0 | 0 | 0 | yes |
| Fwd URG Flags | float32 | 0 | 0 | 0 | 0 | yes |
| Bwd URG Flags | float32 | 0 | 0 | 0 | 0 | yes |
| Fwd Header Len | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Header Len | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Pkts/s | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Pkts/s | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Len Min | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Len Max | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Len Mean | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Len Std | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Len Var | float32 | 0 | 0 | 0 | 0 | no |
| FIN Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| SYN Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| RST Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| PSH Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| ACK Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| URG Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| CWE Flag Count | float32 | 0 | 0 | 0 | 0 | yes |
| ECE Flag Cnt | float32 | 0 | 0 | 0 | 0 | no |
| Down/Up Ratio | float32 | 0 | 0 | 0 | 0 | no |
| Pkt Size Avg | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Seg Size Avg | float32 | 0 | 0 | 0 | 0 | no |
| Bwd Seg Size Avg | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Byts/b Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Fwd Pkts/b Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Fwd Blk Rate Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Bwd Byts/b Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Bwd Pkts/b Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Bwd Blk Rate Avg | float32 | 0 | 0 | 0 | 0 | yes |
| Subflow Fwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| Subflow Fwd Byts | float32 | 0 | 0 | 0 | 0 | no |
| Subflow Bwd Pkts | float32 | 0 | 0 | 0 | 0 | no |
| Subflow Bwd Byts | float32 | 0 | 0 | 0 | 0 | no |
| Init Fwd Win Byts | float32 | 0 | 0 | 1,940,634 | 0 | no |
| Init Bwd Win Byts | float32 | 0 | 0 | 4,585,278 | 0 | no |
| Fwd Act Data Pkts | float32 | 0 | 0 | 0 | 0 | no |
| Fwd Seg Size Min | float32 | 0 | 0 | 0 | 0 | no |
| Active Mean | float32 | 0 | 0 | 0 | 0 | no |
| Active Std | float32 | 0 | 0 | 0 | 0 | no |
| Active Max | float32 | 0 | 0 | 0 | 0 | no |
| Active Min | float32 | 0 | 0 | 0 | 0 | no |
| Idle Mean | float32 | 0 | 0 | 0 | 0 | no |
| Idle Std | float32 | 0 | 0 | 0 | 0 | no |
| Idle Max | float32 | 0 | 0 | 0 | 0 | no |
| Idle Min | float32 | 0 | 0 | 0 | 0 | no |
| Label | string | 0 | 0 | 0 | 0 | no |

Observed raw pandas dtypes before downcast:

- `Dst Port`: {'int64': 1048575}
- `Protocol`: {'int64': 1048575}
- `Timestamp`: {'object': 1048575}
- `Flow Duration`: {'int64': 1048575}
- `Tot Fwd Pkts`: {'int64': 1048575}
- `Tot Bwd Pkts`: {'int64': 1048575}
- `TotLen Fwd Pkts`: {'int64': 1048575}
- `TotLen Bwd Pkts`: {'float64': 1048575}
- `Fwd Pkt Len Max`: {'int64': 1048575}
- `Fwd Pkt Len Min`: {'int64': 1048575}
- `Fwd Pkt Len Mean`: {'float64': 1048575}
- `Fwd Pkt Len Std`: {'float64': 1048575}
- `Bwd Pkt Len Max`: {'int64': 1048575}
- `Bwd Pkt Len Min`: {'int64': 1048575}
- `Bwd Pkt Len Mean`: {'float64': 1048575}
- `Bwd Pkt Len Std`: {'float64': 1048575}
- `Flow Byts/s`: {'float64': 1048575}
- `Flow Pkts/s`: {'float64': 1048575}
- `Flow IAT Mean`: {'float64': 1048575}
- `Flow IAT Std`: {'float64': 1048575}
- `Flow IAT Max`: {'float64': 1048575}
- `Flow IAT Min`: {'float64': 1048575}
- `Fwd IAT Tot`: {'float64': 1048575}
- `Fwd IAT Mean`: {'float64': 1048575}
- `Fwd IAT Std`: {'float64': 1048575}
- `Fwd IAT Max`: {'float64': 1048575}
- `Fwd IAT Min`: {'float64': 1048575}
- `Bwd IAT Tot`: {'float64': 1048575}
- `Bwd IAT Mean`: {'float64': 1048575}
- `Bwd IAT Std`: {'float64': 1048575}
- `Bwd IAT Max`: {'float64': 1048575}
- `Bwd IAT Min`: {'float64': 1048575}
- `Fwd PSH Flags`: {'int64': 1048575}
- `Bwd PSH Flags`: {'int64': 1048575}
- `Fwd URG Flags`: {'int64': 1048575}
- `Bwd URG Flags`: {'int64': 1048575}
- `Fwd Header Len`: {'int64': 1048575}
- `Bwd Header Len`: {'int64': 1048575}
- `Fwd Pkts/s`: {'float64': 1048575}
- `Bwd Pkts/s`: {'float64': 1048575}
- `Pkt Len Min`: {'int64': 1048575}
- `Pkt Len Max`: {'int64': 1048575}
- `Pkt Len Mean`: {'float64': 1048575}
- `Pkt Len Std`: {'float64': 1048575}
- `Pkt Len Var`: {'float64': 1048575}
- `FIN Flag Cnt`: {'int64': 1048575}
- `SYN Flag Cnt`: {'int64': 1048575}
- `RST Flag Cnt`: {'int64': 1048575}
- `PSH Flag Cnt`: {'int64': 1048575}
- `ACK Flag Cnt`: {'int64': 1048575}
- `URG Flag Cnt`: {'int64': 1048575}
- `CWE Flag Count`: {'int64': 1048575}
- `ECE Flag Cnt`: {'int64': 1048575}
- `Down/Up Ratio`: {'int64': 1048575}
- `Pkt Size Avg`: {'float64': 1048575}
- `Fwd Seg Size Avg`: {'float64': 1048575}
- `Bwd Seg Size Avg`: {'float64': 1048575}
- `Fwd Byts/b Avg`: {'int64': 1048575}
- `Fwd Pkts/b Avg`: {'int64': 1048575}
- `Fwd Blk Rate Avg`: {'int64': 1048575}
- `Bwd Byts/b Avg`: {'int64': 1048575}
- `Bwd Pkts/b Avg`: {'int64': 1048575}
- `Bwd Blk Rate Avg`: {'int64': 1048575}
- `Subflow Fwd Pkts`: {'int64': 1048575}
- `Subflow Fwd Byts`: {'int64': 1048575}
- `Subflow Bwd Pkts`: {'int64': 1048575}
- `Subflow Bwd Byts`: {'int64': 1048575}
- `Init Fwd Win Byts`: {'int64': 1048575}
- `Init Bwd Win Byts`: {'int64': 1048575}
- `Fwd Act Data Pkts`: {'int64': 1048575}
- `Fwd Seg Size Min`: {'int64': 1048575}
- `Active Mean`: {'float64': 1048575}
- `Active Std`: {'float64': 1048575}
- `Active Max`: {'float64': 1048575}
- `Active Min`: {'float64': 1048575}
- `Idle Mean`: {'float64': 1048575}
- `Idle Std`: {'float64': 1048575}
- `Idle Max`: {'float64': 1048575}
- `Idle Min`: {'float64': 1048575}
- `Label`: {'object': 1048575}

Constant columns (any file): `Bwd Blk Rate Avg`, `Bwd Byts/b Avg`, `Bwd PSH Flags`, `Bwd Pkts/b Avg`, `Bwd URG Flags`, `CWE Flag Count`, `Fwd Blk Rate Avg`, `Fwd Byts/b Avg`, `Fwd Pkts/b Avg`, `Fwd URG Flags`

All-NaN columns (any file): none

Identifier columns present in raw data (excluded from features): `Timestamp`

## Label distribution per file

| Raw label | Mapped class | Botnet-Friday-02-03-2018 | Bruteforce-Wednesday-14-02-2018 | DDoS1-Tuesday-20-02-2018 | DDoS2-Wednesday-21-02-2018 | DoS1-Thursday-15-02-2018 | DoS2-Friday-16-02-2018 | Infil1-Wednesday-28-02-2018 | Infil2-Thursday-01-03-2018 | Web1-Thursday-22-02-2018 | Web2-Friday-23-02-2018 | Total |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Benign | Normal | 762,384 | 667,626 | 472,384 | 360,833 | 996,077 | 446,772 | 544,200 | 238,037 | 1,048,213 | 1,048,009 | 6,584,535 |
| Bot | Botnet | 286,191 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 286,191 |
| Brute Force -Web | WebAttack | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 249 | 362 | 611 |
| Brute Force -XSS | WebAttack | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 79 | 151 | 230 |
| DDOS attack-HOIC | DDoS | 0 | 0 | 0 | 686,012 | 0 | 0 | 0 | 0 | 0 | 0 | 686,012 |
| DDOS attack-LOIC-UDP | DDoS | 0 | 0 | 0 | 1,730 | 0 | 0 | 0 | 0 | 0 | 0 | 1,730 |
| DDoS attacks-LOIC-HTTP | DDoS | 0 | 0 | 576,191 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 576,191 |
| DoS attacks-GoldenEye | DoS | 0 | 0 | 0 | 0 | 41,508 | 0 | 0 | 0 | 0 | 0 | 41,508 |
| DoS attacks-Hulk | DoS | 0 | 0 | 0 | 0 | 0 | 461,912 | 0 | 0 | 0 | 0 | 461,912 |
| DoS attacks-SlowHTTPTest | DoS | 0 | 0 | 0 | 0 | 0 | 139,890 | 0 | 0 | 0 | 0 | 139,890 |
| DoS attacks-Slowloris | DoS | 0 | 0 | 0 | 0 | 10,990 | 0 | 0 | 0 | 0 | 0 | 10,990 |
| FTP-BruteForce | BruteForce | 0 | 193,360 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 193,360 |
| Infilteration | Infiltration | 0 | 0 | 0 | 0 | 0 | 0 | 68,871 | 93,063 | 0 | 0 | 161,934 |
| SQL Injection | WebAttack | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 34 | 53 | 87 |
| SSH-Bruteforce | BruteForce | 0 | 187,589 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 187,589 |

Class totals after mapping:

| Class | Rows |
|---|---:|
| Normal | 6,584,535 |
| DoS | 654,300 |
| DDoS | 1,263,933 |
| BruteForce | 380,949 |
| WebAttack | 928 |
| Botnet | 286,191 |
| Infiltration | 161,934 |

Unmapped labels: none

## Time ranges and timestamp anomalies

| File | Min timestamp | Max timestamp | Parse failures | Out-of-domain (<2018 or >=2020) |
|---|---|---|---:|---:|
| Botnet-Friday-02-03-2018.csv | 2018-03-02T01:00:00 | 2018-03-02T12:59:59 | 0 | 0 |
| Bruteforce-Wednesday-14-02-2018.csv | 1970-01-05T03:01:17 | 2018-02-14T12:59:59 | 0 | 5 |
| DDoS1-Tuesday-20-02-2018.csv | 2018-02-20T01:00:00 | 2018-02-20T12:59:59 | 0 | 0 |
| DDoS2-Wednesday-21-02-2018.csv | 2018-02-21T01:55:46 | 2018-02-21T10:43:21 | 0 | 0 |
| DoS1-Thursday-15-02-2018.csv | 2018-02-15T01:00:00 | 2018-02-15T12:59:59 | 0 | 0 |
| DoS2-Friday-16-02-2018.csv | 2018-02-16T01:00:32 | 2018-02-16T12:58:24 | 0 | 0 |
| Infil1-Wednesday-28-02-2018.csv | 2018-02-28T01:00:00 | 2018-02-28T12:59:59 | 0 | 0 |
| Infil2-Thursday-01-03-2018.csv | 2018-03-01T01:00:00 | 2018-03-01T12:59:59 | 0 | 0 |
| Web1-Thursday-22-02-2018.csv | 1970-01-10T03:04:26 | 2018-02-22T12:59:59 | 0 | 9 |
| Web2-Friday-23-02-2018.csv | 2018-02-23T01:00:00 | 2018-02-23T12:59:59 | 0 | 0 |

## Data quality findings

- Reading was chunked; numeric columns were downcast to float32 and written to parquet.
- Columns that cannot physically be negative were checked from `config.yaml`; counts above are converted to NaN during cleaning.
- Duplicate rate uses exact hashes of feature columns + normalized label within each file; global deduplication happens in `clean.py` before splitting.
- Timestamp values in 1970 are parseable but out-of-domain; cleaning drops those rows as invalid timestamps.
- `PortScan` is not present in this dataset. Current raw labels map to 7 classes: Normal, DoS, DDoS, BruteForce, WebAttack, Botnet, Infiltration.
- Low-support class flagged for review: **WebAttack** (928 raw rows; SQL Injection has very few examples).

## Split note (leak-free plan)

- Training days: `DoS1-Thursday-15-02-2018.csv`, `DDoS1-Tuesday-20-02-2018.csv`, `Web1-Thursday-22-02-2018.csv`, `Infil1-Wednesday-28-02-2018.csv`
- Held-out validation/test days: `DoS2-Friday-16-02-2018.csv`, `DDoS2-Wednesday-21-02-2018.csv`, `Web2-Friday-23-02-2018.csv`, `Infil2-Thursday-01-03-2018.csv`
- Single-day classes split by contiguous time blocks: `Bruteforce-Wednesday-14-02-2018.csv`, `Botnet-Friday-02-03-2018.csv`

