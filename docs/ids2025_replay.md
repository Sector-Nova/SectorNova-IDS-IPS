# IDS2025 stratified replay report — `ids2025-quick-20261226-075540`

- Generated: 2026-12-26T02:37:18+00:00
- Model: **LightGBM** / two_stage (active registry version `ids2025-quick-20261226-075540`)
- Selection: leak-free held-out **test** split; requested 100 flows per attack class + 300 Normal (seed 42)
- Selected: **900** flows; packets reconstructed through `backend/app/services/flow_builder.py` and classified by the registry detector
- Alerts persisted in a temporary SQLite database: **302** alerts; prevention forced to **DRY-RUN** (`blocked_ips` rows in temp DB: 0)
- Packet reconstruction: cap 160 packets/flow; compressed flows: 31/900; swapped-direction flows: 0/900
- Offline vs live-detector parity on 900 identical live-feature rows: **0 mismatches** (max calibrated confidence diff 0.00e+00)
- Offline vs full pipeline (detector → alerts → dry-run prevention): **0 mismatches**
- Sample Normal FPR: 99.67% on 300 Normal flows (1 row = 0.33%; full-test FPR is reported by `evaluate.py`)

> Source addresses use the RFC 5737 documentation range 198.51.100.0/24 and destinations 203.0.113.0/24. Replay never sends packets; it only exercises the local flow builder, detector, alerts and dry-run prevention code.

## Per-class replay table

| True class | Replayed | Available in test | Exact-class recall | Attack detection rate | Alerts | Mean confidence | Dry-run prevention outcomes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Normal | 300 | 1140722 | 99.67% | 0.33% | 1 | 0.9699 | allow:299, dry_run:1 |
| DoS | 100 | 73324 | 69.00% | 69.00% | 69 | 0.5919 | allow:31, dry_run:69 |
| DDoS | 100 | 100709 | 0.00% | 3.00% | 3 | 0.8940 | allow:97, dry_run:3 |
| BruteForce | 100 | 18835 | 100.00% | 100.00% | 100 | 0.9976 | dry_run:100 |
| WebAttack | 100 | 264 | 26.00% | 26.00% | 26 | 0.6813 | allow:74, dry_run:26 |
| Botnet | 100 | 28914 | 100.00% | 100.00% | 100 | 0.9974 | dry_run:100 |
| Infiltration | 100 | 39283 | 2.00% | 3.00% | 3 | 0.9133 | allow:97, dry_run:3 |

## Acceptance check: attack-class exact recall ≥ 90%

- NOT MET for 4 class(es): DoS, DDoS, WebAttack, Infiltration. Classes checked: DoS, DDoS, BruteForce, WebAttack, Botnet, Infiltration.

| Exception class | Exact recall | Attack detection rate | Replayed | Reason |
| --- | --- | --- | --- | --- |
| DoS | 69.00% | 69.00% | 100 | held-out test error analysis: 7598 flows labeled Normal (10.4% of support); replay confusions: 31 -> Normal; 31/900 replayed flows had >160 packets and were packet-compressed before FlowBuilder |
| DDoS | 0.00% | 3.00% | 100 | held-out test error analysis: 28847 flows labeled Normal (28.6% of support); held-out test error analysis: 679 flows labeled DoS (0.7% of support); replay confusions: 97 -> Normal, 3 -> DoS; 31/900 replayed flows had >160 packets and were packet-compressed before FlowBuilder |
| WebAttack | 26.00% | 26.00% | 100 | held-out WebAttack support is tiny and the original web-attack sub-labels (SQL Injection/XSS/Brute Force -Web) differ between the training capture day and the held-out day; held-out test error analysis: 80 flows labeled Normal (30.3% of support); replay confusions: 74 -> Normal; 31/900 replayed flows had >160 packets and were packet-compressed before FlowBuilder |
| Infiltration | 2.00% | 3.00% | 100 | held-out test error analysis: 36765 flows labeled Normal (93.6% of support); replay confusions: 97 -> Normal, 1 -> WebAttack; 31/900 replayed flows had >160 packets and were packet-compressed before FlowBuilder |

All other attack classes with enough samples met the 90% replay recall target. Any class with fewer than 50 selected flows would be listed as insufficiently sampled rather than passed.

## Pipeline and prevention details

- Pipeline wall time: 4.30s for 900 flows (includes packet reconstruction, feature building, SHAP explanations, alert inserts and dry-run prevention)
- Prevention outcome totals (all dry-run / alert-only, no blocklist changes): `{"allow": 598, "dry_run": 302}`
- Severity totals: `{"Critical": 103, "High": 199, "Low": 598}`
- Thresholds applied (per class): `{"Botnet": 0.5, "BruteForce": 0.9611969696969698, "DDoS": 0.5, "DoS": 0.5151212121212121, "Infiltration": 0.8251060606060606, "Normal": 1.0, "WebAttack": 0.880550505050505}`
- Alerts were written to a temporary replay database only; the application's production `data/idps.db` was not modified.

## Reproduce

```powershell
python -m ml.ids2025.replay --version ids2025-quick-20261226-075540 --samples-per-attack 100 --normal 300 --max-packets 160 --seed 42
```
