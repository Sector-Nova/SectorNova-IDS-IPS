# User manual

## Run locally

Follow the setup steps in the root README. Set `ADMIN_USERNAME`, a unique `ADMIN_PASSWORD`, and a random `JWT_SECRET_KEY` in `.env` before first start. The seed script creates the initial admin account once and does not overwrite existing users or passwords. A newly seeded administrator must change the password after sign-in.

## Academy

Open `/` to register a learner account, browse courses, take lesson quizzes, and view saved progress. Academy login uses its own token audience and does not grant administrator access.

## Administrator portal

Open `/admin/login` to sign in. The console contains Overview, Live Alerts, Traffic, Prevention, Access Monitor, Model Center, Reports, User Management, and Settings. Access Monitor uses the request/login records and rule alerts saved by the server.

## Explore sample detections

- Dashboard shows flow totals, label-derived suspicious counts, and protocol aggregates from the synthetic CSV.
- Live Alerts allows filtering by the label names in that fixture.
- Alert detail shows the input record summary. A trained model's feature importance is global, not an alert-specific SHAP explanation.
- Reports exports the same demo records as CSV.

## Train a baseline

Use a labeled CSV with one row per flow and a target column named `Label`, or pass another name with `--target`. Start with the small sample:

```sh
python -m ml.train --input data/samples/demo_flows.csv
python -m ml.evaluate --input data/samples/demo_flows.csv
```

The sample is for smoke testing only and is far too small for meaningful model evaluation. Use a held-out test set and inspect label mapping, leakage, class balance, and dataset-specific preprocessing before making claims about model performance.

## Network deployment

The convenience scripts bind the API to `0.0.0.0`. Restrict access with a host firewall and trusted LAN. Opening TCP/8000 is optional; the firewall scripts request administrator/root privileges and only add that port rule. The app-level blocklist does not configure packet capture or host firewall enforcement. Only use security testing on systems and networks you own or have written permission to assess.
