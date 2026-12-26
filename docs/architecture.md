# Architecture

SectorNova is a single-node LAN application served by FastAPI on `0.0.0.0:8000`. The Academy and administrator portal share the host and port but use separate frontend route trees and authentication audiences.

1. **Academy frontend** — a light learning site at `/` with course catalog, lesson quizzes, learner profile, and progress.
2. **Administrator frontend** — a lazy-loaded dark operations console at `/admin`; administrator routes are protected in the frontend and backend.
3. **API** — public learner routes live under `/api/site/*`. Administrator resources live under `/api/admin/*` and require administrator authorization. Learner tokens use a distinct JWT audience.
4. **Storage** — SQLite stores accounts, lesson progress, access request records, login attempts, web-rule alerts, and the application-managed blocklist.
5. **Access analysis** — request and login telemetry is evaluated against configurable thresholds and suspicious URL/user-agent rules.
6. **ML and data** — the existing offline model-training workflow reads user-managed files under `data/raw/` or the small synthetic fixture at `data/samples/demo_flows.csv`.

## Deliberate boundaries

- The packet sniffer and flow builder remain extension points, not active capture implementations.
- The websocket replays sample alert records; Access Monitor refreshes through the authenticated API.
- Web-rule alerts are persisted and displayed with the demo alerts. The existing model inference path is not a live network detector.
- Prevention is an operator-managed application blocklist. It does not install firewall rules, automatically block addresses, or expire bans.
- The map is a visual placeholder; source/destination geolocation is not inferred.
- Explanations report global feature importance; they are not per-alert SHAP/LIME values.
- Autoencoder, XGBoost, SMOTE, and dataset-specific feature selection are not wired into the baseline pipeline.

These boundaries keep the demo from being mistaken for an operational packet sensor or automated enforcement system.
