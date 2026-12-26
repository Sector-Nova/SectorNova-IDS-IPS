# SectorNova Security System

SectorNova is a local-first, ML-based intrusion detection and automated prevention system with explainable AI (repository: `Sector-Nova/SectorNova-IDS-IPS`). It classifies network flows into seven classes (Normal, DoS, DDoS, BruteForce, WebAttack, Botnet, Infiltration), explains each alert with SHAP, and applies a dry-run-by-default prevention policy. It also includes a monitoring console and a separate learner site, **SectorNova Academy**. The start script binds separate IPv4 (`0.0.0.0`) and IPv6 (`::`) sockets on port 8000 where the operating system supports them.

## Requirements

- Python 3.10+
- Node.js 20+
- (Optional) Docker Compose

## Quick start

1. Copy `.env.example` to `.env`. Set `JWT_SECRET_KEY` to a unique random value of at least 32 characters and set `ADMIN_PASSWORD` to a unique password of 12–72 UTF-8 bytes.
2. Start the server:

   ```sh
   # Linux/macOS
   sh scripts/start_server.sh

   # Windows
   scripts\start_server.bat
   ```

   The start script installs dependencies, builds the frontend, seeds the administrator if it is missing, and starts Uvicorn on IPv4 and IPv6 wildcard sockets at port 8000.
3. Use the Academy at `http://<LAN_IP>:8000/`. Open the administrator portal at `http://<LAN_IP>:8000/admin`.

The startup banner prints both URLs. The service uses the same host and port for both portals.

## How users access the Academy

1. Visit `http://<LAN_IP>:8000/`.
2. Create a learner account using **Register**, then sign in using **Log in**.
3. Browse the courses, open a lesson, and complete its short knowledge check.
4. Visit **My Progress** or **Profile** to view the learner account and saved lesson completions.

Learner accounts have the `user` role. Their site tokens have a separate audience and cannot authorize administrator API requests. Learner passwords are bcrypt-hashed, and the API validates fields and uses parameterized SQLite queries.

## How the admin monitors

1. Seed the first administrator from the project root with `python scripts/seed_admin.py`. Credentials come from `.env`; a newly seeded administrator must change the password at first sign-in.
2. Visit `http://<LAN_IP>:8000/admin/login` and sign in with those credentials.
3. Review Overview, Live Alerts, Traffic, Prevention, Access Monitor, Model Center, Reports, User Management, and Settings.
4. Access Monitor records request metadata and login attempts, summarizes visitors, and displays web-rule alerts. Use the controls there to search and export access records.

All `/api/admin/*` resources require an administrator token and an allowed source address. Requests from addresses outside the Admin allowlist receive `404`; allowed anonymous requests receive `401`, and learner tokens receive `403`. By default, loopback and private subnets configured on host interfaces are allowed; Tailscale peers are allowed when a Tailscale interface is present. Add any additional administrator addresses to `ADMIN_ALLOWED_CIDRS`. Access logs omit request bodies and truncate query strings. Forwarding headers are used only when the socket peer matches a CIDR in `TRUSTED_PROXIES`. The direct socket peer is stored separately from the resolved client address.

## Monitoring visitors from different network modes

| Mode | Visible source IP | Notes |
|---|---|---|
| Bridged | Real LAN IP | Best for lab client visibility |
| Host-Only | Real host-only IP | Host must have the vboxnet/vmnet adapter |
| NAT | Gateway IP (often `10.0.2.2`) | NAT hides the device IP; use bridged/host-only, or a trusted reverse proxy configured to preserve client address |
| Internal | Not routable to host | Give the host an adapter on that internal network |
| VPN | VPN tunnel IP | Allow and inspect the tun/wg interface |
| Docker bridge | Often `172.x` gateway | On Linux the provided Compose config uses `network_mode: host`; Docker Desktop behavior differs |
| IPv6 | Client IPv6 address | The launcher binds to `::` when available |

When NAT or a Docker gateway is the peer, SectorNova can only show the address it receives; it cannot infer a hidden device address. With a reverse proxy, list only the proxy's exact CIDRs in `TRUSTED_PROXIES`, and configure it to set a validated `X-Forwarded-For` or `Forwarded` value. The application does not implement HAProxy PROXY-protocol parsing directly.

For exact router, VM adapter, NAT forwarding, VPN, reverse-proxy, and Docker setup steps, see [docs/multi_network_setup.md](./docs/multi_network_setup.md).

### Route the Academy to other networks

| Setup | Exact action |
|---|---|
| Routed subnets / VLANs | Add a return route on the other network's router, for example `ip route add 192.168.1.0/24 via 10.20.0.1`, or enable IP forwarding on the routing host. Allow TCP/8000 on both network paths. |
| Two server/VM adapters | Attach a second bridged, Host-Only, or internal adapter to the server and give it an address in the client network. Restart SectorNova and use the matching interface URL shown by startup or Access Monitor diagnostics. |
| VirtualBox/VMware NAT | Forward host TCP/8000 to the VM's TCP/8000. NAT reports the gateway address, not the original device; prefer Bridged/Host-Only or routed networking to see the device IP. |
| WireGuard/OpenVPN | Create a tunnel address on `wg0` (WireGuard: `sh scripts/setup_wireguard.sh --endpoint vpn.example.net:51820`) and allow the tunnel subnet to reach TCP/8000. Remote peers are classified as VPN when the host has the matching tunnel interface. |
| Reverse proxy | Configure `TRUSTED_PROXIES` with only the proxy's exact IP/CIDR and have that proxy overwrite `X-Forwarded-For` with the validated client IP. Untrusted forwarding headers are ignored. |
| Docker | Use `network_mode: host` on Linux to preserve the socket peer IP. Docker Desktop may still present a gateway address. |

Use the platform firewall scripts only on systems and networks you administer. They default to an all-source TCP/8000 allow rule; scope it to a source CIDR when possible: `sh scripts/open_firewall.sh --allow-from 10.20.0.0/24` or `scripts\open_firewall.bat --allow-from 10.20.0.0/24`. Do not expose this development deployment directly to the public internet.

### Mobile hotspot and remote access

A laptop connected to a phone hotspot is usually behind carrier-grade NAT (CGNAT). A different network cannot route directly to the laptop's hotspot address, and router port forwarding cannot bypass the carrier's CGNAT. Use a tunnel or overlay instead. Hotspot DHCP addresses can change after reconnecting; the startup banner and Settings re-detect local interface addresses, while the tunnel address remains usable.

Set `TUNNEL_MODE` in `.env`, restart the server, then start the matching tunnel:

| Mode | Setup | Reachable from |
|---|---|---|
| `cloudflare` | Install `cloudflared`, set `TUNNEL_MODE=cloudflare`, then run `scripts\start_tunnel_cloudflare.bat` or `sh scripts/start_tunnel_cloudflare.sh`. The quick tunnel prints a temporary `trycloudflare.com` URL. | Public HTTP/HTTPS |
| `tailscale` | Install and sign in to Tailscale on the laptop and each authorized device. Run `scripts\setup_tailscale.bat` or `sh scripts/setup_tailscale.sh`; use the displayed `100.x` address or MagicDNS name on port 8000. | Private tailnet; original peer IP is retained |
| `ngrok` | Install ngrok, configure its auth token, set `TUNNEL_MODE=ngrok`, then run `scripts\start_tunnel_ngrok.bat` or `sh scripts/start_tunnel_ngrok.sh`. | Public HTTP/HTTPS |

Quick Cloudflare URLs change when restarted. For a stable hostname, configure a named Cloudflare Tunnel and set `CLOUDFLARE_TUNNEL_NAME` plus `PUBLIC_ACCESS_URL` in `.env`; see [docs/multi_network_setup.md](./docs/multi_network_setup.md). For Cloudflare/ngrok, the server trusts local loopback as the tunnel proxy by default and resolves the client address only from the mode-specific header. That is the public egress IP visible to the tunnel provider; a mobile carrier's CGNAT can hide the phone's private handset address. Do not add broad or public networks to `TRUSTED_PROXIES`. Tailscale uses the socket peer address and records the peer's tailnet IP without forwarded headers.

Public tunnels expose the Academy to anyone who knows the URL. Admin routes additionally require an allowed source IP: add a fixed administrator public IP as a narrow CIDR in `ADMIN_ALLOWED_CIDRS` if remote administration is necessary. A public tunnel does not make an otherwise unallowlisted visitor an administrator. The admin login keeps a five-failure lockout; strong passwords are required, and optional TOTP is enabled by setting `ADMIN_TOTP_SECRET`. Stop a tunnel from Admin > Settings > Public Access or run `scripts\stop_tunnel.bat` / `sh scripts/stop_tunnel.sh` when finished.

On Windows, set the hotspot interface's network profile to Private when appropriate, run `scripts\open_firewall.bat` as Administrator, and allow Python/uvicorn in Windows Defender Firewall. Some phones enable hotspot AP/client isolation. From the second device, try pinging the laptop's hotspot IP and then try the Academy URL; if ping and HTTP both fail while the server is running, check the phone's hotspot isolation setting. A failed ping alone is not conclusive because some devices block ICMP.

Cloudflare and ngrok tunnels carry HTTP(S), not arbitrary network packets. They do not support raw network-layer checks such as nmap or hping. Tailscale or a routed LAN/VPN is needed for authorized network-connectivity diagnostics. For mobile-data checks, use the displayed URL and `/api/health`; use `/api/whoami-debug` only while `DEBUG_WHOAMI=true`. Access Monitor shows the resolved client IP and its Via badge. Country lookup is offline-only and requires an operator-provided GeoIP MMDB at `GEOIP_DB_PATH`.

On Admin > Access Monitor, click **Test from another network** to see active interface URLs and commands to run on the remote device. With `DEBUG_WHOAMI=true`, use `/api/whoami-debug` remotely to verify the observed peer, resolved client address, destination interface, and network type. The authenticated endpoint `/api/admin/access/debug/whoami` reports the same details to administrators.

Troubleshoot in this order:

1. Check the firewall profile and that TCP/8000 is allowed on the active interface.
2. Verify the host has the expected interface/address and that the client has a route to it.
3. Check subnet, VLAN, VM adapter mode, and return routes; internal networks need a host adapter.
4. Configure `TRUSTED_PROXIES` only if a trusted reverse proxy is actually present.
5. TCP connection-table inspection can require elevated OS permissions; Scapy and kernel-drop logs require appropriate capture/log privileges.
6. Run `python scripts/check_network.py` to view interfaces and listeners.

The app-level blocklist is still a manual control and real firewall automation remains disabled by default. Keep `IP_WHITELIST` and `ADMIN_IPS` accurate before blocking addresses. Linux host networking in Compose is not equivalent to bridged host networking on Docker Desktop.

## Authorized lab testing

Only test systems and networks that you own or have written permission to assess. Do not direct scanning, flood traffic, or credential-guessing tools at this server. `attack_simulation/simulate.sh` is intentionally an offline fixture generator: it prints one synthetic CSV record and makes no network connections. Keep the application blocklist in manual mode to avoid blocking yourself.

## IDS2025 multi-class detection pipeline

The current detector is trained on the IDS2025 (CIC-IDS2018-style) flow dataset in `data/raw/IDS2025/` (10 CSVs, 9,332,770 rows, 80 columns). After cleaning there are 6,613,791 rows; 54 **live-compatible** features (computed by `backend/app/services/flow_builder.py` from packet events — no Flow ID / IPs / Src Port / Timestamp) feed the model, and labels are mapped by `ml/ids2025/label_map.yaml` (15 original labels → 7 classes; unmapped labels fail loudly).

The split is **leak-free**: whole capture days/runs are held out (train 3,813,612 / validation 1,398,128 / test 1,402,051), duplicates are removed before splitting, and the scaler/encoders are fit on TRAIN only. Models (LogisticRegression, DecisionTree, RandomForest, ExtraTrees, XGBoost, LightGBM, MLP, plus a Normal-only IsolationForest zero-day check) are tuned with time-boxed Optuna on validation, compared single-stage vs two-stage, trained with 3 seeds, then calibrated with per-class thresholds tuned for Normal FPR ≤ 1%. Versioned artifacts live in `ml/models/ids2025/versions/<version>/`, are registered in `ml/models/registry.json`, and can be activated/rolled back (or retrained in the background) from **Admin > Model Center**, which also shows metrics, confusion matrix, ROC/PR curves, SHAP, thresholds and the prevention policy. The detector validates feature order on load and falls back to the previous version if an artifact fails to load.

Current evaluated baseline (quick model, held-out test): accuracy **0.9440**, macro F1 **0.8079**, MCC 0.8202, ROC-AUC OvR macro 0.9417, Normal FPR **0.0039**. Per class, BruteForce/Botnet are near-perfect, WebAttack recall is 0.69 (only 865 WebAttack rows exist in the whole cleaned dataset), and Infiltration recall is 0.064 (train/test Infiltration come from different capture days — a documented domain-shift exception, not hidden). Run the full training to supersede this version; do not quote the quick numbers as the full-training result.

```sh
# From the project root. Windows PowerShell: $env:PYTHONPATH = (Get-Location).Path
python -m ml.ids2025.inspect     # -> docs/ids2025_report.md + parquet summaries
python -m ml.ids2025.clean       # -> data/processed/ids2025/clean.parquet
python -m ml.ids2025.split_dataset
python -m ml.ids2025.train --mode quick   # smoke pipeline (~80k rows)
python -m ml.ids2025.train --mode full --resume
python -m ml.ids2025.evaluate --version <version>
python -m ml.ids2025.thresholds --version <version>
python -m ml.ids2025.replay --version <version>   # stratified replay -> docs/ids2025_replay.md
```

Extra ML dependencies (LightGBM, XGBoost, Optuna, SHAP, imbalanced-learn, PyYAML, pyarrow) are listed in `backend/requirements.txt`. On Windows, `ml.ids2025` must be imported before pandas/pyarrow (LightGBM DLL load-order workaround — the backend entry points already do this). Prevention is **dry-run by default** (`DRY_RUN=true`): high-confidence BruteForce/DDoS/DoS record a temporary block intent, WebAttack/Botnet/Infiltration record block+alert, low confidence records alert only; whitelisted/protected IPs are never blocked and no host firewall rule is changed. The raw dataset (~9.6 GB), processed parquet, logs and trained models are git-ignored — download the dataset from its official source yourself and verify its terms/checksums. Only test systems/networks you own or are authorized to assess.

## Dataset workflow (legacy baseline)

- Existing datasets under `data/raw/` are user-provided and remain untouched.
- Baseline training: `python -m ml.train --input data/samples/demo_flows.csv --output ml/models`.
- Training is offline. Large datasets can consume significant RAM; select a representative subset before training.
- Download datasets from their official sources yourself, verify their terms and checksums, and keep downloaded files in `data/raw/`.

## API and tests

Interactive OpenAPI documentation is available at `/docs`. See [docs/api.md](./docs/api.md) for the public and administrator route groups.

```sh
python -m unittest discover -s backend/tests
```

The Playwright layout audit needs a running server, a Playwright Chromium installation, and an administrator account that has completed any required first-login password change. From `frontend`, set `ADMIN_USERNAME` and `ADMIN_PASSWORD`, then run:

```sh
npm install
npx playwright install chromium
npm run test:layout
```

The audit visits the Academy and all Admin routes at 360, 768, 1024, 1366, and 1920 pixels in light and dark themes. It writes full-page screenshots to `docs/screenshots/` and fails on horizontal scrolling or checked element overlaps. When an overlap is found, the test prints its page, width, selector, and the responsive CSS fix category.

## LAN troubleshooting

- Allow inbound TCP port 8000 on the main system: `sudo sh scripts/open_firewall.sh` on Linux, or run `scripts\open_firewall.bat` as Administrator on Windows.
- Find the LAN address with `python scripts/get_ip.py`.
- Confirm the systems share a LAN/subnet and the main server is running.
- Do not expose this development deployment directly to the public internet.
