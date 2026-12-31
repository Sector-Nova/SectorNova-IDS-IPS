# SectorNova Security System API

FastAPI publishes OpenAPI and Swagger UI at `/openapi.json` and `/docs`. Learner and administrator authentication use separate endpoints, JWT audiences, and cookies.

## Public Academy API

| Method | Path | Purpose | Access |
|---|---|---|---|
| GET | `/api/site/courses` | List Academy courses | Public |
| GET | `/api/site/courses/{slug}` | Read course lessons | Public |
| POST | `/api/site/auth/register` | Register a learner | Public |
| POST | `/api/site/auth/login` | Issue learner token | Public |
| GET | `/api/site/auth/me` | Read learner profile | Learner |
| POST | `/api/site/auth/logout` | Clear learner cookie | Public |
| GET | `/api/site/progress` | Read saved lesson progress | Learner |
| POST | `/api/site/progress/{course_slug}/{lesson_slug}` | Mark a lesson complete | Learner |

## Administrator API

Except for administrator login, the routes below require a token issued for an administrator account. Requests without a valid token receive `401`; authenticated learner tokens receive `403`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/admin/auth/login` | Issue administrator token |
| GET | `/api/admin/auth/me` | Read administrator profile and first-login password flag |
| POST | `/api/admin/auth/change-password` | Change initial/current password |
| POST | `/api/admin/auth/logout` | Clear administrator cookie |
| GET | `/api/admin/system/info` | Host and uptime summary |
| GET | `/api/admin/alerts` | Sample plus web-rule alerts |
| GET | `/api/admin/alerts/{id}` | Alert detail |
| GET | `/api/admin/traffic/stats` | Sample flow aggregates |
| GET/POST/DELETE | `/api/admin/prevention/blocked` | Manage application-level blocklist |
| GET | `/api/admin/models` | Local model metadata |
| GET | `/api/admin/reports/alerts.csv` | Export alert records |
| GET/POST/DELETE | `/api/admin/users` | Manage admin-side accounts |
| GET | `/api/admin/access/live` | Recent request records |
| GET | `/api/admin/access/visitors` | Visitor aggregates and risk scores |
| GET | `/api/admin/access/visitors/{ip}` | Visitor metadata and cross-layer timeline |
| GET | `/api/admin/access/ip/{ip}` | One visitor's request history |
| GET | `/api/admin/access/interfaces` | Host interface inventory |
| GET | `/api/admin/access/diagnostics` | Active URLs, listener status, and remote test commands |
| GET | `/api/admin/access/network-activity` | Recent TCP, packet, and firewall-drop observations |
| GET | `/api/admin/access/debug/whoami` | Current request's peer, resolved client, destination, interface, and network type |
| GET | `/api/admin/access/stats-by-network` | Visitor counts by network/interface |
| GET | `/api/admin/access/logins` | Login attempts |
| GET | `/api/admin/access/stats` | Request/login/alert counters |
| GET | `/api/admin/access/alerts` | Web-rule alerts |
| POST | `/api/admin/access/whitelist` | Whitelist an address and remove its block entries transactionally |
| DELETE | `/api/admin/access/whitelist/{ip}` | Remove an administrator-managed whitelist entry |
| GET | `/api/admin/system/interfaces` | Host interface inventory |
| WS | `/api/admin/ws/alerts?token=...` | Authenticated demo alert stream |
| WS | `/api/ws/access?token=...` | Authenticated live visitor event stream |
| GET | `/api/health` | Liveness check |
| GET | `/api/whoami-debug` | Public request diagnostics only when `DEBUG_WHOAMI=true` |

Use `Authorization: Bearer <token>` for API calls. The admin frontend stores admin and Academy tokens separately. Forwarding headers are trusted only when the direct socket peer falls within a CIDR listed in `TRUSTED_PROXIES`. Access records include peer and resolved client IPs, destination, interface, network type, IP version, and layer, not request bodies.

Web activity rules identify repeated failed logins, repeated 403/404 responses, high request rates, selected scanner user-agent strings, suspicious URL patterns, and non-admin access to admin paths. Thresholds are set by `ACCESS_WINDOW_SECONDS`, `FAILED_LOGIN_THRESHOLD`, `SCAN_RESPONSE_THRESHOLD`, and `REQUEST_RATE_THRESHOLD`.

The blocklist is application-level and manually managed; it does not install firewall rules or expire entries automatically.
