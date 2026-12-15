# Sitewatch Stage 5 — local dashboard and regional probes

Sitewatch monitors public websites and API health endpoints, records checks, opens incidents, and sends webhook notifications. The dashboard now opens directly without sign-in. It is a single-operator local MVP, not a public multi-user service.

## Run locally

Requirements: Python 3.10+ and `cryptography`.

```powershell
python -m pip install -r requirements.txt
python manage_secrets.py generate-key
$secureKey = Read-Host "Paste generated key" -AsSecureString
$env:SITEWATCH_SECRET_KEY = (New-Object System.Net.NetworkCredential("", $secureKey)).Password
Remove-Variable secureKey
python run.py
```

Open <http://127.0.0.1:8000>. No account creation is needed. Add a public HTTP/HTTPS health endpoint; Sitewatch checks it on the configured interval. The application binds to `127.0.0.1` and deliberately does not support a public bind address. Use `SITEWATCH_PORT` to change the local port.

The database is `sitewatch.db`. Existing Stage 2/3/4 monitors are assigned to the first organization during upgrade. Back up the database and retain the encryption key before replacing code. Existing plaintext webhook URLs are encrypted during startup, so set `SITEWATCH_SECRET_KEY` first. The key is not stored in the database; losing it makes webhook URLs unreadable.

## Regional probes

Remote probes check from independent hosts/networks. For each configured region, Sitewatch requires two matching consecutive reports; a majority quorum of enabled regions determines confirmed down/up state. If an organization has any enabled remote probes, local scheduling is disabled for its monitors. Offline agents remain in the quorum until disabled, so they cannot silently lower its threshold.

Create a one-time probe token on the local coordinator. The no-login local install has organization ID `1` by default; the dashboard also displays it:

```powershell
python manage_agents.py create --organization-id 1 --region ap-south-1
```

Copy the printed token to a probe host. On that host, install the source/dependency and start the agent:

```powershell
python -m pip install -r requirements.txt
$secureToken = Read-Host "Paste probe token" -AsSecureString
$env:SITEWATCH_AGENT_TOKEN = (New-Object System.Net.NetworkCredential("", $secureToken)).Password
Remove-Variable secureToken
python probe_agent.py --coordinator https://monitor.example.com
```

Use separate hosts and networks for separate regions. The agent checks up to eight targets concurrently, validates target DNS/IPs through the shared checker, and submits signed results. Coordinator requests use HMAC-SHA256, timestamps, and one-time nonces; stale and replayed requests are rejected. Credentials are stored as hashes and scoped to one organization. Revoke a region with `python manage_agents.py disable --organization-id 1 --region ap-south-1`.

To accept remote agents from another network, keep Sitewatch bound to loopback behind a trusted HTTPS reverse proxy. The proxy must expose **only** `/agent/monitors` and `/agent/results` to probe hosts, and deny `/`, `/api/*`, and other paths to external clients. Do not publish the unauthenticated dashboard or APIs. Keep the encryption key and agent tokens out of GitHub.

## Included workflows

- Local dashboard for monitors, check state, incidents, webhook deliveries, probe regions, and audit events.
- SQLite-backed scheduler and retryable work queue; checks remain local when no remote agents are configured.
- Three consecutive local failures open an incident; two successful checks recover it.
- With remote agents, two consecutive same-state results from a majority quorum open/recover an incident.
- AES-256-GCM encryption for webhook URLs in SQLite; Stage 2/3/4 plaintext webhook values migrate in place.
- Webhook incidents/recovery notifications, bounded retries, and tenant audit events.
- HMAC-signed regional probe catalog/results; agent routes return only the token’s organization monitors.

## API overview

- `GET /api/local` — local-mode information and default organization ID
- `GET /api/monitors`, `POST /api/monitors`
- `GET /api/monitors/{id}`, `GET /api/monitors/{id}/checks`
- `POST /api/monitors/{id}/check`, `DELETE /api/monitors/{id}`
- `GET /api/incidents`, `GET /api/notifications`, `GET /api/audit`, `GET /api/probes`
- Agent: signed `GET /agent/monitors`, signed `POST /agent/results`

## Limits

- No sign-in, team user management, or remote dashboard access. Anyone who can reach the local app can change its monitors; keep it on loopback.
- SQLite is a single-host database. There is no distributed queue, PostgreSQL, failover, or HA coordinator.
- Regional independence depends on probe hosts, networks, and providers. HMAC proves credential possession, not that a probe host is uncompromised. Keep clocks synchronized; signed requests expire after 90 seconds.
- The audit trail is stored in the same SQLite file and is not tamper-proof. Key rotation, MFA, managed KMS, external audit export, retention policy, and production deployment safeguards are not included.

## Next production work

Restore managed authentication before any remote dashboard access. Move the coordinator to PostgreSQL and a managed durable queue, use a KMS for key rotation, add probe health SLOs and result retention, and run security/load/resilience reviews before production deployment.
