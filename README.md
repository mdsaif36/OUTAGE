# Sitewatch Stage 5 — regional probe quorum MVP

Stage 5 builds on the Stage 4 team monitor with independent remote probe agents. Each agent fetches only its organization’s public monitor definitions, runs checks from its own network, and submits HMAC-signed results. A monitor changes to confirmed down/up only after a majority quorum of configured regions each reports the same outcome twice. The coordinator remains a single-machine development MVP, not a production SaaS service.

## Requirements

- Python 3.10 or newer
- `cryptography` (install with `python -m pip install -r requirements.txt`)

## First-time setup

Install the dependency and create an encryption key. Keep the key in a password manager or secret manager; never commit it to GitHub:

```powershell
python -m pip install -r requirements.txt
python manage_secrets.py generate-key
$secureKey = Read-Host "Paste generated key" -AsSecureString
$env:SITEWATCH_SECRET_KEY = (New-Object System.Net.NetworkCredential("", $secureKey)).Password
Remove-Variable secureKey
```

Keep `SITEWATCH_SECRET_KEY` available each time you start Sitewatch. If you lose it, encrypted webhook URLs cannot be recovered. Back up the key separately from `sitewatch.db`.

Create the first organization owner. The password is entered at a hidden prompt:

```powershell
python manage_users.py --organization "Acme Team" --email owner@example.com
```

If an account already exists but the password is forgotten, reset it from the coordinator’s local terminal (this revokes existing browser sessions):

```powershell
python manage_users.py --reset-password-for owner@example.com
```

Start the app:

```powershell
python run.py
```

Open <http://127.0.0.1:8000> and sign in with the owner account. The owner can add team members from the dashboard. Members can create and operate monitors for their organization. Each account sees only its organization’s monitors, checks, incidents, and alert delivery records.

The database is `sitewatch.db`. Existing Stage 2 monitors are assigned to the first organization owner provisioned after upgrading. When upgrading from Stage 4, keep the existing database and do not create another first owner. Back up the database before replacing code or migrating real data.

To intentionally provision a separate organization in the same local database, use the local administrator command:

```powershell
python manage_users.py --organization "Another Team" --email owner@another.example --additional-organization
```

This command creates a separate owner and tenant. Existing unassigned monitors are assigned to the first organization only.

## Run app and workers separately

The default `python run.py` starts the web server, scheduler, and two queue workers. To run worker processes separately, configure `SITEWATCH_WORKERS=1` or another value from 1 to 8 for the web process, and run `python worker.py` in a second terminal against the same folder and database. SQLite supports this single-machine arrangement; do not put the database on a network share.

Keep the app bound to `127.0.0.1`. If it is served behind a trusted HTTPS reverse proxy, set `SITEWATCH_COOKIE_SECURE=1` so browser session cookies include the Secure attribute. Do not set a public bind address for this MVP.

## Add independent remote probes

Use this when the coordinator and probes run on different hosts. Keep the coordinator on loopback behind a trusted HTTPS reverse proxy. Install the project and requirements on each probe host, and make sure each probe runs from a genuinely different region/network for independent observations.

1. Sign in as the owner. The dashboard shows the organization ID.
2. On the coordinator host, with `SITEWATCH_SECRET_KEY` set, create a one-time regional credential:

   ```powershell
   python manage_agents.py create --organization-id 1 --region ap-south-1
   ```

   Replace `1` with the organization ID shown in the dashboard. Copy the printed token directly to the probe host; Sitewatch stores only its hash. To revoke it, use `python manage_agents.py disable --organization-id 1 --region ap-south-1`.

3. On the probe host, install requirements and set `SITEWATCH_AGENT_TOKEN` using a hidden prompt:

   ```powershell
   python -m pip install -r requirements.txt
   $secureToken = Read-Host "Paste probe token" -AsSecureString
   $env:SITEWATCH_AGENT_TOKEN = (New-Object System.Net.NetworkCredential("", $secureToken)).Password
   Remove-Variable secureToken
   python probe_agent.py --coordinator https://monitor.example.com
   ```

The probe uses HTTPS certificate verification and refuses coordinator redirects. Loopback HTTP is allowed only for a local demonstration. Each request is signed with HMAC-SHA256, a timestamp, and a one-time nonce; replays and stale requests are rejected. Probe credentials are organization-specific. Each agent checks up to eight monitors concurrently.

For an organization with remote agents enabled, local scheduled checks are skipped so the coordinator’s network does not vote in its own regional quorum. A down/up consensus needs two consecutive matching results from each voting region. Majority is calculated from all enabled agents, including offline agents; an offline region cannot silently lower the threshold. Disable a permanently lost agent to remove it from the quorum. With fewer than three regions, quorum still cannot distinguish a shared network/provider failure as strongly as geographically and operationally independent probes.

## Stage 3, 4, and 5 features

- PBKDF2-HMAC-SHA256 password hashing with per-password random salt.
- Random opaque session tokens; only SHA-256 token hashes are stored in SQLite.
- HttpOnly, SameSite=Strict session cookie with a 12-hour expiry.
- CSRF token required for authenticated write operations.
- Owner and member roles; owners can add members in their own organization.
- Organization filtering for monitor, check, incident, and notification APIs.
- Monitor detail, manual check, check history, and deletion are scoped to the signed-in organization.
- Basic in-memory sign-in throttling: eight failures per client IP in a 15-minute window. This resets when the app restarts and is not a distributed abuse control.
- Existing Stage 2 scheduling, durable SQLite queue, health checks, incident thresholds, and webhook retries.
- AES-256-GCM encryption for webhook credentials stored in SQLite. New webhook URLs are encrypted before insertion.
- Automatic in-place encryption of existing Stage 2/3 plaintext webhook URLs during database initialization; set the key before starting so the migration can complete.
- Owner-only, tenant-scoped audit event view and records for successful sign-in/sign-out, member creation, monitor creation, manual checks, and deletion. Secrets and passwords are excluded.
- Organization-scoped probe agents, one-time credentials, region heartbeat, and revocation.
- HMAC-signed probe catalog and result endpoints with a 90-second timestamp window and nonce replay prevention.
- Regional result history, two-sample per-region confirmation, majority quorum, and webhook incident/recovery notifications.
- Probe-only mode for organizations with enabled remote agents; UI shows per-region state and quorum.

## Safety and limits

- This is a local development MVP. Do not expose it to the public internet or rely on it for production incident guarantees.
- SQLite is a single-host store. There is no PostgreSQL, distributed queue, regional quorum, or HA failover.
- The encryption key is a single external key supplied through `SITEWATCH_SECRET_KEY`; losing it makes stored webhook URLs unreadable. Key rotation is an operator migration and is not automated in this MVP.
- The audit trail is stored in the same SQLite database and is not tamper-proof or remotely backed up. Export/retention controls are not included.
- Probe quorum is only as independent as the probe hosts and networks. Two agents on the same host/provider do not provide two independent regions; signed reports prove credential possession, not that an agent host is uncompromised.
- Agent and coordinator clocks need to remain synchronized because signed requests outside the 90-second time window are rejected.
- Coordinator and agents must use HTTPS across networks. Loopback HTTP exists only for a local demonstration. The coordinator’s reverse proxy, firewall, secret distribution, availability, and backups are operator responsibilities.
- There is no MFA, password reset, invite workflow, persistent login lockout, or managed identity provider.
- Organizations and owners are provisioned through a local command-line administrator. Protect local filesystem and terminal access.
- HTTPS termination, secure deployment configuration, backups, retention policy, monitoring of Sitewatch itself, and disaster recovery remain deployment responsibilities.

## API overview

- `GET /api/session` — current sign-in state and CSRF token
- `POST /api/login` and `POST /api/logout`
- `GET /api/monitors`, `POST /api/monitors`
- `GET /api/monitors/{id}`, `GET /api/monitors/{id}/checks`
- `POST /api/monitors/{id}/check`, `DELETE /api/monitors/{id}`
- `GET /api/incidents`, `GET /api/notifications`
- Owner only: `GET /api/users`, `POST /api/users`
- Owner only: `GET /api/audit` — latest organization audit events
- Agent: signed `GET /agent/monitors`, signed `POST /agent/results`

Authenticated write requests require the `X-CSRF-Token` header returned by `GET /api/session`.

## Next production stages

Move the coordinator to PostgreSQL with tenant-aware constraints and managed backups; move encryption keys to a managed KMS with rotation; add MFA and secure recovery; introduce audited invitations and role administration; add durable result ingestion, region health SLOs, event retention, external audit export, probe attestation, and automated deployment; then run threat modeling, load/resilience testing, and deployment review before any public launch.
