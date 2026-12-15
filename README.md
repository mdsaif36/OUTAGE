# Sitewatch Stage 3 — team access MVP

Stage 3 adds user accounts, owner/member roles, browser sessions, CSRF protection, and organization-level data isolation to the Stage 2 local monitor. It remains a single-machine development MVP, not a production SaaS service.

## Requirements

- Python 3.10 or newer
- No third-party Python packages

## First-time setup

Open a terminal in this project folder and create the first organization owner. The password is entered at a hidden prompt and is never placed in shell history:

```powershell
python manage_users.py --organization "Acme Team" --email owner@example.com
```

Start the app:

```powershell
python run.py
```

Open <http://127.0.0.1:8000> and sign in with the owner account. The owner can add team members from the dashboard. Members can create and operate monitors for their organization. Each account sees only its organization’s monitors, checks, incidents, and alert delivery records.

The database is `sitewatch.db`. Existing Stage 2 monitors are assigned to the first organization owner provisioned after upgrading. Back up the database before replacing code or migrating real data.

To intentionally provision a separate organization in the same local database, use the local administrator command:

```powershell
python manage_users.py --organization "Another Team" --email owner@another.example --additional-organization
```

This command creates a separate owner and tenant. Existing unassigned monitors are assigned to the first organization only.

## Run app and workers separately

The default `python run.py` starts the web server, scheduler, and two queue workers. To run worker processes separately, configure `SITEWATCH_WORKERS=1` or another value from 1 to 8 for the web process, and run `python worker.py` in a second terminal against the same folder and database. SQLite supports this single-machine arrangement; do not put the database on a network share.

Keep the app bound to `127.0.0.1`. If it is served behind a trusted HTTPS reverse proxy, set `SITEWATCH_COOKIE_SECURE=1` so browser session cookies include the Secure attribute. Do not set a public bind address for this MVP.

## Stage 3 features

- PBKDF2-HMAC-SHA256 password hashing with per-password random salt.
- Random opaque session tokens; only SHA-256 token hashes are stored in SQLite.
- HttpOnly, SameSite=Strict session cookie with a 12-hour expiry.
- CSRF token required for authenticated write operations.
- Owner and member roles; owners can add members in their own organization.
- Organization filtering for monitor, check, incident, and notification APIs.
- Monitor detail, manual check, check history, and deletion are scoped to the signed-in organization.
- Basic in-memory sign-in throttling: eight failures per client IP in a 15-minute window. This resets when the app restarts and is not a distributed abuse control.
- Existing Stage 2 scheduling, durable SQLite queue, health checks, incident thresholds, and webhook retries.

## Safety and limits

- This is a local development MVP. Do not expose it to the public internet or rely on it for production incident guarantees.
- SQLite is a single-host store. There is no PostgreSQL, distributed queue, regional quorum, or HA failover.
- Webhook URLs remain unencrypted in SQLite. Protect the database file and rotate any exposed webhook secret.
- There is no MFA, password reset, invite workflow, persistent login lockout, audit log, or managed identity provider.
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

Authenticated write requests require the `X-CSRF-Token` header returned by `GET /api/session`.

## Next production stages

Use PostgreSQL with tenant-aware constraints and migrations; encrypt secrets with a managed key service; add MFA and secure recovery; introduce audited invitations and role administration; deploy isolated regional probe workers with signed results and quorum policies; add retention and audit controls; then run threat modeling, load/resilience testing, and deployment review before any public launch.
