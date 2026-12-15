# Sitewatch — complete local MVP

Sitewatch monitors public websites and API health endpoints, keeps check history, opens an incident after repeated failures, and can notify a team webhook when an incident opens or recovers.

This package is a complete single-machine MVP. It is suitable for a local demo and further development; it is not a production multi-region SaaS deployment.

## Run locally

Requires Python 3.10 or newer. No third-party packages are required.

1. Open a terminal in this folder.
2. Run: python run.py
3. Open http://127.0.0.1:8000.
4. Add a public HTTP/HTTPS target and optionally an HTTPS incoming webhook.
5. Use Check now or wait for scheduled checks. The dashboard refreshes check, incident, and alert-delivery state.
6. Stop with Ctrl+C.

The queue is stored in sitewatch.db, so queued work survives application restarts. To run workers separately from the API, start python worker.py in another terminal against the same folder/database. Set SITEWATCH_WORKERS to a number from 1 to 8 to control the embedded worker count. Keep the service bound to 127.0.0.1.

## Included workflows

- Create a monitor with interval, timeout, expected status 200, and optional response text.
- Schedule checks and persist results in SQLite.
- View current state, latest evidence, and active incidents in the browser dashboard.
- Queue manual checks without blocking API requests.
- Open an incident after three consecutive failures and recover it after two consecutive successes.
- Send incident-open and incident-recovered events to an HTTPS webhook.
- Track queued, retrying, sent, and failed webhook deliveries.
- Retry failed jobs with bounded exponential backoff, leases, and maximum attempts.
- Run the scheduler and workers in the app process or as a separate local worker process.

## API

- GET /api/monitors — list monitors; webhook secret is omitted
- POST /api/monitors — create a monitor; optional webhook_url
- GET /api/monitors/{id} — monitor, latest check, active incident
- GET /api/monitors/{id}/checks — latest 100 checks
- POST /api/monitors/{id}/check — enqueue an immediate check; returns HTTP 202
- GET /api/incidents — active incidents
- GET /api/notifications — recent webhook delivery states
- DELETE /api/monitors/{id} — remove the monitor, history, and queued work

## Webhook behavior

Notifications are JSON containing event, text, content, monitor, and incident fields. The same message is supplied in text and content fields for common incoming webhook formats. Provider-specific message blocks, signatures, and delivery testing are not included.

## Safety and limits

- Probe targets accept HTTP/HTTPS on ports 80/443 only. DNS results are validated and pinned to a public IP. Private/non-public IPs are blocked. Redirects are not followed.
- Webhooks must be HTTPS on port 443. Their DNS results are validated and pinned; private/non-public IPs and redirects are blocked.
- Webhook URLs are secret credentials. API responses do not return them, but this local prototype stores them unencrypted in SQLite. Keep the database private and rotate any URL that may have been exposed.
- Response bodies are not saved; the probe reads at most 64 KiB and webhook responses at most 4 KiB.
- The local SQLite queue supports a single-machine MVP. It is not a multi-host queue and has no authentication, organization/team isolation, TLS termination, or multi-region quorum.
- Do not expose this app to the public internet or use it for production incident guarantees.

## Production expansion

The next production stages are authentication and team tenancy, encrypted secret storage, PostgreSQL and a managed durable queue, isolated probe regions with quorum rules, audit and retention controls, provider-specific alert adapters, status pages, deployment automation, load/resilience testing, and operational SLOs.
