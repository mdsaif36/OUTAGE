# Sitewatch advanced vertical slice

This first runnable implementation proves the core lifecycle:

Create monitor -> schedule independent HTTP checks -> persist evidence -> open an incident after repeated failures -> recover after successful checks -> view state in a dashboard.

## Run locally

Requires Python 3.10 or newer. No third-party packages are required.

1. Open a terminal in this project folder.
2. Run: python run.py
3. Visit: http://127.0.0.1:8000
4. Add a public HTTP/HTTPS website or health endpoint.
5. Use Check now for an immediate result. Scheduled checks continue at the configured interval.
6. Stop with Ctrl+C.

SQLite data is saved to sitewatch.db and excluded from version control. Keep the app bound to 127.0.0.1. This prototype has no authentication, tenant isolation, TLS termination, durable external queue, or production deployment controls.

## API

- GET /api/monitors — list monitors and derived state
- POST /api/monitors — create a monitor
- GET /api/monitors/{id} — monitor, latest check, and active incident
- GET /api/monitors/{id}/checks — last 100 check records
- POST /api/monitors/{id}/check — run an immediate check
- GET /api/incidents — active incidents
- DELETE /api/monitors/{id} — remove monitor and history

## Safety and behavior

- Only HTTP/HTTPS and ports 80/443 are accepted.
- DNS answers are checked and pinned to a public IP for the connection; non-public addresses are blocked.
- Redirects are not followed in this slice, preventing redirect-based access to internal destinations.
- Requests use GET, a timeout, and a response read cap of 64 KiB.
- Three consecutive failed checks open one incident; two consecutive successes recover it.
- Do not expose this unauthenticated local prototype to the internet or use it for production monitoring.

## Next increment

Replace the in-process scheduler with a durable queue and separately deployed regional probe workers. Add authentication and organization/project tenancy before accepting multiple users. Then add signed probe results, alert routing, multi-region quorum, audit, and operational SLOs. See the advanced architecture guide in outputs.
