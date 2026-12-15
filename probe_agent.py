"""Run a remote Sitewatch probe agent on an independent host or region."""
import json
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.parse
import urllib.request
from sitewatch.agent_protocol import signature
from sitewatch.checker import execute

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None

def _request(coordinator, token, method, path, payload=None):
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(18)
    headers = {
        "Authorization":"Bearer " + token,
        "X-Sitewatch-Timestamp":timestamp,
        "X-Sitewatch-Nonce":nonce,
        "X-Sitewatch-Signature":signature(token, method, path, timestamp, nonce, body),
        "Accept":"application/json",
        "User-Agent":"SitewatchRemoteProbe/0.5"
    }
    if payload is not None: headers["Content-Type"] = "application/json"
    request = urllib.request.Request(coordinator.rstrip("/") + path, data=body if payload is not None else None, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(request, timeout=20) as response:
        return json.loads(response.read(1024 * 1024).decode("utf-8"))

def run(coordinator, token, poll_seconds=5):
    parsed = urllib.parse.urlsplit(coordinator)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise SystemExit("Coordinator URL must be a base URL without credentials, path, query, or fragment.")
    if parsed.scheme not in ("https", "http") or (parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1")):
        raise SystemExit("Coordinator must use HTTPS except for loopback development.")
    if not token or len(token) < 32:
        raise SystemExit("Set SITEWATCH_AGENT_TOKEN to the credential created by manage_agents.py.")
    next_check = {}
    last_catalog = 0
    monitors = []
    while True:
        now = time.monotonic()
        if now >= last_catalog:
            try:
                monitors = _request(coordinator, token, "GET", "/agent/monitors")
                last_catalog = now + 30
            except Exception as exc:
                print("Coordinator catalog request failed: %s" % str(exc)[:240], flush=True)
                last_catalog = now + 10
        now = time.monotonic()
        active_ids = set()
        due = []
        for monitor in monitors:
            monitor_id = int(monitor["id"])
            active_ids.add(monitor_id)
            if now < next_check.get(monitor_id, 0):
                continue
            due.append(monitor)

        def check_and_submit(monitor):
            result = execute(monitor)
            try:
                _request(coordinator, token, "POST", "/agent/results", {"monitor_id":monitor["id"],"result":result})
                return result, None
            except Exception as exc:
                return result, exc

        if due:
            with ThreadPoolExecutor(max_workers=8, thread_name_prefix="sitewatch-probe") as pool:
                for monitor, (result, error) in zip(due, pool.map(check_and_submit, due)):
                    monitor_id = int(monitor["id"])
                    if error:
                        print("Result submission failed for monitor %s: %s" % (monitor_id, str(error)[:240]), flush=True)
                        next_check[monitor_id] = time.monotonic() + 10
                    else:
                        print("%s monitor=%s %s %sms" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), monitor_id,
                              "up" if result["ok"] else "down", result.get("duration_ms") or 0), flush=True)
                        next_check[monitor_id] = time.monotonic() + max(30, min(3600, int(monitor["interval_seconds"])))
        for monitor_id in list(next_check):
            if monitor_id not in active_ids: next_check.pop(monitor_id, None)
        time.sleep(poll_seconds)

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Run a signed Sitewatch remote probe agent.")
    parser.add_argument("--coordinator", required=True, help="Coordinator base URL (HTTPS required outside loopback)")
    parser.add_argument("--poll-seconds", type=int, default=5, choices=range(1,31))
    args = parser.parse_args()
    try:
        run(args.coordinator, os.environ.get("SITEWATCH_AGENT_TOKEN", ""), args.poll_seconds)
    except KeyboardInterrupt:
        print("\nProbe agent stopped.")

if __name__ == "__main__":
    main()
