import os
from sitewatch.store import initialize
from sitewatch.web import serve
from sitewatch.worker import start_background

if __name__ == "__main__":
    try:
        initialize()
    except RuntimeError as exc:
        raise SystemExit("Sitewatch startup blocked: %s" % exc)
    host = "127.0.0.1"  # Unauthenticated local dashboard: never expose on a public interface.
    port = int(os.environ.get("SITEWATCH_PORT", "8000"))
    worker_count = max(1, min(8, int(os.environ.get("SITEWATCH_WORKERS", "2"))))
    server = serve(host, port)
    start_background(server, worker_count)
    print("Sitewatch running at http://%s:%s" % (host, port))
    print("The SQLite job queue is durable across restarts. Keep this local prototype on 127.0.0.1.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()
