import os
from sitewatch.store import initialize
from sitewatch.web import serve
from sitewatch.worker import run

if __name__ == "__main__":
    initialize()
    host=os.environ.get("SITEWATCH_HOST","127.0.0.1")
    port=int(os.environ.get("SITEWATCH_PORT","8000"))
    server=serve(host,port);run(server)
    print("Sitewatch running at http://%s:%s"%(host,port))
    print("This local prototype is not configured for public exposure.")
    try:server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.");server.shutdown()
