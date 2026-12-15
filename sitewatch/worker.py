import threading
from .checker import execute
from .store import due_monitors, store_result

def run(server, interval=1):
    def loop():
        while True:
            try:
                for monitor in due_monitors():
                    store_result(monitor["id"], execute(monitor))
            except Exception as exc:
                print("Scheduler loop error: %s" % exc)
            server.wakeup.wait(interval)
            server.wakeup.clear()
    thread = threading.Thread(target=loop, name="sitewatch-scheduler", daemon=True)
    thread.start()
    return thread
