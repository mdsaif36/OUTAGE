import threading
import time
import uuid
from .checker import execute
from . import store
from .notifications import deliver

def _process(job):
    if job["kind"] == "check":
        monitor = store.get_raw_monitor(job["monitor_id"])
        if monitor and monitor["enabled"]:
            store.record_result(monitor["id"], execute(monitor))
        return
    if job["kind"] == "webhook":
        delivery_id = job["payload"]["delivery_id"]
        deliver(delivery_id)
        store.mark_delivery_sent(delivery_id, job["attempts"])
        return
    raise RuntimeError("Unknown job kind: " + job["kind"])

def worker_loop(worker_id=None, poll_seconds=0.5):
    worker_id = worker_id or "worker-" + uuid.uuid4().hex[:12]
    last_heartbeat = 0
    while True:
        try:
            if time.monotonic() - last_heartbeat > 10:
                store.heartbeat(worker_id, "queue-worker")
                last_heartbeat = time.monotonic()
            job = store.claim_job()
            if not job:
                time.sleep(poll_seconds)
                continue
            try:
                _process(job)
            except Exception as exc:
                message = "%s: %s" % (type(exc).__name__, str(exc))
                print("Job %s attempt %s failed: %s" % (job["id"], job["attempts"], message))
                store.retry_job(job, message)
            else:
                store.finish_job(job["id"])
        except Exception as exc:
            print("Worker loop error: %s" % exc)
            time.sleep(1)

def scheduler_loop(poll_seconds=1):
    worker_id = "scheduler-" + uuid.uuid4().hex[:12]
    last_heartbeat = 0
    while True:
        try:
            store.schedule_due_jobs()
            if time.monotonic() - last_heartbeat > 10:
                store.heartbeat(worker_id, "scheduler")
                last_heartbeat = time.monotonic()
        except Exception as exc:
            print("Scheduler loop error: %s" % exc)
        time.sleep(poll_seconds)

def start_background(server=None, worker_count=2):
    threads = [threading.Thread(target=scheduler_loop, name="sitewatch-scheduler", daemon=True)]
    for index in range(worker_count):
        threads.append(threading.Thread(target=worker_loop, args=("worker-%s" % index,), name="sitewatch-worker-%s" % index, daemon=True))
    for thread in threads:
        thread.start()
    return threads

def run_forever(worker_count=4):
    threads = [threading.Thread(target=worker_loop, args=("worker-%s" % i,), daemon=True) for i in range(worker_count)]
    for thread in threads:
        thread.start()
    scheduler_loop()
