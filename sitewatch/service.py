import json
from datetime import datetime, timezone, timedelta
from .store import connect, create_monitor as insert_monitor, delete_monitor as remove_monitor
from . import store

def public_monitor(row, db):
    item = dict(row)
    item["expected_statuses"] = json.loads(item["expected_statuses"])
    item["enabled"] = bool(item["enabled"])
    item["alert_enabled"] = bool(item.get("webhook_url"))
    item.pop("webhook_url", None)
    latest = db.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 1", (item["id"],)).fetchone()
    incident = db.execute("SELECT * FROM incidents WHERE monitor_id=? AND state='open' ORDER BY id DESC LIMIT 1", (item["id"],)).fetchone()
    item["latest_check"] = dict(latest) if latest else None
    item["active_incident"] = dict(incident) if incident else None
    if not item["enabled"]: item["status"] = "Paused"
    elif not latest: item["status"] = "Unknown"
    elif incident: item["status"] = "Down"
    elif not latest["ok"]: item["status"] = "Degraded"
    elif datetime.now(timezone.utc) - datetime.fromisoformat(latest["checked_at"]) > timedelta(seconds=max(item["interval_seconds"]*3,180)): item["status"] = "Unknown"
    else: item["status"] = "Up"
    regional = store.regional_summary(item["id"], item["interval_seconds"])
    item["regional"] = regional if regional["configured"] else None
    if regional["configured"]:
        if regional["status"] == "down": item["status"] = "Down"
        elif regional["status"] == "up": item["status"] = "Up"
        else: item["status"] = "Unknown"
    return item

def list_monitors(organization_id):
    with connect() as db:
        return [public_monitor(r, db) for r in db.execute("SELECT * FROM monitors WHERE organization_id=? ORDER BY id DESC", (organization_id,)).fetchall()]

def get_monitor(monitor_id, organization_id):
    with connect() as db:
        row = db.execute("SELECT * FROM monitors WHERE id=? AND organization_id=?", (monitor_id, organization_id)).fetchone()
        return public_monitor(row, db) if row else None

def get_raw_monitor(monitor_id):
    from .store import get_raw_monitor as load
    return load(monitor_id)

def create_monitor(data, organization_id):
    monitor_id = insert_monitor(data, organization_id)
    return get_monitor(monitor_id, organization_id)

def delete_monitor(monitor_id, organization_id):
    return remove_monitor(monitor_id, organization_id)
