import json
from datetime import datetime, timezone, timedelta
from .store import connect, now_iso

def public_monitor(row, db):
    item = dict(row)
    item["expected_statuses"] = json.loads(item["expected_statuses"])
    item["enabled"] = bool(item["enabled"])
    latest = db.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 1",(item["id"],)).fetchone()
    incident = db.execute("SELECT * FROM incidents WHERE monitor_id=? AND state='open' ORDER BY id DESC LIMIT 1",(item["id"],)).fetchone()
    item["latest_check"] = dict(latest) if latest else None
    item["active_incident"] = dict(incident) if incident else None
    if not item["enabled"]: item["status"]="Paused"
    elif not latest: item["status"]="Unknown"
    elif incident: item["status"]="Down"
    elif not latest["ok"]: item["status"]="Degraded"
    elif datetime.now(timezone.utc)-datetime.fromisoformat(latest["checked_at"]) > timedelta(seconds=max(item["interval_seconds"]*3,180)): item["status"]="Unknown"
    else: item["status"]="Up"
    return item

def list_monitors():
    with connect() as db:return [public_monitor(r,db) for r in db.execute("SELECT * FROM monitors ORDER BY id DESC").fetchall()]

def get_monitor(monitor_id):
    with connect() as db:
        row=db.execute("SELECT * FROM monitors WHERE id=?",(monitor_id,)).fetchone()
        return public_monitor(row,db) if row else None

def create_monitor(data):
    created=now_iso()
    with connect() as db:
        cur=db.execute("""INSERT INTO monitors(name,url,interval_seconds,timeout_seconds,expected_statuses,expected_text,created_at,next_check_at)
                          VALUES(?,?,?,?,?,?,?,?)""",
                        (data["name"],data["url"],data["interval_seconds"],data["timeout_seconds"],json.dumps(data["expected_statuses"]),data.get("expected_text"),created,created))
        return public_monitor(db.execute("SELECT * FROM monitors WHERE id=?",(cur.lastrowid,)).fetchone(),db)

def delete_monitor(monitor_id):
    with connect() as db:return db.execute("DELETE FROM monitors WHERE id=?",(monitor_id,)).rowcount>0
