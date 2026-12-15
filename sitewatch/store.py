import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "sitewatch.db"

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def connect():
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db

def initialize():
    with connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS monitors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            timeout_seconds REAL NOT NULL DEFAULT 5,
            expected_statuses TEXT NOT NULL DEFAULT '[200]',
            expected_text TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            next_check_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
            checked_at TEXT NOT NULL,
            ok INTEGER NOT NULL,
            category TEXT NOT NULL,
            status_code INTEGER,
            duration_ms INTEGER,
            message TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS checks_monitor_time ON checks(monitor_id, checked_at DESC);
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
            state TEXT NOT NULL,
            started_at TEXT NOT NULL,
            recovered_at TEXT,
            summary TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident_per_monitor
            ON incidents(monitor_id) WHERE state = 'open';
        """)

def public_monitor(row, db):
    item = dict(row)
    item["expected_statuses"] = json.loads(item["expected_statuses"])
    item["enabled"] = bool(item["enabled"])
    latest = db.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 1", (item["id"],)).fetchone()
    incident = db.execute("SELECT * FROM incidents WHERE monitor_id=? AND state='open' ORDER BY id DESC LIMIT 1", (item["id"],)).fetchone()
    item["latest_check"] = dict(latest) if latest else None
    item["active_incident"] = dict(incident) if incident else None
    if not item["enabled"]:
        item["status"] = "Paused"
    elif not latest:
        item["status"] = "Unknown"
    elif incident:
        item["status"] = "Down"
    elif not latest["ok"]:
        item["status"] = "Degraded"
    else:
        checked = datetime.fromisoformat(latest["checked_at"])
        if datetime.now(timezone.utc) - checked > timedelta(seconds=max(item["interval_seconds"] * 3, 180)):
            item["status"] = "Unknown"
        else:
            item["status"] = "Up"
    return item

def list_monitors():
    with connect() as db:
        return [public_monitor(r, db) for r in db.execute("SELECT * FROM monitors ORDER BY id DESC").fetchall()]

def get_monitor(monitor_id):
    with connect() as db:
        row = db.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        return public_monitor(row, db) if row else None

def create_monitor(data):
    created = now_iso()
    with connect() as db:
        cur = db.execute("""INSERT INTO monitors
            (name,url,interval_seconds,timeout_seconds,expected_statuses,expected_text,created_at,next_check_at)
            VALUES (?,?,?,?,?,?,?,?)""",
            (data["name"], data["url"], data["interval_seconds"], data["timeout_seconds"],
             json.dumps(data["expected_statuses"]), data.get("expected_text"), created, created))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (cur.lastrowid,)).fetchone()
        return public_monitor(row, db)

def delete_monitor(monitor_id):
    with connect() as db:
        cur = db.execute("DELETE FROM monitors WHERE id=?", (monitor_id,))
        return cur.rowcount > 0

def due_monitors(limit=50):
    with connect() as db:
        rows = db.execute("SELECT * FROM monitors WHERE enabled=1 AND next_check_at<=? ORDER BY next_check_at LIMIT ?",
                          (now_iso(), limit)).fetchall()
        for row in rows:
            nxt = (datetime.now(timezone.utc) + timedelta(seconds=row["interval_seconds"])).isoformat(timespec="seconds")
            db.execute("UPDATE monitors SET next_check_at=? WHERE id=?", (nxt, row["id"]))
        return [dict(r) for r in rows]

def store_result(monitor_id, result):
    checked_at = now_iso()
    with connect() as db:
        db.execute("""INSERT INTO checks(monitor_id,checked_at,ok,category,status_code,duration_ms,message)
                      VALUES (?,?,?,?,?,?,?)""",
                   (monitor_id, checked_at, int(result["ok"]), result["category"], result.get("status_code"),
                    result.get("duration_ms"), result["message"]))
        recent = db.execute("SELECT ok,checked_at FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 3", (monitor_id,)).fetchall()
        incident = db.execute("SELECT * FROM incidents WHERE monitor_id=? AND state='open'", (monitor_id,)).fetchone()
        if not incident and len(recent) == 3 and all(not r["ok"] for r in recent):
            db.execute("INSERT INTO incidents(monitor_id,state,started_at,summary) VALUES (?,?,?,?)",
                       (monitor_id, "open", recent[-1]["checked_at"], result["category"] + ": " + result["message"]))
        elif incident and len(recent) >= 2 and all(r["ok"] for r in recent[:2]):
            db.execute("UPDATE incidents SET state='recovered',recovered_at=? WHERE id=?", (checked_at, incident["id"]))
