import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "sitewatch.db"

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

@contextmanager
def connect():
    db = sqlite3.connect(DB_PATH, timeout=20)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 20000")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

def initialize():
    with connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS organizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            csrf_token TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER REFERENCES organizations(id) ON DELETE SET NULL,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            actor_email TEXT,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT,
            details TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS audit_org_time ON audit_events(organization_id,id DESC);
        CREATE TABLE IF NOT EXISTS probe_agents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            region TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_seen TEXT,
            UNIQUE(organization_id,region)
        );
        CREATE TABLE IF NOT EXISTS probe_nonces (
            agent_id INTEGER NOT NULL REFERENCES probe_agents(id) ON DELETE CASCADE,
            nonce TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(agent_id,nonce)
        );
        CREATE INDEX IF NOT EXISTS probe_nonce_created ON probe_nonces(created_at);
        CREATE TABLE IF NOT EXISTS regional_probe_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
            agent_id INTEGER NOT NULL REFERENCES probe_agents(id) ON DELETE CASCADE,
            checked_at TEXT NOT NULL,
            ok INTEGER NOT NULL,
            category TEXT NOT NULL,
            status_code INTEGER,
            duration_ms INTEGER,
            message TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS regional_results_recent ON regional_probe_results(monitor_id,agent_id,id DESC);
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
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE,
            payload TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 8,
            available_at TEXT NOT NULL,
            lease_until TEXT,
            dedupe_key TEXT NOT NULL UNIQUE,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(state, available_at, id);
        CREATE TABLE IF NOT EXISTS notification_deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
            incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(incident_id, event_type)
        );
        CREATE INDEX IF NOT EXISTS notification_recent ON notification_deliveries(updated_at DESC);
        CREATE TABLE IF NOT EXISTS worker_heartbeats (
            worker_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );
        """)
        columns = {r["name"] for r in db.execute("PRAGMA table_info(monitors)").fetchall()}
        if "webhook_url" not in columns:
            db.execute("ALTER TABLE monitors ADD COLUMN webhook_url TEXT")
        if "organization_id" not in columns:
            db.execute("ALTER TABLE monitors ADD COLUMN organization_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE")
        db.execute("CREATE INDEX IF NOT EXISTS monitors_org ON monitors(organization_id, id)")
        # Upgrade existing Stage 2/3 webhook URLs in place. No plaintext is
        # retained after the migration commits; the encryption key is external.
        from .secrets import PREFIX, encrypt
        legacy = db.execute("SELECT id,webhook_url FROM monitors WHERE webhook_url IS NOT NULL AND webhook_url!='' AND webhook_url NOT LIKE ?", (PREFIX + "%",)).fetchall()
        for row in legacy:
            db.execute("UPDATE monitors SET webhook_url=? WHERE id=?", (encrypt(row["webhook_url"]), row["id"]))
        default_org = db.execute("SELECT id FROM organizations ORDER BY id LIMIT 1").fetchone()
        if not default_org:
            cur = db.execute("INSERT INTO organizations(name,created_at) VALUES('Local Sitewatch',?)", (now_iso(),))
            default_org_id = cur.lastrowid
        else:
            default_org_id = default_org["id"]
        db.execute("UPDATE monitors SET organization_id=? WHERE organization_id IS NULL", (default_org_id,))

def default_organization_id():
    with connect() as db:
        row = db.execute("SELECT id FROM organizations ORDER BY id LIMIT 1").fetchone()
        if row: return row["id"]
        cur = db.execute("INSERT INTO organizations(name,created_at) VALUES('Local Sitewatch',?)", (now_iso(),))
        return cur.lastrowid

def enqueue_job(db, kind, monitor_id, payload, dedupe_key, available_at=None):
    stamp = now_iso()
    db.execute(
        """INSERT OR IGNORE INTO jobs(kind,monitor_id,payload,state,available_at,dedupe_key,created_at,updated_at)
           VALUES(?,?,?,'queued',?,?,?,?)""",
        (kind, monitor_id, json.dumps(payload), available_at or stamp, dedupe_key, stamp, stamp)
    )
    row = db.execute("SELECT id FROM jobs WHERE dedupe_key=?", (dedupe_key,)).fetchone()
    return row["id"]

def schedule_due_jobs(limit=100):
    now = datetime.now(timezone.utc)
    now_text = now.isoformat(timespec="seconds")
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(
            """SELECT m.* FROM monitors m WHERE m.enabled=1 AND m.next_check_at<=?
               AND NOT EXISTS (SELECT 1 FROM probe_agents a WHERE a.enabled=1 AND a.organization_id=m.organization_id)
               ORDER BY m.next_check_at LIMIT ?""",
            (now_text, limit)
        ).fetchall()
        for row in rows:
            due = datetime.fromisoformat(row["next_check_at"])
            key = "scheduled-check:%s:%s" % (row["id"], due.isoformat(timespec="seconds"))
            enqueue_job(db, "check", row["id"], {"monitor_id": row["id"]}, key, due.isoformat(timespec="seconds"))
            next_due = due + timedelta(seconds=row["interval_seconds"])
            while next_due <= now:
                next_due += timedelta(seconds=row["interval_seconds"])
            db.execute("UPDATE monitors SET next_check_at=? WHERE id=?",
                       (next_due.isoformat(timespec="seconds"), row["id"]))
        return len(rows)

def enqueue_manual_check(monitor_id):
    with connect() as db:
        key = "manual-check:%s:%s" % (monitor_id, datetime.now(timezone.utc).timestamp())
        return enqueue_job(db, "check", monitor_id, {"monitor_id": monitor_id}, key)

def get_raw_monitor(monitor_id):
    with connect() as db:
        row = db.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["expected_statuses"] = json.loads(item["expected_statuses"])
        item["enabled"] = bool(item["enabled"])
        return item

def create_organization_owner(name, email, password_hash):
    stamp = now_iso()
    with connect() as db:
        cur = db.execute("INSERT INTO organizations(name,created_at) VALUES(?,?)", (name, stamp))
        org_id = cur.lastrowid
        db.execute("INSERT INTO users(organization_id,email,password_hash,role,created_at) VALUES(?,?,?,'owner',?)",
                   (org_id, email.strip().lower(), password_hash, stamp))
        # Preserve monitors from the pre-tenant local MVP by assigning them to
        # the first organization provisioned on this database.
        db.execute("UPDATE monitors SET organization_id=? WHERE organization_id IS NULL", (org_id,))
        return org_id

def has_users():
    with connect() as db:
        return db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

def create_member(organization_id, email, password_hash):
    with connect() as db:
        cur = db.execute("INSERT INTO users(organization_id,email,password_hash,role,created_at) VALUES(?,?,?,'member',?)",
                         (organization_id, email.strip().lower(), password_hash, now_iso()))
        return cur.lastrowid

def get_user_by_email(email):
    with connect() as db:
        row = db.execute("SELECT u.*,o.name AS organization_name FROM users u JOIN organizations o ON o.id=u.organization_id WHERE u.email=? COLLATE NOCASE",
                         (email.strip(),)).fetchone()
        return dict(row) if row else None

def reset_user_password(email, password_hash):
    with connect() as db:
        row = db.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE", (email.strip(),)).fetchone()
        if not row: return False
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash,row["id"]))
        db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
        return True

def list_users(organization_id):
    with connect() as db:
        return [dict(r) for r in db.execute("SELECT id,email,role,created_at FROM users WHERE organization_id=? ORDER BY id", (organization_id,)).fetchall()]

def create_session(user_id, token_hash, csrf_token, expires_at):
    with connect() as db:
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (now_iso(),))
        db.execute("INSERT INTO sessions(user_id,token_hash,csrf_token,expires_at,created_at) VALUES(?,?,?,?,?)",
                   (user_id, token_hash, csrf_token, expires_at, now_iso()))

def get_session(token_hash):
    with connect() as db:
        row = db.execute("SELECT s.id AS session_id,s.csrf_token,s.expires_at,u.id AS user_id,u.email,u.role,u.organization_id,o.name AS organization_name FROM sessions s JOIN users u ON u.id=s.user_id JOIN organizations o ON o.id=u.organization_id WHERE s.token_hash=? AND s.expires_at>?",
                         (token_hash, now_iso())).fetchone()
        return dict(row) if row else None

def delete_session(token_hash):
    with connect() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

def list_org_incidents(organization_id):
    with connect() as db:
        rows = db.execute("SELECT i.*,m.name AS monitor_name FROM incidents i JOIN monitors m ON m.id=i.monitor_id WHERE i.state='open' AND m.organization_id=? ORDER BY i.started_at DESC", (organization_id,)).fetchall()
        return [dict(r) for r in rows]

def list_org_checks(monitor_id, organization_id, limit=100):
    with connect() as db:
        rows = db.execute("SELECT c.* FROM checks c JOIN monitors m ON m.id=c.monitor_id WHERE c.monitor_id=? AND m.organization_id=? ORDER BY c.id DESC LIMIT ?", (monitor_id, organization_id, limit)).fetchall()
        return [dict(r) for r in rows]

def get_delivery(delivery_id):
    with connect() as db:
        row = db.execute(
            """SELECT d.*,m.name AS monitor_name,m.url AS monitor_url,m.webhook_url,
                      i.started_at,i.summary AS incident_summary,i.recovered_at
               FROM notification_deliveries d
               JOIN monitors m ON m.id=d.monitor_id
               JOIN incidents i ON i.id=d.incident_id
               WHERE d.id=?""", (delivery_id,)
        ).fetchone()
        item = dict(row) if row else None
    if item:
        from .secrets import decrypt
        item["webhook_url"] = decrypt(item["webhook_url"])
    return item

def audit_event(organization_id, actor_user_id, actor_email, action, target_type, target_id=None, details=None):
    with connect() as db:
        db.execute("INSERT INTO audit_events(organization_id,actor_user_id,actor_email,action,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (organization_id, actor_user_id, actor_email, action, target_type,
                    str(target_id) if target_id is not None else None, json.dumps(details or {}, separators=(",", ":")), now_iso()))

def list_audit_events(organization_id, limit=100):
    with connect() as db:
        rows = db.execute("SELECT id,actor_email,action,target_type,target_id,details,created_at FROM audit_events WHERE organization_id=? ORDER BY id DESC LIMIT ?", (organization_id, limit)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item["details"])
            result.append(item)
        return result

def create_probe_agent(organization_id, region, token_hash):
    with connect() as db:
        cur = db.execute("INSERT INTO probe_agents(organization_id,region,token_hash,created_at) VALUES(?,?,?,?)", (organization_id, region, token_hash, now_iso()))
        return cur.lastrowid

def get_probe_agent(token_hash):
    with connect() as db:
        row = db.execute("SELECT id,organization_id,region,token_hash,enabled FROM probe_agents WHERE token_hash=? AND enabled=1", (token_hash,)).fetchone()
        return dict(row) if row else None

def get_agent_monitors(organization_id):
    with connect() as db:
        rows = db.execute("SELECT id,name,url,interval_seconds,timeout_seconds,expected_statuses,expected_text FROM monitors WHERE organization_id=? AND enabled=1 ORDER BY id", (organization_id,)).fetchall()
        result = []
        for row in rows:
            item = dict(row); item["expected_statuses"] = json.loads(item["expected_statuses"]); result.append(item)
        return result

def register_probe_request(agent_id, nonce, created_at):
    with connect() as db:
        db.execute("DELETE FROM probe_nonces WHERE created_at<?", ((datetime.now(timezone.utc)-timedelta(days=1)).isoformat(timespec="seconds"),))
        try:
            db.execute("INSERT INTO probe_nonces(agent_id,nonce,created_at) VALUES(?,?,?)", (agent_id, nonce, created_at))
        except sqlite3.IntegrityError:
            return False
        db.execute("UPDATE probe_agents SET last_seen=? WHERE id=?", (now_iso(), agent_id))
        return True

def list_probe_agents(organization_id):
    with connect() as db:
        return [dict(r) for r in db.execute("SELECT id,region,enabled,created_at,last_seen FROM probe_agents WHERE organization_id=? ORDER BY region", (organization_id,)).fetchall()]

def disable_probe_agent(organization_id, region):
    with connect() as db:
        return db.execute("UPDATE probe_agents SET enabled=0 WHERE organization_id=? AND region=?", (organization_id,region)).rowcount > 0

def remote_probes_configured(organization_id=None):
    with connect() as db:
        if organization_id is None:
            return db.execute("SELECT 1 FROM probe_agents WHERE enabled=1 LIMIT 1").fetchone() is not None
        return db.execute("SELECT 1 FROM probe_agents WHERE enabled=1 AND organization_id=? LIMIT 1", (organization_id,)).fetchone() is not None

def _regional_summary(db, monitor_id, interval_seconds):
    monitor_org = db.execute("SELECT organization_id FROM monitors WHERE id=?", (monitor_id,)).fetchone()
    if not monitor_org: return {"configured":0,"reporting":0,"quorum":0,"up":0,"down":0,"status":"unknown","regions":[]}
    agents = db.execute("SELECT id,region,last_seen FROM probe_agents WHERE enabled=1 AND organization_id=? ORDER BY region", (monitor_org["organization_id"],)).fetchall()
    total = len(agents)
    quorum = (total // 2 + 1) if total else 0
    cutoff = (datetime.now(timezone.utc)-timedelta(seconds=max(180, interval_seconds*3))).isoformat(timespec="seconds")
    regions = []
    up = down = 0
    for agent in agents:
        checks = db.execute("SELECT ok,checked_at FROM regional_probe_results WHERE monitor_id=? AND agent_id=? AND checked_at>=? ORDER BY id DESC LIMIT 2",
                            (monitor_id, agent["id"], cutoff)).fetchall()
        state = "unknown"
        if len(checks) == 2 and all(bool(x["ok"]) for x in checks):
            state = "up"; up += 1
        elif len(checks) == 2 and all(not bool(x["ok"]) for x in checks):
            state = "down"; down += 1
        regions.append({"region":agent["region"],"state":state,"last_seen":agent["last_seen"]})
    status = "unknown"
    if total and down >= quorum: status = "down"
    elif total and up >= quorum: status = "up"
    reporting = sum(1 for x in regions if x["state"] != "unknown")
    return {"configured":total,"reporting":reporting,"quorum":quorum,"up":up,"down":down,"status":status,"regions":regions}

def regional_summary(monitor_id, interval_seconds):
    with connect() as db:
        return _regional_summary(db, monitor_id, interval_seconds)

def record_regional_result(agent_id, monitor_id, result):
    checked_at = now_iso()
    with connect() as db:
        monitor = db.execute("SELECT m.id,m.interval_seconds FROM monitors m JOIN probe_agents a ON a.organization_id=m.organization_id WHERE m.id=? AND m.enabled=1 AND a.id=? AND a.enabled=1", (monitor_id,agent_id)).fetchone()
        if not monitor:
            return False
        db.execute("INSERT INTO regional_probe_results(monitor_id,agent_id,checked_at,ok,category,status_code,duration_ms,message) VALUES(?,?,?,?,?,?,?,?)",
                   (monitor_id, agent_id, checked_at, int(result["ok"]), result["category"], result.get("status_code"), result.get("duration_ms"), result["message"][:500]))
        retention = (datetime.now(timezone.utc)-timedelta(days=30)).isoformat(timespec="seconds")
        db.execute("DELETE FROM regional_probe_results WHERE checked_at<?", (retention,))
        state = _regional_summary(db, monitor_id, monitor["interval_seconds"])
        incident = db.execute("SELECT * FROM incidents WHERE monitor_id=? AND state='open'", (monitor_id,)).fetchone()
        event = None
        incident_id = None
        if not incident and state["status"] == "down":
            summary = "Regional quorum: %d of %d probe regions failed." % (state["down"], state["configured"])
            cur = db.execute("INSERT INTO incidents(monitor_id,state,started_at,summary) VALUES(?,?,?,?)", (monitor_id,"open",checked_at,summary))
            incident_id = cur.lastrowid; event = "incident.opened"
        elif incident and state["status"] == "up":
            db.execute("UPDATE incidents SET state='recovered',recovered_at=? WHERE id=?", (checked_at,incident["id"]))
            incident_id = incident["id"]; event = "incident.recovered"
        if event:
            _queue_incident_notification(db, monitor_id, incident_id, event, checked_at)
        return True

def list_deliveries(organization_id, limit=25):
    with connect() as db:
        rows = db.execute(
            """SELECT d.id,d.monitor_id,d.incident_id,d.event_type,d.status,d.attempts,d.last_error,
                      d.created_at,d.updated_at,m.name AS monitor_name
               FROM notification_deliveries d JOIN monitors m ON m.id=d.monitor_id
               WHERE m.organization_id=? ORDER BY d.id DESC LIMIT ?""", (organization_id, limit)
        ).fetchall()
        return [dict(r) for r in rows]

def claim_job(lease_seconds=60):
    now = datetime.now(timezone.utc)
    now_text = now.isoformat(timespec="seconds")
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        expired = db.execute(
            "SELECT id,kind,payload,attempts,max_attempts FROM jobs WHERE state='leased' AND lease_until<=?",
            (now_text,)
        ).fetchall()
        for job in expired:
            failed = job["attempts"] >= job["max_attempts"]
            state = "failed" if failed else "queued"
            db.execute(
                "UPDATE jobs SET state=?,lease_until=NULL,available_at=?,last_error=?,updated_at=? WHERE id=?",
                (state, now_text, "Worker lease expired." if failed else job["last_error"], now_text, job["id"])
            )
            if failed and job["kind"] == "webhook":
                payload = json.loads(job["payload"])
                db.execute(
                    "UPDATE notification_deliveries SET status='failed',last_error=?,updated_at=? WHERE id=?",
                    ("Worker lease expired after maximum attempts.", now_text, payload["delivery_id"])
                )
        row = db.execute(
            "SELECT * FROM jobs WHERE state='queued' AND available_at<=? ORDER BY available_at,id LIMIT 1",
            (now_text,)
        ).fetchone()
        if not row:
            return None
        lease_until = (now + timedelta(seconds=lease_seconds)).isoformat(timespec="seconds")
        db.execute(
            "UPDATE jobs SET state='leased',attempts=attempts+1,lease_until=?,updated_at=? WHERE id=?",
            (lease_until, now_text, row["id"])
        )
        item = dict(row)
        item["payload"] = json.loads(item["payload"])
        item["attempts"] += 1
        item["lease_until"] = lease_until
        return item

def finish_job(job_id):
    with connect() as db:
        db.execute("UPDATE jobs SET state='completed',lease_until=NULL,updated_at=? WHERE id=?",
                   (now_iso(), job_id))

def retry_job(job, message):
    stamp = datetime.now(timezone.utc)
    terminal = job["attempts"] >= job["max_attempts"]
    delay = min(900, 5 * (2 ** max(0, job["attempts"] - 1)))
    state = "failed" if terminal else "queued"
    available = stamp.isoformat(timespec="seconds") if terminal else (stamp + timedelta(seconds=delay)).isoformat(timespec="seconds")
    with connect() as db:
        db.execute(
            "UPDATE jobs SET state=?,available_at=?,lease_until=NULL,last_error=?,updated_at=? WHERE id=?",
            (state, available, message[:500], stamp.isoformat(timespec="seconds"), job["id"])
        )
        if job["kind"] == "webhook":
            delivery_state = "failed" if terminal else "retrying"
            db.execute(
                "UPDATE notification_deliveries SET status=?,attempts=?,last_error=?,updated_at=? WHERE id=?",
                (delivery_state, job["attempts"], message[:500], stamp.isoformat(timespec="seconds"), job["payload"]["delivery_id"])
            )

def mark_delivery_sent(delivery_id, attempts):
    stamp = now_iso()
    with connect() as db:
        db.execute(
            "UPDATE notification_deliveries SET status='sent',attempts=?,last_error=NULL,updated_at=? WHERE id=?",
            (attempts, stamp, delivery_id)
        )

def heartbeat(worker_id, role):
    with connect() as db:
        db.execute(
            """INSERT INTO worker_heartbeats(worker_id,role,last_seen) VALUES(?,?,?)
               ON CONFLICT(worker_id) DO UPDATE SET role=excluded.role,last_seen=excluded.last_seen""",
            (worker_id, role, now_iso())
        )

def create_monitor(data, organization_id):
    created = now_iso()
    webhook_url = data.get("webhook_url")
    if webhook_url:
        from .secrets import encrypt
        webhook_url = encrypt(webhook_url)
    with connect() as db:
        cur = db.execute(
            """INSERT INTO monitors(name,url,interval_seconds,timeout_seconds,expected_statuses,
               expected_text,webhook_url,created_at,next_check_at,organization_id)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (data["name"], data["url"], data["interval_seconds"], data["timeout_seconds"],
             json.dumps(data["expected_statuses"]), data.get("expected_text"), webhook_url,
             created, created, organization_id)
        )
        return cur.lastrowid

def delete_monitor(monitor_id, organization_id):
    with connect() as db:
        return db.execute("DELETE FROM monitors WHERE id=? AND organization_id=?", (monitor_id,organization_id)).rowcount > 0

def _queue_incident_notification(db, monitor_id, incident_id, event, stamp):
    monitor = db.execute("SELECT webhook_url FROM monitors WHERE id=?", (monitor_id,)).fetchone()
    if not monitor or not monitor["webhook_url"]:
        return
    db.execute("INSERT OR IGNORE INTO notification_deliveries(monitor_id,incident_id,event_type,status,created_at,updated_at) VALUES(?,?,?,'queued',?,?)",
               (monitor_id, incident_id, event, stamp, stamp))
    delivery = db.execute("SELECT id FROM notification_deliveries WHERE incident_id=? AND event_type=?", (incident_id,event)).fetchone()
    if delivery:
        enqueue_job(db, "webhook", monitor_id, {"delivery_id":delivery["id"]}, "webhook:%s:%s" % (incident_id,event))

def record_result(monitor_id, result):
    checked_at = now_iso()
    with connect() as db:
        db.execute(
            """INSERT INTO checks(monitor_id,checked_at,ok,category,status_code,duration_ms,message)
               VALUES(?,?,?,?,?,?,?)""",
            (monitor_id, checked_at, int(result["ok"]), result["category"], result.get("status_code"),
             result.get("duration_ms"), result["message"])
        )
        recent = db.execute(
            "SELECT ok,checked_at FROM checks WHERE monitor_id=? ORDER BY id DESC LIMIT 3", (monitor_id,)
        ).fetchall()
        incident = db.execute(
            "SELECT * FROM incidents WHERE monitor_id=? AND state='open'", (monitor_id,)
        ).fetchone()
        event = None
        incident_id = None
        remote_agents = db.execute("SELECT 1 FROM probe_agents WHERE enabled=1 AND organization_id=(SELECT organization_id FROM monitors WHERE id=?) LIMIT 1", (monitor_id,)).fetchone()
        if not remote_agents and not incident and len(recent) == 3 and all(not r["ok"] for r in recent):
            cur = db.execute(
                "INSERT INTO incidents(monitor_id,state,started_at,summary) VALUES(?,?,?,?)",
                (monitor_id, "open", recent[-1]["checked_at"], result["category"] + ": " + result["message"])
            )
            incident_id = cur.lastrowid
            event = "incident.opened"
        elif not remote_agents and incident and len(recent) >= 2 and all(r["ok"] for r in recent[:2]):
            db.execute("UPDATE incidents SET state='recovered',recovered_at=? WHERE id=?",
                       (checked_at, incident["id"]))
            incident_id = incident["id"]
            event = "incident.recovered"
        if event:
            _queue_incident_notification(db, monitor_id, incident_id, event, checked_at)
