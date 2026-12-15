import json
import hmac
import os
import re
import threading
import time
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, urlsplit
from . import service
from . import auth
from .agent_protocol import signature as agent_signature
from .store import (connect, enqueue_manual_check, list_deliveries, get_session,
                    create_session, delete_session, get_user_by_email, has_users,
                    create_member, list_users, list_org_incidents, list_org_checks,
                    audit_event, list_audit_events)
from .store import (get_probe_agent, register_probe_request, get_agent_monitors,
                    record_regional_result, remote_probes_configured, list_probe_agents)

_login_failures = {}
_login_lock = threading.Lock()
_LOGIN_WINDOW = 15 * 60
_LOGIN_LIMIT = 8

INDEX = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sitewatch · Service health</title><style>
:root{--navy:#12233f;--blue:#2666cc;--bg:#f3f6fb;--line:#dce3ed;--muted:#617086}
*{box-sizing:border-box}body{margin:0;background:var(--bg);font:15px/1.5 system-ui,Segoe UI,sans-serif;color:#172438}
header{background:var(--navy);color:white;padding:22px max(24px,calc((100% - 1100px)/2));display:flex;justify-content:space-between;align-items:center}
header h1{margin:0;font-size:22px}header span{color:#c2d2eb;font-size:13px}.wrap{max-width:1100px;margin:28px auto;padding:0 20px}
.grid{display:grid;grid-template-columns:1.25fr .75fr;gap:20px}.card{background:white;border:1px solid var(--line);border-radius:12px;padding:20px;box-shadow:0 3px 14px #162b490b;margin-bottom:20px}
h2{font-size:17px;margin:0 0 12px}.sub,.small{color:var(--muted);font-size:12px}.sub{margin:0 0 16px}
.row{border-top:1px solid var(--line);padding:14px 0;display:grid;grid-template-columns:1fr auto;gap:8px}.name{font-weight:650}.url{font-size:12px;color:var(--muted);overflow-wrap:anywhere}
.status{font-weight:700}.Up,.sent{color:#15804a}.Down,.failed{color:#c13636}.Degraded,.retrying{color:#b56b00}.Unknown,.Paused,.queued{color:#607080}
form{display:grid;gap:10px}label{font-size:12px;color:#34445c;font-weight:600}input{width:100%;border:1px solid #cbd5e2;border-radius:7px;padding:9px;font:inherit;margin-top:4px}
button{border:0;border-radius:7px;background:var(--blue);color:white;padding:9px 12px;font-weight:650;cursor:pointer}.secondary{background:#e9eff9;color:#24456f}
.incident{padding:12px;border:1px solid #f0c6c6;border-radius:8px;background:#fff7f7;margin-bottom:10px}.empty{color:var(--muted);font-size:13px}
.note{font-size:11px;color:var(--muted);font-weight:400}.delivery{padding:10px 0;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:10px}
@media(max-width:780px){.grid{grid-template-columns:1fr}header{padding:18px 20px}}.auth{max-width:420px;margin:8vh auto}.hidden{display:none!important}
</style></head><body><header><h1>Sitewatch</h1><span><span id="who"></span> <button id="logout" class="secondary hidden">Sign out</button></span></header>
<main id="login" class="wrap hidden"><section class="card auth"><h2>Sign in</h2><p class="sub">Use your Sitewatch team account.</p><p id="setup-note" class="note"></p><form id="login-form"><label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button><div id="login-error" class="small"></div></form></section></main>
<main id="app" class="wrap hidden"><div class="grid"><section class="card"><h2>Monitors</h2><p class="sub">Checks use the local queue or your configured remote regions</p><div id="monitors">Loading…</div></section>
<section class="card"><h2>Add a monitor</h2><p class="sub">Public HTTP/HTTPS targets only</p>
<form id="add"><label>Service name<input name="name" required maxlength="100" placeholder="Checkout API"></label>
<label>URL<input name="url" type="url" required placeholder="https://example.com/health"></label>
<label>Interval seconds<input name="interval_seconds" type="number" min="30" max="3600" value="60"></label>
<label>Timeout seconds<input name="timeout_seconds" type="number" min="1" max="10" value="5"></label>
<label>Expected response text (optional)<input name="expected_text" maxlength="200" placeholder="healthy"></label>
<label>HTTPS webhook URL (optional)<input name="webhook_url" type="url" placeholder="https://hooks.example.com/..."></label>
<div class="note">Webhook URLs are secret credentials. They are hidden from API responses. Only public HTTPS destinations on port 443 are accepted.</div>
<button>Add monitor</button><div id="error" class="small"></div></form></section></div>
<section class="card"><h2>Active incidents</h2><div id="incidents">Loading…</div></section>
<section class="card"><h2>Alert delivery activity</h2><div id="deliveries">Loading…</div></section>
<section class="card hidden" id="team-card"><h2>Team members</h2><div id="users"></div><form id="user-form"><label>New member email<input name="email" type="email" required></label><label>Temporary password (12+ characters)<input name="password" type="password" minlength="12" required></label><button>Add member</button><div id="user-error" class="small"></div></form></section>
<section class="card hidden" id="probe-card"><h2>Remote probe regions</h2><p class="sub">Provision credentials locally with <code>python manage_agents.py create --organization-id YOUR_ORG_ID --region ap-south-1</code>. The token is shown once.</p><div id="probe-agents"></div></section>
<section class="card hidden" id="audit-card"><h2>Recent audit events</h2><div id="audit-events"></div></section></main>
<script>
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e}
let csrfToken='';
async function request(url,options={}){options.headers={...(options.headers||{})};if(options.method&&options.method!=='GET'&&url!='/api/login')options.headers['X-CSRF-Token']=csrfToken;const r=await fetch(url,options);const data=r.status===204?null:await r.json();if(!r.ok)throw new Error(data?.error||'Request failed');return data}
async function load(){try{
const [monitors,incidents,deliveries]=await Promise.all([request('/api/monitors'),request('/api/incidents'),request('/api/notifications')]);
const mb=document.querySelector('#monitors');mb.replaceChildren();
if(!monitors.length)mb.append(node('div','No monitors yet. Add a public endpoint.','empty'));
for(const m of monitors){const row=node('div',null,'row'),left=node('div'),right=node('div');left.append(node('div',m.name,'name'),node('div',m.url,'url'));
const c=m.latest_check;left.append(node('div',c?(c.message+' · '+(c.duration_ms??'—')+' ms · '+c.checked_at):'Waiting for first check','small'));
if(m.alert_enabled)left.append(node('div','Incident and recovery alerts enabled','small'));
if(m.regional){const r=m.regional;left.append(node('div','Regional consensus: '+r.status+' · '+r.up+' up / '+r.down+' down · quorum '+r.quorum+'/'+r.configured,'small'));left.append(node('div',r.regions.map(x=>x.region+': '+x.state).join(' · '),'small'))}
right.append(node('div',m.status,'status '+m.status));if(!m.regional){const b=node('button','Check now','secondary');b.addEventListener('click',async()=>{b.disabled=true;b.textContent='Queued';try{await request('/api/monitors/'+m.id+'/check',{method:'POST'})}catch(e){b.textContent='Retry'}setTimeout(load,1000)});right.append(b)}else right.append(node('div','Checked by remote probes','small'));row.append(left,right);mb.append(row)}
const ib=document.querySelector('#incidents');ib.replaceChildren();
if(!incidents.length)ib.append(node('div','No active incidents.','empty'));
for(const i of incidents){const item=node('div',null,'incident');item.append(node('b',i.monitor_name),node('div',i.summary),node('div','Started '+i.started_at,'small'));ib.append(item)}
const db=document.querySelector('#deliveries');db.replaceChildren();
if(!deliveries.length)db.append(node('div','No webhook deliveries yet.','empty'));
for(const d of deliveries){const item=node('div',null,'delivery');item.append(node('span',d.monitor_name+' · '+d.event_type),node('span',d.status+' · '+d.attempts+' attempts',d.status));db.append(item)}
}catch(e){document.querySelector('#error').textContent=e.message}}
document.querySelector('#add').addEventListener('submit',async e=>{e.preventDefault();const form=e.target,body=Object.fromEntries(new FormData(form));body.interval_seconds=Number(body.interval_seconds);body.timeout_seconds=Number(body.timeout_seconds);
try{await request('/api/monitors',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});form.reset();document.querySelector('#error').textContent='Monitor added; first check queued.';load()}catch(err){document.querySelector('#error').textContent=err.message}});
async function boot(){const s=await request('/api/session');if(!s.authenticated){document.querySelector('#login').classList.remove('hidden');document.querySelector('#app').classList.add('hidden');document.querySelector('#setup-note').textContent=s.needs_setup?'No account exists in this database yet. In PowerShell, run: python manage_users.py --organization "Your Team" --email you@example.com':'If you forgot your password, reset it locally with: python manage_users.py --reset-password-for you@example.com';return}csrfToken=s.csrf_token;document.querySelector('#login').classList.add('hidden');document.querySelector('#app').classList.remove('hidden');document.querySelector('#who').textContent=s.user.email+' · '+s.user.organization_name+' (org '+s.user.organization_id+')';document.querySelector('#logout').classList.remove('hidden');if(s.user.role==='owner'){document.querySelector('#team-card').classList.remove('hidden');document.querySelector('#probe-card').classList.remove('hidden');document.querySelector('#audit-card').classList.remove('hidden');loadUsers();loadAudit();loadProbes()}load()}
document.querySelector('#login-form').addEventListener('submit',async e=>{e.preventDefault();const data=Object.fromEntries(new FormData(e.target));try{await request('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});boot()}catch(err){document.querySelector('#login-error').textContent=err.message}});
document.querySelector('#logout').addEventListener('click',async()=>{await request('/api/logout',{method:'POST'});location.reload()});
async function loadUsers(){try{const rows=await request('/api/users'),box=document.querySelector('#users');box.replaceChildren();for(const u of rows)box.append(node('div',u.email+' · '+u.role,'delivery'))}catch(e){document.querySelector('#user-error').textContent=e.message}}
async function loadAudit(){try{const rows=await request('/api/audit'),box=document.querySelector('#audit-events');box.replaceChildren();for(const a of rows){const item=node('div',null,'delivery');item.append(node('span',a.actor_email+' · '+a.action+' '+a.target_type+' '+(a.target_id||'')),node('span',a.created_at,'small'));box.append(item)}}catch(e){document.querySelector('#audit-events').textContent=e.message}}
async function loadProbes(){try{const rows=await request('/api/probes'),box=document.querySelector('#probe-agents');box.replaceChildren();if(!rows.length)box.append(node('div','No remote probes configured. Local scheduling remains active.','empty'));for(const p of rows)box.append(node('div',p.region+' · '+(p.enabled?'enabled':'disabled')+' · last seen '+(p.last_seen||'never'),'delivery'))}catch(e){document.querySelector('#probe-agents').textContent=e.message}}
document.querySelector('#user-form').addEventListener('submit',async e=>{e.preventDefault();const data=Object.fromEntries(new FormData(e.target));try{await request('/api/users',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});e.target.reset();document.querySelector('#user-error').textContent='Member added.';loadUsers()}catch(err){document.querySelector('#user-error').textContent=err.message}});
boot();setInterval(()=>{if(!document.querySelector('#app').classList.contains('hidden'))load()},5000);
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    server_version = "Sitewatch/0.5"
    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))
    def send_data(self, status, data, content_type="application/json; charset=utf-8", headers=None):
        if isinstance(data, bytes): body = data
        elif isinstance(data, str): body = data.encode()
        else: body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'")
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.end_headers()
        if body: self.wfile.write(body)
    def read_body(self):
        data = self.read_raw_body()
        try:
            data = json.loads(data or b"{}")
            if not isinstance(data, dict): raise ValueError()
            return data
        except (ValueError, json.JSONDecodeError):
            raise ValueError("Invalid JSON request body.")
    def read_raw_body(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > 65536: raise ValueError()
            return self.rfile.read(size) if size else b""
        except ValueError:
            raise ValueError("Request body is too large or invalid.")
    def session(self):
        cookies = SimpleCookie()
        try: cookies.load(self.headers.get("Cookie", ""))
        except Exception: return None
        morsel = cookies.get("sitewatch_session")
        return get_session(auth.token_hash(morsel.value)) if morsel and morsel.value else None
    def require_csrf(self, session):
        supplied = self.headers.get("X-CSRF-Token", "")
        return bool(supplied) and hmac.compare_digest(supplied, session["csrf_token"])
    def cookie_headers(self, token, max_age=43200):
        secure = "; Secure" if os.environ.get("SITEWATCH_COOKIE_SECURE") == "1" else ""
        return {"Set-Cookie": "sitewatch_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%s%s" % (token, max_age, secure)}
    def authenticate_probe(self, body, path):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "): return None
        token = header[7:].strip()
        if len(token) < 32 or len(token) > 200: return None
        timestamp = self.headers.get("X-Sitewatch-Timestamp", "")
        nonce = self.headers.get("X-Sitewatch-Nonce", "")
        supplied = self.headers.get("X-Sitewatch-Signature", "")
        if not timestamp.isdigit() or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce): return None
        try: issued = int(timestamp)
        except ValueError: return None
        if abs(int(time.time()) - issued) > 90: return None
        agent = get_probe_agent(auth.token_hash(token))
        if not agent: return None
        expected = agent_signature(token, self.command, path, timestamp, nonce, body)
        if not supplied or not hmac.compare_digest(expected, supplied): return None
        if not register_probe_request(agent["id"], nonce, datetime.now(timezone.utc).isoformat(timespec="seconds")): return None
        return agent
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/": return self.send_data(200, INDEX, "text/html; charset=utf-8")
        if path == "/agent/monitors":
            agent = self.authenticate_probe(b"", path)
            if not agent: return self.send_data(401, {"error":"Probe authentication failed."})
            return self.send_data(200, get_agent_monitors(agent["organization_id"]))
        if path == "/api/session":
            current = self.session()
            if not current: return self.send_data(200, {"authenticated":False,"needs_setup":not has_users()})
            return self.send_data(200, {"authenticated":True,"csrf_token":current["csrf_token"],"user":{"id":current["user_id"],"email":current["email"],"role":current["role"],"organization_id":current["organization_id"],"organization_name":current["organization_name"]}})
        current = self.session()
        if not current: return self.send_data(401, {"error":"Sign in required."})
        org_id = current["organization_id"]
        if path == "/api/users":
            if current["role"] != "owner": return self.send_data(403, {"error":"Owner role required."})
            return self.send_data(200, list_users(org_id))
        if path == "/api/audit":
            if current["role"] != "owner": return self.send_data(403, {"error":"Owner role required."})
            return self.send_data(200, list_audit_events(org_id))
        if path == "/api/probes":
            if current["role"] != "owner": return self.send_data(403, {"error":"Owner role required."})
            return self.send_data(200, list_probe_agents(org_id))
        if path == "/api/monitors": return self.send_data(200, service.list_monitors(org_id))
        if path == "/api/incidents":
            with connect() as db:
                rows = db.execute("""SELECT i.*,m.name AS monitor_name FROM incidents i
                    JOIN monitors m ON m.id=i.monitor_id WHERE i.state='open' AND m.organization_id=? ORDER BY i.started_at DESC""", (org_id,)).fetchall()
                return self.send_data(200, [dict(r) for r in rows])
        if path == "/api/notifications": return self.send_data(200, list_deliveries(org_id))
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "monitors"] and parts[2].isdigit():
            item = service.get_monitor(int(parts[2]), org_id)
            return self.send_data(200, item) if item else self.send_data(404, {"error":"Monitor not found"})
        if len(parts) == 4 and parts[:2] == ["api", "monitors"] and parts[2].isdigit() and parts[3] == "checks":
            rows = list_org_checks(int(parts[2]), org_id)
            if not service.get_monitor(int(parts[2]), org_id): return self.send_data(404, {"error":"Monitor not found"})
            return self.send_data(200, rows)
        return self.send_data(404, {"error":"Not found"})
    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/agent/results":
                raw = self.read_raw_body()
                agent = self.authenticate_probe(raw, path)
                if not agent: return self.send_data(401, {"error":"Probe authentication failed."})
                try: data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError): return self.send_data(400, {"error":"Invalid JSON probe result."})
                result = data.get("result") if isinstance(data, dict) else None
                monitor_id = data.get("monitor_id") if isinstance(data, dict) else None
                if isinstance(monitor_id, bool) or not isinstance(monitor_id, int) or monitor_id < 1 or not isinstance(result, dict):
                    return self.send_data(400, {"error":"Invalid probe result fields."})
                if not isinstance(result.get("ok"), bool) or not isinstance(result.get("category"), str) or len(result["category"]) > 64 or not isinstance(result.get("message"), str) or len(result["message"]) > 500:
                    return self.send_data(400, {"error":"Invalid probe result fields."})
                status_code = result.get("status_code")
                duration = result.get("duration_ms")
                if status_code is not None and (isinstance(status_code,bool) or not isinstance(status_code,int) or not 100 <= status_code <= 599):
                    return self.send_data(400, {"error":"Invalid HTTP status value."})
                if duration is not None and (isinstance(duration,bool) or not isinstance(duration,int) or not 0 <= duration <= 60000):
                    return self.send_data(400, {"error":"Invalid duration value."})
                result = {"ok":result["ok"],"category":result["category"],"message":result["message"],"status_code":status_code,"duration_ms":duration}
                if not record_regional_result(agent["id"], monitor_id, result):
                    return self.send_data(404, {"error":"Monitor is unavailable for this probe."})
                return self.send_data(202, {"accepted":True})
            if path == "/api/login":
                now = time.monotonic()
                address = self.client_address[0]
                with _login_lock:
                    recent = [t for t in _login_failures.get(address, []) if now - t < _LOGIN_WINDOW]
                    _login_failures[address] = recent
                if len(recent) >= _LOGIN_LIMIT:
                    return self.send_data(429, {"error":"Too many sign-in attempts. Try again in 15 minutes."}, headers={"Retry-After":"900"})
                data = self.read_body()
                email = str(data.get("email", "")).strip()
                password = data.get("password", "")
                user = get_user_by_email(email) if isinstance(password, str) and len(password) <= 128 else None
                if not user or not auth.verify_password(password, user["password_hash"]):
                    with _login_lock: _login_failures.setdefault(address, []).append(now)
                    return self.send_data(401, {"error":"Email or password is incorrect."})
                with _login_lock: _login_failures.pop(address, None)
                token = auth.new_session_token(); csrf = auth.new_csrf_token()
                expiry = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat(timespec="seconds")
                create_session(user["id"], auth.token_hash(token), csrf, expiry)
                audit_event(user["organization_id"], user["id"], user["email"], "login", "session")
                return self.send_data(200, {"ok":True}, headers=self.cookie_headers(token))
            current = self.session()
            if not current: return self.send_data(401, {"error":"Sign in required."})
            if not self.require_csrf(current): return self.send_data(403, {"error":"CSRF token is missing or invalid."})
            if path == "/api/logout":
                cookie = SimpleCookie(); cookie.load(self.headers.get("Cookie", ""))
                morsel = cookie.get("sitewatch_session")
                audit_event(current["organization_id"], current["user_id"], current["email"], "logout", "session")
                if morsel: delete_session(auth.token_hash(morsel.value))
                return self.send_data(200, {"ok":True}, headers=self.cookie_headers("", 0))
            org_id = current["organization_id"]
            if path == "/api/users":
                if current["role"] != "owner": return self.send_data(403, {"error":"Owner role required."})
                data = self.read_body(); email = str(data.get("email", "")).strip().lower(); password = data.get("password", "")
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
                    return self.send_data(400, {"error":"Enter a valid email address."})
                if not isinstance(password, str) or not 12 <= len(password) <= 128:
                    return self.send_data(400, {"error":"Password must be 12 to 128 characters."})
                try: user_id = create_member(org_id, email, auth.hash_password(password))
                except Exception as exc:
                    if "UNIQUE" in str(exc): return self.send_data(409, {"error":"That email already has an account."})
                    raise
                audit_event(org_id, current["user_id"], current["email"], "user.created", "user", user_id, {"email":email})
                return self.send_data(201, {"id":user_id,"email":email,"role":"member"})
            if path == "/api/monitors":
                data = self.read_body()
                name = str(data.get("name", "")).strip()
                target = str(data.get("url", "")).strip()
                interval = int(data.get("interval_seconds", 60))
                timeout = float(data.get("timeout_seconds", 5))
                expected = data.get("expected_text")
                webhook = str(data.get("webhook_url", "")).strip() or None
                if not name or len(name) > 100:
                    return self.send_data(400, {"error":"Name is required and must be at most 100 characters."})
                if not target or len(target) > 2048:
                    return self.send_data(400, {"error":"A URL is required."})
                if not 30 <= interval <= 3600:
                    return self.send_data(400, {"error":"Interval must be from 30 to 3600 seconds."})
                if not 1 <= timeout <= 10:
                    return self.send_data(400, {"error":"Timeout must be from 1 to 10 seconds."})
                if expected is not None and (not isinstance(expected, str) or len(expected) > 200):
                    return self.send_data(400, {"error":"Expected text must be at most 200 characters."})
                if webhook:
                    parts = urlsplit(webhook)
                    if len(webhook) > 2048 or parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.port not in (None, 443):
                        return self.send_data(400, {"error":"Webhook must be HTTPS port 443 without embedded credentials."})
                item = service.create_monitor({
                    "name":name,"url":target,"interval_seconds":interval,"timeout_seconds":timeout,
                    "expected_statuses":[200],"expected_text":expected or None,"webhook_url":webhook
                }, org_id)
                audit_event(org_id, current["user_id"], current["email"], "monitor.created", "monitor", item["id"], {"name":name})
                return self.send_data(201, item)
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[:2] == ["api", "monitors"] and parts[2].isdigit() and parts[3] == "check":
                monitor = service.get_monitor(int(parts[2]), org_id)
                if not monitor: return self.send_data(404, {"error":"Monitor not found"})
                if remote_probes_configured(org_id): return self.send_data(409, {"error":"Manual local checks are disabled for this organization; remote probes are authoritative."})
                job_id = enqueue_manual_check(monitor["id"])
                audit_event(org_id, current["user_id"], current["email"], "monitor.check_queued", "monitor", monitor["id"])
                return self.send_data(202, {"job_id":job_id,"status":"queued"})
            return self.send_data(404, {"error":"Not found"})
        except ValueError as exc:
            return self.send_data(400, {"error":str(exc)})
        except RuntimeError as exc:
            return self.send_data(503, {"error":str(exc)})
        except Exception as exc:
            print("Request error: %s" % exc)
            return self.send_data(500, {"error":"Internal server error"})
    def do_DELETE(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        current = self.session()
        if not current: return self.send_data(401, {"error":"Sign in required."})
        if not self.require_csrf(current): return self.send_data(403, {"error":"CSRF token is missing or invalid."})
        if len(parts) == 3 and parts[:2] == ["api", "monitors"] and parts[2].isdigit():
            monitor = service.get_monitor(int(parts[2]), current["organization_id"])
            if not monitor: return self.send_data(404, {"error":"Monitor not found"})
            audit_event(current["organization_id"], current["user_id"], current["email"], "monitor.deleted", "monitor", monitor["id"], {"name":monitor["name"]})
            return self.send_data(204, b"") if service.delete_monitor(int(parts[2]), current["organization_id"]) else self.send_data(404, {"error":"Monitor not found"})
        return self.send_data(404, {"error":"Not found"})

class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def serve(host="127.0.0.1", port=8000):
    return Server((host, port), Handler)
