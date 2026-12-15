import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import urlsplit

class CheckFailure(Exception):
    def __init__(self, category, message, status_code=None):
        super().__init__(message)
        self.category = category
        self.status_code = status_code

def validated_target(url):
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
            raise CheckFailure("policy", "Use an HTTP/HTTPS URL with a hostname and no embedded credentials.")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in (80, 443):
            raise CheckFailure("policy", "Only ports 80 and 443 are allowed.")
    except ValueError as exc:
        raise CheckFailure("policy", "The URL is invalid.") from exc
    try:
        answers = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise CheckFailure("dns", "DNS lookup failed: " + str(exc)) from exc
    addresses = []
    for answer in answers:
        address = answer[4][0].split("%", 1)[0]
        parsed = ipaddress.ip_address(address)
        if not parsed.is_global:
            raise CheckFailure("policy", "Target resolves to a non-public IP; request blocked.")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise CheckFailure("dns", "DNS returned no usable addresses.")
    return parts, port, addresses[0]

class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout); self.ip = ip
    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context()); self.ip = ip
    def connect(self):
        raw = socket.create_connection((self.ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)

def execute(monitor):
    started = time.monotonic()
    conn = None
    try:
        parts, port, ip = validated_target(monitor["url"])
        host = parts.hostname
        conn = PinnedHTTPS(host, port, ip, monitor["timeout_seconds"]) if parts.scheme == "https" else PinnedHTTP(host, port, ip, monitor["timeout_seconds"])
        path = parts.path or "/"
        if parts.query: path += "?" + parts.query
        conn.request("GET", path, headers={"User-Agent":"SitewatchProbe/0.1","Accept":"*/*"})
        response = conn.getresponse()
        body = response.read(65536)
        duration = int((time.monotonic()-started)*1000)
        if response.status not in monitor["expected_statuses"]:
            raise CheckFailure("http_status", "Unexpected HTTP status " + str(response.status) + ".", response.status)
        if monitor.get("expected_text") and monitor["expected_text"].encode("utf-8") not in body:
            raise CheckFailure("assertion", "Expected response text was not found.", response.status)
        return {"ok":True,"category":"success","status_code":response.status,"duration_ms":duration,"message":"Expected response received."}
    except CheckFailure as exc:
        return {"ok":False,"category":exc.category,"status_code":exc.status_code,"duration_ms":int((time.monotonic()-started)*1000),"message":str(exc)}
    except (socket.timeout, TimeoutError):
        return {"ok":False,"category":"timeout","status_code":None,"duration_ms":int((time.monotonic()-started)*1000),"message":"Request timed out."}
    except ssl.SSLError as exc:
        return {"ok":False,"category":"tls","status_code":None,"duration_ms":int((time.monotonic()-started)*1000),"message":"TLS validation or handshake failed: "+str(exc)[:240]}
    except (socket.gaierror, ConnectionError, OSError, http.client.HTTPException) as exc:
        return {"ok":False,"category":"connection","status_code":None,"duration_ms":int((time.monotonic()-started)*1000),"message":"Connection failed: "+str(exc)[:240]}
    finally:
        if conn: conn.close()
