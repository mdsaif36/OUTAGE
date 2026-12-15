import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit
from .store import get_delivery

class DeliveryError(Exception):
    pass

class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, timeout=8):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self.ip = ip
    def connect(self):
        raw = socket.create_connection((self.ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)

def _public_webhook_target(url):
    try:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise DeliveryError("Webhook must be an HTTPS URL without embedded credentials.")
        if parts.port not in (None, 443):
            raise DeliveryError("Webhook must use HTTPS port 443.")
        answers = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
        addresses = []
        for answer in answers:
            ip = answer[4][0].split("%", 1)[0]
            parsed = ipaddress.ip_address(ip)
            if not parsed.is_global:
                raise DeliveryError("Webhook resolves to a non-public IP; delivery blocked.")
            if ip not in addresses:
                addresses.append(ip)
        if not addresses:
            raise DeliveryError("Webhook DNS returned no public addresses.")
        return parts, addresses[0]
    except DeliveryError:
        raise
    except (ValueError, socket.gaierror) as exc:
        raise DeliveryError("Webhook URL or DNS lookup is invalid.") from exc

def deliver(delivery_id):
    record = get_delivery(delivery_id)
    if not record or not record.get("webhook_url"):
        raise DeliveryError("Webhook destination is unavailable.")
    parts, ip = _public_webhook_target(record["webhook_url"])
    recovered = record["event_type"] == "incident.recovered"
    summary = ("RECOVERED: " if recovered else "INCIDENT: ") + record["monitor_name"] + " — " + record["incident_summary"]
    payload = {
        "event": record["event_type"],
        "text": summary,
        "content": summary,
        "monitor": {"id": record["monitor_id"], "name": record["monitor_name"], "url": record["monitor_url"]},
        "incident": {"id": record["incident_id"], "started_at": record["started_at"],
                     "recovered_at": record["recovered_at"], "summary": record["incident_summary"]}
    }
    body = json.dumps(payload).encode("utf-8")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = PinnedHTTPS(parts.hostname, ip)
    try:
        conn.request("POST", path, body=body, headers={
            "Content-Type": "application/json",
            "User-Agent": "SitewatchNotifier/0.2",
            "Content-Length": str(len(body))
        })
        response = conn.getresponse()
        response.read(4096)
        if not 200 <= response.status < 300:
            raise DeliveryError("Webhook returned HTTP %s." % response.status)
    except DeliveryError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException, socket.timeout) as exc:
        raise DeliveryError("Webhook delivery failed: %s" % str(exc)[:300]) from exc
    finally:
        conn.close()
