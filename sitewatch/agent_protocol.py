"""HMAC request signing shared by the coordinator and remote probe agent."""
import hashlib
import hmac

def signature(token, method, path, timestamp, nonce, body=b""):
    digest = hashlib.sha256(body).hexdigest()
    message = "%s\n%s\n%s\n%s\n%s" % (timestamp, nonce, method.upper(), path, digest)
    return hmac.new(token.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()
