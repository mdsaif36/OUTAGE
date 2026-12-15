"""Authenticated encryption for values stored in the SQLite database.

The 32-byte key is supplied by the operator and kept outside the repository.
Use a managed KMS or secret manager for a public production deployment.
"""
import base64
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "enc:v1:"
AAD = b"sitewatch:webhook:v1"

def generate_key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")

def _key():
    raw = os.environ.get("SITEWATCH_SECRET_KEY", "")
    if not raw:
        raise RuntimeError("SITEWATCH_SECRET_KEY is required to store or read webhook secrets. Generate one with: python manage_secrets.py generate-key")
    try:
        value = base64.urlsafe_b64decode(raw.encode("ascii"))
    except Exception as exc:
        raise RuntimeError("SITEWATCH_SECRET_KEY must be a URL-safe base64 encoded 32-byte key.") from exc
    if len(value) != 32:
        raise RuntimeError("SITEWATCH_SECRET_KEY must decode to exactly 32 bytes.")
    return value

def encrypt(value):
    if value is None or value == "":
        return value
    if value.startswith(PREFIX):
        return value
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_key()).encrypt(nonce, value.encode("utf-8"), AAD)
    token = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return PREFIX + token

def decrypt(value):
    if value is None or value == "" or not value.startswith(PREFIX):
        return value
    try:
        token = base64.urlsafe_b64decode(value[len(PREFIX):].encode("ascii"))
        nonce, ciphertext = token[:12], token[12:]
        if len(nonce) != 12 or not ciphertext:
            raise ValueError("Invalid encrypted value")
        return AESGCM(_key()).decrypt(nonce, ciphertext, AAD).decode("utf-8")
    except Exception as exc:
        raise RuntimeError("Could not decrypt a stored webhook URL. Check SITEWATCH_SECRET_KEY and restore the matching key.") from exc
