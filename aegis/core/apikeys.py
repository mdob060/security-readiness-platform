"""Service-account API keys: generation, parsing and hashing.

An API key is a machine-to-machine credential of the form ``aegk_<prefix>_<secret>``.
Only a SHA-256 hash of the secret is ever stored, and the key is shown to the
operator exactly once at creation. The public ``prefix`` lets the server find the
right record in one indexed lookup before a constant-time hash comparison, so a
database leak never discloses a usable key.
"""
from __future__ import annotations

import hashlib
import secrets

PREFIX = "aegk_"
# Coarse scopes a key may be granted; enforced with Principal.need_scope().
VALID_SCOPES = ("events:read", "metrics:read", "config:read", "config:write", "export")


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def generate() -> tuple[str, str, str]:
    """Return (full_key, public_prefix, secret_hash). The full key is shown once."""
    pid = secrets.token_hex(5)          # 10-char public identifier
    secret = secrets.token_urlsafe(24)  # ~32-char secret
    full = f"{PREFIX}{pid}_{secret}"
    return full, pid, hash_secret(secret)


def parse(raw: str) -> tuple[str, str] | None:
    """Parse a presented key into (prefix, secret), or None if malformed."""
    raw = (raw or "").strip()
    if not raw.startswith(PREFIX):
        return None
    body = raw[len(PREFIX):]
    pid, sep, secret = body.partition("_")
    if not sep or not pid or not secret:
        return None
    return pid, secret
