"""Signed configuration backup & restore (disaster recovery).

Exports the platform's *configuration* - settings, protected applications and IP
blocklist - into a single JSON envelope that is sealed with an HMAC-SHA256
signature over a canonical (sorted-key) serialization. Restore verifies the
signature in constant time before applying anything, so a tampered or unsigned
backup is refused rather than silently imported. This protects the integrity of
the recovery path itself, which is a common gap in DR tooling.

The signing key comes from ``AEGIS_BACKUP_SECRET`` (falling back to the JWT
secret). The pure sign/verify/serialize functions here hold no database state;
the API layer reads and writes rows.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time

SCHEMA_VERSION = 1
# Only these tables are part of a configuration backup; business event data is not.
TABLES = ("settings", "protected_apps", "ip_blocks")


class BackupError(Exception):
    """Raised when an envelope is malformed, unsigned, or fails verification."""


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


def _hmac(payload: dict, secret: str) -> str:
    return hmac.new(secret.encode(), _canonical(payload), hashlib.sha256).hexdigest()


def make_payload(tables: dict) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "created_at": int(time.time()),
        "tables": {name: tables.get(name, []) for name in TABLES},
        "counts": {name: len(tables.get(name, [])) for name in TABLES},
    }


def seal(tables: dict, secret: str) -> dict:
    """Produce a signed backup envelope from per-table row lists."""
    if not secret:
        raise BackupError("empty signing secret")
    payload = make_payload(tables)
    return {"v": SCHEMA_VERSION, "alg": "HS256", "data": payload, "hmac": _hmac(payload, secret)}


def verify(envelope: dict, secret: str) -> dict:
    """Verify a backup envelope's signature and return its payload, or raise."""
    if not secret:
        raise BackupError("empty verifying secret")
    if not isinstance(envelope, dict) or "data" not in envelope or "hmac" not in envelope:
        raise BackupError("not a backup envelope")
    if envelope.get("alg") != "HS256":
        raise BackupError("unsupported signature algorithm")
    payload = envelope["data"]
    expected = _hmac(payload, secret)
    if not hmac.compare_digest(expected, str(envelope.get("hmac", ""))):
        raise BackupError("signature mismatch - backup is tampered or from a different key")
    if not isinstance(payload, dict) or int(payload.get("schema", 0)) != SCHEMA_VERSION:
        raise BackupError("unsupported backup schema")
    return payload
