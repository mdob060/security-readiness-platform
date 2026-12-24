"""Minimal, dependency-free JSON Web Tokens (HS256) for stateless access tokens.

AEGIS already authenticates interactive users by session cookie, mobile devices by
signed bearer, and service accounts by API key. This adds a fourth, stateless path:
a short-lived signed JWT that any gateway in the cluster can verify with the shared
secret and no database lookup - useful for east-west service calls and for clients
that prefer OAuth-style bearer tokens.

Only HS256 is implemented and accepted; the decoder rejects the ``none`` algorithm
and any algorithm other than the one it was told to expect, closing the classic
alg-confusion downgrade. Signature comparison is constant-time, and ``exp``/``nbf``
are enforced with a small configurable leeway.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

ALG = "HS256"


class JWTError(Exception):
    """Raised when a token is malformed, mis-signed, or outside its validity window."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    try:
        return base64.urlsafe_b64decode(seg + pad)
    except (ValueError, TypeError) as e:
        raise JWTError("bad base64url segment") from e


def _sign(signing_input: bytes, secret: str) -> str:
    return _b64e(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())


def encode(claims: dict, secret: str, *, expires_in: int | None = 3600) -> str:
    """Create a signed HS256 token. Sets iat, and exp when expires_in is given."""
    if not secret:
        raise JWTError("empty signing secret")
    payload = dict(claims)
    now = int(time.time())
    payload.setdefault("iat", now)
    if expires_in is not None:
        payload["exp"] = now + int(expires_in)
    header = {"alg": ALG, "typ": "JWT"}
    seg = _b64e(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        _b64e(json.dumps(payload, separators=(",", ":")).encode())
    return seg + "." + _sign(seg.encode(), secret)


def decode(token: str, secret: str, *, leeway: int = 10) -> dict:
    """Verify signature and time claims, returning the payload. Raises JWTError."""
    if not secret:
        raise JWTError("empty verifying secret")
    parts = (token or "").split(".")
    if len(parts) != 3:
        raise JWTError("token must have three segments")
    h_seg, p_seg, sig = parts
    try:
        header = json.loads(_b64d(h_seg))
    except (ValueError, TypeError) as e:
        raise JWTError("bad header") from e
    if not isinstance(header, dict) or header.get("alg") != ALG:
        raise JWTError(f"unexpected alg (only {ALG} is accepted)")  # blocks 'none' / alg-confusion
    expected = _sign(f"{h_seg}.{p_seg}".encode(), secret)
    if not hmac.compare_digest(expected, sig):
        raise JWTError("signature mismatch")
    try:
        payload = json.loads(_b64d(p_seg))
    except (ValueError, TypeError) as e:
        raise JWTError("bad payload") from e
    if not isinstance(payload, dict):
        raise JWTError("payload is not an object")
    now = int(time.time())
    if "exp" in payload and now > int(payload["exp"]) + leeway:
        raise JWTError("token expired")
    if "nbf" in payload and now + leeway < int(payload["nbf"]):
        raise JWTError("token not yet valid")
    return payload
