"""Key management primitives for AEGIS.

* Ed25519 for signatures (origin content, monitor votes, audit tree heads).
* SHA-256 for digests (RFC 9530 ``Content-Digest``).
* A file-based keyring with key ids (``kid``), an *active* key for signing and a
  trust store whose entries can be ``active``, ``retired`` (still verifies,
  never signs) or ``revoked`` (always rejected).

Private keys never leave the signing service: the gateway / browser only ever
receive the public trust store.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_STATUSES = ("active", "retired", "revoked")
_KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


# --------------------------------------------------------------------------- #
# Encoding helpers
# --------------------------------------------------------------------------- #
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def canonical_json(obj) -> bytes:
    """Deterministic JSON encoding used for everything that gets hashed/signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------- #
# RFC 9530 Content-Digest
# --------------------------------------------------------------------------- #
def content_digest(body: bytes) -> str:
    return f"sha-256=:{b64e(sha256(body))}:"


_DIGEST_ITEM_RE = re.compile(r"^\s*([a-z0-9-]+)\s*=\s*:([A-Za-z0-9+/=]*):\s*$")


def parse_content_digest(value: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for item in value.split(","):
        m = _DIGEST_ITEM_RE.match(item)
        if not m:
            raise ValueError("malformed Content-Digest")
        out[m.group(1)] = b64d(m.group(2))
    return out


def verify_content_digest(value: str, body: bytes) -> bool:
    try:
        digests = parse_content_digest(value)
    except (ValueError, base64.binascii.Error):
        return False
    expected = digests.get("sha-256")
    if expected is None:
        return False  # we refuse weaker or unknown algorithms
    return hmac.compare_digest(expected, sha256(body))


# --------------------------------------------------------------------------- #
# Keys
# --------------------------------------------------------------------------- #
def public_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass
class SigningKey:
    kid: str
    private_key: Ed25519PrivateKey

    @classmethod
    def generate(cls, kid: str) -> SigningKey:
        if not _KID_RE.match(kid):
            raise ValueError(f"invalid key id: {kid!r}")
        return cls(kid=kid, private_key=Ed25519PrivateKey.generate())

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(data)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    @property
    def public_b64(self) -> str:
        return b64e(public_raw(self.public_key))

    def to_pem(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(self.to_pem())

    @classmethod
    def load(cls, path: Path, kid: str | None = None) -> SigningKey:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("not an Ed25519 private key")
        return cls(kid=kid or Path(path).stem, private_key=key)


def verify_ed25519(pub: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data)
        return True
    except InvalidSignature:
        return False


# --------------------------------------------------------------------------- #
# Private keyring (origin side)
# --------------------------------------------------------------------------- #
class PrivateKeyring:
    """Directory layout: ``<dir>/<kid>.pem`` + ``<dir>/ACTIVE`` (text: active kid)."""

    def __init__(self, directory: Path):
        self.directory = Path(directory)

    def active(self) -> SigningKey:
        active_file = self.directory / "ACTIVE"
        if not active_file.exists():
            raise FileNotFoundError(
                f"no ACTIVE key in {self.directory}; run scripts/generate_keys.py"
            )
        kid = active_file.read_text().strip()
        return SigningKey.load(self.directory / f"{kid}.pem", kid)


# --------------------------------------------------------------------------- #
# Trust store (gateway / browser / monitor side)
# --------------------------------------------------------------------------- #
@dataclass
class TrustedKey:
    kid: str
    public_key: Ed25519PublicKey
    status: str = "active"
    created: int = 0
    public_b64: str = ""

    def as_dict(self) -> dict:
        return {
            "kid": self.kid,
            "alg": "ed25519",
            "public_key": self.public_b64,
            "status": self.status,
            "created": self.created,
        }


class UnknownKeyError(LookupError):
    pass


class RevokedKeyError(LookupError):
    pass


@dataclass
class TrustStore:
    keys: dict[str, TrustedKey] = field(default_factory=dict)
    path: Path | None = None
    _mtime: float = 0.0

    # -- construction -------------------------------------------------------
    @classmethod
    def from_dict(cls, data: dict, path: Path | None = None) -> TrustStore:
        ts = cls(path=path)
        for entry in data.get("keys", []):
            if entry.get("alg", "ed25519") != "ed25519":
                continue
            status = entry.get("status", "active")
            if status not in KEY_STATUSES:
                raise ValueError(f"bad key status {status!r}")
            raw = b64d(entry["public_key"])
            ts.keys[entry["kid"]] = TrustedKey(
                kid=entry["kid"],
                public_key=Ed25519PublicKey.from_public_bytes(raw),
                status=status,
                created=int(entry.get("created", 0)),
                public_b64=entry["public_key"],
            )
        return ts

    @classmethod
    def load(cls, path: Path) -> TrustStore:
        path = Path(path)
        ts = cls.from_dict(json.loads(path.read_text()), path)
        ts._mtime = path.stat().st_mtime
        return ts

    @classmethod
    def of(cls, *keys: SigningKey) -> TrustStore:
        return cls.from_dict({"keys": [entry_for(k) for k in keys]})

    def maybe_reload(self) -> None:
        """Hot-reload when the trust file changes (key rotation / revocation)."""
        if self.path is None or not self.path.exists():
            return
        mtime = self.path.stat().st_mtime
        if mtime != self._mtime:
            fresh = TrustStore.load(self.path)
            self.keys, self._mtime = fresh.keys, fresh._mtime

    # -- lookup ---------------------------------------------------------------
    def get(self, kid: str) -> TrustedKey:
        key = self.keys.get(kid)
        if key is None:
            raise UnknownKeyError(kid)
        if key.status == "revoked":
            raise RevokedKeyError(kid)
        return key

    def as_dict(self) -> dict:
        return {"keys": [k.as_dict() for k in self.keys.values()]}


def entry_for(key: SigningKey, status: str = "active") -> dict:
    return {
        "kid": key.kid,
        "alg": "ed25519",
        "public_key": key.public_b64,
        "status": status,
        "created": int(time.time()),
    }
