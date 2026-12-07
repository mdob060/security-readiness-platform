"""Field-level end-to-end application encryption.

Scope (deliberately narrow, see docs/THREAT_MODEL.md): only *selected sensitive
fields* are encrypted for the requesting client; HTML, caching and the rest of
the web stay as they are. Intermediaries (edges, gateway) see ciphertext only.

Scheme: ECDH-ES (X25519, ephemeral sender key) -> HKDF-SHA256 -> AES-256-GCM,
with the request path as additional authenticated data. The exact same
construction is implemented in the browser with WebCrypto (static/app.js).
"""
from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import b64d, b64e

ALG = "ECDH-ES+HKDF-SHA256+A256GCM"
INFO = b"aegis-e2e-v1"


def _raw(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _kdf(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO).derive(shared)


def encrypt_for(recipient_public_b64: str, plaintext: bytes, aad: bytes) -> dict:
    recipient = X25519PublicKey.from_public_bytes(b64d(recipient_public_b64))
    eph = X25519PrivateKey.generate()
    key = _kdf(eph.exchange(recipient))
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, plaintext, aad)
    return {"alg": ALG, "epk": b64e(_raw(eph.public_key())), "iv": b64e(iv), "ct": b64e(ct)}


def decrypt(private_key: X25519PrivateKey, envelope: dict, aad: bytes) -> bytes:
    if envelope.get("alg") != ALG:
        raise ValueError("unsupported algorithm")
    epk = X25519PublicKey.from_public_bytes(b64d(envelope["epk"]))
    key = _kdf(private_key.exchange(epk))
    return AESGCM(key).decrypt(b64d(envelope["iv"]), b64d(envelope["ct"]), aad)


def new_client_key() -> tuple[X25519PrivateKey, str]:
    priv = X25519PrivateKey.generate()
    return priv, b64e(_raw(priv.public_key()))


def valid_public_key(value: str) -> bool:
    try:
        return len(b64d(value)) == 32
    except Exception:
        return False
