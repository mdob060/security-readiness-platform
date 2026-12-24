"""Stateless JWT access tokens: HS256 codec, security properties, end-to-end auth."""
from __future__ import annotations

import time

import pytest

from aegis.core import jwt
from tests.topology import lab

SECRET = "unit-test-secret"


def test_encode_decode_roundtrip():
    tok = jwt.encode({"sub": "alice", "role": "analyst", "typ": "access"}, SECRET, expires_in=60)
    claims = jwt.decode(tok, SECRET)
    assert claims["sub"] == "alice" and claims["role"] == "analyst"
    assert "iat" in claims and claims["exp"] > time.time()


def test_rejects_tampering_and_wrong_secret():
    tok = jwt.encode({"sub": "x"}, SECRET)
    with pytest.raises(jwt.JWTError):
        jwt.decode(tok, "other-secret")                 # wrong key
    with pytest.raises(jwt.JWTError):
        jwt.decode(tok + "x", SECRET)                    # tampered signature
    with pytest.raises(jwt.JWTError):
        jwt.decode("a.b.c", SECRET)                      # garbage segments


def test_rejects_alg_none_and_expiry():
    import base64
    import json
    # forge an alg:none token with no signature -> must be refused (alg-confusion)
    h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pbody = base64.urlsafe_b64encode(json.dumps({"sub": "mallory", "role": "superadmin"}).encode()).rstrip(b"=").decode()
    with pytest.raises(jwt.JWTError):
        jwt.decode(f"{h}.{pbody}.", SECRET)
    expired = jwt.encode({"sub": "x"}, SECRET, expires_in=-100)
    with pytest.raises(jwt.JWTError):
        jwt.decode(expired, SECRET, leeway=0)


async def test_token_issue_and_use_end_to_end(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.post("/api/tokens", json={"ttl": 600})
            assert r.status_code == 200, r.text
            tok = r.json()["access_token"]
            assert r.json()["token_type"] == "Bearer" and r.json()["expires_in"] == 600
        finally:
            await c.aclose()

        # a fresh client with ONLY the bearer token (no cookie) is authenticated statelessly
        from httpx import ASGITransport, AsyncClient
        app = L.gateways[0]
        jc = AsyncClient(transport=ASGITransport(app=app), base_url="http://t",
                         headers={"authorization": f"Bearer {tok}"})
        try:
            ov = await jc.get("/api/overview")
            assert ov.status_code == 200, ov.text
            # a forged/expired token is refused
            bad = AsyncClient(transport=ASGITransport(app=app), base_url="http://t",
                              headers={"authorization": "Bearer aaa.bbb.ccc"})
            rb = await bad.get("/api/overview")
            assert rb.status_code == 401
            await bad.aclose()
        finally:
            await jc.aclose()
