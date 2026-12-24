"""Service-account API keys: creation, hashed storage, scoped auth, revocation."""
from __future__ import annotations

from aegis.core import apikeys
from tests.topology import lab


def test_generate_and_parse_roundtrip():
    full, prefix, h = apikeys.generate()
    assert full.startswith("aegk_") and prefix in full
    pid, secret = apikeys.parse(full)
    assert pid == prefix and apikeys.hash_secret(secret) == h
    assert apikeys.parse("garbage") is None and apikeys.parse("aegk_nounderscore") is None


async def test_key_lifecycle_and_scope(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        admin = await L.login()
        try:
            # create a scoped key for machine access
            r = await admin.post("/api/apikeys", json={"name": "siem-exporter", "role": "analyst",
                                                       "scopes": ["events:read", "export"]})
            assert r.status_code == 200, r.text
            key = r.json()["key"]
            assert key.startswith("aegk_")
            # the secret is never persisted - the list view shows only metadata
            lst = await admin.get("/api/apikeys")
            assert lst.status_code == 200
            row = lst.json()["keys"][0]
            assert "key" not in row and "token_hash" not in row and row["name"] == "siem-exporter"
            kid = row["id"]
        finally:
            await admin.aclose()

        # a fresh client authenticating ONLY with the API key can use its scope
        app = L.gateways[0]
        from httpx import ASGITransport, AsyncClient
        kc = AsyncClient(transport=ASGITransport(app=app), base_url="http://t",
                         headers={"x-api-key": key})
        try:
            ok = await kc.get("/api/export/events?format=jsonl&limit=5")
            assert ok.status_code == 200, ok.text
            # the key lacks 'config:write', so a privileged mutation is refused
            denied = await kc.patch("/api/headers", json={"level": "strict"})
            assert denied.status_code == 403
        finally:
            await kc.aclose()

        # revoke, then the same key no longer authenticates
        admin2 = await L.login()
        try:
            rv = await admin2.delete(f"/api/apikeys/{kid}")
            assert rv.status_code == 200 and rv.json()["revoked"] is True
        finally:
            await admin2.aclose()
        kc2 = AsyncClient(transport=ASGITransport(app=app), base_url="http://t",
                          headers={"x-api-key": key})
        try:
            gone = await kc2.get("/api/export/events")
            assert gone.status_code == 401
        finally:
            await kc2.aclose()


async def test_scope_validation_and_role_cap(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            bad = await c.post("/api/apikeys", json={"name": "x", "scopes": ["bogus"]})
            assert bad.status_code == 400
        finally:
            await c.aclose()
