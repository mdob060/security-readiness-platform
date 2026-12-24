"""WebAuthn / passkey endpoints: challenge issuance, options, and negative paths.

The full register+authenticate ceremony (with a real authenticator signature) is
exercised end-to-end by the Playwright virtual-authenticator capture; here we
verify option generation, auth gating, challenge handling and rejection of a
bogus credential - all without a software authenticator.
"""
from __future__ import annotations

from tests.topology import lab


async def test_register_begin_requires_auth(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            r = await c.post("/api/webauthn/register/begin")
            assert r.status_code in (401, 403)
        finally:
            await c.aclose()


async def test_register_begin_returns_options(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.post("/api/webauthn/register/begin")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["handle"]
            opts = body["options"]
            assert opts["challenge"]                      # base64url challenge present
            assert opts["rp"]["id"]                       # relying-party id
            assert opts["user"]["name"] == "admin"
            assert opts["pubKeyCredParams"]               # algorithms offered
        finally:
            await c.aclose()


async def test_login_begin_is_public_and_returns_challenge(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            r = await c.post("/api/webauthn/login/begin", json={"username": "admin"})
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["handle"] and body["options"]["challenge"]
        finally:
            await c.aclose()


async def test_login_complete_rejects_unknown_credential(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            begin = (await c.post("/api/webauthn/login/begin", json={"username": "admin"})).json()
            r = await c.post("/api/webauthn/login/complete", json={
                "handle": begin["handle"],
                "credential": {"id": "bogus", "rawId": "bogus", "type": "public-key",
                               "response": {}},
            })
            assert r.status_code == 401
        finally:
            await c.aclose()


async def test_login_complete_rejects_expired_challenge(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            r = await c.post("/api/webauthn/login/complete", json={
                "handle": "nonexistent-handle",
                "credential": {"id": "x", "rawId": "x", "type": "public-key", "response": {}},
            })
            assert r.status_code == 400
        finally:
            await c.aclose()


async def test_credentials_list_and_delete_guard(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/webauthn/credentials")
            assert r.status_code == 200
            assert r.json()["credentials"] == []
            # deleting a credential that does not exist / is not ours -> 404
            assert (await c.delete("/api/webauthn/credentials/9999")).status_code == 404
        finally:
            await c.aclose()
