"""Console authentication, roles, CSRF, lockout and new admin features."""
import pytest

from aegis.gateway.auth import LoginLimiter, UserStore, hash_password, password_problem, verify_password
from tests.topology import ADMIN, TOKEN, VIEWER


def test_password_hashing():
    h = hash_password("Correct-Horse-1")
    assert h.startswith("scrypt$") and verify_password("Correct-Horse-1", h)
    assert not verify_password("correct-horse-1", h)
    assert hash_password("x") != hash_password("x")  # salted
    assert password_problem("short") and password_problem("alllowercase") and not password_problem("Good-Pass-9")


def test_user_store_persistence(tmp_path):
    p = tmp_path / "users.json"
    s = UserStore(p)
    pw = s.ensure_admin(tmp_path / "pw.txt")
    assert pw and (tmp_path / "pw.txt").read_text().count(pw) == 1
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    assert UserStore(p).authenticate("admin", pw)["role"] == "admin"
    assert s.ensure_admin(None) is None
    with pytest.raises(ValueError):
        s.delete("admin")  # last admin


def test_limiter():
    lim = LoginLimiter(max_failures=3, lockout=60)
    for _ in range(3):
        lim.failure("user:x")
    assert lim.locked_for("user:x") > 0
    lim.success("user:x")
    assert lim.locked_for("user:x") == 0


async def test_unauthenticated_redirect_and_401(topo):
    async with topo.client() as c:
        r = await c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/welcome"
        assert (await c.get("/aegis/status")).status_code == 401
        assert (await c.post("/aegis/lab/reset")).status_code == 401
        # public: splash, login, branding, protected-site content
        for path in ("/welcome", "/login", "/aegis/branding", "/fetch", "/healthz"):
            assert (await c.get(path)).status_code == 200, path


async def test_login_wrong_password_and_lockout(topo):
    async with topo.client() as c:
        for _ in range(5):
            r = await c.post("/auth/login", json={"username": "admin", "password": "nope"})
            assert r.status_code == 401
        r = await c.post("/auth/login", json={"username": "admin", "password": ADMIN[1]})
        assert r.status_code == 429  # locked even with the right password
        alerts = (await (await topo.login(VIEWER)).get("/aegis/alerts")).json()
        assert any(a["kind"] == "auth" for a in alerts)


async def test_session_cookie_flags_and_logout(topo):
    async with topo.client() as c:
        r = await c.post("/auth/login", json={"username": ADMIN[0], "password": ADMIN[1]})
        sc = r.headers["set-cookie"].lower()
        assert "httponly" in sc and "samesite=strict" in sc
        assert (await c.get("/auth/me")).json()["role"] == "admin"
        await c.post("/auth/logout")
        assert (await c.get("/auth/me")).status_code == 401


async def test_viewer_is_read_only(topo):
    c = await topo.login(VIEWER)
    assert (await c.get("/aegis/status")).status_code == 200
    assert (await c.post("/aegis/lab/reset")).status_code == 403
    assert (await c.get("/aegis/users")).status_code == 403
    await c.aclose()


async def test_cross_origin_post_refused(client):
    r = await client.post("/aegis/lab/reset", headers={"origin": "http://evil.example"})
    assert r.status_code == 403


async def test_api_token_for_automation(topo):
    async with topo.client() as c:
        r = await c.post("/aegis/lab/reset", headers={"x-aegis-admin-token": TOKEN})
        assert r.status_code == 200
        assert (await c.post("/aegis/lab/reset", headers={"x-aegis-admin-token": "wrong"})).status_code == 401


async def test_user_management_and_password_change(client, topo):
    r = await client.post("/aegis/users", json={"username": "student", "password": "weak", "role": "viewer"})
    assert r.status_code == 400
    r = await client.post("/aegis/users", json={"username": "student", "password": "Strong-Pass-1", "role": "viewer"})
    assert r.status_code == 200
    s = await topo.login(("student", "Strong-Pass-1"))
    r = await s.post("/auth/password", json={"current_password": "Strong-Pass-1", "new_password": "Newer-Pass-22"})
    assert r.status_code == 200
    await s.aclose()
    await topo.login(("student", "Newer-Pass-22"))
    assert (await client.delete("/aegis/users/student")).status_code == 200
    assert (await client.delete("/aegis/users/admin")).status_code == 400  # cannot delete yourself


async def test_runtime_settings(client, topo):
    r = await client.post("/aegis/settings", json={"edge_timeout_s": 0.7, "hedge_ms": 50})
    assert r.json()["edge_timeout_s"] == 0.7 and topo.gw.hedge_s == 0.05
    assert (await client.post("/aegis/settings", json={"edge_timeout_s": 999})).status_code == 422


async def test_alerts_report_exports(client, topo):
    await topo.lab.set_edge("edge-a", tamper="body")
    await client.get("/fetch")
    alerts = (await client.get("/aegis/alerts")).json()
    assert alerts[0]["kind"] == "integrity" and "digest_mismatch" in alerts[0]["detail"]
    assert (await client.get("/aegis/export/scenarios.csv")).status_code == 404
    await client.post("/aegis/lab/scenarios")
    csv_ = await client.get("/aegis/export/scenarios.csv")
    assert csv_.status_code == 200 and "Tampered body" in csv_.text
    rep = (await client.get("/aegis/report")).json()
    assert rep["scenarios"]["passed"] == rep["scenarios"]["total"]
    assert (await client.get("/aegis/export/log.jsonl")).status_code == 200


async def test_audit_entries_in_transparency_log(client):
    log = (await client.get("/aegis/log?limit=200")).json()
    assert any(e["entry"].get("event") == "login_success" for e in log["entries"])
