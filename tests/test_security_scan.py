"""Built-in attack simulation: every check must hold, and the scan must not lock anyone out."""
from tests.topology import ADMIN


async def test_security_scan_all_checks_hold(client, topo):
    r = await client.post("/aegis/security/scan")
    assert r.status_code == 200
    rep = r.json()
    failed = [(c["id"], c["evidence"]) for c in rep["checks"] if not c["passed"]]
    assert not failed, failed
    assert rep["score"] == 100 and rep["probes"] > 30
    assert (await client.get("/aegis/security/scan")).json()["score"] == 100
    # the scan's failed logins must not raise alerts or lock out real users
    assert not [a for a in (await client.get("/aegis/alerts")).json() if a["kind"] == "auth"]
    c2 = await topo.login(ADMIN)
    await c2.aclose()
    events = [x["entry"].get("event") for x in topo.gw.log.entries(0, topo.gw.log.size)]
    assert "security_scan_started" in events and "security_scan_finished" in events


async def test_scan_detects_a_planted_weakness(client, topo):
    # plant a vulnerability: make a protected endpoint public, the scanner must notice
    from aegis.gateway import app as appmod
    appmod.PUBLIC_EXACT.add("/aegis/users")
    try:
        rep = (await client.post("/aegis/security/scan")).json()
    finally:
        appmod.PUBLIC_EXACT.discard("/aegis/users")
    auth = next(c for c in rep["checks"] if c["id"] == "auth_required")
    assert not auth["passed"] and any("/aegis/users" in e for e in auth["evidence"])
    assert rep["score"] < 100


async def test_agent_runs_the_scan_from_chat(client, topo):
    r = (await client.post("/aegis/agent/chat", json={"message": "افحص الثغرات"})).json()
    assert r["actions"][0]["tool"] == "run_security_scan" and r["actions"][0]["status"] == "done"
    assert "100/100" in r["reply"]


async def test_viewer_cannot_run_scan(topo):
    from tests.topology import VIEWER
    v = await topo.login(VIEWER)
    assert (await v.post("/aegis/security/scan")).status_code == 403
    await v.aclose()
