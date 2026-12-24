"""SOAR engine: configurable playbooks drive the agent's automated containment."""
from __future__ import annotations

from sqlalchemy import select

from aegis.db.models import IpBlock
from tests.topology import lab

XSS = "search?q=<script>alert(1)</script>"


async def _ticks(L, rounds: int = 1):
    for _ in range(rounds):
        for i in range(len(L.gateways)):
            await L.node(i).tick()


async def _apps(c):
    apps = (await c.get("/api/apps")).json()["apps"]
    bank = next(a for a in apps if a["slug"] == "portal")
    hosp = next(a for a in apps if a["slug"] == "patients")
    assert bank["org_id"] != hosp["org_id"]
    return bank, hosp


async def test_soar_lists_default_playbooks():
    pass  # engine unit-covered below


async def test_soar_playbooks_endpoint(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/soar")
            assert r.status_code == 200, r.text
            ids = {p["id"] for p in r.json()["playbooks"]}
            assert {"waf_burst", "cross_tenant", "automation_abuse", "cdn_tamper", "gateway_failover"} <= ids
        finally:
            await c.aclose()


async def test_automation_abuse_playbook_contains_repeat_blocks(tmp_path):
    """Repeated bot/policy blocks from one source escalate to a platform-wide block."""
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            node = L.node(0)
            for i in range(3):
                await node.emit("bot", "automated client blocked: tool", severity="medium",
                                source_ip="198.51.100.9", app="portal", path=f"/scrape{i}", rule="tool")
            for i in range(3):
                await node.emit("policy", "policy rule matched", severity="high",
                                source_ip="198.51.100.9", app="portal", path=f"/admin{i}", rule="deny-admin")
            await L.gw.state.agent.tick()
            async with node.db.sessions() as s:
                rows = (await s.execute(select(IpBlock).where(IpBlock.org_id.is_(None)))).scalars().all()
            assert any(b.cidr == "198.51.100.9/32" and b.created_by == "agent" for b in rows), \
                [(b.cidr, b.org_id, b.created_by) for b in rows]
            inc = (await c.get("/api/incidents")).json()["incidents"]
            assert any("198.51.100.9" in i["title"] and "utomated" in i["title"] for i in inc)
        finally:
            await c.aclose()


async def test_cross_tenant_playbook_escalates_to_platform_block(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            bank, hosp = await _apps(c)
            atk = L.client(0, ip="203.0.113.77")
            try:
                for path in (bank["public_path"], hosp["public_path"]):
                    for _ in range(4):
                        await atk.get(path + XSS)
            finally:
                await atk.aclose()
            await L.gw.state.agent.tick()
            # a platform-wide (org_id IS NULL) block for the attacker must now exist
            async with L.node(0).db.sessions() as s:
                rows = (await s.execute(select(IpBlock).where(IpBlock.org_id.is_(None)))).scalars().all()
            assert any(b.cidr == "203.0.113.77/32" and b.created_by == "agent" for b in rows), \
                [(b.cidr, b.org_id, b.created_by) for b in rows]
            inc = (await c.get("/api/incidents")).json()["incidents"]
            assert any("203.0.113.77" in i["title"] and "ross-tenant" in i["title"] for i in inc)
        finally:
            await c.aclose()


async def test_disabling_waf_burst_stops_auto_block(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            bank, _ = await _apps(c)
            # superadmin disables the auto-block playbook
            r = await c.patch("/api/soar/waf_burst", json={"enabled": False})
            assert r.status_code == 200, r.text
            assert r.json()["playbook"]["enabled"] is False

            atk = L.client(0, ip="203.0.113.88")
            try:
                for _ in range(12):
                    await atk.get(bank["public_path"] + XSS)
            finally:
                await atk.aclose()
            await L.gw.state.agent.tick()
            blocks = (await c.get("/api/waf")).json()["blocks"]
            assert not any(b["cidr"] == "203.0.113.88/32" for b in blocks), "auto-block should be disabled"

            # re-enable -> the next burst is contained again
            await c.patch("/api/soar/waf_burst", json={"enabled": True})
            atk2 = L.client(0, ip="203.0.113.88")
            try:
                for _ in range(12):
                    await atk2.get(bank["public_path"] + XSS)
            finally:
                await atk2.aclose()
            await L.gw.state.agent.tick()
            blocks = (await c.get("/api/waf")).json()["blocks"]
            assert any(b["cidr"] == "203.0.113.88/32" for b in blocks), "re-enabled playbook should block"
        finally:
            await c.aclose()


async def test_soar_update_requires_superadmin(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        from tests.topology import add_user
        await add_user(L.gw, "an", "Analyst-Pass-1234!", "analyst")
        c = L.client()
        try:
            await c.post("/api/auth/login", json={"username": "an", "password": "Analyst-Pass-1234!"})
            r = await c.patch("/api/soar/waf_burst", json={"enabled": False})
            assert r.status_code == 403
        finally:
            await c.aclose()
