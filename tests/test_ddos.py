"""Inline DDoS guard: per-IP flood detection with automatic cluster-wide blocking."""
from __future__ import annotations

from sqlalchemy import select

from aegis.core.ratelimit import DdosGuard
from aegis.db.models import IpBlock
from tests.topology import TOKEN, lab


def test_ddos_guard_reports_flood_once():
    g = DdosGuard(window=10.0, threshold=5, cooldown=60.0)
    t = 1000.0
    fired = []
    for i in range(12):
        fired.append(g.check("9.9.9.9", now=t + i * 0.1))
    # exactly one True, at the request that crosses the threshold
    assert fired.count(True) == 1
    assert fired[5] is True          # 6th hit (> threshold of 5) trips it
    # a different IP is tracked independently and has not flooded
    assert g.check("1.1.1.1", now=t + 1) is False


async def test_ddos_autoblocks_flooding_ip(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        node.ddos_enabled = True
        node.ddos.configure(threshold=20, window=10, cooldown=60)
        flood = L.client(0, ip="198.51.100.77")
        try:
            statuses = []
            for _ in range(30):
                r = await flood.get("/p/demo-bank/portal")
                statuses.append(r.status_code)
        finally:
            await flood.aclose()
        # the flood was stopped (429 from the guard, then 403 once the shared block loads)
        assert 429 in statuses, statuses
        assert statuses[-1] in (403, 429), statuses[-5:]
        # a real, shared block was written by the guard
        async with node.db.sessions() as s:
            rows = (await s.execute(select(IpBlock).where(IpBlock.created_by == "ddos-guard"))).scalars().all()
        assert any(b.cidr.startswith("198.51.100.77") for b in rows), [b.cidr for b in rows]
        # clean traffic from a different source is unaffected
        ok = L.client(0, ip="203.0.113.200")
        try:
            assert (await ok.get("/p/demo-bank/portal")).status_code == 200
        finally:
            await ok.aclose()


async def test_ddos_config_endpoint(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/ddos")
            assert r.status_code == 200, r.text
            assert r.json()["config"]["enabled"] in (True, False)
            r2 = await c.patch("/api/ddos", json={"threshold": 500, "block_minutes": 30})
            assert r2.status_code == 200, r2.text
            assert r2.json()["config"]["threshold"] == 500
        finally:
            await c.aclose()
