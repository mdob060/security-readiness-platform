"""Honeypot / deception: decoy detection + automatic cluster-wide blocking."""
from __future__ import annotations

from sqlalchemy import select

from aegis.core.honeypot import Honeypot
from aegis.db.models import Incident, IpBlock
from tests.topology import lab


def test_honeypot_matches_known_decoys_only():
    h = Honeypot()
    # classic attacker probes are decoys
    assert h.match("/.env") == "/.env"
    assert h.match("/.git/config") is not None
    assert h.match("/wp-login.php") == "/wp-login.php"
    assert h.match("/.git/refs/heads/main") is not None   # under a decoy directory
    assert h.match("/PHPMyAdmin/") is not None             # case-insensitive
    # real application paths are NOT decoys
    assert h.match("/") is None
    assert h.match("/api/login") is None
    assert h.match("/dashboard") is None
    assert h.match("/products/42") is None


def test_honeypot_extra_decoys_and_disable():
    h = Honeypot()
    h.configure(extra=["/secret-trap"])
    assert h.match("/secret-trap") == "/secret-trap"
    h.configure(enabled=False)
    assert h.enabled is False  # the data plane checks node.honeypot_enabled separately


async def test_honeypot_trips_and_blocks(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        node.honeypot_enabled = True
        attacker = L.client(0, ip="198.51.100.9")
        try:
            r = await attacker.get("/p/demo-bank/portal/.env")
            assert r.status_code == 404                      # looks like a missing page
            # a real, shared honeypot block was written
            async with node.db.sessions() as s:
                blocks = (await s.execute(select(IpBlock).where(IpBlock.created_by == "honeypot"))).scalars().all()
                incs = (await s.execute(select(Incident).where(Incident.kind == "deception"))).scalars().all()
            assert any(b.cidr.startswith("198.51.100.9") for b in blocks), [b.cidr for b in blocks]
            assert incs and incs[0].severity == "critical"
        finally:
            await attacker.aclose()
        # a normal client is unaffected
        ok = L.client(0, ip="203.0.113.5")
        try:
            assert (await ok.get("/p/demo-bank/portal")).status_code == 200
        finally:
            await ok.aclose()


async def test_honeypot_endpoint(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/honeypot")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["decoy_count"] > 20 and "/.env" in body["decoys"]
            r2 = await c.patch("/api/honeypot", json={"block_minutes": 120, "extra_decoys": ["/trap-xyz"]})
            assert r2.status_code == 200, r2.text
            assert r2.json()["config"]["block_minutes"] == 120
        finally:
            await c.aclose()
