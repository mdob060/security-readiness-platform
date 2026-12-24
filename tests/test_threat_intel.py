"""Threat-intelligence reputation endpoint: cross-tenant IP dossiers with verdicts."""
from __future__ import annotations

from tests.topology import lab

SQLI = "' OR '1'='1"
PAYLOADS = ["../../etc/passwd", "<script>alert(1)</script>", "; cat /etc/passwd", SQLI, "1 UNION SELECT"]


async def _attack(L, ip: str, n: int, app: str = "demo-bank/portal"):
    c = L.client(ip=ip)
    try:
        for i in range(n):
            await c.get(f"/p/{app}", params={"q": PAYLOADS[i % len(PAYLOADS)], "p": str(i)})
    finally:
        await c.aclose()


async def test_reputation_ranks_malicious_source(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        for k in range(6):
            await _attack(L, f"198.51.100.{k}", 1)        # low-noise scanners
        await _attack(L, "203.0.113.9", 40)               # heavy attacker

        c = await L.login()
        try:
            r = await c.get("/api/intel/reputation?window_h=72")
            assert r.status_code == 200, r.text
            rep = r.json()
        finally:
            await c.aclose()

        assert rep["total_sources"] >= 5
        assert rep["events_analysed"] > 0
        d = rep["dossiers"]
        assert d, "expected dossiers"
        top = d[0]
        assert top["source_ip"] == "203.0.113.9"
        assert top["verdict"] in ("malicious", "suspicious")
        assert top["reputation"] >= 40
        assert top["events"] >= 20
        assert top["signals"]
        # explainable: a human-readable signal is attached
        assert any("volume" in s or "technique" in s for s in top["signals"])


async def test_reputation_requires_analyst(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        from tests.topology import add_user
        await add_user(L.gw, "v", "Viewer-Pass-1234!", "viewer")
        c = L.client()
        try:
            await c.post("/api/auth/login", json={"username": "v", "password": "Viewer-Pass-1234!"})
            r = await c.get("/api/intel/reputation")
            assert r.status_code == 403
        finally:
            await c.aclose()
