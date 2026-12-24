"""AI threat analytics endpoint: attacker-anomaly profiling over real WAF events."""
from __future__ import annotations

from tests.topology import lab

SQLI = "' OR '1'='1"
PAYLOADS = ["../../etc/passwd", "<script>alert(1)</script>", "; cat /etc/passwd", SQLI, "1 UNION SELECT"]


async def _attack(L, ip: str, n: int):
    c = L.client(ip=ip)
    try:
        for i in range(n):
            await c.get("/p/demo-bank/portal", params={"q": PAYLOADS[i % len(PAYLOADS)], "p": str(i)})
    finally:
        await c.aclose()


async def test_ml_intel_flags_aggressive_source(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        # quiet background IPs plus one aggressive scanner
        for k in range(10):
            await _attack(L, f"198.51.100.{k}", 1)
        await _attack(L, "203.0.113.9", 40)  # the standout attacker

        c = await L.login()
        try:
            r = await c.get("/api/intel/ml?window_h=24")
            assert r.status_code == 200, r.text
            rep = r.json()
        finally:
            await c.aclose()

        assert rep["advisory_only"] is True
        assert rep["sources_analysed"] >= 5
        assert rep["events_analysed"] > 0
        assert rep["model"]  # a model name was chosen
        assert rep["anomalies"], "expected at least one flagged source"
        top = rep["anomalies"][0]
        assert top["source_ip"] == "203.0.113.9"
        assert top["score"] >= 0.6
        assert top["reason"]


async def test_ml_intel_requires_analyst(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        # viewer must not reach the analytics endpoint
        from tests.topology import add_user
        await add_user(L.gw, "v", "Viewer-Pass-1234!", "viewer")
        c = L.client()
        try:
            await c.post("/api/auth/login", json={"username": "v", "password": "Viewer-Pass-1234!"})
            r = await c.get("/api/intel/ml")
            assert r.status_code == 403
        finally:
            await c.aclose()
