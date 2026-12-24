"""Prometheus metrics exposition."""
from __future__ import annotations

from tests.topology import TOKEN, lab


async def test_metrics_requires_token_when_configured(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            assert (await c.get("/metrics")).status_code == 401
            assert (await c.get("/metrics", headers={"authorization": "Bearer wrong"})).status_code == 401
        finally:
            await c.aclose()


async def test_metrics_exposes_prometheus_text(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        # generate some WAF telemetry so counters are non-trivial
        atk = L.client(0, ip="203.0.113.5")
        try:
            for _ in range(6):
                await atk.get("/p/demo-bank/portal", params={"q": "' OR '1'='1"})
        finally:
            await atk.aclose()
        c = L.client()
        try:
            r = await c.get("/metrics", headers={"authorization": f"Bearer {TOKEN}"})
            assert r.status_code == 200, r.text
            assert "text/plain" in r.headers["content-type"]
            body = r.text
            for metric in ("aegis_node_leader", "aegis_security_posture", "aegis_requests_24h",
                           "aegis_gateways_total", "aegis_gateway_up", "aegis_findings{severity=",
                           "aegis_ip_blocks_active", "aegis_inventory{kind="):
                assert metric in body, f"missing {metric}"
            # HELP/TYPE comments present (valid exposition format)
            assert "# TYPE aegis_security_posture gauge" in body
        finally:
            await c.aclose()
