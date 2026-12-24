"""SIEM export + syslog forwarding: CEF/JSONL formatters, forwarder, endpoints."""
from __future__ import annotations

import json

from aegis.core.siem import SyslogForwarder, to_cef, to_jsonl
from tests.topology import lab


class _Ev:
    def __init__(self, **kw):
        self.ts = kw.get("ts", 1700000000.0)
        for k in ("kind", "severity", "gateway", "source_ip", "app", "path", "rule", "attack", "message"):
            setattr(self, k, kw.get(k, ""))


def test_cef_format_and_escaping():
    ev = _Ev(kind="waf", severity="critical", gateway="gw-1", source_ip="5.6.7.8",
             path="/a=b", rule="sqli|1", attack="T1190", message="SQL injection")
    line = to_cef(ev)
    assert line.startswith("CEF:0|AEGIS|AEGIS-Gateway|1.0|")
    assert "sqli\\|1" in line            # pipe escaped in the header
    assert "|9|" in line                 # critical -> CEF severity 9
    assert "src=5.6.7.8" in line and "cat=waf" in line and "cs1=T1190" in line
    assert "request=/a\\=b" in line      # '=' escaped in the extension


def test_jsonl_is_valid_json():
    ev = _Ev(kind="honeypot", severity="high", message="decoy hit", source_ip="1.2.3.4")
    d = json.loads(to_jsonl(ev))
    assert d["source"] == "aegis" and d["kind"] == "honeypot" and d["source_ip"] == "1.2.3.4"


def test_forwarder_dormant_and_gated():
    sent = []
    off = SyslogForwarder.from_config({"enabled": False, "host": "siem.example"}, send=lambda h, p, b: sent.append(b))
    assert off.forward(_Ev(severity="critical")) is False and sent == []
    on = SyslogForwarder.from_config({"enabled": True, "host": "siem.example", "min_severity": "high"},
                                     send=lambda h, p, b: sent.append((h, p, b)))
    assert on.should_forward("high") and not on.should_forward("low")
    assert on.forward(_Ev(severity="high", kind="waf", gateway="gw-1", message="x")) is True
    assert sent and sent[-1][0] == "siem.example" and b"CEF:0|AEGIS" in sent[-1][2]
    assert sent[-1][2].startswith(b"<")   # RFC 3164 priority framing


async def test_export_endpoints(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        await node.emit("waf", "SQLi blocked", severity="high", source_ip="9.9.9.9", app="portal",
                        path="/login", rule="sqli-1", attack="T1190")
        c = await L.login()
        try:
            rj = await c.get("/api/export/events?format=jsonl&limit=50")
            assert rj.status_code == 200 and "ndjson" in rj.headers["content-type"]
            lines = [l for l in rj.text.splitlines() if l.strip()]
            assert lines and all(json.loads(l)["source"] == "aegis" for l in lines)
            rc = await c.get("/api/export/events?format=cef&limit=50")
            assert rc.status_code == 200 and rc.text.splitlines()[0].startswith("CEF:0|AEGIS")
            rs = await c.get("/api/siem")
            assert rs.status_code == 200 and rs.json()["sample_cef"].startswith("CEF:0|AEGIS")
            ru = await c.patch("/api/siem", json={"enabled": True, "host": "siem.example", "min_severity": "high"})
            assert ru.status_code == 200 and ru.json()["config"]["host"] == "siem.example"
        finally:
            await c.aclose()
