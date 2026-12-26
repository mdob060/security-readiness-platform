"""AI incident triage: grounded bilingual summary + recommendations."""
from __future__ import annotations

import time

from aegis.core import triage
from tests.topology import lab

XSS = "search?q=<script>alert(1)</script>"

SAMPLE_EVENTS = [
    {"kind": "waf", "severity": "critical", "source_ip": "203.0.113.9", "attack": "T1190",
     "path": "/login", "ts": time.time() - 30, "message": "SQL injection blocked"},
    {"kind": "waf", "severity": "high", "source_ip": "203.0.113.9", "attack": "T1185",
     "path": "/search", "ts": time.time() - 20, "message": "XSS blocked"},
    {"kind": "mlwaf", "severity": "low", "source_ip": "203.0.113.9", "attack": "T1190",
     "path": "/api", "ts": time.time() - 10, "message": "AI WAF flagged"},
]
INCIDENT = {"title": "Active attack from 203.0.113.9", "severity": "high", "kind": "attack",
            "attack": "T1190", "status": "open", "key": "attack:1:203.0.113.9"}


def test_collect_facts_grounds_on_events():
    f = triage.collect_facts(INCIDENT, SAMPLE_EVENTS)
    assert f["n_events"] == 3
    assert f["focus_ip"] == "203.0.113.9"
    assert "203.0.113.9" in f["top_sources"]
    assert "T1190" in f["techniques"]
    assert f["window_seconds"] >= 0


def test_offline_triage_is_bilingual_and_actionable():
    f = triage.collect_facts(INCIDENT, SAMPLE_EVENTS)
    out = triage.offline_triage(f)
    for k in ("summary_en", "summary_ar", "assessment_en", "assessment_ar",
              "recommendations_en", "recommendations_ar"):
        assert out[k]
    assert out["engine"] == "rules"
    # Arabic fields actually contain Arabic script
    assert any("\u0600" <= ch <= "\u06ff" for ch in out["summary_ar"])
    # recommends blocking the offending source
    assert any("203.0.113.9" in r for r in out["recommendations_en"])


def test_parse_llm_json_validates_shape():
    good = ('{"summary_en":"a","summary_ar":"ب","assessment_en":"c","assessment_ar":"د",'
            '"recommendations_en":["x"],"recommendations_ar":["ص"]}')
    parsed = triage._parse_llm_json("here is the result " + good)
    assert parsed and parsed["engine"] == "claude" and parsed["recommendations_en"] == ["x"]
    assert triage._parse_llm_json("not json") is None
    assert triage._parse_llm_json('{"summary_en":"only one key"}') is None


async def test_triage_endpoint_uses_rules_without_api_key():
    import asyncio
    import pathlib
    import tempfile
    tmp = pathlib.Path(tempfile.mkdtemp())
    async with lab(tmp, n=1, background=False) as L:
        c = await L.login()
        try:
            apps = (await c.get("/api/apps")).json()["apps"]
            bank = next(a for a in apps if a["slug"] == "portal")
            atk = L.client(0, ip="203.0.113.45")
            try:
                for _ in range(10):
                    await atk.get(bank["public_path"] + XSS)
            finally:
                await atk.aclose()
            await L.gw.state.agent.tick()  # opens an incident for the attacker
            inc = (await c.get("/api/incidents")).json()["incidents"]
            assert inc, "no incident opened"
            iid = inc[0]["id"]
            r = await c.post(f"/api/incidents/{iid}/triage")
            assert r.status_code == 200, r.text
            t = r.json()["triage"]
            # no ANTHROPIC_API_KEY in the test environment -> deterministic rules engine
            assert t["engine"] == "rules"
            assert t["summary_en"] and t["summary_ar"]
            assert isinstance(t["recommendations_en"], list) and t["recommendations_en"]
            assert t["facts"]["n_events"] >= 1
        finally:
            await c.aclose()
