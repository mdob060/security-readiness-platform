"""AI detection-rule copilot: NL description -> validated policy-as-code rule."""
from __future__ import annotations

from aegis.core import rulegen
from tests.topology import lab


def test_heuristic_extracts_method_path_and_ua():
    r = rulegen.heuristic_rule("Block POST requests to /admin coming from scanners like sqlmap")
    assert r["action"] == "block"
    assert r["match"].get("path_prefix") == "/admin"
    assert "POST" in r["match"].get("methods", [])
    assert r["match"].get("ua_contains") == "sqlmap"
    assert rulegen.validate_rule(r)["valid"]


def test_heuristic_glob_and_cidr():
    r = rulegen.heuristic_rule("Monitor any request for .env files from 10.0.0.0/8")
    assert r["match"].get("path_glob") == "/*.env"
    assert r["match"].get("ip_cidr") == ["10.0.0.0/8"]
    assert r["action"] == "monitor"
    assert rulegen.validate_rule(r)["valid"]


def test_validate_rejects_malformed_rule():
    bad = {"id": "x", "action": "nuke", "severity": "medium", "match": {}}
    v = rulegen.validate_rule(bad)
    assert not v["valid"] and v["errors"]


def test_dry_run_distinguishes_requests():
    r = rulegen.heuristic_rule("Block POST to /admin")
    res = rulegen.dry_run(r, [{"method": "POST", "path": "/admin/users"},
                              {"method": "GET", "path": "/public/home"}])
    assert res[0]["decision"]["action"] == "block"
    assert res[1]["decision"]["action"] == "allow"


async def test_propose_rule_offline_is_valid():
    out = await rulegen.propose_rule("Block DELETE on /api/keys from 203.0.113.0/24", llm=None)
    assert out["engine"] == "heuristic" and out["valid"]
    assert out["rule"]["match"].get("ip_cidr") == ["203.0.113.0/24"]
    assert "DELETE" in out["rule"]["match"].get("methods", [])


async def test_policy_suggest_endpoint_and_enforcement(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            body = {"description": "Block POST requests to /admin from sqlmap",
                    "samples": [{"method": "POST", "path": "/admin/x", "headers": {"user-agent": "sqlmap/1.7"}},
                                {"method": "GET", "path": "/home", "headers": {"user-agent": "Mozilla/5.0"}}]}
            r = await c.post("/api/policy/suggest", json=body)
            assert r.status_code == 200, r.text
            out = r.json()
            assert out["engine"] == "heuristic" and out["valid"]  # no API key in tests
            assert out["dry_run"][0]["decision"]["action"] == "block"
            assert out["dry_run"][1]["decision"]["action"] == "allow"
            # the suggestion is directly usable: enforce it via the real policy endpoint
            r2 = await c.patch("/api/policy", json={"enabled": True, "rules": [out["rule"]]})
            assert r2.status_code == 200, r2.text
            assert r2.json()["policy"]["rule_count"] == 1
        finally:
            await c.aclose()
