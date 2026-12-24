"""Policy-as-Code (detection-as-code): matching, compile errors, data plane, API."""
from __future__ import annotations

from aegis.core.policy import PolicyEngine, RequestCtx
from tests.topology import lab

RULES = [
    {"id": "block-admin-POST", "severity": "high", "action": "block",
     "match": {"methods": ["POST"], "path_prefix": "/admin"}},
    {"id": "flag-sqlmap", "severity": "medium", "action": "monitor",
     "match": {"ua_contains": "sqlmap"}},
    {"id": "block-traversal", "severity": "high", "action": "block",
     "match": {"query_contains": "../"}},
]


def test_rule_matching_and_decision():
    eng = PolicyEngine.from_config({"enabled": True, "rules": RULES})
    assert not eng.errors and len(eng.rules) == 3
    # POST /admin/x -> block
    d = eng.evaluate(RequestCtx(method="POST", path="/admin/users"))
    assert d["action"] == "block" and d["rule"] == "block-admin-POST"
    # GET /admin -> no method match -> allow
    assert eng.evaluate(RequestCtx(method="GET", path="/admin")) ["action"] == "allow"
    # sqlmap UA -> monitor
    d2 = eng.evaluate(RequestCtx(path="/", headers={"User-Agent": "sqlmap/1.7"}))
    assert d2["action"] == "monitor" and d2["rule"] == "flag-sqlmap"
    # traversal in query -> block
    assert eng.evaluate(RequestCtx(path="/x", query="f=../../etc/passwd"))["action"] == "block"


def test_cidr_and_regex_and_compile_errors():
    eng = PolicyEngine.from_config({"enabled": True, "rules": [
        {"id": "internal-only", "action": "block",
         "match": {"path_regex": r"^/internal/", "ip_not_cidr": ["10.0.0.0/8"]}},
        {"id": "broken", "action": "block", "match": {"path_regex": "("}},    # bad regex
    ]})
    assert any(e["id"] == "broken" for e in eng.errors) and len(eng.rules) == 1
    # external IP hitting /internal/ -> block; internal IP -> allowed
    assert eng.evaluate(RequestCtx(path="/internal/x", ip="203.0.113.9"))["action"] == "block"
    assert eng.evaluate(RequestCtx(path="/internal/x", ip="10.1.2.3"))["action"] == "allow"


async def test_policy_blocks_in_dataplane(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        # the data plane evaluates the app-relative path (the part after /p/org/app)
        node.policy = PolicyEngine.from_config({"enabled": True, "rules": [
            {"id": "block-portal-debug", "action": "block",
             "match": {"path_prefix": "/debug"}}]})
        c = L.client(0, ip="203.0.113.7")
        try:
            ok = await c.get("/p/demo-bank/portal")
            assert ok.status_code == 200
            blocked = await c.get("/p/demo-bank/portal/debug")
            assert blocked.status_code == 403
        finally:
            await c.aclose()


async def test_policy_api_validation_and_dryrun(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            # a ruleset with a bad regex is refused (422), nothing stored
            bad = await c.patch("/api/policy", json={"enabled": True, "rules": [
                {"id": "x", "action": "block", "match": {"path_regex": "("}}]})
            assert bad.status_code == 422
            # a valid ruleset is accepted
            ok = await c.patch("/api/policy", json={"enabled": True, "rules": RULES})
            assert ok.status_code == 200 and ok.json()["policy"]["rule_count"] == 3
            # dry-run the active policy
            dr = await c.post("/api/policy/test", json={"method": "POST", "path": "/admin/x"})
            assert dr.status_code == 200 and dr.json()["decision"]["action"] == "block"
        finally:
            await c.aclose()
