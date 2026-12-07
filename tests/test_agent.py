"""The AI SOC agent: playbooks, guardrails, approvals, audit, chat."""
from types import SimpleNamespace

from tests.topology import VIEWER


def audit_events(topo, event):
    entries = [x["entry"] for x in topo.gw.log.entries(0, topo.gw.log.size)]
    return [e for e in entries if e.get("type") == "audit" and e.get("event") == event]


async def attack_edge_a(client):
    r = await client.post("/aegis/lab/edge/edge-a", json={"tamper": "body"})
    assert r.status_code == 200
    r = await client.get("/fetch")
    assert r.headers["x-aegis-verified"] == "true" and r.headers["x-aegis-edge"] == "edge-b"


async def test_agent_contains_forged_edge_and_recovers(client, topo):
    agent = topo.gateway.state.agent
    await attack_edge_a(client)
    await agent.tick()
    inc = next(i for i in agent.incidents.values() if i.kind == "integrity")
    assert inc.edge == "edge-a" and inc.status == "contained"
    assert inc.reasons.get("digest_mismatch")
    assert topo.gw.edge("edge-a").breaker.last_reason.startswith("agent_quarantine")
    assert audit_events(topo, "agent_action")[-1]["tool"] == "isolate_edge"
    # quarantine expires while the edge still forges -> extended
    inc.release_at = 0.0
    await agent.tick()
    assert inc.status == "contained" and "extended" in inc.timeline[-1]["en"]
    # edge repaired -> agent probes, releases and resolves
    await client.post("/aegis/lab/edge/edge-a", json={"tamper": "none"})
    inc.release_at = 0.0
    await agent.tick()
    assert inc.status == "resolved"
    assert topo.gw.edge("edge-a").breaker.current_state() == "closed"


async def test_agent_ignores_lab_drills(client, topo):
    agent = topo.gateway.state.agent
    r = await client.post("/aegis/lab/scenarios")
    assert r.json()["passed"] == r.json()["total"]
    await agent.tick()
    assert not [i for i in agent.incidents.values() if i.kind in ("integrity", "fail_closed")]
    assert not [a for a in (await client.get("/aegis/alerts")).json() if a["kind"] == "integrity"]


async def test_observe_mode_asks_for_approval(client, topo):
    agent = topo.gateway.state.agent
    assert (await client.post("/aegis/agent/autonomy", json={"level": "observe"})).status_code == 200
    await attack_edge_a(client)
    await agent.tick()
    inc = next(i for i in agent.incidents.values() if i.kind == "integrity")
    assert inc.status == "awaiting_approval"
    assert not topo.gw.edge("edge-a").breaker.last_reason.startswith("agent_quarantine")
    state = (await client.get("/aegis/agent")).json()
    pid = state["pending"][0]["id"]
    r = await client.post(f"/aegis/agent/approve/{pid}")
    assert r.json()["status"] == "done"
    assert inc.status == "contained"
    assert audit_events(topo, "agent_action")[-1]["approved_by"] == "admin"


async def test_high_risk_needs_approval_and_viewer_is_read_only(client, topo):
    r = (await client.post("/aegis/agent/chat", json={"message": "شغّل سيناريوهات الهجوم"})).json()
    assert r["actions"][0]["status"] == "pending_approval" and r["brain"] == "rules"
    pid = (await client.get("/aegis/agent")).json()["pending"][0]["id"]
    assert (await client.post(f"/aegis/agent/reject/{pid}")).json()["status"] == "rejected"
    assert audit_events(topo, "agent_approval_rejected")

    v = await topo.login(VIEWER)
    r = (await v.post("/aegis/agent/chat", json={"message": "اعزل edge-a"})).json()
    assert r["actions"][0]["status"] == "denied"
    r = (await v.post("/aegis/agent/chat", json={"message": "ما حالة المنصة؟"})).json()
    assert "edge-a" in r["reply"] and r["actions"][0]["status"] == "done"
    assert (await v.post("/aegis/agent/autonomy", json={"level": "autonomous"})).status_code == 403
    assert len((await v.get("/aegis/agent/chat")).json()["messages"]) == 4
    await v.aclose()


async def test_agent_has_no_crypto_authority(client, topo):
    agent = topo.gateway.state.agent
    for forbidden in ("disable_verification", "add_trusted_key", "truncate_log", "set_strict_freshness"):
        assert forbidden not in agent.tools
        r = await client.post("/aegis/agent/run", json={"tool": forbidden, "args": {}})
        assert r.json()["status"] == "error"
    r = await client.post("/aegis/agent/run", json={"tool": "isolate_edge", "args": {"edge": "edge-z"}})
    assert r.json()["status"] == "error"  # schema enforced even for admins


async def test_isolating_last_healthy_edge_is_high_risk(client, topo):
    agent = topo.gateway.state.agent
    assert agent.tools["isolate_edge"].risk_for({"edge": "edge-a"}) == "low"
    topo.gw.edge("edge-b").breaker.quarantine(60, "test")
    assert agent.tools["isolate_edge"].risk_for({"edge": "edge-a"}) == "high"


async def test_claude_brain_uses_the_same_gated_tools(client, topo):
    calls = []

    def block(**kw):
        return SimpleNamespace(**kw)

    class FakeMessages:
        async def create(self, **kw):
            calls.append(kw)
            if len(calls) == 1:
                return SimpleNamespace(stop_reason="tool_use", content=[
                    block(type="tool_use", id="t1", name="probe_edges", input={}),
                    block(type="tool_use", id="t2", name="run_attack_scenarios", input={}),
                ])
            return SimpleNamespace(stop_reason="end_turn", content=[block(type="text", text="كل المزوّدين سليمون.")])

    agent = topo.gateway.state.agent
    agent.llm = SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages()))
    r = (await client.post("/aegis/agent/chat", json={"message": "افحص كل شيء"})).json()
    assert r["brain"] == "claude" and r["reply"] == "كل المزوّدين سليمون."
    assert [a["status"] for a in r["actions"]] == ["done", "pending_approval"]
    assert calls[0]["model"] == "claude-opus-5-5"
    assert all(t["strict"] for t in calls[0]["tools"])
    results = next(m["content"] for m in calls[1]["messages"]
                   if m["role"] == "user" and isinstance(m["content"], list))
    assert results[0]["tool_use_id"] == "t1" and "pending_approval" in results[1]["content"]


async def test_claude_failure_falls_back_to_rules(client, topo):
    class Broken:
        async def create(self, **kw):
            raise ConnectionError("offline")

    agent = topo.gateway.state.agent
    agent.llm = SimpleNamespace(beta=SimpleNamespace(messages=Broken()))
    r = (await client.post("/aegis/agent/chat", json={"message": "status"})).json()
    assert r["brain"] == "rules" and "Claude unreachable" in r["reply"]
    assert agent.state()["llm_error"]
