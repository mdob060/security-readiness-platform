"""Tests for the AEGIS multi-agent SOC layer.

They run fully offline: no network, no ANTHROPIC_API_KEY, no langgraph. The
focus is the guardrails - scope, approval gate, kill switch - and that no agent
ever executes an action.
"""
from __future__ import annotations

import pytest

from aegis.agents import Orchestrator, blue, red
from aegis.agents.guardrails import AuditLog, ScopeError, enforce_scope

# A noisy source (10.0.0.9) plus quiet traffic, so the blue agent flags one source.
SAMPLE_EVENTS = [
    {"source_ip": "10.0.0.9", "severity": "high", "attack": "sqli", "path": f"/x{i}", "ts": 1000.0 + i}
    for i in range(12)
] + [
    {"source_ip": "10.0.0.5", "severity": "low", "attack": "", "path": "/", "ts": 1000.0 + i}
    for i in range(3)
]


def _audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.jsonl"))


def test_scope_enforced():
    assert enforce_scope("aegis") == "aegis"
    assert enforce_scope("درع") == "درع"
    with pytest.raises(ScopeError):
        enforce_scope("some-other-system.example.com")


def test_red_plans_but_never_executes(tmp_path):
    findings, actions = red.plan("aegis", audit=_audit(tmp_path))
    assert actions, "red agent should produce simulation steps"
    assert all(a.requires_approval and not a.executed for a in actions)
    assert any(f.kind == "attack_plan" for f in findings)


def test_blue_detects_and_only_proposes(tmp_path):
    findings, actions = blue.detect_and_respond("aegis", SAMPLE_EVENTS, audit=_audit(tmp_path))
    assert any(f.kind == "anomalous_source" for f in findings)
    assert all(a.requires_approval and not a.executed for a in actions)


def test_run_denies_actions_by_default(tmp_path):
    state = Orchestrator(audit=_audit(tmp_path)).run("aegis", SAMPLE_EVENTS, use_graph=False)
    assert state["report"]["findings_total"] >= 1
    acting = [a for a in state["actions"] if a.requires_approval]
    assert acting and all(a.status == "denied" and not a.executed for a in acting)


def test_approval_is_intent_only_never_executes(tmp_path):
    state = Orchestrator(approver=lambda a: True, audit=_audit(tmp_path)).run(
        "aegis", SAMPLE_EVENTS, use_graph=False
    )
    acting = [a for a in state["actions"] if a.requires_approval]
    assert acting and all(a.approved and a.status == "approved" for a in acting)
    assert all(not a.executed for a in acting), "approval must not execute anything"


def test_kill_switch_halts(tmp_path, monkeypatch):
    kill_file = tmp_path / "STOP"
    kill_file.write_text("stop")
    monkeypatch.setenv("AEGIS_AGENT_KILL_FILE", str(kill_file))
    state = Orchestrator(audit=_audit(tmp_path)).run("aegis", SAMPLE_EVENTS, use_graph=False)
    assert state["halted"] is True


def test_report_is_bilingual(tmp_path):
    state = Orchestrator(audit=_audit(tmp_path)).run("aegis", SAMPLE_EVENTS, use_graph=False)
    assert state["report"]["summary_en"]
    assert state["report"]["summary_ar"]


def test_out_of_scope_run_refused(tmp_path):
    with pytest.raises(ScopeError):
        Orchestrator(audit=_audit(tmp_path)).run("evil.example.com", [])


def test_audit_log_is_append_only(tmp_path):
    audit = _audit(tmp_path)
    audit.record("test", "one")
    audit.record("test", "two")
    lines = [ln for ln in audit.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
