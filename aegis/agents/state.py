"""Shared run state passed between agents."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict

Severity = Literal["info", "low", "medium", "high", "critical"]


@dataclass
class Finding:
    """One observation produced by an agent."""

    source: str                         # which agent produced it: red/blue/...
    target: str                         # scoped target, e.g. "aegis"
    kind: str
    severity: Severity
    summary_en: str
    summary_ar: str
    attack: str = ""                    # MITRE ATT&CK id/name when mapped
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProposedAction:
    """An action an agent would take - never executed without approval."""

    agent: str
    target: str
    playbook_id: str
    description_en: str
    description_ar: str
    requires_approval: bool = True
    approved: bool = False
    executed: bool = False
    status: str = "proposed"            # proposed | approved | denied | executed


class RunState(TypedDict, total=False):
    """The state threaded through the orchestration graph."""

    target: str
    events: list[dict]
    findings: list[Finding]
    actions: list[ProposedAction]
    report: dict
    improvements: list[dict]
    halted: bool
    notes: list[str]
