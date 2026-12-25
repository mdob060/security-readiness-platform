"""Red-team agent: plans an authorized attack *simulation*.

It never executes anything. It produces an ATT&CK-mapped plan of steps that the
platform's own scanner (``aegis.platform.scanner``) would run only behind the
approval gate, against the lab target in scope.
"""
from __future__ import annotations

from .guardrails import AuditLog, enforce_scope
from .state import Finding, ProposedAction

# A small, honest mapping of simulation steps to MITRE ATT&CK techniques.
SIM_PLAN = [
    ("recon", "T1595", "Active scanning: enumerate exposed endpoints and open ports"),
    ("web_probe", "T1190", "Probe the public app surface for injection / misconfig (WAF-visible)"),
    ("credential_sim", "T1110", "Simulate credential stuffing against the lab login (rate-limited)"),
    ("exfil_sim", "T1041", "Simulate data-exfiltration traffic to validate detection"),
]


def plan(target: str, *, audit: AuditLog | None = None) -> tuple[list[Finding], list[ProposedAction]]:
    """Return simulation findings and approval-gated, not-yet-executed actions."""
    t = enforce_scope(target)
    audit = audit or AuditLog()
    actions: list[ProposedAction] = []
    for step, attack, desc in SIM_PLAN:
        actions.append(
            ProposedAction(
                agent="red",
                target=t,
                playbook_id=f"sim:{step}",
                description_en=f"[simulation] {desc}",
                description_ar=f"[محاكاة] {desc}",
                requires_approval=True,
            )
        )
        audit.record("red", "planned_simulation", target=t, step=step, attack=attack)
    findings = [
        Finding(
            source="red",
            target=t,
            kind="attack_plan",
            severity="info",
            summary_en=f"Prepared {len(actions)} authorized simulation step(s); none executed.",
            summary_ar=f"جُهّزت {len(actions)} خطوة محاكاة مُصرّح بها؛ لم تُنفّذ أي خطوة.",
        )
    ]
    return findings, actions
