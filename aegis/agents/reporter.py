"""Reporting agent: turns one run into a bilingual report plus a SIEM export."""
from __future__ import annotations

import time

from aegis.core import siem

from .guardrails import AuditLog, enforce_scope
from .state import Finding, ProposedAction


class _EventView:
    """Adapt a Finding to the duck-typed object ``siem.event_to_dict`` reads."""

    def __init__(self, f: Finding) -> None:
        self.ts = time.time()
        self.kind = f.kind
        self.severity = f.severity
        self.gateway = f.target
        self.source_ip = f.data.get("source_ip", "")
        self.app = f.target
        self.path = ""
        self.rule = f.source
        self.attack = f.attack
        self.message = f.summary_en


def build_report(
    target: str,
    events: list[dict],
    findings: list[Finding],
    actions: list[ProposedAction],
    *,
    audit: AuditLog | None = None,
) -> dict:
    t = enforce_scope(target)
    audit = audit or AuditLog()

    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    pending = sum(1 for a in actions if a.requires_approval and not a.approved)
    report = {
        "target": t,
        "generated_at": int(time.time()),
        "events_analysed": len(events),
        "findings_total": len(findings),
        "by_severity": by_sev,
        "proposed_actions": [
            {
                "agent": a.agent,
                "playbook": a.playbook_id,
                "status": a.status,
                "executed": a.executed,
                "description_en": a.description_en,
                "description_ar": a.description_ar,
            }
            for a in actions
        ],
        "pending_approval": pending,
        "siem_jsonl": siem.export([_EventView(f) for f in findings], fmt="jsonl"),
        "summary_en": (
            f"{len(findings)} finding(s) on {t}; {len(actions)} action(s) proposed, "
            f"{pending} awaiting approval, none executed."
        ),
        "summary_ar": (
            f"{len(findings)} نتيجة على {t}؛ {len(actions)} إجراء مقترح، "
            f"{pending} بانتظار الموافقة، ولم يُنفَّذ أي إجراء."
        ),
    }
    audit.record("reporter", "report_built", target=t, findings=len(findings), actions=len(actions))
    return report
