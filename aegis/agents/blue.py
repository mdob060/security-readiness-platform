"""Blue-team agent: detection and response.

Detection is automatic and read-only - it reuses the platform's advisory
analytics (``aegis.core.ml_threat``). Response is only ever *proposed* as a real
SOAR playbook (``aegis.core.soar``) and held behind the approval gate; this agent
never contains, blocks, or changes anything by itself.
"""
from __future__ import annotations

from aegis.core import ml_threat, soar

from .guardrails import AuditLog, enforce_scope
from .state import Finding, ProposedAction


def _severity_for(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.6:
        return "medium"
    return "low"


def detect_and_respond(
    target: str,
    events: list[dict],
    *,
    soar_setting: dict | None = None,
    audit: AuditLog | None = None,
) -> tuple[list[Finding], list[ProposedAction]]:
    t = enforce_scope(target)
    audit = audit or AuditLog()
    report = ml_threat.analyze_threats(events)  # advisory, read-only

    findings: list[Finding] = []
    for a in report.get("anomalies", []):
        sev = _severity_for(a["score"])
        findings.append(
            Finding(
                source="blue",
                target=t,
                kind="anomalous_source",
                severity=sev,
                summary_en=f"{a['source_ip']}: {a['reason']} (score {a['score']}).",
                summary_ar=f"{a['source_ip']}: سلوك مشبوه (الدرجة {a['score']}).",
                data={"source_ip": a["source_ip"], "score": a["score"], "attacks": a.get("attacks", [])},
            )
        )
        audit.record("blue", "detected", target=t, source_ip=a["source_ip"], score=a["score"])

    actions: list[ProposedAction] = []
    high = [f for f in findings if f.severity in ("high", "critical")]
    if high:
        pb = soar.effective(soar_setting, "waf_burst")  # a real, configurable playbook
        if pb:
            actions.append(
                ProposedAction(
                    agent="blue",
                    target=t,
                    playbook_id=pb["id"],
                    description_en=f"{pb['action_en']} for {len(high)} high-severity source(s).",
                    description_ar=f"{pb['action_ar']} لـ {len(high)} مصدرًا عالي الخطورة.",
                    requires_approval=True,
                )
            )
            audit.record("blue", "proposed_response", target=t, playbook=pb["id"], sources=len(high))

    findings.append(
        Finding(
            source="blue",
            target=t,
            kind="detection_summary",
            severity="info",
            summary_en=report.get("summary", ""),
            summary_ar="مُلخّص الكشف جاهز (استشاري، بلا أي إجراء تلقائي).",
            data={"model": report.get("model")},
        )
    )
    return findings, actions
