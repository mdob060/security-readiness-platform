"""System-improvement agent.

Reads the run and proposes concrete, reversible improvements - detection rules,
config, and metrics to track. It only proposes; it applies nothing. Wiring a
proposal in (e.g. opening a pull request) stays a separate, human-approved step.
"""
from __future__ import annotations

from .guardrails import AuditLog, enforce_scope
from .state import Finding


def propose_improvements(
    target: str,
    findings: list[Finding],
    *,
    audit: AuditLog | None = None,
) -> list[dict]:
    t = enforce_scope(target)
    audit = audit or AuditLog()
    out: list[dict] = []

    highs = [f for f in findings if f.severity in ("high", "critical")]
    if highs:
        out.append(
            {
                "kind": "detection_rule",
                "title_en": "Codify the top anomalous sources as a Sigma rule",
                "title_ar": "حوّل أبرز المصادر الشاذة إلى قاعدة Sigma",
                "detail_en": (
                    "Turn this run's blue-team findings into a committed Sigma rule so the next "
                    "run detects the same behaviour deterministically, not just by anomaly score."
                ),
                "detail_ar": (
                    "حوّل نتائج الفريق الأزرق في هذه الجولة إلى قاعدة Sigma مُثبتة ليكتشفها "
                    "التشغيل التالي حتميًا لا بدرجة الشذوذ وحدها."
                ),
                "reversible": True,
            }
        )

    out.append(
        {
            "kind": "metric",
            "title_en": "Track detection and response latency across runs",
            "title_ar": "تتبّع زمن الكشف والاستجابة عبر الجولات",
            "detail_en": "Record mean time-to-detect / respond per run under results/ to measure whether the system is getting stronger.",
            "detail_ar": "سجّل متوسط زمن الكشف والاستجابة لكل جولة في results/ لقياس تحسّن المنظومة.",
            "reversible": True,
        }
    )

    audit.record("improver", "proposed_improvements", target=t, count=len(out))
    return out
