"""SOAR - Security Orchestration, Automation and Response.

Turns the SOC agent's hard-coded reactions into a small set of configurable
*playbooks*: a trigger condition, a threshold, and an automated containment
action. Operators can enable/disable each playbook and tune its threshold from
the console; the agent evaluates the enabled ones on every tick and records
each firing. This is a real automation layer over mechanisms that already
exist (WAF block list, CDN edge isolation, incident opening) - no mock actions.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SETTING_KEY = "soar"


@dataclass(frozen=True)
class Playbook:
    id: str
    name_en: str
    name_ar: str
    trigger_en: str
    trigger_ar: str
    action_en: str
    action_ar: str
    severity: str
    threshold: int = 0          # 0 = no numeric threshold
    threshold_en: str = ""      # label for the threshold, "" hides the control
    window_s: int = 60
    minutes: int = 30           # containment duration (0 = n/a)
    enabled: bool = True
    tunable: bool = True        # can the operator change threshold/minutes?


# The default library. Every playbook maps to an action the platform can really
# perform; the agent's tick() consults these before firing.
DEFAULT_PLAYBOOKS: list[Playbook] = [
    Playbook(
        id="waf_burst",
        name_en="Auto-block attack bursts",
        name_ar="حجب موجات الهجوم تلقائيًا",
        trigger_en="One source IP trips the WAF repeatedly within the window",
        trigger_ar="عنوان واحد يُفعّل الجدار الناري عدة مرات خلال النافذة",
        action_en="Add the IP to the block list and open an incident",
        action_ar="إضافة العنوان لقائمة الحظر وفتح حادثة",
        severity="high", threshold=8, threshold_en="WAF blocks in window",
        window_s=60, minutes=30,
    ),
    Playbook(
        id="cross_tenant",
        name_en="Escalate cross-tenant attackers",
        name_ar="تصعيد المهاجمين عبر عدة مؤسسات",
        trigger_en="One source IP attacks two or more tenants",
        trigger_ar="عنوان واحد يهاجم مؤسستين أو أكثر",
        action_en="Promote to a platform-wide block for an extended period",
        action_ar="ترقية إلى حظر على مستوى المنصة لفترة أطول",
        severity="critical", threshold=2, threshold_en="distinct tenants",
        window_s=900, minutes=120,
    ),
    Playbook(
        id="automation_abuse",
        name_en="Contain automated abuse",
        name_ar="احتواء إساءة الأتمتة",
        trigger_en="One source IP is blocked repeatedly by bot detection or policy-as-code rules",
        trigger_ar="عنوان واحد يُحجب مرارًا بكشف البوتات أو قواعد السياسات",
        action_en="Promote to a platform-wide block and open an incident",
        action_ar="ترقية إلى حظر على مستوى المنصة وفتح حادثة",
        severity="high", threshold=6, threshold_en="bot/policy blocks in window",
        window_s=300, minutes=60,
    ),
    Playbook(
        id="cdn_tamper",
        name_en="Isolate tampered CDN edge",
        name_ar="عزل حافة CDN المُلاعَب بها",
        trigger_en="Byzantine-fault quorum reports an edge serving tampered content",
        trigger_ar="نصاب BFT يُبلّغ عن حافة تُقدّم محتوى مُلاعَبًا به",
        action_en="Quarantine the edge and open a critical incident",
        action_ar="عزل الحافة وفتح حادثة حرجة",
        severity="critical", minutes=10, tunable=False,
    ),
    Playbook(
        id="gateway_failover",
        name_en="Track gateway failovers",
        name_ar="تتبّع تحوّل البوابات",
        trigger_en="A gateway drops out and the cluster fails over",
        trigger_ar="تعطّل بوابة وتحوّل العنقود إلى احتياطية",
        action_en="Open and auto-close a high-severity incident",
        action_ar="فتح حادثة عالية وإغلاقها تلقائيًا",
        severity="high", minutes=0, tunable=False,
    ),
]

_BY_ID = {p.id: p for p in DEFAULT_PLAYBOOKS}


def _as_public(p: Playbook, ov: dict) -> dict:
    enabled = bool(ov.get("enabled", p.enabled))
    threshold = int(ov.get("threshold", p.threshold)) if p.threshold else p.threshold
    minutes = int(ov.get("minutes", p.minutes))
    return {
        "id": p.id, "name_en": p.name_en, "name_ar": p.name_ar,
        "trigger_en": p.trigger_en, "trigger_ar": p.trigger_ar,
        "action_en": p.action_en, "action_ar": p.action_ar,
        "severity": p.severity, "enabled": enabled,
        "threshold": threshold, "threshold_label": p.threshold_en,
        "window_s": p.window_s, "minutes": minutes, "tunable": p.tunable,
    }


def load(setting_value: dict | None) -> list[dict]:
    """Merge stored overrides (Setting 'soar') with the default library."""
    overrides = (setting_value or {}).get("playbooks", {}) if setting_value else {}
    return [_as_public(p, overrides.get(p.id, {})) for p in DEFAULT_PLAYBOOKS]


def effective(setting_value: dict | None, pid: str) -> dict | None:
    p = _BY_ID.get(pid)
    if not p:
        return None
    overrides = (setting_value or {}).get("playbooks", {}) if setting_value else {}
    return _as_public(p, overrides.get(pid, {}))


def apply_override(setting_value: dict | None, pid: str, changes: dict) -> dict:
    """Return a new Setting value dict with validated changes for one playbook."""
    if pid not in _BY_ID:
        raise KeyError(pid)
    base = _BY_ID[pid]
    value = dict(setting_value or {})
    books = dict(value.get("playbooks", {}))
    cur = dict(books.get(pid, {}))
    if "enabled" in changes:
        cur["enabled"] = bool(changes["enabled"])
    if base.tunable and "threshold" in changes and base.threshold:
        cur["threshold"] = max(1, min(int(changes["threshold"]), 10000))
    if base.tunable and "minutes" in changes:
        cur["minutes"] = max(1, min(int(changes["minutes"]), 10080))
    books[pid] = cur
    value["playbooks"] = books
    return value
