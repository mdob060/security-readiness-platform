"""AI incident triage: a grounded, bilingual summary and recommended response.

When the platform opens an incident it records a title, a severity and a
timeline, but an analyst still has to read the underlying events to understand
what happened and what to do. This module turns those raw events into a concise
*triage*: a plain-language summary, an assessment of the severity, and concrete
recommended actions, in both Arabic and English.

Two engines, selected automatically:

* **Claude** - when the SOC agent has a configured model, a single grounded
  request asks the model to summarise and recommend using ONLY the supplied
  facts, and to return strict JSON. The prompt forbids inventing details, and
  any malformed response falls back to the rules engine, so a model error never
  breaks triage.
* **Rules** - a deterministic template builds the same structure directly from
  the event facts (techniques seen, top sources, counts, time window). This is
  always available, needs no API key, and makes the feature testable offline.

Triage is advisory: it explains and recommends, it never acts. The facts handed
to the model are event metadata only (kinds, MITRE techniques, source
addresses, counts, timestamps) - never credentials or secrets.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time

_IP_RX = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")

# MITRE ATT&CK technique id -> short human label (the ones AEGIS emits).
TECHNIQUES = {
    "T1190": "Exploit public-facing application",
    "T1059": "Command / script execution",
    "T1203": "Exploitation for client execution",
    "T1185": "Browser session hijacking (XSS)",
    "T1083": "File and directory discovery (traversal)",
    "T1110": "Brute force",
    "T1595": "Active scanning",
    "T1595.002": "Vulnerability scanning",
    "T1552.001": "Credentials in files",
    "T1552.005": "Cloud instance metadata (SSRF)",
    "T1498": "Network denial of service",
}

_KIND_LABEL = {
    "waf": "firewall blocks", "mlwaf": "AI-WAF detections", "aishield": "prompt-injection attempts",
    "bot": "automated-client detections", "policy": "policy-rule matches", "honeypot": "decoy hits",
    "ddos": "flood detections", "scan": "scanner findings", "agent": "automated responses",
}


def _ip_from_key(key: str) -> str | None:
    m = _IP_RX.search(key or "")
    if not m:
        return None
    try:
        ipaddress.ip_address(m.group(1))
        return m.group(1)
    except ValueError:
        return None


def collect_facts(incident: dict, events: list[dict]) -> dict:
    """Reduce an incident and its related events to a compact, grounded fact set."""
    techniques: dict[str, int] = {}
    kinds: dict[str, int] = {}
    sources: dict[str, int] = {}
    paths: dict[str, int] = {}
    ts_min = ts_max = None
    for e in events:
        if e.get("attack"):
            techniques[e["attack"]] = techniques.get(e["attack"], 0) + 1
        k = e.get("kind") or "event"
        kinds[k] = kinds.get(k, 0) + 1
        ip = (e.get("source_ip") or "").strip()
        if ip and ip != "0.0.0.0":
            sources[ip] = sources.get(ip, 0) + 1
        pth = e.get("path") or ""
        if pth:
            paths[pth] = paths.get(pth, 0) + 1
        ts = e.get("ts")
        if ts:
            ts_min = ts if ts_min is None else min(ts_min, ts)
            ts_max = ts if ts_max is None else max(ts_max, ts)
    top = lambda d, n=3: [k for k, _ in sorted(d.items(), key=lambda kv: -kv[1])[:n]]
    span = int((ts_max - ts_min)) if (ts_min and ts_max) else 0
    return {
        "title": incident.get("title", ""),
        "severity": incident.get("severity", "medium"),
        "kind": incident.get("kind", ""),
        "attack": incident.get("attack", ""),
        "status": incident.get("status", "open"),
        "focus_ip": _ip_from_key(incident.get("key", "")),
        "n_events": len(events),
        "techniques": {t: techniques[t] for t in top(techniques, 4)},
        "event_kinds": {k: kinds[k] for k in top(kinds, 4)},
        "top_sources": {ip: sources[ip] for ip in top(sources, 4)},
        "top_paths": top(paths, 4),
        "window_seconds": span,
    }


# --------------------------------------------------------------------------- #
# Deterministic rules engine (always available)
# --------------------------------------------------------------------------- #
def _technique_phrases(facts: dict) -> tuple[str, str]:
    labs = [TECHNIQUES.get(t, t) for t in facts["techniques"]]
    if not labs and facts["attack"]:
        labs = [TECHNIQUES.get(facts["attack"], facts["attack"])]
    en = ", ".join(labs) if labs else "suspicious activity"
    return en, en


def _human_duration(seconds: int, lang: str = "en") -> str:
    if seconds <= 0:
        return "a short window" if lang == "en" else "فترة قصيرة"
    if seconds < 90:
        return f"{seconds} seconds" if lang == "en" else f"{seconds} ثانية"
    if seconds < 5400:
        m = round(seconds / 60)
        return f"{m} minutes" if lang == "en" else f"{m} دقيقة"
    if seconds < 172800:
        h = round(seconds / 3600)
        return f"{h} hours" if lang == "en" else f"{h} ساعة"
    d = round(seconds / 86400)
    return f"{d} days" if lang == "en" else f"{d} يوم"


def offline_triage(facts: dict) -> dict:
    sev = facts["severity"]
    n = facts["n_events"]
    srcs = list(facts["top_sources"])
    src_txt = srcs[0] if srcs else (facts["focus_ip"] or "an unidentified source")
    multi = " and others" if len(srcs) > 1 else ""
    tech_en, _ = _technique_phrases(facts)
    kind_en = ", ".join(_KIND_LABEL.get(k, k) for k in facts["event_kinds"]) or "security events"
    win = facts["window_seconds"]
    win_txt_en = f"over {_human_duration(win, 'en')}" if win else "in a short window"
    win_txt_ar = f"خلال {_human_duration(win, 'ar')}" if win else "خلال فترة قصيرة"

    summary_en = (f"{src_txt}{multi} generated {n} {kind_en} {win_txt_en}, consistent with "
                  f"{tech_en}. The incident was opened automatically at {sev} severity.")
    summary_ar = (f"ولّد {src_txt}{' وآخرون' if len(srcs) > 1 else ''} {n} من {('أحداث أمنية')} {win_txt_ar}، "
                  f"بما يتوافق مع {tech_en}. فُتحت الحادثة تلقائيًا بخطورة {sev}.")

    high = sev in ("high", "critical")
    assessment_en = ("This pattern indicates a deliberate attack rather than noise; the volume and the "
                     "techniques involved justify prompt containment." if high else
                     "The activity is suspicious but low volume; monitor and contain if it escalates.")
    assessment_ar = ("يشير هذا النمط إلى هجوم متعمّد لا إلى ضجيج؛ يبرّر الحجم والأساليب المستخدمة احتواءً سريعًا."
                     if high else "النشاط مريب لكنه منخفض الحجم؛ راقبه واحتوِه إذا تصاعد.")

    recs_en = []
    recs_ar = []
    if srcs or facts["focus_ip"]:
        ip = srcs[0] if srcs else facts["focus_ip"]
        recs_en.append(f"Block or rate-limit {ip} at the gateway for a bounded period.")
        recs_ar.append(f"احجب العنوان {ip} أو قيّد معدله على البوابة لفترة محدودة.")
    if "aishield" in facts["event_kinds"]:
        recs_en.append("Review the targeted AI endpoint and tighten its prompt-injection policy.")
        recs_ar.append("راجع نقطة الذكاء الاصطناعي المستهدفة وشدّد سياسة الحماية من حقن الأوامر.")
    if any(t in facts["techniques"] for t in ("T1190", "T1059", "T1203")):
        recs_en.append("Confirm the affected application is virtually patched and re-run the scanner.")
        recs_ar.append("تأكّد من ترقيع التطبيق المتأثر افتراضيًا وأعد تشغيل الفاحص.")
    recs_en.append("Verify no request from this source succeeded upstream, then close or escalate.")
    recs_ar.append("تحقّق من عدم نجاح أي طلب من هذا المصدر خلف البوابة، ثم أغلق الحادثة أو صعّدها.")

    return {
        "engine": "rules", "summary_en": summary_en, "summary_ar": summary_ar,
        "assessment_en": assessment_en, "assessment_ar": assessment_ar,
        "recommendations_en": recs_en, "recommendations_ar": recs_ar,
    }


# --------------------------------------------------------------------------- #
# Claude engine
# --------------------------------------------------------------------------- #
_SYSTEM = (
    "You are a SOC analyst assistant for the AEGIS security platform. Given structured "
    "facts about ONE security incident, write a concise triage. Use ONLY the facts provided; "
    "never invent IP addresses, counts, techniques or outcomes not present in the facts. "
    "Return STRICT JSON with exactly these keys and no prose outside the JSON: "
    "summary_en, summary_ar, assessment_en, assessment_ar, "
    "recommendations_en (array of short strings), recommendations_ar (array of short strings). "
    "Arabic fields must be in Arabic; English fields in English. Keep each summary to 2-3 sentences."
)

_REQUIRED = ("summary_en", "summary_ar", "assessment_en", "assessment_ar",
             "recommendations_en", "recommendations_ar")


def _parse_llm_json(text: str) -> dict | None:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except (ValueError, TypeError):
        return None
    if not all(k in obj for k in _REQUIRED):
        return None
    for k in ("recommendations_en", "recommendations_ar"):
        if not isinstance(obj[k], list):
            obj[k] = [str(obj[k])]
        obj[k] = [str(x) for x in obj[k]][:6]
    for k in ("summary_en", "summary_ar", "assessment_en", "assessment_ar"):
        obj[k] = str(obj[k])
    obj["engine"] = "claude"
    return obj


async def llm_triage(llm, model: str, facts: dict) -> dict | None:
    """Single grounded Claude request; returns None on any error or malformed output."""
    if llm is None:
        return None
    prompt = ("Incident facts (JSON):\n" + json.dumps(facts, ensure_ascii=False)
              + "\n\nWrite the triage JSON now.")
    try:
        resp = await llm.beta.messages.create(
            model=model, max_tokens=1500, system=_SYSTEM,
            messages=[{"role": "user", "content": prompt}],
            output_config={"effort": "low"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        )
        text = "\n".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    except Exception:
        return None
    return _parse_llm_json(text)


async def triage_incident(incident: dict, events: list[dict], *, llm=None, model: str = "") -> dict:
    """Produce triage for one incident, preferring Claude and falling back to rules."""
    facts = collect_facts(incident, events)
    out = await llm_triage(llm, model, facts) if llm is not None else None
    if out is None:
        out = offline_triage(facts)
    out["facts"] = facts
    out["generated_at"] = time.time()
    return out
