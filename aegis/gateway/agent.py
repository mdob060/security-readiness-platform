"""AEGIS SOC Agent - the autonomous operator of the platform.

The agent watches the gateway, opens incidents, investigates them and runs the
response playbooks itself (contain the attacked edge, probe, recover, report).
An administrator can talk to it in Arabic or English.

Safety design (engineering guide, section 6.8 - "AI has no authority over
cryptographic decisions"):

* Verification is deterministic code in ``aegis.core``. The agent has **no tool**
  that can disable verification, add/remove trusted keys, edit the transparency
  log or change the freshness/rollback rules. Those operations simply do not
  exist in its tool registry, whatever the brain (rules or LLM) asks for.
* Every tool has a risk level. ``read`` tools always run; ``low`` tools run
  automatically unless autonomy is ``observe``; ``high`` tools need a human
  administrator's approval unless autonomy is ``autonomous``.
* Containment only touches *availability* (an edge's circuit breaker). Even a
  quarantined edge is still verified and still used as a last resort, so a
  wrong agent decision can cost latency, never integrity.
* Every action, approval request, approval and rejection is appended to the
  signed transparency log as an ``audit`` entry.

Two brains:

* ``rules`` - an offline, deterministic playbook/intent engine (always works).
* ``claude`` - optional: when the ``anthropic`` package is installed and an API
  credential is configured, chat goes through Claude with tool use. The model
  calls the *same* gated tools, so it gets no extra power.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import logging
import os
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from aegis.core.config_vaccine import PRESETS

log = logging.getLogger("aegis.agent")

READ, LOW, HIGH = "read", "low", "high"
AUTONOMY_LEVELS = ("observe", "assist", "autonomous")
DEFAULT_MODEL = "claude-opus-5-5"
PROBE_PATH = "/content/index.html"
ARABIC = re.compile(r"[؀-ۿ]")


# ---------------------------------------------------------------------------- tools
@dataclass
class Tool:
    name: str
    risk: str
    title_ar: str
    title_en: str
    description: str
    params: dict
    fn: Callable[..., Awaitable[dict]]
    required: tuple[str, ...] = ()
    dynamic_risk: Callable[[dict], str] | None = None

    def schema(self) -> dict:
        return {"type": "object", "properties": self.params, "required": list(self.required),
                "additionalProperties": False}

    def api_definition(self) -> dict:
        return {"name": self.name, "description": f"[risk: {self.risk}] {self.description}",
                "input_schema": self.schema(), "strict": True}

    def risk_for(self, args: dict) -> str:
        return self.dynamic_risk(args) if self.dynamic_risk else self.risk


def validate_args(tool: Tool, args: dict) -> dict:
    """Small strict validator for the flat schemas used by the tools."""
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    unknown = set(args) - set(tool.params)
    if unknown:
        raise ValueError(f"unknown argument(s): {', '.join(sorted(unknown))}")
    for name in tool.required:
        if name not in args:
            raise ValueError(f"missing argument: {name}")
    out = {}
    for name, value in args.items():
        spec = tool.params[name]
        t = spec.get("type")
        if t == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
            lo, hi = spec.get("minimum"), spec.get("maximum")
            if (lo is not None and value < lo) or (hi is not None and value > hi):
                raise ValueError(f"{name} must be between {lo} and {hi}")
        elif t == "string":
            if not isinstance(value, str) or len(value) > 500:
                raise ValueError(f"{name} must be a short string")
        elif t == "boolean" and not isinstance(value, bool):
            raise ValueError(f"{name} must be a boolean")
        if "enum" in spec and value not in spec["enum"]:
            raise ValueError(f"{name} must be one of {spec['enum']}")
        out[name] = value
    return out


# ---------------------------------------------------------------------------- records
_ids = itertools.count(1)


def _id(prefix: str) -> str:
    return f"{prefix}-{next(_ids):04d}"


@dataclass
class Incident:
    id: str
    kind: str
    severity: str
    title_ar: str
    title_en: str
    edge: str | None
    opened: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)
    status: str = "open"  # open | contained | awaiting_approval | resolved
    count: int = 1
    reasons: dict = field(default_factory=dict)
    timeline: list = field(default_factory=list)
    release_at: float | None = None

    def step(self, kind: str, text_ar: str, text_en: str, **data) -> None:
        self.updated = time.time()
        self.timeline.append({"ts": self.updated, "kind": kind, "ar": text_ar, "en": text_en, **data})
        del self.timeline[:-60]

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("id", "kind", "severity", "title_ar", "title_en", "edge",
                                              "opened", "updated", "status", "count", "reasons",
                                              "timeline", "release_at")}


# ---------------------------------------------------------------------------- agent
class SOCAgent:
    def __init__(self, gw, lab, *, audit: Callable[[dict], None], report: Callable[[], dict],
                 lab_mode: bool = True, autonomy: str | None = None, interval: float = 3.0,
                 quarantine_minutes: int = 5, llm: object | None = "env", model: str | None = None):
        self.gw, self.lab, self._audit, self._report = gw, lab, audit, report
        self.lab_mode = lab_mode
        self.autonomy = autonomy or os.environ.get("AEGIS_AGENT_AUTONOMY", "assist")
        if self.autonomy not in AUTONOMY_LEVELS:
            self.autonomy = "assist"
        self.enabled = os.environ.get("AEGIS_AGENT", "on").lower() not in ("0", "off", "false", "no")
        self.interval = interval
        self.quarantine_minutes = quarantine_minutes
        self.model = model or os.environ.get("AEGIS_AGENT_MODEL", DEFAULT_MODEL)
        self.llm = self._make_llm() if llm == "env" else llm
        self.llm_error: str | None = None
        self.incidents: dict[str, Incident] = {}
        self.pending: dict[str, dict] = {}
        self.actions: deque[dict] = deque(maxlen=300)
        self.chats: dict[str, deque] = {}
        self.llm_history: dict[str, list] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self.cursor = time.time()
        self.last_tick = 0.0
        self.last_anomaly_check = 0.0
        self.anomaly_seen = 0
        self.started = time.time()
        self.tools = {t.name: t for t in self._build_tools()}

    # ------------------------------------------------------------------ LLM setup
    @staticmethod
    def _make_llm():
        if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            return None
        try:
            import anthropic
        except ImportError:
            log.warning("ANTHROPIC_API_KEY is set but the 'anthropic' package is not installed")
            return None
        return anthropic.AsyncAnthropic()

    @property
    def brain(self) -> str:
        return "claude" if self.llm is not None else "rules"

    # ------------------------------------------------------------------ tool registry
    def _edge_names(self) -> list[str]:
        return [e.name for e in self.gw.edges]

    def _build_tools(self) -> list[Tool]:
        edges = self._edge_names()
        edge = {"type": "string", "enum": edges, "description": "edge (CDN provider) name"}
        tools = [
            Tool("get_status", READ, "قراءة حالة المنصة", "Read platform status",
                 "Current edges, circuit breakers, quarantines, trust store key ids, rollback guard, "
                 "transparency-log size/integrity and open incidents.", {}, self._t_status),
            Tool("list_recent_events", READ, "قراءة آخر الطلبات", "Read recent requests",
                 "The most recent verified/failed requests with every edge attempt and its rejection reason.",
                 {"limit": {"type": "integer", "minimum": 1, "maximum": 50}}, self._t_events),
            Tool("analyze_anomalies", READ, "تحليل الشذوذ", "Analyse anomalies",
                 "Run the advisory anomaly detector (IsolationForest) over recent traffic. Advisory only.",
                 {}, self._t_anomaly),
            Tool("verify_transparency_log", READ, "التحقق من سجل الشفافية", "Verify transparency log",
                 "Check the Merkle transparency log integrity and return the signed tree head.",
                 {}, self._t_log),
            Tool("list_incidents", READ, "عرض الحوادث", "List incidents",
                 "Incidents the agent opened, with their timelines and status.", {}, self._t_incidents),
            Tool("probe_edges", READ, "فحص المزوّدين", "Probe edges",
                 "Fetch a signed page through each edge separately and verify it (does not change any state).",
                 {"edge": edge}, self._t_probe),
            Tool("generate_report", READ, "إعداد تقرير", "Generate report",
                 "Build an incident and security posture summary for the administrator.", {}, self._t_report),
            Tool("run_security_scan", LOW, "فحص أمني بمحاكاة الهجمات", "Security scan (attack simulation)",
                 "Attack the gateway itself (auth bypass, SQL injection, XSS, CSRF, brute force, path traversal, "
                 "headers, secret disclosure) and report what held. Reports only; never patches code.",
                 {}, self._t_scan),
            Tool("isolate_edge", LOW, "عزل مزوّد", "Isolate an edge",
                 "Quarantine an edge (take it out of rotation) for N minutes. Availability-only: responses "
                 "are still verified and the edge stays a last resort. Isolating the last healthy edge is high risk.",
                 {"edge": edge, "minutes": {"type": "integer", "minimum": 1, "maximum": 120},
                  "reason": {"type": "string"}}, self._t_isolate, required=("edge",),
                 dynamic_risk=self._isolate_risk),
            Tool("release_edge", LOW, "إعادة مزوّد للخدمة", "Release an edge",
                 "End an edge's quarantine and close its circuit breaker.", {"edge": edge},
                 self._t_release, required=("edge",)),
            Tool("reset_circuit_breakers", LOW, "تصفير قواطع الدائرة", "Reset circuit breakers",
                 "Close every edge's circuit breaker (ends all quarantines).", {}, self._t_reset_breakers),
        ]
        if self.lab_mode:
            tools += [
                Tool("restore_lab_edges", HIGH, "استعادة المزوّدين في المختبر", "Restore lab edges",
                     "LAB: remove every injected attack/outage from the lab edges and reset breakers.",
                     {}, self._t_lab_reset),
                Tool("run_attack_scenarios", HIGH, "تشغيل سيناريوهات الهجوم", "Run attack scenarios",
                     "LAB: run the 15 committee attack scenarios (injects attacks into the lab edges).",
                     {}, self._t_scenarios),
                Tool("run_benchmark", HIGH, "قياس الأداء", "Run benchmark",
                     "LAB: measured latency benchmark (normal, tamper, outage).",
                     {"n": {"type": "integer", "minimum": 5, "maximum": 300}}, self._t_benchmark),
                Tool("deploy_config_preset", HIGH, "نشر إعدادات عبر Config Vaccine", "Deploy config preset",
                     "Deploy a configuration preset through the Config Vaccine pipeline (validate, canary, rollback).",
                     {"preset": {"type": "string", "enum": sorted(PRESETS)}}, self._t_deploy,
                     required=("preset",)),
            ]
        return tools

    def _healthy_edges(self, excluding: str | None = None) -> list[str]:
        return [e.name for e in self.gw.edges if e.name != excluding and e.breaker.current_state() != "open"]

    def _isolate_risk(self, args: dict) -> str:
        return LOW if self._healthy_edges(excluding=args.get("edge")) else HIGH

    # ------------------------------------------------------------------ tool implementations
    async def _t_status(self) -> dict:
        s = self.gw.status()
        return {
            "edges": [{"name": e["name"], "breaker": e["breaker"]["state"],
                       "reason": e["breaker"]["last_reason"], "reopens_in_s": e["breaker"]["reopens_in_s"],
                       "monitor_verdict": e["monitor_verdict"]} for e in s["edges"]],
            "trusted_keys": [{"kid": k["kid"], "status": k["status"]} for k in s["trust_store"]],
            "log": s["log"], "settings": s["settings"],
            "open_incidents": [i.id for i in self.incidents.values() if i.status != "resolved"],
            "autonomy": self.autonomy,
        }

    async def _t_events(self, limit: int = 10) -> dict:
        out = []
        for ev in list(self.gw.events)[:limit]:
            out.append({"ok": ev["ok"], "path": ev["path"], "edge": ev["edge"], "drill": ev.get("drill", False),
                        "attempts": [{"edge": a["edge"], "outcome": a["outcome"], "reason": a["reason"]}
                                     for a in ev["attempts"]]})
        return {"events": out}

    async def _t_anomaly(self) -> dict:
        r = await asyncio.to_thread(self.gw.anomaly.analyze)
        return {"model": r["model"], "samples": r["samples"], "summary": r["summary"],
                "findings": r["findings"][:8], "anomalies": len(r["anomalies"]), "advisory_only": True}

    async def _t_log(self) -> dict:
        sth = self.gw.log.signed_tree_head()
        return {"integrity_ok": self.gw.log.integrity_ok, "detail": self.gw.log.integrity_detail,
                "size": self.gw.log.size, "root": sth["root_hash"]}

    async def _t_incidents(self) -> dict:
        return {"incidents": [{"id": i.id, "status": i.status, "severity": i.severity, "title": i.title_en,
                               "edge": i.edge, "count": i.count, "reasons": i.reasons}
                              for i in sorted(self.incidents.values(), key=lambda x: -x.updated)[:20]]}

    async def _t_probe(self, edge: str | None = None) -> dict:
        names = [edge] if edge else self._edge_names()
        results = {}
        for name in names:
            out = await self.gw.fetch(PROBE_PATH, only=name, use_breaker=False, record=False)
            reason = next((a.reason for a in out.attempts if a.reason), "") if not out.ok else "ok"
            results[name] = {"verified": out.ok, "reason": reason, "ms": round(out.total_ms, 1)}
        return {"probes": results}

    async def _t_report(self) -> dict:
        r = self._report()
        inc = list(self.incidents.values())
        return {
            "generated_at": int(time.time()),
            "incidents_total": len(inc),
            "incidents_open": sum(1 for i in inc if i.status != "resolved"),
            "by_kind": {k: sum(1 for i in inc if i.kind == k) for k in {i.kind for i in inc}},
            "actions_taken": len(self.actions),
            "pending_approvals": len(self.pending),
            "log_size": r["status"]["log"]["size"], "log_integrity_ok": r["status"]["log"]["integrity_ok"],
            "scenarios": (f"{r['scenarios']['passed']}/{r['scenarios']['total']}" if r.get("scenarios") else None),
            "report_url": "/report",
        }

    async def _t_isolate(self, edge: str, minutes: int | None = None, reason: str = "") -> dict:
        minutes = minutes or self.quarantine_minutes
        self.gw.edge(edge).breaker.quarantine(minutes * 60, f"agent_quarantine:{reason or 'incident'}"[:120])
        return {"edge": edge, "quarantined_for_min": minutes,
                "note": "availability-only; responses are still verified"}

    async def _t_release(self, edge: str) -> dict:
        self.gw.edge(edge).breaker.reset()
        for i in self.incidents.values():
            if i.edge == edge and i.status in ("contained", "awaiting_approval"):
                i.release_at = None
        return {"edge": edge, "breaker": "closed"}

    async def _t_reset_breakers(self) -> dict:
        self.gw.reset_breakers()
        return {"breakers": "all closed"}

    async def _t_lab_reset(self) -> dict:
        out = await self.lab.reset()
        return {"edges": {k: ("ok" if "error" not in v else v["error"]) for k, v in out.items()}}

    async def _t_scenarios(self) -> dict:
        r = await self.lab.run_scenarios()
        self._report_store("scenarios", r)
        failed = [s["title"] for s in r["scenarios"] if not s["passed"]]
        return {"passed": r["passed"], "total": r["total"], "failed": failed}

    async def _t_benchmark(self, n: int = 30) -> dict:
        r = await self.lab.benchmark(n)
        self._report_store("benchmark", r)
        return {"n_per_scenario": r["n_per_scenario"],
                "median_ms": {k: v["latency_ms"]["median"] for k, v in r["scenarios"].items()
                              if isinstance(v, dict) and "latency_ms" in v},
                "availability": {k: v["availability"] for k, v in r["scenarios"].items()}}

    async def _t_deploy(self, preset: str) -> dict:
        r = await self.lab.deploy_config(json.dumps(PRESETS[preset]).encode())
        return {"deployed": r["deployed"], "rolled_back": r["rolled_back"],
                "timeline": [f"{t['stage']}: {'ok' if t['ok'] else 'FAIL'} {t['detail']}" for t in r["timeline"]]}

    report_store: Callable[[str, dict], None] | None = None
    scan_fn: Callable[[], Awaitable[dict]] | None = None

    async def _t_scan(self) -> dict:
        if self.scan_fn is None:
            return {"error": "scanner not available"}
        r = await self.scan_fn()
        return {"score": r["score"], "passed": r["passed"], "total": r["total"], "probes": r["probes"],
                "failed": [{"id": c["id"], "title": c["title_en"], "evidence": c["evidence"]}
                           for c in r["checks"] if not c["passed"]]}

    def _report_store(self, key: str, value: dict) -> None:
        if self.report_store:
            self.report_store(key, value)

    # ------------------------------------------------------------------ the gate
    def decide(self, tool: Tool, args: dict, actor: str) -> tuple[str, str]:
        """Return ("run" | "approval" | "deny", why)."""
        risk = tool.risk_for(args)
        if risk == READ:
            return "run", "read-only"
        if actor.startswith("viewer:"):
            return "deny", "viewers can only use read-only tools"
        if actor.startswith("admin:"):
            if risk == HIGH:
                return "approval", "high-risk action: needs one-click confirmation"
            return "run", "direct command from an administrator"
        if self.autonomy == "observe":
            return "approval", "autonomy=observe: every action needs approval"
        if risk == LOW or self.autonomy == "autonomous":
            return "run", f"risk={risk}, autonomy={self.autonomy}"
        return "approval", f"high-risk action under autonomy={self.autonomy}"

    async def execute(self, name: str, args: dict | None, *, actor: str, reason: str = "",
                      incident: Incident | None = None, approved_by: str | None = None) -> dict:
        tool = self.tools.get(name)
        if tool is None:
            return {"status": "error", "error": f"no such tool '{name}' (the agent cannot do that)"}
        try:
            args = validate_args(tool, args or {})
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}
        risk = tool.risk_for(args)
        if approved_by is None:
            verdict, why = self.decide(tool, args, actor)
            if verdict == "deny":
                return {"status": "denied", "reason": why}
            if verdict == "approval":
                return self._request_approval(tool, args, actor, reason or why, incident)
        t0 = time.perf_counter()
        try:
            result = await tool.fn(**args)
            status = "done"
        except Exception as exc:  # report the failure to the brain instead of crashing the loop
            log.exception("agent tool %s failed", name)
            result, status = {"error": f"{type(exc).__name__}: {exc}"}, "error"
        rec = {"id": _id("act"), "ts": time.time(), "tool": name, "title_ar": tool.title_ar,
               "title_en": tool.title_en, "args": args, "risk": risk, "actor": actor,
               "approved_by": approved_by, "reason": reason, "status": status,
               "ms": round((time.perf_counter() - t0) * 1000, 1),
               "incident": incident.id if incident else None}
        self.actions.appendleft(rec)
        if risk != READ:
            self._audit({"event": "agent_action", "tool": name, "args": args, "risk": risk, "actor": actor,
                         "approved_by": approved_by or "-", "status": status, "reason": reason[:200]})
        return {"status": status, "result": result}

    def _request_approval(self, tool: Tool, args: dict, actor: str, reason: str,
                          incident: Incident | None) -> dict:
        for p in self.pending.values():  # do not queue the same request twice
            if p["tool"] == tool.name and p["args"] == args:
                return {"status": "pending_approval", "approval_id": p["id"],
                        "message": "already waiting for an administrator"}
        pid = _id("apr")
        self.pending[pid] = {"id": pid, "ts": time.time(), "tool": tool.name, "title_ar": tool.title_ar,
                             "title_en": tool.title_en, "args": args, "risk": tool.risk_for(args),
                             "actor": actor, "reason": reason, "incident": incident.id if incident else None}
        self._audit({"event": "agent_approval_requested", "tool": tool.name, "args": args, "actor": actor,
                     "approval_id": pid})
        if incident:
            incident.status = "awaiting_approval"
            incident.step("approval", f"بانتظار موافقة المسؤول على: {tool.title_ar}",
                          f"Waiting for administrator approval: {tool.title_en}", approval_id=pid)
        return {"status": "pending_approval", "approval_id": pid,
                "message": "queued; an administrator must approve it in the Agent page"}

    async def approve(self, pid: str, user: str) -> dict:
        p = self.pending.pop(pid, None)
        if p is None:
            raise KeyError(pid)
        inc = self.incidents.get(p["incident"]) if p["incident"] else None
        res = await self.execute(p["tool"], p["args"], actor=p["actor"], reason=p["reason"],
                                 incident=inc, approved_by=user)
        if inc:
            inc.step("action", f"وافق {user} ونُفِّذ: {p['title_ar']}", f"{user} approved and it ran: {p['title_en']}",
                     result=res.get("status"))
            if inc.status == "awaiting_approval":
                inc.status = "contained" if res.get("status") == "done" else "open"
        return res

    def reject(self, pid: str, user: str) -> dict:
        p = self.pending.pop(pid, None)
        if p is None:
            raise KeyError(pid)
        self._audit({"event": "agent_approval_rejected", "tool": p["tool"], "args": p["args"],
                     "approval_id": pid, "by": user})
        inc = self.incidents.get(p["incident"]) if p["incident"] else None
        if inc:
            inc.step("note", f"رفض {user} الإجراء: {p['title_ar']}", f"{user} rejected: {p['title_en']}")
            if inc.status == "awaiting_approval":
                inc.status = "open"
        return {"status": "rejected"}

    def set_autonomy(self, level: str, user: str) -> None:
        if level not in AUTONOMY_LEVELS:
            raise ValueError(f"autonomy must be one of {AUTONOMY_LEVELS}")
        self.autonomy = level
        self._audit({"event": "agent_autonomy_changed", "level": level, "by": user})

    # ------------------------------------------------------------------ monitoring loop
    async def run_forever(self) -> None:
        while True:
            try:
                if self.enabled:
                    await self.tick()
            except Exception:
                log.exception("agent tick failed")
            await asyncio.sleep(self.interval)

    def _open_incident(self, kind: str, edge: str | None, severity: str, title_ar: str, title_en: str) -> tuple[Incident, bool]:
        now = time.time()
        for inc in self.incidents.values():
            if inc.kind == kind and inc.edge == edge and inc.status != "resolved" and now - inc.updated < 900:
                return inc, False
        inc = Incident(_id("inc"), kind, severity, title_ar, title_en, edge)
        self.incidents[inc.id] = inc
        if len(self.incidents) > 100:
            for old in sorted(self.incidents.values(), key=lambda i: i.updated)[:-100]:
                self.incidents.pop(old.id, None)
        self._audit({"event": "agent_incident_opened", "incident": inc.id, "kind": kind, "edge": edge or "-",
                     "severity": severity})
        return inc, True

    async def tick(self) -> None:
        self.last_tick = time.time()
        events = [ev for ev in self.gw.events if ev["ts"] > self.cursor]
        if events:
            self.cursor = max(ev["ts"] for ev in events)
        if self.gw.drill:
            return  # the lab is attacking itself on purpose
        events = [ev for ev in events if not ev.get("drill")]
        rejected: dict[str, dict] = {}
        failed = []
        for ev in events:
            for a in ev["attempts"]:
                if a["outcome"] == "rejected":
                    r = rejected.setdefault(a["edge"], {})
                    r[a["reason"]] = r.get(a["reason"], 0) + 1
            if not ev["ok"]:
                failed.append(ev)
        for edge, reasons in rejected.items():
            await self._integrity_playbook(edge, reasons)
        if failed:
            await self._fail_closed_playbook(failed)
        if not self.gw.log.integrity_ok:
            inc, new = self._open_incident("log_integrity", None, "critical", "خلل في سلامة سجل الشفافية",
                                           "Transparency log integrity failure")
            if new:
                inc.step("detect", f"فشل التحقق من سجل الشفافية: {self.gw.log.integrity_detail}",
                         f"Log integrity check failed: {self.gw.log.integrity_detail}")
                inc.step("note", "لا يوجد إجراء آلي: يتطلب تحقيقاً بشرياً (السجل للإضافة فقط).",
                         "No automated action: needs human forensics (the log is append-only).")
        await self._recovery_checks()
        if time.time() - self.last_anomaly_check > 60:
            await self._anomaly_watch()

    async def _integrity_playbook(self, edge: str, reasons: dict) -> None:
        n = sum(reasons.values())
        inc, new = self._open_incident("integrity", edge, "critical", f"محتوى مزوّر من المزوّد {edge}",
                                       f"Forged content from edge {edge}")
        if not new:
            inc.count += n
            for k, v in reasons.items():
                inc.reasons[k] = inc.reasons.get(k, 0) + v
            inc.step("detect", f"{n} رفض إضافي من {edge}", f"{n} more rejection(s) from {edge}")
            if inc.status == "contained":
                return
        else:
            inc.count, inc.reasons = n, dict(reasons)
            why = ", ".join(f"{k}×{v}" for k, v in reasons.items())
            inc.step("detect", f"رفض التحقق الحتمي {n} استجابة من {edge} ({why}). لم يصل أي محتوى مزوّر للمستخدم.",
                     f"Deterministic verification rejected {n} response(s) from {edge} ({why}). "
                     "No forged byte reached a user.")
        if inc.status == "awaiting_approval":
            return
        res = await self.execute("isolate_edge", {"edge": edge, "minutes": self.quarantine_minutes,
                                                  "reason": f"{inc.id} forged content"},
                                 actor="agent", reason=f"{inc.id}: contain forged-content source", incident=inc)
        if res["status"] == "done":
            inc.status = "contained"
            inc.release_at = time.time() + self.quarantine_minutes * 60
            inc.step("action", f"عزلتُ {edge} لمدة {self.quarantine_minutes} دقائق (يبقى التحقق فعالاً).",
                     f"Isolated {edge} for {self.quarantine_minutes} min (verification stays on).")
            probe = await self.execute("probe_edges", {}, actor="agent", incident=inc)
            ok = [k for k, v in probe["result"]["probes"].items() if v["verified"]]
            inc.step("verify", f"الفحص: المزوّدون السليمون الآن: {', '.join(ok) or 'لا أحد'}",
                     f"Probe: edges serving verified content now: {', '.join(ok) or 'none'}")

    async def _fail_closed_playbook(self, failed: list[dict]) -> None:
        inc, new = self._open_incident("fail_closed", None, "critical", "رفض الخدمة لعدم وجود استجابة موثّقة (502)",
                                       "Fail-closed: no verified response (502)")
        if not new:
            inc.count += len(failed)
            if inc.status in ("awaiting_approval", "contained"):
                return
        else:
            inc.count = len(failed)
        paths = sorted({ev["path"] for ev in failed})
        inc.step("detect", f"{len(failed)} طلب رُفض بأمان (fail-closed): {', '.join(paths[:3])}",
                 f"{len(failed)} request(s) failed closed: {', '.join(paths[:3])}")
        probe = await self.execute("probe_edges", {}, actor="agent", incident=inc)
        healthy = [k for k, v in probe["result"]["probes"].items() if v["verified"]]
        if healthy:
            inc.step("verify", f"المزوّدون {', '.join(healthy)} يعملون الآن؛ أعدتُ ضبط القواطع.",
                     f"{', '.join(healthy)} verify fine now; resetting breakers.")
            for name in healthy:
                if self.gw.edge(name).breaker.last_reason.startswith("agent_quarantine"):
                    continue
                self.gw.edge(name).breaker.reset()
            inc.status = "resolved"
            inc.step("resolve", "تمت الاستعادة تلقائياً.", "Recovered automatically.")
        elif self.lab_mode:
            inc.step("analyze", "كل المزوّدين يفشلون في التحقق. الحل: استعادة المزوّدين في المختبر.",
                     "Every edge fails verification. Remedy: restore the lab edges.")
            await self.execute("restore_lab_edges", {}, actor="agent", reason=f"{inc.id}: all edges failing",
                               incident=inc)
        else:
            inc.step("analyze", "كل المزوّدين يفشلون في التحقق - يجب التواصل مع مزوّدي CDN.",
                     "All edges fail verification - escalate to the CDN providers.")

    async def _recovery_checks(self) -> None:
        now = time.time()
        for inc in list(self.incidents.values()):
            if inc.status != "contained" or not inc.edge or inc.release_at is None or now < inc.release_at:
                continue
            probe = await self.execute("probe_edges", {"edge": inc.edge}, actor="agent", incident=inc)
            p = probe["result"]["probes"][inc.edge]
            if p["verified"]:
                await self.execute("release_edge", {"edge": inc.edge}, actor="agent",
                                   reason=f"{inc.id}: probe verified", incident=inc)
                inc.status = "resolved"
                inc.step("resolve", f"انتهت مدة العزل وفحص {inc.edge} سليم؛ أعدتُه للخدمة.",
                         f"Quarantine over and {inc.edge} verifies again; released it.")
            else:
                await self.execute("isolate_edge", {"edge": inc.edge, "minutes": self.quarantine_minutes,
                                                    "reason": f"{inc.id} still forging"},
                                   actor="agent", reason=f"{inc.id}: still failing", incident=inc)
                inc.release_at = now + self.quarantine_minutes * 60
                inc.step("action", f"{inc.edge} ما زال يفشل ({p['reason']}); مددتُ العزل.",
                         f"{inc.edge} still fails ({p['reason']}); extended the quarantine.")

    async def _anomaly_watch(self) -> None:
        self.last_anomaly_check = time.time()
        r = await asyncio.to_thread(self.gw.anomaly.analyze)
        n = len(r.get("anomalies", []))
        if n and n > self.anomaly_seen:
            inc, _ = self._open_incident("anomaly", None, "info", "نمط حركة غير معتاد (استشاري)",
                                         "Unusual traffic pattern (advisory)")
            inc.count = n
            inc.step("detect", f"كاشف الشذوذ ({r['model']}) أشار إلى {n} طلب غير معتاد. استشاري فقط - لا إجراء.",
                     f"Anomaly detector ({r['model']}) flagged {n} request(s). Advisory only - no action.")
        self.anomaly_seen = n

    # ------------------------------------------------------------------ chat
    def _lock(self, user: str) -> asyncio.Lock:
        return self._locks.setdefault(user, asyncio.Lock())

    def history(self, user: str) -> list:
        return list(self.chats.get(user, []))

    def _remember(self, user: str, role: str, text: str, actions: list | None = None) -> None:
        self.chats.setdefault(user, deque(maxlen=60)).append(
            {"ts": time.time(), "role": role, "text": text, "actions": actions or []})

    def clear_chat(self, user: str) -> None:
        self.chats.pop(user, None)
        self.llm_history.pop(user, None)

    async def chat(self, message: str, *, user: str, role: str) -> dict:
        message = message.strip()[:2000]
        actor = f"{'admin' if role == 'admin' else 'viewer'}:{user}"
        async with self._lock(user):
            self._remember(user, "user", message)
            reply, actions, brain = None, [], "rules"
            if self.llm is not None:
                try:
                    reply, actions = await self._chat_llm(message, user=user, actor=actor)
                    brain, self.llm_error = "claude", None
                except Exception as exc:
                    self.llm_error = f"{type(exc).__name__}: {str(exc)[:200]}"
                    log.warning("Claude unavailable, falling back to rules: %s", self.llm_error)
            if reply is None:
                reply, actions = await self._chat_rules(message, actor=actor)
                if self.llm is not None and self.llm_error:
                    reply = ("(تعذّر الوصول إلى Claude - أجبتُ بمحرك القواعد المحلي)\n" if ARABIC.search(message)
                             else "(Claude unreachable - answered with the local rules engine)\n") + reply
            self._remember(user, "agent", reply, actions)
            return {"reply": reply, "actions": actions, "brain": brain}

    # ---- offline rules brain
    INTENTS = [
        ("help", r"help|مساعد|ماذا تستطيع|وش تقدر|شو تقدر|قدرات|أوامر|اوامر"),
        ("run_security_scan", r"security scan|pentest|vulnerab|ثغر|فحص أمني|افحص الأمان|اختبار اختراق|اختراق"),
        ("release_edge", r"release|unisolate|فك|إلغاء العزل|الغاء العزل|ارجع|أرجع|أعد .*للخدمة"),
        ("isolate_edge", r"isolate|quarantine|اعزل|عزل"),
        ("reset_circuit_breakers", r"breaker|قاطع|قواطع|صفر|صفّر"),
        ("restore_lab_edges", r"restore|reset lab|استعد|استعادة|أصلح|اصلح|إصلاح"),
        ("run_attack_scenarios", r"scenario|attack test|سيناريو|اختبار|اختبر|هاجم"),
        ("run_benchmark", r"benchmark|performance|latency|قياس|أداء|اداء|سرعة"),
        ("generate_report", r"report|summary|تقرير|ملخص"),
        ("analyze_anomalies", r"anomal|شذوذ|غير معتاد|غريب"),
        ("verify_transparency_log", r"log|merkle|سجل|الشفافية"),
        ("list_incidents", r"incident|attack|threat|حادث|حوادث|هجوم|هجمات|تهديد"),
        ("probe_edges", r"probe|check|scan|افحص|فحص|تحقق"),
        ("get_status", r"status|state|health|حالة|الحالة|الوضع|وضع|كيف"),
    ]

    async def _chat_rules(self, message: str, *, actor: str) -> tuple[str, list]:
        ar = bool(ARABIC.search(message)) or not re.search(r"[a-zA-Z]", message)
        low = message.lower()
        intent = next((name for name, rx in self.INTENTS if re.search(rx, low)), None)
        if intent is None or intent == "help":
            return self._help(ar), []
        if intent not in self.tools:
            return ("هذه العملية متاحة في وضع المختبر فقط." if ar else "That operation exists in lab mode only."), []
        args: dict = {}
        if intent in ("isolate_edge", "release_edge", "probe_edges"):
            edge = next((e for e in self._edge_names() if e in low or e.split("-")[-1] == low.split()[-1]), None)
            if edge is None and intent != "probe_edges":
                names = "، ".join(self._edge_names())
                return (f"حدّد المزوّد، مثلاً: «اعزل {self._edge_names()[0]}». المتاح: {names}" if ar
                        else f"Which edge? e.g. 'isolate {self._edge_names()[0]}'. Available: {names}"), []
            if edge:
                args["edge"] = edge
        if intent == "isolate_edge":
            m = re.search(r"(\d+)\s*(min|دق)", low)
            args["minutes"] = int(m.group(1)) if m else self.quarantine_minutes
            args["reason"] = "requested in chat"
        if intent == "run_benchmark":
            args["n"] = 20
        res = await self.execute(intent, args, actor=actor, reason="chat request")
        tool = self.tools[intent]
        action = {"tool": intent, "title": tool.title_ar if ar else tool.title_en, "args": args, "status": res["status"]}
        return self._describe(intent, res, ar), [action]

    def _help(self, ar: bool) -> str:
        if ar:
            lines = ["أنا وكيل AEGIS الأمني. أراقب المنصة باستمرار وأستجيب للحوادث بنفسي. يمكنك أن تطلب مني:"]
            examples = {"get_status": "«ما حالة المنصة؟»", "list_incidents": "«هل هناك هجمات؟»",
                        "probe_edges": "«افحص المزوّدين»", "isolate_edge": "«اعزل edge-a لمدة 10 دقائق»",
                        "release_edge": "«فك عزل edge-a»", "analyze_anomalies": "«حلّل الشذوذ»",
                        "verify_transparency_log": "«تحقق من السجل»", "generate_report": "«أعطني تقريراً»",
                        "run_security_scan": "«افحص الثغرات»",
                        "run_attack_scenarios": "«شغّل سيناريوهات الهجوم»", "restore_lab_edges": "«استعد المزوّدين»"}
        else:
            lines = ["I am the AEGIS security agent. I watch the platform and respond to incidents myself. Try:"]
            examples = {"get_status": "'status'", "list_incidents": "'any attacks?'", "probe_edges": "'probe edges'",
                        "isolate_edge": "'isolate edge-a 10 min'", "release_edge": "'release edge-a'",
                        "analyze_anomalies": "'analyse anomalies'", "verify_transparency_log": "'check the log'",
                        "generate_report": "'report'", "run_security_scan": "'security scan'",
                        "run_attack_scenarios": "'run scenarios'",
                        "restore_lab_edges": "'restore lab'"}
        for name, ex in examples.items():
            if name in self.tools:
                t = self.tools[name]
                lines.append(f"• {t.title_ar if ar else t.title_en} [{t.risk}] - {ex}")
        lines.append("لا أستطيع تعطيل التحقق التشفيري أو تعديل المفاتيح الموثوقة - هذا مقصود بالتصميم." if ar
                     else "I cannot disable cryptographic verification or change trusted keys - by design.")
        return "\n".join(lines)

    def _describe(self, intent: str, res: dict, ar: bool) -> str:
        st = res["status"]
        if st == "denied":
            return ("رُفض: " if ar else "Denied: ") + res["reason"]
        if st == "pending_approval":
            return (f"هذا إجراء عالي الخطورة؛ أضفتُه لقائمة الموافقات ({res['approval_id']}). اضغط «موافقة» لتنفيذه."
                    if ar else f"High-risk action queued for approval ({res['approval_id']}). Click Approve to run it.")
        if st == "error":
            return ("حدث خطأ: " if ar else "Error: ") + json.dumps(res.get("error") or res.get("result"), ensure_ascii=False)
        r = res["result"]
        if intent == "get_status":
            edges = "، ".join(f"{e['name']}: {e['breaker']}" for e in r["edges"])
            if ar:
                return (f"الحالة: المزوّدون ← {edges}. سجل الشفافية: {r['log']['size']} مدخل، السلامة "
                        f"{'سليمة' if r['log']['integrity_ok'] else 'فيها خلل!'}. الحوادث المفتوحة: "
                        f"{len(r['open_incidents'])}. مستوى الاستقلالية: {r['autonomy']}.")
            return (f"Status: edges → {edges}. Log: {r['log']['size']} entries, integrity "
                    f"{'OK' if r['log']['integrity_ok'] else 'BROKEN'}. Open incidents: {len(r['open_incidents'])}. "
                    f"Autonomy: {r['autonomy']}.")
        if intent == "list_incidents":
            inc = r["incidents"]
            if not inc:
                return "لا توجد حوادث مسجلة. كل شيء هادئ." if ar else "No incidents recorded. All quiet."
            rows = [f"• {i['id']} [{i['severity']}] {self.incidents[i['id']].title_ar if ar else i['title']} - {i['status']}"
                    for i in inc[:8]]
            return ("الحوادث:\n" if ar else "Incidents:\n") + "\n".join(rows)
        if intent == "probe_edges":
            rows = [f"• {k}: {'✔ موثّق' if v['verified'] else '✘ ' + v['reason']} ({v['ms']} ms)" if ar
                    else f"• {k}: {'✔ verified' if v['verified'] else '✘ ' + v['reason']} ({v['ms']} ms)"
                    for k, v in r["probes"].items()]
            return ("نتيجة الفحص:\n" if ar else "Probe results:\n") + "\n".join(rows)
        if intent == "isolate_edge":
            return (f"تم عزل {r['edge']} لمدة {r['quarantined_for_min']} دقيقة. التحقق مستمر على كل استجابة."
                    if ar else f"{r['edge']} isolated for {r['quarantined_for_min']} min. Verification continues.")
        if intent == "release_edge":
            return f"أُعيد {r['edge']} إلى الخدمة." if ar else f"{r['edge']} released."
        if intent == "reset_circuit_breakers":
            return "صُفّرت جميع قواطع الدائرة." if ar else "All circuit breakers reset."
        if intent == "verify_transparency_log":
            ok = r["integrity_ok"]
            return (f"سجل الشفافية: {r['size']} مدخل، السلامة {'سليمة ✔' if ok else 'فيها خلل ✘'}." if ar
                    else f"Transparency log: {r['size']} entries, integrity {'OK ✔' if ok else 'BROKEN ✘'}.")
        if intent == "analyze_anomalies":
            f = "\n".join(f"• [{x['severity']}] {x['title']}: {x['evidence']}" for x in r["findings"][:5])
            return (f"تحليل الشذوذ ({r['model']}, {r['samples']} عينة) - استشاري فقط:\n{r['summary']}\n{f}" if ar
                    else f"Anomaly analysis ({r['model']}, {r['samples']} samples) - advisory:\n{r['summary']}\n{f}")
        if intent == "run_security_scan":
            if "error" in r:
                return r["error"]
            head = (f"الفحص الأمني: {r['passed']}/{r['total']} اختبار صمد، الدرجة {r['score']}/100 ({r['probes']} محاولة هجوم)."
                    if ar else f"Security scan: {r['passed']}/{r['total']} checks held, score {r['score']}/100 "
                               f"({r['probes']} attack probes).")
            if not r["failed"]:
                return head + ("\nلم تُكتشف ثغرات. التفاصيل في صفحة «الفحص الأمني»." if ar
                               else "\nNo vulnerability found. Details on the Security scan page.")
            return head + "\n" + "\n".join(f"✘ {f['title']}: {'; '.join(f['evidence'])}" for f in r["failed"])
        if intent == "generate_report":
            return (f"التقرير: {r['incidents_total']} حادثة ({r['incidents_open']} مفتوحة)، {r['actions_taken']} إجراء "
                    f"نفّذته، {r['pending_approvals']} بانتظار الموافقة. السجل: {r['log_size']} مدخل. "
                    f"السيناريوهات: {r['scenarios'] or 'لم تُشغّل بعد'}. التقرير الكامل للطباعة: /report" if ar
                    else f"Report: {r['incidents_total']} incidents ({r['incidents_open']} open), "
                         f"{r['actions_taken']} actions, {r['pending_approvals']} pending. Log {r['log_size']} entries. "
                         f"Scenarios: {r['scenarios'] or 'not run yet'}. Printable report: /report")
        if intent == "run_attack_scenarios":
            return (f"نجح {r['passed']} من {r['total']} سيناريو." if ar else f"{r['passed']}/{r['total']} scenarios passed.") + \
                (("\nفشل: " if ar else "\nFailed: ") + ", ".join(r["failed"]) if r["failed"] else "")
        return json.dumps(r, ensure_ascii=False)[:1500]

    # ---- Claude brain (Messages API, manual tool loop so approvals stay in our gate)
    SYSTEM = (
        "You are the AEGIS SOC agent, the operator of a zero-trust multi-CDN security gateway "
        "(graduation project). Every response from the CDN edges is verified with Ed25519 signatures and "
        "SHA-256 content digests by deterministic code; forged content is rejected and logged in a "
        "Merkle transparency log.\n"
        "Your job: watch the platform, investigate incidents and run response actions with your tools, "
        "then explain what you found and did, briefly and concretely.\n"
        "Rules you cannot change: you have no authority over cryptographic verification, trusted keys or "
        "the transparency log; the tools you have are the only actions that exist. Containment "
        "(isolating an edge) affects availability only. Tools marked [risk: high] may come back as "
        "pending_approval - then tell the user an administrator must approve it on the Agent page; do not "
        "retry it. A 'denied' result means the user's role does not allow it.\n"
        "Reply in the user's language (Arabic or English). Use numbers from tool results; never invent "
        "measurements. Keep answers short: a few sentences or a short list."
    )

    async def _chat_llm(self, message: str, *, user: str, actor: str) -> tuple[str, list]:
        msgs = self.llm_history.setdefault(user, [])
        if len(msgs) > 40:  # start a fresh conversation rather than editing history
            msgs.clear()
        msgs.append({"role": "user", "content": message})
        tools = [t.api_definition() for t in self.tools.values()]
        actions: list[dict] = []
        for _ in range(8):
            resp = await self.llm.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                system=self.SYSTEM,
                tools=tools,
                messages=msgs,
                output_config={"effort": "medium"},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
            msgs.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason == "refusal":
                return ("لا أستطيع المساعدة في هذا الطلب." if ARABIC.search(message)
                        else "I can't help with that request."), actions
            if resp.stop_reason != "tool_use":
                text = "\n".join(b.text for b in resp.content if b.type == "text").strip()
                return text or "…", actions
            results = []
            for block in resp.content:
                if block.type != "tool_use":
                    continue
                res = await self.execute(block.name, block.input if isinstance(block.input, dict) else {},
                                         actor=actor, reason="requested via Claude chat")
                t = self.tools.get(block.name)
                actions.append({"tool": block.name, "title": t.title_ar if t else block.name,
                                "args": block.input, "status": res["status"]})
                results.append({"type": "tool_result", "tool_use_id": block.id,
                                "content": json.dumps(res, ensure_ascii=False, default=str)[:12000],
                                "is_error": res["status"] == "error"})
            msgs.append({"role": "user", "content": results})
        return ("توقفتُ بعد عدة خطوات؛ اطلب مني المتابعة." if ARABIC.search(message)
                else "Stopped after several steps; ask me to continue."), actions

    # ------------------------------------------------------------------ views
    def state(self) -> dict:
        return {
            "enabled": self.enabled, "autonomy": self.autonomy, "levels": AUTONOMY_LEVELS,
            "brain": self.brain, "model": self.model if self.llm is not None else None,
            "llm_error": self.llm_error, "last_tick": self.last_tick, "started": self.started,
            "interval_s": self.interval, "quarantine_minutes": self.quarantine_minutes,
            "incidents": [i.as_dict() for i in sorted(self.incidents.values(), key=lambda x: -x.updated)[:50]],
            "pending": sorted(self.pending.values(), key=lambda p: -p["ts"]),
            "actions": list(self.actions)[:60],
            "tools": [{"name": t.name, "risk": t.risk, "title_ar": t.title_ar, "title_en": t.title_en,
                       "description": t.description} for t in self.tools.values()],
            "forbidden": ["disable signature verification", "add/remove trusted keys",
                          "edit or truncate the transparency log", "relax freshness / rollback rules"],
        }

