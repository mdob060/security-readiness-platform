"""AEGIS SOC Agent - the AI operator of the platform.

It watches every tenant, opens incidents, runs response playbooks (block an
attacking IP, virtual-patch a vulnerability, quarantine a tampering CDN edge,
track gateway failovers) and answers analysts in Arabic or English.

Safety design (guide section 6.8 - "AI has no authority over cryptographic
decisions"):

* Verification, trusted keys and the transparency log are deterministic code
  with **no tool** in the agent's registry - whatever the brain asks for.
* Every tool has a risk level: ``read`` always runs; ``low`` (reversible:
  block an IP for N minutes, virtual patch, quarantine an edge) runs on its own
  unless autonomy is ``observe``; ``high`` (WAF mode, chaos drills,
  experiments) needs an administrator's approval unless autonomy is
  ``autonomous``.
* The agent acts with the caller's tenant scope and role: a viewer's chat can
  only read, an analyst's chat cannot run high-risk tools, and nobody reaches
  another organisation's data.
* Every action, approval and rejection is written to the database and to the
  signed transparency log.
* Only the cluster leader runs the playbooks, so actions never run twice.

Two brains: ``rules`` (offline, deterministic, always available) and
``claude`` (optional, when ANTHROPIC_API_KEY is set; same gated tools).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from sqlalchemy import select

from aegis.db.models import (
    AgentAction,
    Asset,
    ChatMessage,
    Event,
    Finding,
    Incident,
    IpBlock,
    Organization,
    ProtectedApp,
    Scan,
    Setting,
)
from aegis.core import soar
from aegis.platform.intel import SEVERITY_ORDER
from aegis.platform.security import RANK

log = logging.getLogger("aegis.agent")

READ, LOW, HIGH = "read", "low", "high"
AUTONOMY_LEVELS = ("observe", "assist", "autonomous")
DEFAULT_MODEL = "claude-opus-5-5"
ARABIC = re.compile(r"[؀-ۿ]")
BURST_THRESHOLD = 8  # WAF blocks from one IP within 60 s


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
    lab_only: bool = False

    def schema(self) -> dict:
        return {"type": "object", "properties": self.params, "required": list(self.required),
                "additionalProperties": False}

    def api_definition(self) -> dict:
        return {"name": self.name, "description": f"[risk: {self.risk}] {self.description}",
                "input_schema": self.schema(), "strict": True}


@dataclass
class Ctx:
    actor: str
    rank: int  # RANK of the caller's role (agent itself = superadmin)
    org_id: int | None  # None = every tenant (superadmin / agent)


AGENT_CTX = Ctx("agent", RANK["superadmin"], None)


def validate_args(tool: Tool, args: dict) -> dict:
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
        elif t == "string" and (not isinstance(value, str) or len(value) > 300):
            raise ValueError(f"{name} must be a short string")
        elif t == "boolean" and not isinstance(value, bool):
            raise ValueError(f"{name} must be a boolean")
        if "enum" in spec and value not in spec["enum"]:
            raise ValueError(f"{name} must be one of {spec['enum']}")
        out[name] = value
    return out


class SOCAgent:
    def __init__(self, node, cdn, platform, *, llm: object | None = "env", model: str | None = None):
        self.node, self.cdn, self.p = node, cdn, platform
        self.db = node.db
        self.lab_mode = node.cfg.lab_mode
        self.default_autonomy = os.environ.get("AEGIS_AGENT_AUTONOMY", "assist")
        if self.default_autonomy not in AUTONOMY_LEVELS:
            self.default_autonomy = "assist"
        self.model = model or os.environ.get("AEGIS_AGENT_MODEL", DEFAULT_MODEL)
        self.llm = self._make_llm() if llm == "env" else llm
        self.llm_error: str | None = None
        self.llm_history: dict[int, list] = {}
        self._locks: dict[int, asyncio.Lock] = {}
        self.cursor = time.time() - 5
        self.last_tick = 0.0
        self.tools = {t.name: t for t in self._build_tools()}

    @staticmethod
    def _make_llm():
        if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            return None
        try:
            import anthropic
        except ImportError:
            return None
        return anthropic.AsyncAnthropic()

    @property
    def brain(self) -> str:
        return "claude" if self.llm is not None else "rules"

    async def autonomy(self) -> str:
        async with self.db.sessions() as s:
            row = await s.get(Setting, "agent:autonomy")
        lvl = (row.value or {}).get("level") if row else None
        return lvl if lvl in AUTONOMY_LEVELS else self.default_autonomy

    async def set_autonomy(self, level: str, ctx: Ctx) -> None:
        if level not in AUTONOMY_LEVELS:
            raise ValueError("bad level")
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                row = await s.get(Setting, "agent:autonomy")
                if row:
                    row.value = {"level": level}
                else:
                    s.add(Setting(key="agent:autonomy", value={"level": level}))
        await self.node.audit(ctx.actor, "agent_autonomy", level=level)

    # ------------------------------------------------------------------ tools
    def _build_tools(self) -> list[Tool]:
        S = {"type": "string"}
        tools = [
            Tool("get_overview", READ, "نظرة عامة على المنصة", "Platform overview",
                 "KPIs: requests, blocked attacks, open incidents, open findings by severity, gateway cluster "
                 "health and the CDN edges, for the caller's scope.", {}, self.t_overview),
            Tool("cluster_status", READ, "حالة مجموعة البوابات", "Gateway cluster status",
                 "The 3+ gateway nodes: priority (active/standby), health, which node serves traffic, leader "
                 "and fencing term.", {}, self.t_cluster),
            Tool("list_events", READ, "آخر الأحداث الأمنية", "Recent security events",
                 "Latest WAF blocks, failovers, scans and other security events.",
                 {"limit": {"type": "integer", "minimum": 1, "maximum": 50},
                  "kind": {"type": "string", "description": "optional filter, e.g. waf, failover, scan, auth"}},
                 self.t_events),
            Tool("list_incidents", READ, "عرض الحوادث", "List incidents", "Open and recent incidents with timelines.",
                 {}, self.t_incidents),
            Tool("list_findings", READ, "الثغرات المكتشفة", "Vulnerability findings",
                 "Vulnerabilities found by scans with severity, CVSS, CWE and status (open/patched/mitigated/fixed).",
                 {"status": {"type": "string", "enum": ["open", "patched", "mitigated", "fixed", "all"]}},
                 self.t_findings),
            Tool("list_targets", READ, "الأصول والتطبيقات", "Apps and assets",
                 "Protected web applications and network assets that may be scanned.", {}, self.t_targets),
            Tool("verify_audit_log", READ, "التحقق من سجل التدقيق", "Verify the audit log",
                 "Recompute every Merkle leaf and check every signed checkpoint of the transparency log.",
                 {}, self.t_verify_log),
            Tool("cdn_status", READ, "حالة مزودي CDN", "CDN edge status",
                 "Edges, circuit breakers, BFT verdicts and the trust store.", {}, self.t_cdn),
            Tool("start_scan", LOW, "بدء فحص ثغرات", "Start a vulnerability scan",
                 "Scan a registered app (through the gateway or direct) or a network asset.",
                 {"target": {**S, "description": "app slug/name or asset name/host"},
                  "route": {"type": "string", "enum": ["gateway", "direct"]}}, self.t_scan, ("target",)),
            Tool("apply_virtual_patches", LOW, "ترقيع افتراضي للثغرات", "Virtually patch findings",
                 "Shield open findings with WAF virtual patches / header hardening / firewall rules, then re-scan "
                 "to verify. Reversible.", {"target": {**S, "description": "app/asset; empty = all"}},
                 self.t_patch),
            Tool("block_ip", LOW, "حظر عنوان IP", "Block an IP",
                 "Block an IP or CIDR at every gateway for N minutes.",
                 {"ip": S, "minutes": {"type": "integer", "minimum": 1, "maximum": 1440}, "reason": S},
                 self.t_block, ("ip",)),
            Tool("unblock_ip", LOW, "إلغاء حظر IP", "Unblock an IP", "Remove an IP/CIDR from the block list.",
                 {"ip": S}, self.t_unblock, ("ip",)),
            Tool("isolate_edge", LOW, "عزل مزود CDN", "Quarantine a CDN edge",
                 "Quarantine an edge (it stays verified and is used only as last resort).",
                 {"edge": S, "minutes": {"type": "integer", "minimum": 1, "maximum": 120}}, self.t_isolate, ("edge",)),
            Tool("release_edge", LOW, "إعادة مزود للخدمة", "Release a CDN edge", "End an edge quarantine.",
                 {"edge": S}, self.t_release, ("edge",)),
            Tool("resolve_incident", LOW, "إغلاق حادث", "Resolve an incident", "Mark an incident resolved.",
                 {"incident_id": {"type": "integer", "minimum": 1, "maximum": 10**9}}, self.t_resolve,
                 ("incident_id",)),
            Tool("set_waf_mode", HIGH, "تغيير وضع الجدار الناري", "Change WAF mode",
                 "Switch an organisation's WAF between block and monitor.",
                 {"mode": {"type": "string", "enum": ["block", "monitor"]}, "org": S}, self.t_waf_mode, ("mode",)),
            Tool("gateway_drill", HIGH, "تمرين سقوط بوابة", "Gateway failure drill",
                 "Lab: make a gateway node fail (or recover) to demonstrate automatic failover.",
                 {"node": S, "fail": {"type": "boolean"}}, self.t_drill, ("node", "fail"), lab_only=True),
            Tool("run_experiments", HIGH, "تشغيل تجارب المرونة", "Run resilience experiments",
                 "Lab: run the 10 resilience/security experiments and produce the metrics for the report.",
                 {}, self.t_experiments, lab_only=True),
        ]
        return [t for t in tools if self.lab_mode or not t.lab_only]

    # ------------------------------------------------------------------ scope helpers
    def _scope(self, q, col, ctx: Ctx):
        return q if ctx.org_id is None else q.where(col == ctx.org_id)

    async def _org_ids(self, ctx: Ctx) -> list[int]:
        async with self.db.sessions() as s:
            q = select(Organization.id)
            if ctx.org_id is not None:
                q = q.where(Organization.id == ctx.org_id)
            return list((await s.execute(q)).scalars().all())

    # ------------------------------------------------------------------ read tools
    async def t_overview(self, ctx: Ctx) -> dict:
        return await self.p.overview(ctx.org_id)

    async def t_cluster(self, ctx: Ctx) -> dict:
        return await self.node.cluster()

    async def t_events(self, ctx: Ctx, limit: int = 10, kind: str | None = None) -> dict:
        async with self.db.sessions() as s:
            q = self._scope(select(Event), Event.org_id, ctx)
            if kind:
                q = q.where(Event.kind.like(f"{kind}%"))
            rows = (await s.execute(q.order_by(Event.id.desc()).limit(limit))).scalars().all()
        return {"events": [{"id": e.id, "ts": int(e.ts), "kind": e.kind, "severity": e.severity, "ip": e.source_ip,
                            "app": e.app, "path": e.path, "rule": e.rule, "attack": e.attack,
                            "message": e.message[:200]} for e in rows]}

    async def t_incidents(self, ctx: Ctx) -> dict:
        async with self.db.sessions() as s:
            q = self._scope(select(Incident), Incident.org_id, ctx)
            rows = (await s.execute(q.order_by(Incident.updated_at.desc()).limit(20))).scalars().all()
        return {"incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status,
                               "kind": i.kind, "attack": i.attack, "opened": int(i.opened_at),
                               "steps": len(i.timeline or [])} for i in rows],
                "open": sum(1 for i in rows if i.status != "resolved")}

    async def t_findings(self, ctx: Ctx, status: str = "open") -> dict:
        async with self.db.sessions() as s:
            q = self._scope(select(Finding), Finding.org_id, ctx)
            if status != "all":
                q = q.where(Finding.status == status)
            rows = (await s.execute(q.order_by(Finding.cvss.desc()).limit(40))).scalars().all()
        return {"findings": [{"id": f.id, "title": f.title, "severity": f.severity, "cvss": f.cvss, "cwe": f.cwe,
                              "endpoint": f.endpoint, "param": f.param, "status": f.status,
                              "target": f"{f.target_type}#{f.target_id}"} for f in rows], "count": len(rows)}

    async def t_targets(self, ctx: Ctx) -> dict:
        async with self.db.sessions() as s:
            apps = (await s.execute(self._scope(select(ProtectedApp), ProtectedApp.org_id, ctx))).scalars().all()
            assets = (await s.execute(self._scope(select(Asset), Asset.org_id, ctx))).scalars().all()
        return {"apps": [{"id": a.id, "slug": a.slug, "name": a.name} for a in apps],
                "assets": [{"id": a.id, "name": a.name, "host": a.host, "risk": a.risk} for a in assets]}

    async def t_verify_log(self, ctx: Ctx) -> dict:
        return await self.node.log.verify()

    async def t_cdn(self, ctx: Ctx) -> dict:
        st = self.cdn.status()
        if not st.get("enabled"):
            return st
        return {"edges": [{"name": e["name"], "breaker": e["breaker"]["state"],
                           "reason": e["breaker"].get("last_reason"), "bft": e.get("monitor_verdict")}
                          for e in st["edges"]], "trusted_keys": [k["kid"] for k in st["trust_store"]]}

    # ------------------------------------------------------------------ action tools
    async def _find_target(self, ctx: Ctx, target: str):
        t = (target or "").strip().lower()
        async with self.db.sessions() as s:
            apps = (await s.execute(self._scope(select(ProtectedApp), ProtectedApp.org_id, ctx))).scalars().all()
            assets = (await s.execute(self._scope(select(Asset), Asset.org_id, ctx))).scalars().all()
        for a in apps:
            if t and (t == a.slug or t == a.name.lower() or t in a.name.lower() or a.slug in t):
                return "app", a
        for a in assets:
            if t and (t == a.host.lower() or t == a.name.lower() or t in a.name.lower() or a.host.lower() in t):
                return "asset", a
        if not t and apps:
            return "app", apps[0]
        return None, None

    async def t_scan(self, ctx: Ctx, target: str, route: str = "gateway") -> dict:
        kind, obj = await self._find_target(ctx, target)
        if obj is None:
            return {"error": f"no app or asset matching '{target}' in your scope"}
        scan_id = await self.p.start_scan(obj.org_id, kind, obj.id, route if kind == "app" else "direct", ctx.actor)
        for _ in range(240):  # wait up to ~60 s so the chat can report the result
            await asyncio.sleep(0.25)
            async with self.db.sessions() as s:
                sc = await s.get(Scan, scan_id)
            if sc.status in ("done", "failed"):
                return {"scan_id": scan_id, "status": sc.status, "score": sc.score, "target": sc.target_label,
                        "summary": sc.summary, "probes": sc.probes}
        return {"scan_id": scan_id, "status": "running"}

    async def t_patch(self, ctx: Ctx, target: str = "") -> dict:
        async with self.db.sessions() as s:
            q = self._scope(select(Finding), Finding.org_id, ctx).where(Finding.status == "open")
            if target:
                kind, obj = await self._find_target(ctx, target)
                if obj is None:
                    return {"error": f"no target '{target}'"}
                q = q.where(Finding.target_type == kind, Finding.target_id == obj.id)
            ids = list((await s.execute(q.with_only_columns(Finding.id))).scalars().all())
        if not ids:
            return {"patched": 0, "note": "no open findings"}
        return await self.p.autofix(ids, ctx.actor)

    async def t_block(self, ctx: Ctx, ip: str, minutes: int = 30, reason: str = "") -> dict:
        try:
            net = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            return {"error": "invalid IP/CIDR"}
        if net.num_addresses > 65536:
            return {"error": "refusing to block more than a /16"}
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                b = IpBlock(org_id=ctx.org_id, cidr=str(net), reason=reason or "blocked by agent",
                            expires_at=time.time() + minutes * 60, created_by=ctx.actor)
                s.add(b)
                await s.flush()
                bid = b.id
        await self.node.refresh_cache(force=True)
        return {"blocked": str(net), "minutes": minutes, "block_id": bid}

    async def t_unblock(self, ctx: Ctx, ip: str) -> dict:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                q = self._scope(select(IpBlock), IpBlock.org_id, ctx).where(IpBlock.cidr.like(f"{ip}%"))
                rows = (await s.execute(q)).scalars().all()
                for r in rows:
                    await s.delete(r)
        await self.node.refresh_cache(force=True)
        return {"removed": len(rows)}

    def _edge(self, name: str):
        if not self.cdn.enabled:
            raise ValueError("CDN plane disabled")
        for e in self.cdn.gw.edges:
            if e.name == name or e.name.endswith(name):
                return e
        raise ValueError(f"unknown edge {name}")

    async def t_isolate(self, ctx: Ctx, edge: str, minutes: int = 5) -> dict:
        e = self._edge(edge)
        e.breaker.quarantine(minutes * 60, f"quarantined by {ctx.actor}")
        return {"edge": e.name, "quarantined_minutes": minutes}

    async def t_release(self, ctx: Ctx, edge: str) -> dict:
        e = self._edge(edge)
        e.breaker.reset()
        return {"edge": e.name, "released": True}

    async def t_resolve(self, ctx: Ctx, incident_id: int) -> dict:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                inc = await s.get(Incident, incident_id)
                if inc is None or (ctx.org_id is not None and inc.org_id != ctx.org_id):
                    return {"error": "incident not found"}
                inc.status, inc.closed_at, inc.updated_at = "resolved", time.time(), time.time()
                inc.timeline = [*inc.timeline, {"ts": time.time(), "text": f"resolved by {ctx.actor}"}]
        return {"resolved": incident_id}

    async def t_waf_mode(self, ctx: Ctx, mode: str, org: str = "") -> dict:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                q = select(Organization)
                if ctx.org_id is not None:
                    q = q.where(Organization.id == ctx.org_id)
                elif org:
                    q = q.where((Organization.slug == org) | (Organization.name == org))
                orgs = (await s.execute(q)).scalars().all()
                for o in orgs:
                    o.waf_mode = mode
        await self.node.refresh_cache(force=True)
        return {"orgs": [o.slug for o in orgs], "mode": mode}

    async def t_drill(self, ctx: Ctx, node: str, fail: bool) -> dict:
        ok = await self.node.set_chaos(node, fail)
        return {"node": node, "failed": fail, "found": ok}

    async def t_experiments(self, ctx: Ctx) -> dict:
        return await self.p.run_experiments_bg(ctx.actor)

    # ------------------------------------------------------------------ gate
    async def execute(self, name: str, args: dict | None, ctx: Ctx, reason: str = "",
                      approved_by: str | None = None) -> dict:
        tool = self.tools.get(name)
        if tool is None:
            return {"status": "error", "error": f"unknown or forbidden tool: {name}"}
        try:
            args = validate_args(tool, args or {})
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}
        needed = {READ: RANK["viewer"], LOW: RANK["analyst"], HIGH: RANK["analyst"]}[tool.risk]
        if ctx.rank < needed:
            return {"status": "denied", "error": "your role does not allow this action"}
        level = await self.autonomy()
        if approved_by is None and tool.risk != READ:
            if level == "observe" or (tool.risk == HIGH and level != "autonomous"):
                pid = await self._log(tool, args, "pending", ctx, reason)
                return {"status": "pending_approval", "approval_id": pid,
                        "note": "an administrator must approve this on the Agent page"}
        try:
            result = await tool.fn(ctx, **args)
            status = "error" if isinstance(result, dict) and result.get("error") else "done"
        except Exception as exc:
            result, status = {"error": f"{type(exc).__name__}: {exc}"}, "error"
        if tool.risk != READ:
            await self._log(tool, args, status, ctx, reason, result, approved_by)
        return {"status": status, "result": result}

    async def _log(self, tool: Tool, args: dict, status: str, ctx: Ctx, reason: str, result: dict | None = None,
                   approved_by: str | None = None) -> int:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                a = AgentAction(tool=tool.name, args=args, risk=tool.risk, status=status, actor=ctx.actor,
                                reason=reason[:300], result=json.loads(json.dumps(result or {}, default=str)),
                                org_id=ctx.org_id, decided_by=approved_by or "")
                s.add(a)
                await s.flush()
                aid = a.id
        await self.node.audit(ctx.actor, f"agent:{tool.name}", status=status, args=args, approved_by=approved_by)
        return aid

    async def decide(self, action_id: int, approve: bool, ctx: Ctx) -> dict:
        if ctx.rank < RANK["org_admin"]:
            return {"status": "denied", "error": "only administrators approve agent actions"}
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                a = await s.get(AgentAction, action_id)
                if a is None or a.status != "pending" or (ctx.org_id is not None and a.org_id != ctx.org_id):
                    return {"status": "error", "error": "no such pending action"}
                a.status, a.decided_by = ("approved" if approve else "rejected"), ctx.actor
                tool, args, origin = a.tool, a.args, a.org_id
        await self.node.audit(ctx.actor, "agent_approval" if approve else "agent_rejection", action=action_id)
        if not approve:
            return {"status": "rejected"}
        return await self.execute(tool, args, Ctx(ctx.actor, ctx.rank, origin if origin is not None else ctx.org_id),
                                  reason=f"approved action #{action_id}", approved_by=ctx.actor)

    # ------------------------------------------------------------------ incidents
    async def incident(self, key: str, kind: str, title: str, severity: str, org_id: int | None,
                       step: str, attack: str = "", resolve: bool = False) -> tuple[int, bool]:
        now = time.time()
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                inc = (await s.execute(select(Incident).where(Incident.key == key, Incident.status != "resolved")
                                       .limit(1))).scalars().first()
                created = inc is None
                if created:
                    if resolve:
                        return 0, False
                    inc = Incident(org_id=org_id, key=key, kind=kind, title=title, severity=severity,
                                   attack=attack, opened_at=now, updated_at=now, timeline=[])
                    s.add(inc)
                inc.timeline = [*(inc.timeline or []), {"ts": now, "text": step}][-60:]
                inc.updated_at = now
                if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(inc.severity, 0):
                    inc.severity = severity
                if resolve:
                    inc.status, inc.closed_at = "resolved", now
                await s.flush()
                return inc.id, created

    # ------------------------------------------------------------------ playbooks (leader only)
    async def tick(self) -> None:
        self.last_tick = time.time()
        since, self.cursor = self.cursor, time.time()
        async with self.db.sessions() as s:
            events = (await s.execute(select(Event).where(Event.ts > since - 0.001, Event.ts <= self.cursor)
                                      .order_by(Event.id))).scalars().all()
        for ev in events:
            if ev.kind == "failover":
                node = (ev.data or {}).get("node", "?")
                if "DOWN" in ev.message:
                    await self.incident(f"gateway:{node}", "gateway", f"Gateway {node} failed - automatic failover",
                                        "high", None, ev.message, "T1499")
                else:
                    await self.incident(f"gateway:{node}", "gateway", "", "info", None,
                                        f"{node} recovered - incident closed by agent", resolve=True)
            elif ev.kind == "bft":
                edge = (ev.data or {}).get("edge")
                if edge:
                    _, new = await self.incident(f"edge:{edge}", "cdn", f"CDN edge {edge} serving tampered content",
                                                 "critical", None, ev.message, "T1565.002")
                    if new:
                        await self.execute("isolate_edge", {"edge": edge, "minutes": 10}, AGENT_CTX,
                                           reason="BFT quorum: tampering")
        await self._burst_playbook()
        await self._cross_tenant_playbook()
        await self._automation_playbook()
        await self._cdn_playbook()

    async def _soar_cfg(self) -> dict:
        async with self.db.sessions() as s:
            row = await s.get(Setting, soar.SETTING_KEY)
        return row.value if row else {}

    async def _burst_playbook(self) -> None:
        pb = soar.effective(await self._soar_cfg(), "waf_burst")
        if not pb or not pb["enabled"]:
            return
        threshold, minutes = pb["threshold"] or BURST_THRESHOLD, pb["minutes"]
        cutoff = time.time() - max(1, pb["window_s"])
        async with self.db.sessions() as s:
            recent = (await s.execute(
                select(Event.org_id, Event.source_ip, Event.data)
                .where(Event.kind == "waf", Event.ts > cutoff, Event.severity != "info"))).all()
            blocked = {(b.org_id, b.cidr) for b in (await s.execute(select(IpBlock))).scalars().all()}
        counts: dict[tuple, int] = {}
        for org_id, ip, data in recent:
            if (data or {}).get("scan"):  # our own authorised scanner is not an attacker
                continue
            if (data or {}).get("category") == "ip_block":
                # already-contained traffic is not a NEW attack: counting it would make a block renew itself
                # forever (and open a new incident) once an analyst lifts it
                continue
            counts[(org_id, ip)] = counts.get((org_id, ip), 0) + 1
        for (org_id, ip), n in counts.items():
            if n < threshold or not ip:
                continue
            cidr = str(ipaddress.ip_network(ip, strict=False)) if _is_ip(ip) else ip
            if (org_id, cidr) in blocked or (None, cidr) in blocked:
                continue
            iid, _ = await self.incident(f"attack:{org_id}:{ip}", "attack", f"Active attack from {ip}", "high", org_id,
                                         f"{n} malicious requests blocked by the WAF in 60 s", "T1190")
            ctx = Ctx("agent", RANK["superadmin"], org_id)
            res = await self.execute("block_ip", {"ip": ip, "minutes": minutes, "reason": f"incident #{iid}: attack burst"},
                                     ctx, reason=f"SOAR waf_burst: {n} WAF blocks in window")
            await self.incident(f"attack:{org_id}:{ip}", "attack", "", "high", org_id,
                                f"agent: block_ip {ip} for {minutes} min -> {res['status']}")
            if res["status"] == "done":
                await self.node.emit("agent", f"agent blocked {ip} for {minutes} minutes (incident #{iid})",
                                     severity="medium", org_id=org_id, source_ip=ip, attack="T1190")

    async def _cross_tenant_playbook(self) -> None:
        """Promote an IP that is hitting two or more tenants to a platform-wide block."""
        pb = soar.effective(await self._soar_cfg(), "cross_tenant")
        if not pb or not pb["enabled"]:
            return
        cutoff = time.time() - max(60, pb["window_s"])
        async with self.db.sessions() as s:
            rows = (await s.execute(
                select(Event.org_id, Event.source_ip)
                .where(Event.kind == "waf", Event.ts > cutoff, Event.severity != "info",
                       Event.source_ip != ""))).all()
            blocked = {b.cidr for b in (await s.execute(
                select(IpBlock).where(IpBlock.org_id.is_(None)))).scalars().all()}
        tenants: dict[str, set] = {}
        for org_id, ip in rows:
            if ip:
                tenants.setdefault(ip, set()).add(org_id)
        for ip, orgs in tenants.items():
            if len(orgs) < max(2, pb["threshold"]) or not _is_ip(ip):
                continue
            cidr = str(ipaddress.ip_network(ip, strict=False))
            if cidr in blocked:
                continue
            iid, new = await self.incident(f"xtenant:{ip}", "attack",
                                           f"Cross-tenant attacker {ip}", "critical", None,
                                           f"{ip} attacked {len(orgs)} tenants - escalating to platform-wide block",
                                           "T1190")
            if not new:
                continue
            res = await self.execute("block_ip", {"ip": ip, "minutes": pb["minutes"],
                                                  "reason": f"incident #{iid}: cross-tenant attacker"},
                                     AGENT_CTX, reason=f"SOAR cross_tenant: {len(orgs)} tenants")
            if res.get("status") == "done":
                await self.node.emit("agent",
                                     f"platform-wide block {ip} for {pb['minutes']} min - attacked {len(orgs)} tenants",
                                     severity="high", org_id=None, source_ip=ip, attack="T1190")

    async def _automation_playbook(self) -> None:
        """Contain a source repeatedly blocked by bot detection or policy-as-code."""
        pb = soar.effective(await self._soar_cfg(), "automation_abuse")
        if not pb or not pb["enabled"]:
            return
        cutoff = time.time() - max(60, pb["window_s"])
        async with self.db.sessions() as s:
            rows = (await s.execute(
                select(Event.source_ip)
                .where(Event.kind.in_(["bot", "policy"]), Event.ts > cutoff,
                       Event.severity.notin_(["info", "low"]), Event.source_ip != ""))).all()
            blocked = {b.cidr for b in (await s.execute(
                select(IpBlock).where(IpBlock.org_id.is_(None)))).scalars().all()}
        counts: dict[str, int] = {}
        for (ip,) in rows:
            if ip:
                counts[ip] = counts.get(ip, 0) + 1
        threshold = max(1, pb["threshold"])
        for ip, n in counts.items():
            if n < threshold or not _is_ip(ip):
                continue
            cidr = str(ipaddress.ip_network(ip, strict=False))
            if cidr in blocked:
                continue
            iid, new = await self.incident(f"automation:{ip}", "attack",
                                           f"Automated abuse from {ip}", "high", None,
                                           f"{ip} blocked {n} times by bot/policy controls - platform-wide containment",
                                           "T1595")
            if not new:
                continue
            res = await self.execute("block_ip", {"ip": ip, "minutes": pb["minutes"],
                                                  "reason": f"incident #{iid}: automated abuse"},
                                     AGENT_CTX, reason=f"SOAR automation_abuse: {n} blocks in window")
            if res.get("status") == "done":
                await self.node.emit("agent",
                                     f"platform-wide block {ip} for {pb['minutes']} min - {n} automation blocks",
                                     severity="high", org_id=None, source_ip=ip, attack="T1595")

    async def _cdn_playbook(self) -> None:
        if not self.cdn.enabled or self.cdn.gw.drill:
            return
        recent = [e for e in list(self.cdn.gw.events)[:30] if not e.get("drill")]
        bad: dict[str, set] = {}
        for ev in recent:
            for a in ev.get("attempts", []):
                if a.get("outcome") == "rejected":
                    bad.setdefault(a["edge"], set()).add(a.get("reason"))
        for edge, reasons in bad.items():
            e = self._edge(edge)
            if e.breaker.current_state() == "quarantined":
                continue
            _, new = await self.incident(f"edge:{edge}", "cdn", f"CDN edge {edge} failed signature verification",
                                         "critical", None, "rejected: " + ", ".join(sorted(reasons)), "T1565.002")
            await self.execute("isolate_edge", {"edge": edge, "minutes": 5}, AGENT_CTX, reason="integrity playbook")

    # ------------------------------------------------------------------ chat
    SYSTEM = (
        "You are the AEGIS SOC agent, the AI operator of a multi-tenant zero-trust security platform "
        "(graduation project): a cluster of 3 gateways (active + 2 standbys with automatic failover), a WAF "
        "with virtual patching, an attack-simulation vulnerability scanner, and a zero-trust Multi-CDN plane "
        "where every edge response is verified with Ed25519 signatures and logged in a Merkle transparency log.\n"
        "Use your tools to investigate and act, then explain briefly and concretely what you found and did.\n"
        "Rules you cannot change: you have no authority over cryptographic verification, trusted keys or the "
        "transparency log. Tools marked [risk: high] may return pending_approval - tell the user an "
        "administrator must approve it on the Agent page; do not retry. 'denied' means the user's role does "
        "not allow it. Reply in the user's language (Arabic or English). Use numbers from tool results only."
    )

    INTENTS = [
        ("help", r"^(help|مساعدة|ساعدني)$|ماذا تستطيع|وش تقدر|شو تقدر|قدرات|أوامر|اوامر"),
        ("apply_virtual_patches", r"patch|fix|رقّع|رقع|ترقيع|أصلح|اصلح|إصلاح|سكّر|سكر الثغرات"),
        ("start_scan", r"scan|pentest|vulnerab|ثغر|افحص|فحص|اختبار اختراق"),
        ("run_experiments", r"experiment|تجارب|تجربة|اختبارات المرونة"),
        ("gateway_drill", r"drill|chaos|أسقط|اسقط|عطّل البوابة|عطل البوابة"),
        ("unblock_ip", r"unblock|فك الحظر|الغاء الحظر|إلغاء الحظر"),
        ("block_ip", r"\bblock\b|احظر|حظر"),
        ("release_edge", r"release|فك العزل|إلغاء العزل"),
        ("isolate_edge", r"isolate|quarantine|اعزل|عزل"),
        ("cluster_status", r"cluster|gateway|failover|بوابة|البوابات|بوابات|التحويل"),
        ("verify_audit_log", r"merkle|audit log|سجل|التدقيق"),
        ("list_findings", r"finding|vuln list|الثغرات المكتشفة|نتائج الفحص"),
        ("list_incidents", r"incident|attack|threat|حادث|حوادث|هجوم|هجمات|يهاجم|مهاجم|تهديد"),
        ("list_events", r"event|log|أحداث|الاحداث|الأحداث"),
        ("cdn_status", r"cdn|edge|مزود|المزودين"),
        ("get_overview", r"status|overview|state|health|حالة|الحالة|الوضع|وضع|كيف|ملخص|تقرير"),
    ]

    def _lock(self, uid: int) -> asyncio.Lock:
        return self._locks.setdefault(uid, asyncio.Lock())

    async def history(self, uid: int) -> list[dict]:
        async with self.db.sessions() as s:
            rows = (await s.execute(select(ChatMessage).where(ChatMessage.user_id == uid)
                                    .order_by(ChatMessage.id.desc()).limit(60))).scalars().all()
        return [{"role": m.role, "text": m.text, "ts": m.ts, "actions": m.actions} for m in reversed(rows)]

    async def _remember(self, uid: int, role: str, text: str, actions: list | None = None) -> None:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                s.add(ChatMessage(user_id=uid, role=role, text=text[:8000], actions=actions or []))

    async def clear(self, uid: int) -> None:
        from sqlalchemy import delete
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                await s.execute(delete(ChatMessage).where(ChatMessage.user_id == uid))
        self.llm_history.pop(uid, None)

    async def chat(self, message: str, uid: int, ctx: Ctx) -> dict:
        message = message.strip()[:2000]
        async with self._lock(uid):
            await self._remember(uid, "user", message)
            reply, actions, brain = None, [], "rules"
            if self.llm is not None:
                try:
                    reply, actions = await self._chat_llm(message, uid, ctx)
                    brain, self.llm_error = "claude", None
                except Exception as exc:
                    self.llm_error = f"{type(exc).__name__}: {str(exc)[:200]}"
            if reply is None:
                reply, actions = await self._chat_rules(message, ctx)
            await self._remember(uid, "agent", reply, actions)
            return {"reply": reply, "actions": actions, "brain": brain}

    async def _chat_rules(self, message: str, ctx: Ctx) -> tuple[str, list]:
        ar = bool(ARABIC.search(message)) or not re.search(r"[a-zA-Z]", message)
        low = message.lower()
        intent = next((n for n, rx in self.INTENTS if re.search(rx, low)), None)
        if intent is None or intent == "help" or intent not in self.tools:
            return self._help(ar), []
        args: dict = {}
        if intent in ("start_scan", "apply_virtual_patches"):
            words = re.findall(r"[\w.\-]+", low)
            _, obj = (None, None)
            for w in words[::-1]:
                kind, obj = await self._find_target(ctx, w)
                if obj is not None:
                    args["target"] = obj.slug if kind == "app" else obj.host
                    break
            if intent == "start_scan":
                args.setdefault("target", "")
                if "direct" in low or "مباشر" in low:
                    args["route"] = "direct"
        if intent in ("block_ip", "unblock_ip"):
            m = re.search(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", message)
            if not m:
                return ("حدّد العنوان، مثلاً: «احظر 203.0.113.9»" if ar else "Which IP? e.g. 'block 203.0.113.9'"), []
            args["ip"] = m.group(0)
            if intent == "block_ip":
                mm = re.search(r"(\d+)\s*(min|دق)", low)
                args["minutes"] = int(mm.group(1)) if mm else 30
        if intent in ("isolate_edge", "release_edge"):
            edges = [e.name for e in self.cdn.gw.edges] if self.cdn.enabled else []
            edge = next((e for e in edges if e in low or low.endswith(e.split("-")[-1])), None)
            if not edge:
                return (f"حدّد المزوّد: {', '.join(edges)}" if ar else f"Which edge? {', '.join(edges)}"), []
            args["edge"] = edge
        if intent == "gateway_drill":
            cl = await self.node.cluster()
            node = next((n["name"] for n in cl["nodes"] if n["name"] in low), cl["serving"])
            args = {"node": node or "gw-1", "fail": not any(w in low for w in ("recover", "استعد", "أعد", "ارجع"))}
        res = await self.execute(intent, args, ctx, reason="chat request")
        tool = self.tools[intent]
        action = {"tool": intent, "title": tool.title_ar if ar else tool.title_en, "args": args,
                  "status": res["status"]}
        return self._describe(intent, res, ar), [action]

    def _help(self, ar: bool) -> str:
        if ar:
            return ("أنا وكيل AEGIS الأمني. أراقب كل المؤسسات وأستجيب للهجمات بنفسي. جرّب:\n"
                    "• «ما حالة المنصة؟»  • «حالة البوابات»  • «هل هناك هجمات؟»\n"
                    "• «افحص الثغرات في portal»  • «رقّع الثغرات»  • «احظر 203.0.113.9 لمدة 60 دقيقة»\n"
                    "• «تحقق من سجل التدقيق»  • «حالة مزودي CDN»  • «اعزل edge-a»  • «شغّل التجارب»")
        return ("I am the AEGIS SOC agent. I watch every tenant and respond to attacks myself. Try:\n"
                "• 'status' • 'cluster' • 'any attacks?' • 'scan portal' • 'patch the vulnerabilities'\n"
                "• 'block 203.0.113.9 for 60 min' • 'verify audit log' • 'cdn edges' • 'run experiments'")

    def _describe(self, intent: str, res: dict, ar: bool) -> str:
        st = res["status"]
        if st == "pending_approval":
            return (f"هذه عملية عالية الخطورة؛ أنشأتُ طلب موافقة رقم #{res['approval_id']} في صفحة الوكيل."
                    if ar else f"High-risk action: approval request #{res['approval_id']} is waiting on the Agent page.")
        if st == "denied":
            return "صلاحيات دورك لا تسمح بهذه العملية." if ar else "Your role does not allow this action."
        if st == "error":
            err = res.get("error") or (res.get("result") or {}).get("error")
            return (f"تعذّر التنفيذ: {err}" if ar else f"Failed: {err}")
        r = res["result"]
        if intent == "get_overview":
            k = r["kpis"]
            return (f"الطلبات (24 ساعة): {k['requests_24h']} — محجوبة: {k['blocked_24h']} — حوادث مفتوحة: "
                    f"{k['open_incidents']} — ثغرات مفتوحة: {k['open_findings']} — البوابات السليمة: "
                    f"{k['gateways_healthy']}/{k['gateways_total']}." if ar else
                    f"Requests 24h: {k['requests_24h']}, blocked: {k['blocked_24h']}, open incidents: "
                    f"{k['open_incidents']}, open findings: {k['open_findings']}, gateways healthy: "
                    f"{k['gateways_healthy']}/{k['gateways_total']}.")
        if intent == "cluster_status":
            nodes = " | ".join(f"{n['name']} ({'نشطة' if n['role'] == 'active' else 'احتياطية'}): "
                               f"{'سليمة' if n['status'] == 'healthy' else 'متعطلة'}" if ar else
                               f"{n['name']} ({n['role']}): {n['status']}" for n in r["nodes"])
            return (f"{nodes}\nتخدم الحركة الآن: {r['serving']} — القائد: {r['leader']} (الدورة {r['term']})" if ar
                    else f"{nodes}\nServing traffic: {r['serving']} — leader: {r['leader']} (term {r['term']})")
        if intent == "start_scan":
            if r.get("status") != "done":
                return (f"بدأ الفحص #{r['scan_id']} ويعمل الآن؛ تابعه في صفحة الفحص." if ar
                        else f"Scan #{r['scan_id']} is running; follow it on the Scanner page.")
            sm = r.get("summary") or {}
            return (f"انتهى فحص {r['target']}: {sm.get('found', 0)} ثغرة، الدرجة {r['score']}/100، "
                    f"{r['probes']} محاولة هجوم، {sm.get('blocked', 0)} صدّها الجدار الناري. قل «رقّع الثغرات» "
                    "لتطبيق الترقيع الافتراضي." if ar else
                    f"Scan of {r['target']} done: {sm.get('found', 0)} findings, score {r['score']}/100, "
                    f"{r['probes']} probes, {sm.get('blocked', 0)} blocked by WAF. Say 'patch' to shield them.")
        if intent == "apply_virtual_patches":
            if not r.get("patched"):
                return "لا توجد ثغرات مفتوحة لترقيعها." if ar else "No open findings to patch."
            return (f"طبّقتُ {r['patched']} ترقيعاً افتراضياً، ثم أعدتُ الفحص للتحقق: {r.get('verified', 0)} ثغرة "
                    f"أصبحت محمية. الإصلاح الدائم في الكود موصوف في كل ثغرة." if ar else
                    f"Applied {r['patched']} virtual patches and re-scanned: {r.get('verified', 0)} now shielded. "
                    "Each finding lists the permanent code fix.")
        if intent == "list_incidents":
            if not r["incidents"]:
                return "لا توجد حوادث." if ar else "No incidents."
            lines = [f"#{i['id']} [{i['severity']}] {i['title']} — {i['status']}" for i in r["incidents"][:8]]
            return ("الحوادث:\n" if ar else "Incidents:\n") + "\n".join(lines)
        if intent == "list_findings":
            if not r["findings"]:
                return "لا توجد ثغرات بهذه الحالة." if ar else "No findings with that status."
            lines = [f"#{f['id']} {f['title']} ({f['severity']}, CVSS {f['cvss']}) {f['endpoint']} — {f['status']}"
                     for f in r["findings"][:10]]
            return "\n".join(lines)
        if intent == "list_events":
            lines = [f"[{e['severity']}] {e['kind']}: {e['message'][:90]}" for e in r["events"][:10]]
            return "\n".join(lines) or ("لا أحداث." if ar else "No events.")
        if intent == "verify_audit_log":
            return ((f"السجل سليم: {r['size']} مدخلاً و{r['checkpoints_checked']} نقطة تحقق موقّعة." if r["ok"] else
                     "تحذير: تم اكتشاف عبث بالسجل: " + "; ".join(r["problems"][:3])) if ar else
                    (f"Log intact: {r['size']} entries, {r['checkpoints_checked']} signed checkpoints." if r["ok"]
                     else "WARNING tampering detected: " + "; ".join(r["problems"][:3])))
        if intent == "cdn_status":
            if "edges" not in r:
                return "طبقة CDN غير مفعّلة." if ar else "CDN plane disabled."
            return " | ".join(f"{e['name']}: {e['breaker']}" + (f" (BFT: {e['bft']})" if e.get("bft") else "")
                              for e in r["edges"])
        return json.dumps(r, ensure_ascii=False, default=str)[:600]

    async def _chat_llm(self, message: str, uid: int, ctx: Ctx) -> tuple[str, list]:
        msgs = self.llm_history.setdefault(uid, [])
        if len(msgs) > 40:
            msgs.clear()
        msgs.append({"role": "user", "content": message})
        tools = [t.api_definition() for t in self.tools.values()]
        actions: list[dict] = []
        for _ in range(8):
            resp = await self.llm.beta.messages.create(
                model=self.model, max_tokens=16000, system=self.SYSTEM, tools=tools, messages=msgs,
                output_config={"effort": "medium"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
            msgs.append({"role": "assistant", "content": resp.content})
            if resp.stop_reason == "refusal":
                return ("لا أستطيع المساعدة في هذا الطلب." if ARABIC.search(message) else "I can't help with that."), actions
            if resp.stop_reason != "tool_use":
                return "\n".join(b.text for b in resp.content if b.type == "text").strip() or "…", actions
            results = []
            for block in resp.content:
                if block.type != "tool_use":
                    continue
                res = await self.execute(block.name, block.input if isinstance(block.input, dict) else {}, ctx,
                                         reason="requested via Claude chat")
                t = self.tools.get(block.name)
                actions.append({"tool": block.name, "title": t.title_ar if t else block.name, "args": block.input,
                                "status": res["status"]})
                results.append({"type": "tool_result", "tool_use_id": block.id,
                                "content": json.dumps(res, ensure_ascii=False, default=str)[:12000],
                                "is_error": res["status"] == "error"})
            msgs.append({"role": "user", "content": results})
        return ("توقفتُ بعد عدة خطوات؛ اطلب مني المتابعة." if ARABIC.search(message)
                else "Stopped after several steps; ask me to continue."), actions

    async def state(self, ctx: Ctx) -> dict:
        async with self.db.sessions() as s:
            q = select(AgentAction).order_by(AgentAction.id.desc()).limit(80)
            if ctx.org_id is not None:
                q = q.where(AgentAction.org_id == ctx.org_id)
            acts = (await s.execute(q)).scalars().all()
        return {
            "autonomy": await self.autonomy(), "levels": AUTONOMY_LEVELS, "brain": self.brain,
            "model": self.model if self.llm is not None else None, "llm_error": self.llm_error,
            "last_tick": self.last_tick, "leader": self.node.leader_name,
            "pending": [_act(a) for a in acts if a.status == "pending"],
            "actions": [_act(a) for a in acts if a.status != "pending"][:60],
            "tools": [{"name": t.name, "risk": t.risk, "title_ar": t.title_ar, "title_en": t.title_en,
                       "description": t.description} for t in self.tools.values()],
            "forbidden": ["disable signature verification", "add/remove trusted keys",
                          "edit or truncate the transparency log", "relax freshness / rollback rules",
                          "access another tenant's data"],
        }


def _act(a: AgentAction) -> dict:
    return {"id": a.id, "ts": a.ts, "tool": a.tool, "args": a.args, "risk": a.risk, "status": a.status,
            "actor": a.actor, "reason": a.reason, "result": a.result, "decided_by": a.decided_by}


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False
