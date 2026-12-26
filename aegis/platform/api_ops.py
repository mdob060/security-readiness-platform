"""API: SOC operations - overview, events, incidents, scanner, WAF, firewall, cluster, CDN, agent, reports."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import os
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from aegis.core.alerting import Alert
from aegis.core.compliance import build_compliance
from aegis.core.honeypot import DEFAULT_DECOYS
from aegis.core import apikeys, backup, jwt, siem
from aegis.core.policy import PolicyEngine, RequestCtx
from aegis.core.config_vaccine import PRESETS
from aegis.core.ml_threat import analyze_threats
from aegis.core import mlops
from aegis.core import mlwaf
from aegis.core import aishield as aishield_mod
from aegis.core import triage as triage_mod
from aegis.core import rulegen
from aegis.core.reputation import build_reputation
from aegis.core import soar
from aegis.db.models import (
    AgentAction,
    Asset,
    Event,
    Finding,
    FirewallRule,
    Incident,
    IpBlock,
    Network,
    Organization,
    ProtectedApp,
    Scan,
    Setting,
    User,
    VirtualPatch,
    WebAuthnCredential,
    ApiKey,
)
from aegis.platform.deps import Principal, principal
from aegis.platform.security import RANK
from aegis.platform.intel import ATTACK, CHECKS, describe
from aegis.platform.scanner import MAX_DISCOVERY_HOSTS, TARGET_MODELS

router = APIRouter(prefix="/api")


def P(request: Request):
    return request.app.state


def _scoped(q, col, p: Principal):
    return q if p.org_id is None else q.where(col == p.org_id)


def ev_dict(e: Event) -> dict:
    return {"id": e.id, "ts": e.ts, "org_id": e.org_id, "kind": e.kind, "severity": e.severity, "gateway": e.gateway,
            "source_ip": e.source_ip, "app": e.app, "path": e.path, "rule": e.rule, "attack": e.attack,
            "attack_name": ATTACK.get(e.attack, ""), "message": e.message, "data": e.data}


# ---------------------------------------------------------------------------- overview & events
@router.get("/overview")
async def overview(request: Request, p: Principal = Depends(principal)):
    st = P(request)
    data = await st.platform.overview(p.org_id)
    data["traffic"] = await st.platform.traffic_series(p.org_id, minutes=30, bucket=30)
    data["cdn"] = {"enabled": st.cdn.enabled,
                   "edges": [{"name": e["name"], "state": e["breaker"]["state"], "bft": e.get("monitor_verdict")}
                             for e in st.cdn.status().get("edges", [])]}
    return data


@router.get("/traffic")
async def traffic(request: Request, minutes: int = 60, bucket: int = 60, p: Principal = Depends(principal)):
    return {"series": await P(request).platform.traffic_series(p.org_id, max(5, min(minutes, 1440)),
                                                                max(5, min(bucket, 3600)))}


@router.get("/events")
async def events(request: Request, kind: str = "", severity: str = "", limit: int = 100, before: int = 0,
                 q: str = "", p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        query = _scoped(select(Event), Event.org_id, p)
        if kind:
            query = query.where(Event.kind == kind)
        if severity:
            query = query.where(Event.severity == severity)
        if before:
            query = query.where(Event.id < before)
        if q:
            like = f"%{q[:60]}%"
            query = query.where(Event.message.like(like) | Event.source_ip.like(like) | Event.path.like(like))
        rows = (await s.execute(query.order_by(Event.id.desc()).limit(max(1, min(limit, 500))))).scalars().all()
    return {"events": [ev_dict(e) for e in rows]}


@router.get("/intel/ml")
async def ml_threat_intel(request: Request, window_h: int = 24, limit: int = 2000,
                          p: Principal = Depends(principal)):
    """AI threat analytics: unsupervised anomaly profiling of attacker source IPs."""
    p.need("analyst")
    node = request.app.state.node
    since = time.time() - max(1, min(window_h, 168)) * 3600
    # Profile attacker behaviour only: WAF/CDN threat telemetry or any event
    # carrying a MITRE technique - never console/auth noise from trusted hosts.
    async with node.db.sessions() as s:
        query = _scoped(select(Event), Event.org_id, p).where(
            Event.ts >= since, Event.source_ip != "", Event.source_ip != "127.0.0.1",
            (Event.kind.in_(["waf", "cdn", "threat", "block"])) | (Event.attack != ""))
        rows = (await s.execute(query.order_by(Event.id.desc())
                                .limit(max(100, min(limit, 5000))))).scalars().all()
    return analyze_threats([ev_dict(e) for e in rows])


async def _attacker_events(node, p, window_h: int, limit: int) -> list[dict]:
    since = time.time() - max(1, min(window_h, 720)) * 3600
    async with node.db.sessions() as s:
        query = _scoped(select(Event), Event.org_id, p).where(
            Event.ts >= since, Event.source_ip != "", Event.source_ip != "127.0.0.1",
            (Event.kind.in_(["waf", "cdn", "threat", "block"])) | (Event.attack != ""))
        rows = (await s.execute(query.order_by(Event.id.desc())
                                .limit(max(100, min(limit, 20000))))).scalars().all()
    return [ev_dict(e) for e in rows]


@router.get("/ml/model")
async def ml_model(request: Request, p: Principal = Depends(principal)):
    """Status of the persisted, versioned anomaly model (the MLOps registry)."""
    p.need("analyst")
    return request.app.state.node.ml_registry.info()


@router.post("/ml/train")
async def ml_train(request: Request, window_h: int = 72, limit: int = 10000,
                   contamination: float = 0.1, p: Principal = Depends(principal)):
    """Fit and persist a new anomaly-model version from recent attacker telemetry."""
    p.need("superadmin")
    reg = request.app.state.node.ml_registry
    if not reg.available:
        raise HTTPException(503, "scikit-learn/joblib not installed on this node")
    profiles = mlops.profiles_from_events(await _attacker_events(
        request.app.state.node, p, window_h, limit))
    if len(profiles) < 8:
        raise HTTPException(422, f"not enough distinct sources to train (have {len(profiles)}, need 8)")
    try:
        card = reg.train(profiles, contamination=max(0.01, min(contamination, 0.5)), actor=p.username)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(422, str(e))
    await request.app.state.node.audit(p.username, "ml_train", version=card.version, n=card.n_samples)
    return {"ok": True, "trained": True, "card": mlops.asdict(card)}


@router.get("/ml/score")
async def ml_score(request: Request, window_h: int = 24, limit: int = 5000,
                   p: Principal = Depends(principal)):
    """Score current traffic with the PERSISTED model (inference without refit)."""
    p.need("analyst")
    reg = request.app.state.node.ml_registry
    if not reg.ready:
        return {"ready": False, "note": "no trained model yet - POST /api/ml/train first", "scored": []}
    profiles = mlops.profiles_from_events(await _attacker_events(
        request.app.state.node, p, window_h, limit))
    scored = reg.score(profiles)
    return {"ready": True, "model_version": reg.card.version, "advisory_only": True,
            "sources_scored": len(scored), "anomalies": sum(1 for d in scored if d["anomaly"]),
            "scored": scored[:50]}


@router.get("/intel/reputation")
async def threat_reputation(request: Request, window_h: int = 72, limit: int = 4000,
                            p: Principal = Depends(principal)):
    """Threat intelligence: per-source-IP reputation dossiers across tenants."""
    p.need("analyst")
    node = request.app.state.node
    since = time.time() - max(1, min(window_h, 720)) * 3600
    async with node.db.sessions() as s:
        query = _scoped(select(Event), Event.org_id, p).where(
            Event.ts >= since, Event.source_ip != "", Event.source_ip != "127.0.0.1",
            (Event.kind.in_(["waf", "cdn", "threat", "block"])) | (Event.attack != ""))
        rows = (await s.execute(query.order_by(Event.id.desc())
                                .limit(max(100, min(limit, 8000))))).scalars().all()
        blocks = (await s.execute(_scoped(select(IpBlock), IpBlock.org_id, p))).scalars().all()
    events = [ev_dict(e) for e in rows]
    nets = []
    for b in blocks:
        with contextlib.suppress(ValueError):
            nets.append(ipaddress.ip_network(b.cidr, strict=False))
    blocklisted = set()
    for ip in {e["source_ip"] for e in events}:
        with contextlib.suppress(ValueError):
            addr = ipaddress.ip_address(ip)
            if any(addr in n for n in nets):
                blocklisted.add(ip)
    result = build_reputation(events, blocklisted)
    # Optional enrichment with external threat-intelligence feeds (dormant unless
    # an AbuseIPDB / OTX API key is configured).
    feeds = node.threatfeeds
    result["feeds"] = {"enabled": feeds.enabled, "sources": feeds.sources}
    if feeds.enabled:
        top_ips = [d["source_ip"] for d in result["dossiers"]
                   if d["verdict"] in ("malicious", "suspicious")][:25]
        with contextlib.suppress(Exception):
            ext = await feeds.enrich(top_ips)
            for d in result["dossiers"]:
                hit = ext.get(d["source_ip"])
                if hit:
                    d["feeds"] = hit["sources"]
                    if hit["listed"]:
                        d["reputation"] = min(100, d["reputation"] + 10)
                        d["signals"] = d.get("signals", []) + [
                            "listed on external feed(s): " + ", ".join(s["source"] for s in hit["sources"])]
    return result


@router.get("/compliance")
async def compliance_posture(request: Request, p: Principal = Depends(principal)):
    """Map live platform state to NIST CSF 2.0 and OWASP control families."""
    p.need("analyst")
    st = P(request)
    node = st.node
    ov = await st.platform.overview(p.org_id)
    k = ov["kpis"]
    now = time.time()
    try:
        import sklearn  # noqa: F401
        ml_available = True
    except Exception:
        ml_available = False
    async with node.db.sessions() as s:
        apps_total = await s.scalar(_scoped(select(func.count(ProtectedApp.id)), ProtectedApp.org_id, p)) or 0
        apps_enforce = await s.scalar(_scoped(select(func.count(ProtectedApp.id))
                                              .where(ProtectedApp.waf_mode == "enforce"),
                                              ProtectedApp.org_id, p)) or 0
        scans_done = await s.scalar(_scoped(select(func.count(Scan.id)).where(Scan.status == "done"),
                                            Scan.org_id, p)) or 0
        total_users = await s.scalar(_scoped(select(func.count(User.id)), User.org_id, p)) or 0
        mfa_users = await s.scalar(_scoped(select(func.count(User.id)).where(User.totp_secret.isnot(None)),
                                           User.org_id, p)) or 0
        pk_q = (select(func.count(func.distinct(WebAuthnCredential.user_id)))
                .select_from(WebAuthnCredential).join(User, User.id == WebAuthnCredential.user_id))
        passkey_users = await s.scalar(_scoped(pk_q, User.org_id, p)) or 0
        ip_blocks = await s.scalar(_scoped(select(func.count(IpBlock.id)), IpBlock.org_id, p)) or 0
        incidents_total = await s.scalar(_scoped(select(func.count(Incident.id)), Incident.org_id, p)) or 0
        events_recent = await s.scalar(_scoped(select(func.count(Event.id)).where(Event.ts > now - 3600),
                                               Event.org_id, p)) or 0
        soar_val = await s.get(Setting, soar.SETTING_KEY)
    soar_enabled = sum(1 for pb in soar.load(soar_val.value if soar_val else None) if pb["enabled"])
    with contextlib.suppress(Exception):
        await node.log.sync()
    audit_size = node.log.size
    audit_verified = False
    with contextlib.suppress(Exception):
        audit_verified = bool(await node.log.verify())

    signals = {
        "assets": k["assets"], "apps_total": apps_total, "apps_enforce": apps_enforce,
        "orgs": k["organizations"], "scans_done": scans_done, "last_scan": k.get("last_scan_score") is not None,
        "open_findings": k["open_findings"], "shielded": k["shielded_findings"],
        "total_users": total_users, "mfa_users": mfa_users, "passkey_users": passkey_users,
        "cdn_enabled": bool(st.cdn.enabled), "ip_blocks": ip_blocks,
        "soar_enabled": soar_enabled, "open_incidents": k["open_incidents"], "incidents_total": incidents_total,
        "events_recent": events_recent > 0, "ml_available": ml_available,
        "gateways_total": k["gateways_total"], "gateways_healthy": k["gateways_healthy"],
        "audit_size": audit_size, "audit_verified": audit_verified,
    }
    return build_compliance(signals)


@router.get("/soar")
async def soar_state(request: Request, p: Principal = Depends(principal)):
    """SOAR: configurable response playbooks + recent automated firings."""
    p.need("analyst")
    node = request.app.state.node
    async with node.db.sessions() as s:
        row = await s.get(Setting, soar.SETTING_KEY)
        q = _scoped(select(AgentAction).where(AgentAction.actor == "agent"), AgentAction.org_id, p)
        acts = (await s.execute(q.order_by(AgentAction.id.desc()).limit(40))).scalars().all()
    runs = [{"id": a.id, "ts": a.ts, "tool": a.tool, "args": a.args, "status": a.status,
             "risk": a.risk, "reason": a.reason, "org_id": a.org_id} for a in acts]
    return {"playbooks": soar.load(row.value if row else {}), "runs": runs}


class SoarPatch(BaseModel):
    enabled: bool | None = None
    threshold: int | None = None
    minutes: int | None = None


@router.patch("/soar/{pid}")
async def soar_update(pid: str, body: SoarPatch, request: Request, p: Principal = Depends(principal)):
    """Enable/disable or tune a playbook (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        async with node.db.write_lock:
            async with node.db.sessions() as s, s.begin():
                row = await s.get(Setting, soar.SETTING_KEY)
                new_value = soar.apply_override(row.value if row else {}, pid, changes)
                if row:
                    row.value = new_value
                else:
                    s.add(Setting(key=soar.SETTING_KEY, value=new_value))
    except KeyError:
        raise HTTPException(404, "unknown playbook")
    await node.audit(p.username, "soar_playbook", playbook=pid, **changes)
    return {"ok": True, "playbook": soar.effective(new_value, pid)}


DDOS_DEFAULTS = {"enabled": True, "threshold": 150, "window_s": 10, "block_minutes": 15, "cooldown_s": 60}


@router.get("/ddos")
async def ddos_state(request: Request, p: Principal = Depends(principal)):
    """Inline DDoS guard configuration + recent automatic flood blocks."""
    p.need("analyst")
    node = request.app.state.node
    async with node.db.sessions() as s:
        row = await s.get(Setting, "ddos")
        q = _scoped(select(IpBlock).where(IpBlock.created_by == "ddos-guard"), IpBlock.org_id, p)
        blocks = (await s.execute(q.order_by(IpBlock.id.desc()).limit(25))).scalars().all()
    cfg = {**DDOS_DEFAULTS, **((row.value if row else None) or {})}
    now = time.time()
    recent = [{"id": b.id, "cidr": b.cidr, "reason": b.reason, "created_at": b.created_at,
               "expires_in": max(0, int((b.expires_at or now) - now)), "hits": b.hits} for b in blocks]
    return {"config": cfg, "active_window_s": cfg["window_s"], "recent_blocks": recent}


class DdosPatch(BaseModel):
    enabled: bool | None = None
    threshold: int | None = Field(None, ge=1, le=100000)
    window_s: int | None = Field(None, ge=1, le=600)
    block_minutes: int | None = Field(None, ge=1, le=1440)
    cooldown_s: int | None = Field(None, ge=1, le=3600)


@router.patch("/ddos")
async def ddos_update(body: DdosPatch, request: Request, p: Principal = Depends(principal)):
    """Tune the DDoS guard (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "ddos")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="ddos", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "ddos_config", **changes)
    return {"ok": True, "config": {**DDOS_DEFAULTS, **cur}}


HONEYPOT_DEFAULTS = {"enabled": True, "block_minutes": 60, "extra_decoys": []}


@router.get("/honeypot")
async def honeypot_state(request: Request, p: Principal = Depends(principal)):
    """Deception/honeypot configuration, decoy catalogue and recent trips."""
    p.need("analyst")
    node = request.app.state.node
    now = time.time()
    async with node.db.sessions() as s:
        row = await s.get(Setting, "honeypot")
        qb = _scoped(select(IpBlock).where(IpBlock.created_by == "honeypot"), IpBlock.org_id, p)
        blocks = (await s.execute(qb.order_by(IpBlock.id.desc()).limit(25))).scalars().all()
        qe = _scoped(select(Event).where(Event.kind == "honeypot"), Event.org_id, p)
        hits = (await s.execute(qe.order_by(Event.id.desc()).limit(25))).scalars().all()
    cfg = {**HONEYPOT_DEFAULTS, **((row.value if row else None) or {})}
    decoys = list(DEFAULT_DECOYS) + list(cfg.get("extra_decoys") or [])
    recent = [{"id": b.id, "cidr": b.cidr, "reason": b.reason, "created_at": b.created_at,
               "expires_in": max(0, int((b.expires_at or now) - now))} for b in blocks]
    events = [{"ts": e.ts, "source_ip": e.source_ip, "path": e.path, "app": e.app,
               "message": e.message} for e in hits]
    return {"config": cfg, "decoys": decoys, "decoy_count": len(decoys),
            "recent_blocks": recent, "recent_hits": events}


class HoneypotPatch(BaseModel):
    enabled: bool | None = None
    block_minutes: int | None = Field(None, ge=1, le=1440)
    extra_decoys: list[str] | None = None


@router.patch("/honeypot")
async def honeypot_update(body: HoneypotPatch, request: Request, p: Principal = Depends(principal)):
    """Tune the honeypot (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    if "extra_decoys" in changes:
        changes["extra_decoys"] = [d.strip() for d in changes["extra_decoys"] if d.strip()][:100]
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "honeypot")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="honeypot", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "honeypot_config", **changes)
    return {"ok": True, "config": {**HONEYPOT_DEFAULTS, **cur}}


def _alerting_view(node) -> dict:
    n = node.notifier
    return {"enabled": n.enabled, "min_severity": n.min_severity,
            "webhook_url": n.webhook_url, "webhook_format": n.webhook_format,
            "email": {k: v for k, v in n.email.items() if k != "password"},
            "sinks": n.sinks(), "smtp_password_set": bool(os.getenv("AEGIS_SMTP_PASSWORD"))}


@router.get("/alerting")
async def alerting_state(request: Request, p: Principal = Depends(principal)):
    """Outbound alerting configuration and active sinks (secrets never returned)."""
    p.need("analyst")
    return {"config": _alerting_view(request.app.state.node)}


class EmailCfg(BaseModel):
    host: str | None = None
    port: int | None = Field(None, ge=1, le=65535)
    tls: bool | None = None
    username: str | None = None
    from_: str | None = Field(None, alias="from")
    to: list[str] | None = None

    model_config = {"populate_by_name": True}


class AlertingPatch(BaseModel):
    enabled: bool | None = None
    min_severity: str | None = Field(None, pattern="^(low|medium|high|critical)$")
    webhook_url: str | None = None
    webhook_format: str | None = Field(None, pattern="^(generic|slack)$")
    email: EmailCfg | None = None


@router.patch("/alerting")
async def alerting_update(body: AlertingPatch, request: Request, p: Principal = Depends(principal)):
    """Configure alerting (platform-wide; superadmin). The SMTP password is NOT
    accepted here - it is read from the AEGIS_SMTP_PASSWORD environment secret."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    if "email" in changes:
        em = {k: v for k, v in changes["email"].items() if v is not None}
        em.pop("password", None)  # never persist a secret
        changes["email"] = em
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "alerting")
            cur = dict((row.value if row else None) or {})
            if "email" in changes:
                cur["email"] = {**(cur.get("email") or {}), **changes.pop("email")}
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="alerting", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "alerting_config", keys=sorted(changes))
    return {"ok": True, "config": _alerting_view(node)}


@router.post("/alerting/test")
async def alerting_test(request: Request, p: Principal = Depends(principal)):
    """Send a test alert through every configured sink and report each outcome."""
    p.need("superadmin")
    node = request.app.state.node
    if not node.notifier.sinks():
        return {"ok": False, "detail": "no sinks configured", "sinks": []}
    alert = Alert(kind="test", severity="critical", title="AEGIS test alert",
                  message=f"Test alert requested by {p.username}", gateway=node.name)
    results = await node.notifier.dispatch(alert)
    await node.audit(p.username, "alerting_test", results=results)
    return {"ok": all(v == "ok" for v in results.values()), "results": results}


def _headers_view(node) -> dict:
    h = node.header_policy
    return {"enabled": h.enabled, "level": h.level, "hsts": h.hsts, "hsts_max_age": h.hsts_max_age,
            "coep": h.coep, "nonce_csp": h.nonce_csp, "extra": h.extra,
            "sample": h.apply({}, b"", "text/html", https=True)[0]}


@router.get("/headers")
async def headers_state(request: Request, p: Principal = Depends(principal)):
    """Security-headers / CSP hardening policy, with a sample of the headers it emits."""
    p.need("analyst")
    return {"config": _headers_view(request.app.state.node)}


class HeadersPatch(BaseModel):
    enabled: bool | None = None
    level: str | None = Field(None, pattern="^(baseline|strict)$")
    hsts: bool | None = None
    hsts_max_age: int | None = Field(None, ge=0, le=63072000)
    coep: bool | None = None
    nonce_csp: bool | None = None
    extra: dict | None = None


@router.patch("/headers")
async def headers_update(body: HeadersPatch, request: Request, p: Principal = Depends(principal)):
    """Tune the security-headers engine (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    if "extra" in changes:
        changes["extra"] = {str(k): str(v) for k, v in changes["extra"].items()}
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "headers")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="headers", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "headers_config", keys=sorted(changes))
    return {"ok": True, "config": _headers_view(node)}


SIEM_DEFAULTS = {"enabled": False, "host": "", "port": 514, "facility": 16, "min_severity": "medium"}


@router.get("/siem")
async def siem_state(request: Request, p: Principal = Depends(principal)):
    """SIEM syslog-forwarding configuration and a sample CEF line."""
    p.need("analyst")
    node = request.app.state.node
    async with node.db.sessions() as s:
        row = await s.get(Setting, "siem")
    cfg = {**SIEM_DEFAULTS, **((row.value if row else None) or {})}
    sample = siem.to_cef(type("E", (), {"ts": time.time(), "kind": "waf", "severity": "high",
                                        "gateway": node.name, "source_ip": "203.0.113.9", "app": "portal",
                                        "path": "/login", "rule": "sqli-1", "attack": "T1190",
                                        "message": "SQL injection blocked"})())
    return {"config": cfg, "active": node.siem.active, "sample_cef": sample}


class SiemPatch(BaseModel):
    enabled: bool | None = None
    host: str | None = None
    port: int | None = Field(None, ge=1, le=65535)
    facility: int | None = Field(None, ge=0, le=23)
    min_severity: str | None = Field(None, pattern="^(low|medium|high|critical)$")


@router.patch("/siem")
async def siem_update(body: SiemPatch, request: Request, p: Principal = Depends(principal)):
    """Configure SIEM syslog forwarding (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "siem")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="siem", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "siem_config", keys=sorted(changes))
    return {"ok": True, "config": {**SIEM_DEFAULTS, **cur}}


@router.get("/export/events")
async def export_events(request: Request, format: str = "jsonl", limit: int = 500,
                        p: Principal = Depends(principal)):
    """Export recent security events for SIEM ingestion as CEF or JSON Lines."""
    p.need("analyst")
    p.need_scope("export")      # scoped API keys must hold the 'export' scope
    node = request.app.state.node
    fmt = "cef" if format.lower() == "cef" else "jsonl"
    limit = max(1, min(limit, 5000))
    async with node.db.sessions() as s:
        q = _scoped(select(Event), Event.org_id, p).order_by(Event.id.desc()).limit(limit)
        rows = list(reversed((await s.execute(q)).scalars().all()))
    body = siem.export(rows, fmt)
    media = "text/plain; charset=utf-8" if fmt == "cef" else "application/x-ndjson"
    fname = f"aegis-events.{'cef' if fmt == 'cef' else 'jsonl'}"
    return Response(body, media_type=media,
                    headers={"content-disposition": f'attachment; filename="{fname}"',
                             "x-aegis-export-count": str(len(rows))})


def _apikey_view(k: ApiKey, now: float) -> dict:
    return {"id": k.id, "org_id": k.org_id, "name": k.name, "prefix": k.prefix, "role": k.role,
            "scopes": k.scopes or [], "created_by": k.created_by, "created_at": k.created_at,
            "last_used_at": k.last_used_at, "expires_at": k.expires_at, "revoked": k.revoked,
            "expired": bool(k.expires_at and now > k.expires_at)}


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role: str = Field("analyst", pattern="^(viewer|analyst|org_admin|superadmin)$")
    scopes: list[str] = Field(default_factory=lambda: ["events:read", "export"])
    expires_days: int | None = Field(None, ge=1, le=3650)


@router.get("/apikeys")
async def apikeys_list(request: Request, p: Principal = Depends(principal)):
    """List service-account API keys (never returns a secret)."""
    p.need("org_admin")
    node = request.app.state.node
    now = time.time()
    async with node.db.sessions() as s:
        q = _scoped(select(ApiKey), ApiKey.org_id, p).order_by(ApiKey.id.desc())
        keys = (await s.execute(q)).scalars().all()
    return {"keys": [_apikey_view(k, now) for k in keys], "valid_scopes": list(apikeys.VALID_SCOPES)}


@router.post("/apikeys")
async def apikeys_create(body: ApiKeyCreate, request: Request, p: Principal = Depends(principal)):
    """Create a service-account API key. The full key is returned ONCE and never stored."""
    p.need("org_admin")
    if RANK[body.role] > p.rank:
        raise HTTPException(403, "cannot create a key with a higher role than your own")
    bad = [s for s in body.scopes if s not in apikeys.VALID_SCOPES]
    if bad:
        raise HTTPException(400, f"unknown scope(s): {bad}")
    # an admin's keys are bound to their own organization; a superadmin's follow the selected scope
    org_id = p.org_id
    full, prefix, h = apikeys.generate()
    expires_at = (time.time() + body.expires_days * 86400) if body.expires_days else None
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            k = ApiKey(org_id=org_id, name=body.name, prefix=prefix, token_hash=h, role=body.role,
                       scopes=body.scopes, created_by=p.username, expires_at=expires_at)
            s.add(k)
            await s.flush()
            kid = k.id
    await node.audit(p.username, "apikey_create", name=body.name, role=body.role, scopes=body.scopes)
    return {"ok": True, "id": kid, "prefix": prefix, "key": full,
            "warning": "store this key now - it will not be shown again"}


@router.delete("/apikeys/{key_id}")
async def apikeys_revoke(key_id: int, request: Request, p: Principal = Depends(principal)):
    """Revoke (disable) a service-account API key."""
    p.need("org_admin")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            k = await s.get(ApiKey, key_id)
            if k is None or not p.can_see(k.org_id):
                raise HTTPException(404, "unknown API key")
            k.revoked = True
    await node.audit(p.username, "apikey_revoke", key_id=key_id)
    return {"ok": True, "id": key_id, "revoked": True}


def _bots_view(node) -> dict:
    bp = node.bot_policy
    demo = bp.classify({"user-agent": "python-requests/2.32"})
    return {"mode": bp.mode, "block_categories": list(bp.block_categories),
            "allow_crawlers": bp.allow_crawlers, "enabled": bp.enabled,
            "sample": {"category": demo.category, "is_bot": demo.is_bot,
                       "score": demo.score, "reasons": demo.reasons}}


class BotsPatch(BaseModel):
    mode: str | None = Field(None, pattern="^(off|monitor|block)$")
    block_categories: list[str] | None = None
    allow_crawlers: bool | None = None


@router.get("/bots")
async def bots_state(request: Request, p: Principal = Depends(principal)):
    """Bot / automation detection policy and a sample classification."""
    p.need("analyst")
    return {"config": _bots_view(request.app.state.node)}


@router.patch("/bots")
async def bots_update(body: BotsPatch, request: Request, p: Principal = Depends(principal)):
    """Configure bot detection (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "bots")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="bots", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "bots_config", keys=sorted(changes))
    return {"ok": True, "config": _bots_view(node)}


class TokenReq(BaseModel):
    ttl: int | None = Field(None, ge=60, le=86400)
    scopes: list[str] | None = None


@router.post("/tokens")
async def issue_token(body: TokenReq, request: Request, p: Principal = Depends(principal)):
    """Mint a short-lived stateless JWT access token for the current principal.

    The token carries the caller's role and tenant and is verified by any gateway
    with the shared secret (no session lookup). Pass scopes to mint a narrower
    token than the caller's own access."""
    p.need("viewer")
    node = request.app.state.node
    ttl = min(body.ttl or node.jwt_ttl, 86400)
    claims = {"sub": p.username, "role": p.role, "typ": "access"}
    if p.org_id is not None:
        claims["org"] = p.org_id
    if body.scopes:
        claims["scopes"] = body.scopes
    token = jwt.encode(claims, node.jwt_secret, expires_in=ttl)
    await node.audit(p.username, "token_issue", ttl=ttl, role=p.role)
    return {"access_token": token, "token_type": "Bearer", "expires_in": ttl, "role": p.role}


def _row(obj, cols) -> dict:
    return {c: getattr(obj, c) for c in cols}


@router.get("/backup/export")
async def backup_export(request: Request, p: Principal = Depends(principal)):
    """Export a signed configuration backup (settings, apps, IP blocks) for DR."""
    p.need("superadmin")
    node = request.app.state.node
    async with node.db.sessions() as s:
        settings = (await s.execute(select(Setting))).scalars().all()
        apps = (await s.execute(select(ProtectedApp))).scalars().all()
        blocks = (await s.execute(select(IpBlock))).scalars().all()
    tables = {
        "settings": [{"key": r.key, "value": r.value} for r in settings],
        "protected_apps": [_row(a, ("org_id", "slug", "name", "upstream", "waf_mode",
                                    "harden_headers", "rate_limit", "enabled")) for a in apps],
        "ip_blocks": [_row(b, ("org_id", "cidr", "reason", "expires_at", "created_by")) for b in blocks],
    }
    env = backup.seal(tables, node.backup_secret)
    await node.audit(p.username, "backup_export", counts=env["data"]["counts"])
    return Response(json.dumps(env, default=str), media_type="application/json",
                    headers={"content-disposition": 'attachment; filename="aegis-backup.json"'})


@router.post("/backup/restore")
async def backup_restore(request: Request, p: Principal = Depends(principal)):
    """Verify a signed backup and restore its configuration (superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    try:
        envelope = json.loads(await request.body() or b"{}")
        payload = backup.verify(envelope, node.backup_secret)
    except (ValueError, backup.BackupError) as e:
        raise HTTPException(422, f"invalid backup: {e}")
    t = payload["tables"]
    applied = {"settings": 0, "protected_apps": 0, "ip_blocks": 0}
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            for row in t.get("settings", []):
                existing = await s.get(Setting, row["key"])
                if existing:
                    existing.value = row["value"]
                else:
                    s.add(Setting(key=row["key"], value=row["value"]))
                applied["settings"] += 1
            for a in t.get("protected_apps", []):
                cur = await s.scalar(select(ProtectedApp).where(
                    ProtectedApp.org_id == a["org_id"], ProtectedApp.slug == a["slug"]))
                if cur:
                    for k in ("name", "upstream", "waf_mode", "harden_headers", "rate_limit", "enabled"):
                        setattr(cur, k, a[k])
                else:
                    s.add(ProtectedApp(**a))
                applied["protected_apps"] += 1
            for b in t.get("ip_blocks", []):
                cur = await s.scalar(select(IpBlock).where(
                    IpBlock.org_id == b["org_id"], IpBlock.cidr == b["cidr"]))
                if cur:
                    cur.reason, cur.expires_at, cur.created_by = b["reason"], b["expires_at"], b["created_by"]
                else:
                    s.add(IpBlock(**b))
                applied["ip_blocks"] += 1
    await node.refresh_cache(force=True)
    await node.audit(p.username, "backup_restore", applied=applied, created_at=payload["created_at"])
    return {"ok": True, "restored": applied, "backup_created_at": payload["created_at"]}


@router.get("/policy")
async def policy_state(request: Request, p: Principal = Depends(principal)):
    """The active Policy-as-Code ruleset and any compile errors."""
    p.need("analyst")
    return {"policy": request.app.state.node.policy.summary()}


class PolicyPatch(BaseModel):
    enabled: bool | None = None
    rules: list[dict] | None = None


@router.patch("/policy")
async def policy_update(body: PolicyPatch, request: Request, p: Principal = Depends(principal)):
    """Replace the detection ruleset (platform-wide; superadmin only).

    The submitted rules are compiled before saving; any rule that fails to compile
    is rejected so a broken ruleset cannot be stored."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    # validate the merged config up front; refuse to persist a ruleset with errors
    async with node.db.sessions() as s:
        row = await s.get(Setting, "policy")
    merged = dict((row.value if row else None) or {})
    merged.update(changes)
    trial = PolicyEngine.from_config(merged)
    if trial.errors:
        raise HTTPException(422, {"message": "policy has compile errors", "errors": trial.errors})
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "policy")
            if row:
                row.value = merged
            else:
                s.add(Setting(key="policy", value=merged))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "policy_config", rules=len(merged.get("rules", [])))
    return {"ok": True, "policy": node.policy.summary()}


class PolicyTestReq(BaseModel):
    method: str = "GET"
    path: str = "/"
    query: str = ""
    headers: dict = Field(default_factory=dict)
    ip: str = ""


@router.post("/policy/test")
async def policy_test(body: PolicyTestReq, request: Request, p: Principal = Depends(principal)):
    """Dry-run the active ruleset against a sample request (no traffic affected)."""
    p.need("analyst")
    node = request.app.state.node
    decision = node.policy.evaluate(RequestCtx(method=body.method, path=body.path,
                                               query=body.query, headers=body.headers, ip=body.ip))
    return {"decision": decision}


class RuleSuggestReq(BaseModel):
    description: str = Field(..., min_length=3, max_length=1000)
    samples: list[dict] | None = None


@router.post("/policy/suggest")
async def policy_suggest(body: RuleSuggestReq, request: Request, p: Principal = Depends(principal)):
    """AI copilot: turn a plain-language threat description into a validated
    policy-as-code rule, dry-run against any provided samples. The rule is a
    *suggestion* - enforcing it is a separate PATCH /api/policy by an operator."""
    p.need("analyst")
    agent = request.app.state.agent
    out = await rulegen.propose_rule(body.description, llm=getattr(agent, "llm", None),
                                     model=getattr(agent, "model", ""), samples=(body.samples or [])[:10])
    await request.app.state.node.audit(p.username, "policy_suggest", engine=out["engine"], valid=out["valid"])
    return out


# ------------------------------------------------------------------ AI WAF (ML payload classifier)
def _mlwaf_view(node) -> dict:
    info = node.mlwaf.info()
    info.update({"enabled": node.mlwaf_enabled, "mode": node.mlwaf_mode})
    return info


@router.get("/mlwaf")
async def mlwaf_state(request: Request, p: Principal = Depends(principal)):
    """AI-WAF classifier status: engine (ml/lexical), model card and held-out metrics."""
    p.need("analyst")
    return _mlwaf_view(request.app.state.node)


class MlwafPatch(BaseModel):
    enabled: bool | None = None
    mode: str | None = Field(None, pattern="^(monitor|block)$")
    threshold: float | None = Field(None, ge=0.5, le=0.99)


@router.patch("/mlwaf")
async def mlwaf_update(body: MlwafPatch, request: Request, p: Principal = Depends(principal)):
    """Enable/disable the AI WAF and set its mode and decision threshold (superadmin)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "mlwaf")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="mlwaf", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "mlwaf_config", keys=sorted(changes))
    return {"ok": True, "config": _mlwaf_view(node)}


@router.post("/mlwaf/train")
async def mlwaf_train(request: Request, p: Principal = Depends(principal)):
    """Train and persist the AI-WAF classifier on the labelled payload corpus (superadmin)."""
    p.need("superadmin")
    node = request.app.state.node
    if not node.mlwaf.available:
        raise HTTPException(503, "scikit-learn/joblib not installed on this node")
    try:
        card = node.mlwaf.train(actor=p.username)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(422, str(e))
    await node.audit(p.username, "mlwaf_train", version=card.version, f1=card.f1)
    return {"ok": True, "trained": True, "card": mlwaf.asdict(card)}


class MlwafTestReq(BaseModel):
    payload: str = Field(..., max_length=4000)


@router.post("/mlwaf/test")
async def mlwaf_test(body: MlwafTestReq, request: Request, p: Principal = Depends(principal)):
    """Score an arbitrary payload with the AI WAF (dry-run; affects no traffic)."""
    p.need("analyst")
    return {"assessment": request.app.state.node.mlwaf.assess(body.payload)}


# ------------------------------------------------------------------ AI Shield (prompt-injection firewall)
@router.get("/aishield")
async def aishield_state(request: Request, p: Principal = Depends(principal)):
    """Prompt-injection firewall configuration for protected AI endpoints."""
    p.need("analyst")
    return {"config": request.app.state.node.aishield.summary()}


class AishieldPatch(BaseModel):
    enabled: bool | None = None
    mode: str | None = Field(None, pattern="^(off|monitor|block)$")
    threshold: float | None = Field(None, ge=0.3, le=0.95)
    paths: list[str] | None = None


@router.patch("/aishield")
async def aishield_update(body: AishieldPatch, request: Request, p: Principal = Depends(principal)):
    """Tune the prompt-injection firewall (platform-wide; superadmin only)."""
    p.need("superadmin")
    node = request.app.state.node
    changes = body.model_dump(exclude_none=True)
    if "paths" in changes:
        changes["paths"] = [str(x)[:120] for x in changes["paths"]][:20]
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, "aishield")
            cur = dict((row.value if row else None) or {})
            cur.update(changes)
            if row:
                row.value = cur
            else:
                s.add(Setting(key="aishield", value=cur))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "aishield_config", keys=sorted(changes))
    return {"ok": True, "config": node.aishield.summary()}


class AishieldTestReq(BaseModel):
    text: str = Field(..., max_length=8000)


@router.post("/aishield/test")
async def aishield_test(body: AishieldTestReq, request: Request, p: Principal = Depends(principal)):
    """Scan arbitrary text for prompt injection (dry-run; affects no traffic)."""
    p.need("analyst")
    v = aishield_mod.scan_text(body.text, request.app.state.node.aishield.threshold)
    return {"verdict": {"score": v.score, "flagged": v.flagged, "category": v.category, "reasons": v.reasons}}


@router.get("/events/stream")
async def stream(request: Request, p: Principal = Depends(principal)):
    """Server-Sent Events: live security events (works across all gateways - reads the shared DB)."""
    node = request.app.state.node

    async def gen():
        async with node.db.sessions() as s:
            last = await s.scalar(select(func.max(Event.id))) or 0
        yield "retry: 3000\n\n"
        while not await request.is_disconnected():
            async with node.db.sessions() as s:
                rows = (await s.execute(_scoped(select(Event).where(Event.id > last), Event.org_id, p)
                                        .order_by(Event.id).limit(100))).scalars().all()
                if not rows:
                    newest = await s.scalar(select(func.max(Event.id))) or last
                    last = max(last, newest)
            for e in rows:
                last = max(last, e.id)
                yield f"id: {e.id}\nevent: security\ndata: {json.dumps(ev_dict(e), default=str)}\n\n"
            yield ": ping\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"cache-control": "no-store", "x-accel-buffering": "no"})


@router.get("/incidents")
async def incidents(request: Request, status: str = "", p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        q = _scoped(select(Incident), Incident.org_id, p)
        if status:
            q = q.where(Incident.status == status)
        rows = (await s.execute(q.order_by(Incident.updated_at.desc()).limit(100))).scalars().all()
    return {"incidents": [{"id": i.id, "org_id": i.org_id, "kind": i.kind, "title": i.title, "severity": i.severity,
                           "status": i.status, "attack": i.attack, "attack_name": ATTACK.get(i.attack, ""),
                           "opened_at": i.opened_at, "updated_at": i.updated_at, "closed_at": i.closed_at,
                           "timeline": i.timeline} for i in rows]}


@router.post("/incidents/{iid}/triage")
async def incident_triage(iid: int, request: Request, p: Principal = Depends(principal)):
    """AI triage: a grounded bilingual summary + recommended response for one incident.

    Uses Claude when a model is configured, otherwise a deterministic rules engine.
    Advisory only - it explains and recommends, it never acts.
    """
    p.need("analyst")
    node = request.app.state.node
    async with node.db.sessions() as s:
        inc = await s.get(Incident, iid)
        if inc is None or not p.can_see(inc.org_id):
            raise HTTPException(404, "incident not found")
        upper = (inc.closed_at or time.time()) + 300
        base = _scoped(select(Event), Event.org_id, p).where(Event.ts >= inc.opened_at - 1800, Event.ts <= upper)
        if inc.org_id is not None:
            base = base.where(Event.org_id == inc.org_id)
        focus = triage_mod._ip_from_key(inc.key)
        q = base.where(Event.source_ip == focus) if focus else base
        evs = (await s.execute(q.order_by(Event.ts.desc()).limit(200))).scalars().all()
        if not evs and focus:  # fall back to org-wide window if the focus IP has no events
            evs = (await s.execute(base.order_by(Event.ts.desc()).limit(200))).scalars().all()
        incident_d = {"title": inc.title, "severity": inc.severity, "kind": inc.kind,
                      "attack": inc.attack, "status": inc.status, "key": inc.key}
    agent = request.app.state.agent
    out = await triage_mod.triage_incident(incident_d, [ev_dict(e) for e in evs],
                                           llm=getattr(agent, "llm", None), model=getattr(agent, "model", ""))
    await node.audit(p.username, "incident_triage", incident=iid, engine=out["engine"])
    return {"incident_id": iid, "triage": out}


@router.post("/incidents/{iid}/resolve")
async def resolve_incident(iid: int, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    res = await P(request).agent.t_resolve(p.ctx(), incident_id=iid)
    if res.get("error"):
        raise HTTPException(404, res["error"])
    await request.app.state.node.audit(p.username, "incident_resolve", incident=iid)
    return res


# ---------------------------------------------------------------------------- scanner
class ScanBody(BaseModel):
    target_type: str = Field(pattern="^(app|asset|network)$")
    target_id: int
    route: str = Field(default="gateway", pattern="^(gateway|direct)$")


def scan_dict(sc: Scan, lines: bool = False) -> dict:
    d = {"id": sc.id, "org_id": sc.org_id, "target_type": sc.target_type, "target_id": sc.target_id,
         "target_label": sc.target_label, "route": sc.route, "status": sc.status, "started_at": sc.started_at,
         "finished_at": sc.finished_at, "score": sc.score, "probes": sc.probes, "requested_by": sc.requested_by,
         "summary": sc.summary}
    if lines:
        d["lines"] = sc.lines
    return d


def finding_dict(f: Finding) -> dict:
    meta = describe(f.check)
    return {"id": f.id, "org_id": f.org_id, "scan_id": f.scan_id, "target_type": f.target_type,
            "target_id": f.target_id, "check": f.check, "title": f.title, "title_ar": meta.get("title_ar", f.title),
            "severity": f.severity, "cvss": f.cvss, "cwe": f.cwe, "attack": f.attack,
            "attack_name": ATTACK.get(f.attack, ""), "endpoint": f.endpoint, "param": f.param,
            "evidence": f.evidence, "fix": f.fix, "fix_ar": meta.get("fix_ar", ""), "status": f.status,
            "patch_id": f.patch_id, "created_at": f.created_at}


@router.post("/scans")
async def start_scan(body: ScanBody, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    st = P(request)
    async with st.node.db.sessions() as s:
        obj = await s.get(TARGET_MODELS[body.target_type], body.target_id)
    if obj is None or (p.org_id is not None and obj.org_id != p.org_id):
        raise HTTPException(404, "target not found in your organization")
    if body.target_type == "network":
        net = ipaddress.ip_network(obj.cidr, strict=False)
        if net.num_addresses > MAX_DISCOVERY_HOSTS + 2:
            raise HTTPException(400, f"network {net} is too large to sweep (max /22)")
    running = await _running_scans(st, obj.org_id)
    if running >= 3:
        raise HTTPException(429, "3 scans already running for this organization")
    sid = await st.platform.start_scan(obj.org_id, body.target_type, body.target_id, body.route, p.username)
    return {"scan_id": sid}


async def _running_scans(st, org_id: int) -> int:
    async with st.node.db.sessions() as s:
        return await s.scalar(select(func.count(Scan.id)).where(Scan.org_id == org_id,
                                                                 Scan.status.in_(("queued", "running"))))


@router.get("/scans")
async def list_scans(request: Request, p: Principal = Depends(principal)):
    async with request.app.state.node.db.sessions() as s:
        rows = (await s.execute(_scoped(select(Scan), Scan.org_id, p).order_by(Scan.id.desc()).limit(60))).scalars()
        return {"scans": [scan_dict(x) for x in rows.all()]}


def _scan_findings(sc: Scan):
    """Findings that belong to a scan's target (a discovery sweep: every asset of that network)."""
    if sc.target_type == "network":
        ids = select(Asset.id).where(Asset.network_id == sc.target_id)
        return (Finding.target_type == "asset") & Finding.target_id.in_(ids)
    return (Finding.target_type == sc.target_type) & (Finding.target_id == sc.target_id)


@router.get("/scans/{sid}")
async def get_scan(sid: int, request: Request, p: Principal = Depends(principal)):
    async with request.app.state.node.db.sessions() as s:
        sc = await s.get(Scan, sid)
        if sc is None or (p.org_id is not None and sc.org_id != p.org_id):
            raise HTTPException(404, "not found")
        found = (await s.execute(select(Finding).where(_scan_findings(sc)).order_by(Finding.cvss.desc()))).scalars().all()
    return {**scan_dict(sc, lines=True), "findings": [finding_dict(f) for f in found]}


@router.get("/findings")
async def findings(request: Request, status: str = "", p: Principal = Depends(principal)):
    async with request.app.state.node.db.sessions() as s:
        q = _scoped(select(Finding), Finding.org_id, p)
        if status:
            q = q.where(Finding.status == status)
        rows = (await s.execute(q.order_by(Finding.cvss.desc(), Finding.id.desc()).limit(500))).scalars().all()
    return {"findings": [finding_dict(f) for f in rows], "catalog": {k: describe(k) for k in CHECKS}}


class FixBody(BaseModel):
    finding_ids: list[int] = Field(default_factory=list, max_length=200)
    scan_id: int | None = None
    verify: bool = True


@router.post("/findings/autofix")
async def autofix(body: FixBody, request: Request, p: Principal = Depends(principal)):
    """Strix-style auto-patching: virtual patch every open finding, then re-scan through the gateway."""
    p.need("analyst")
    st = P(request)
    async with st.node.db.sessions() as s:
        q = _scoped(select(Finding.id), Finding.org_id, p).where(Finding.status == "open")
        if body.finding_ids:
            q = q.where(Finding.id.in_(body.finding_ids))
        if body.scan_id:
            sc = await s.get(Scan, body.scan_id)
            if sc is None or (p.org_id is not None and sc.org_id != p.org_id):
                raise HTTPException(404, "scan not found")
            q = q.where(_scan_findings(sc))
        ids = list((await s.execute(q)).scalars().all())
    if not ids:
        return {"patched": 0, "verified": 0, "patches": [], "rescans": []}
    return await st.platform.autofix(ids, p.username, verify=body.verify)


class StatusBody(BaseModel):
    status: str = Field(pattern="^(open|accepted|fixed)$")


@router.post("/findings/{fid}/status")
async def finding_status(fid: int, body: StatusBody, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            f = await s.get(Finding, fid)
            if f is None or (p.org_id is not None and f.org_id != p.org_id):
                raise HTTPException(404, "not found")
            f.status = body.status
    await node.audit(p.username, "finding_status", finding=fid, status=body.status)
    return {"ok": True}


# ---------------------------------------------------------------------------- WAF
@router.get("/waf")
async def waf_state(request: Request, p: Principal = Depends(principal)):
    from aegis.platform.waf import SIGNATURES
    node = request.app.state.node
    async with node.db.sessions() as s:
        patches = (await s.execute(_scoped(select(VirtualPatch), VirtualPatch.org_id, p)
                                   .order_by(VirtualPatch.id.desc()))).scalars().all()
        blocks = (await s.execute(select(IpBlock).order_by(IpBlock.id.desc()))).scalars().all()
        orgs = (await s.execute(_scoped(select(Organization), Organization.id, p))).scalars().all()
        apps = {a.id: a.name for a in (await s.execute(select(ProtectedApp))).scalars().all()}
        day = time.time() - 86400
        hits = dict((await s.execute(_scoped(select(Event.rule, func.count(Event.id)).where(
            Event.kind == "waf", Event.ts > day), Event.org_id, p).group_by(Event.rule))).all())
    blocks = [b for b in blocks if p.org_id is None or b.org_id in (None, p.org_id)]
    return {
        "orgs": [{"id": o.id, "slug": o.slug, "name": o.name, "waf_mode": o.waf_mode} for o in orgs],
        "signatures": [{"id": x.id, "category": x.category, "severity": x.severity, "attack": x.attack,
                        "attack_name": ATTACK.get(x.attack, ""), "where": list(x.where),
                        "hits_24h": hits.get(x.id, 0)} for x in SIGNATURES],
        "patches": [{"id": v.id, "org_id": v.org_id, "app": apps.get(v.app_id, ""), "kind": v.kind, "path": v.path,
                     "param": v.param, "description": v.description, "enabled": v.enabled,
                     "hits_24h": hits.get(f"vpatch-{v.id}", 0), "created_by": v.created_by, "created_at": v.created_at}
                    for v in patches],
        "blocks": [{"id": b.id, "org_id": b.org_id, "cidr": b.cidr, "reason": b.reason, "expires_at": b.expires_at,
                    "created_by": b.created_by, "created_at": b.created_at} for b in blocks],
    }


class PatchToggle(BaseModel):
    enabled: bool


@router.patch("/waf/patches/{vid}")
async def toggle_patch(vid: int, body: PatchToggle, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            v = await s.get(VirtualPatch, vid)
            if v is None or (p.org_id is not None and v.org_id != p.org_id):
                raise HTTPException(404, "not found")
            v.enabled = body.enabled
            f = await s.get(Finding, v.finding_id) if v.finding_id else None
            if f is not None and not body.enabled and f.status in ("patched", "mitigated"):
                f.status = "open"
    await node.refresh_cache(force=True)
    await node.audit(p.username, "virtual_patch_toggle", patch=vid, enabled=body.enabled)
    return {"ok": True}


class BlockBody(BaseModel):
    cidr: str = Field(max_length=60)
    minutes: int | None = Field(default=60, ge=1, le=525600)
    reason: str = Field(default="", max_length=300)


@router.post("/waf/blocks")
async def add_block(body: BlockBody, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    try:
        net = ipaddress.ip_network(body.cidr, strict=False)
    except ValueError as exc:
        raise HTTPException(400, "invalid IP/CIDR") from exc
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            s.add(IpBlock(org_id=p.org_id, cidr=str(net), reason=body.reason or "manual",
                          expires_at=time.time() + body.minutes * 60 if body.minutes else None, created_by=p.username))
    await node.refresh_cache(force=True)
    await node.audit(p.username, "ip_block", cidr=str(net))
    return {"ok": True}


@router.delete("/waf/blocks/{bid}")
async def del_block(bid: int, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            b = await s.get(IpBlock, bid)
            if b is None or (p.org_id is not None and b.org_id != p.org_id):
                raise HTTPException(404, "not found")
            await s.delete(b)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "ip_unblock", block=bid)
    return {"ok": True}


# ---------------------------------------------------------------------------- zero-trust firewall policy
@router.get("/firewall")
async def firewall(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        rules = (await s.execute(_scoped(select(FirewallRule), FirewallRule.org_id, p)
                                 .order_by(FirewallRule.id.desc()))).scalars().all()
    return {"rules": [{"id": r.id, "org_id": r.org_id, "network_id": r.network_id, "asset_id": r.asset_id,
                       "action": r.action, "proto": r.proto, "port": r.port, "src": r.src, "dst": r.dst,
                       "reason": r.reason, "created_by": r.created_by, "created_at": r.created_at} for r in rules]}


@router.get("/firewall/nftables", response_class=Response)
async def nftables(request: Request, p: Principal = Depends(principal)):
    """Export the zero-trust micro-segmentation policy as an nftables ruleset."""
    node = request.app.state.node
    async with node.db.sessions() as s:
        orgs = (await s.execute(_scoped(select(Organization), Organization.id, p))).scalars().all()
        out = ["#!/usr/sbin/nft -f", "# AEGIS zero-trust micro-segmentation policy",
               f"# generated {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} - review before applying", ""]
        for o in orgs:
            nets = (await s.execute(select(Network).where(Network.org_id == o.id))).scalars().all()
            rules = (await s.execute(select(FirewallRule).where(FirewallRule.org_id == o.id))).scalars().all()
            assets = {a.id: a for a in (await s.execute(select(Asset).where(Asset.org_id == o.id))).scalars().all()}
            table = "aegis_" + o.slug.replace("-", "_")
            out += [f"table inet {table} {{", "  chain forward {",
                    "    type filter hook forward priority 0; policy accept;",
                    "    ct state established,related accept"]
            for n in nets:
                if n.trust_level == 0:
                    restricted = [x.cidr for x in nets if x.trust_level >= 3]
                    for cidr in restricted:
                        out.append(f"    ip saddr {n.cidr} ip daddr {cidr} drop  # untrusted {n.name} -> {cidr}")
            for r in rules:
                dst = r.dst
                if r.asset_id in assets:
                    dst = assets[r.asset_id].host
                daddr = f"ip daddr {dst} " if _is_ip(dst) else ""
                src = f"ip saddr {r.src} " if r.src not in ("any", "") else ""
                port = f"{r.proto} dport {r.port} " if r.port else ""
                out.append(f"    {src}{daddr}{port}{r.action}  # {r.reason}" + ("" if daddr or not dst else f" (host {dst})"))
            out += ["  }", "}", ""]
    return Response("\n".join(out), media_type="text/plain",
                    headers={"content-disposition": "attachment; filename=aegis-policy.nft"})


# ---------------------------------------------------------------------------- host shield (real enforcement)
@router.get("/firewall/enforce")
async def enforce_policy(request: Request, p: Principal = Depends(principal)):
    """Structured policy pulled by `aegis-shield` on a real host to program nftables.
    Contains every active IP block and every firewall rule with an IP-literal destination."""
    p.need("superadmin")
    node = request.app.state.node
    now = time.time()
    async with node.db.sessions() as s:
        blocks = (await s.execute(select(IpBlock))).scalars().all()
        rules = (await s.execute(select(FirewallRule))).scalars().all()
        assets = {a.id: a for a in (await s.execute(select(Asset))).scalars().all()}
    out_rules = []
    for r in rules:
        dst = assets[r.asset_id].host if r.asset_id in assets else r.dst
        if dst not in ("", "any") and not _is_ip(dst):
            continue  # hostnames cannot be enforced in the kernel
        out_rules.append({"id": r.id, "action": r.action, "proto": r.proto, "port": r.port,
                          "src": r.src or "any", "dst": dst or "any", "reason": r.reason[:120]})
    active = sorted({b.cidr for b in blocks if b.expires_at is None or b.expires_at > now})
    body = {"blocks": active, "rules": out_rules}
    body["version"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    return body


class ShieldReport(BaseModel):
    host: str = Field(max_length=80)
    version: str = Field(max_length=32)
    blocks: int = Field(ge=0)
    rules: int = Field(ge=0)
    mode: str = Field(max_length=12)  # enforce | dry-run
    error: str = Field(default="", max_length=500)


@router.post("/firewall/shield")
async def shield_report(body: ShieldReport, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    prev = await _load(request, "shield:" + body.host) or {}
    await _store(request, "shield:" + body.host, {**body.model_dump(), "seen": time.time()})
    if prev.get("version") != body.version or prev.get("error") != body.error:
        node = request.app.state.node
        msg = (f"host shield {body.host}: {body.mode} {body.blocks} blocked source(s), {body.rules} rule(s)"
               + (f" - ERROR {body.error}" if body.error else ""))
        await node.emit("firewall", msg, severity="high" if body.error else "info",
                        data={"shield": body.host, "version": body.version}, audit=not body.error)
    return {"ok": True}


@router.get("/firewall/shields")
async def shields(request: Request, p: Principal = Depends(principal)):
    async with request.app.state.node.db.sessions() as s:
        rows = (await s.execute(select(Setting).where(Setting.key.like("shield:%")))).scalars().all()
    now = time.time()
    return {"shields": [{**r.value, "online": now - r.value.get("seen", 0) < 30} for r in rows]}


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_network(v, strict=False)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------- cluster
@router.get("/cluster")
async def cluster(request: Request, p: Principal = Depends(principal)):
    data = await request.app.state.node.cluster()
    data["entry_point"] = request.app.state.node.cfg.lb_url or None
    return data


@router.get("/cluster/ping", include_in_schema=False)
async def ping(request: Request):
    node = request.app.state.node
    if node.chaos:
        raise HTTPException(503, "failure drill")
    return {"node": node.name, "leader": node.is_leader, "ts": time.time()}


class ChaosBody(BaseModel):
    fail: bool


@router.post("/cluster/{name}/chaos")
async def chaos(name: str, body: ChaosBody, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    node = request.app.state.node
    if not node.cfg.lab_mode:
        raise HTTPException(403, "failure drills are available in lab mode only")
    if not await node.set_chaos(name, body.fail):
        raise HTTPException(404, "unknown gateway")
    await node.audit(p.username, "gateway_drill", node=name, fail=body.fail)
    await node.emit("cluster", f"failure drill: {name} {'FAILED by operator' if body.fail else 'restored'}",
                    severity="medium" if body.fail else "info", data={"node": name, "drill": True})
    return {"ok": True}


# ---------------------------------------------------------------------------- zero-trust multi-CDN
def _cdn(request: Request):
    cdn = request.app.state.cdn
    if not cdn.enabled:
        raise HTTPException(503, "CDN plane not configured")
    return cdn


@router.get("/cdn")
async def cdn_status(request: Request, p: Principal = Depends(principal)):
    return request.app.state.cdn.status()


@router.get("/cdn/consensus")
async def cdn_consensus(request: Request, p: Principal = Depends(principal)):
    return request.app.state.cdn.consensus or {}


@router.post("/cdn/probe")
async def cdn_probe(request: Request, path: str = "/content/index.html", p: Principal = Depends(principal)):
    cdn = _cdn(request)
    out = await cdn.fetch(path)
    return out.summary()


class EdgeControl(BaseModel):
    edge: str
    offline: bool | None = None
    blackhole: bool | None = None
    latency_ms: int | None = Field(default=None, ge=0, le=20000)
    tamper: str | None = None


@router.post("/cdn/edge")
async def cdn_edge(body: EdgeControl, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    cdn = _cdn(request)
    if not request.app.state.node.cfg.lab_mode:
        raise HTTPException(403, "lab mode only")
    modes = body.model_dump(exclude_none=True, exclude={"edge"})
    res = await cdn.lab.set_edge(body.edge, **modes)
    await request.app.state.node.audit(p.username, "edge_control", edge=body.edge, **modes)
    return res


@router.post("/cdn/reset")
async def cdn_reset(request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    return await _cdn(request).lab.reset()


@router.post("/cdn/release/{edge}")
async def cdn_release(edge: str, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    res = await request.app.state.agent.execute("release_edge", {"edge": edge}, p.ctx(), reason="console")
    return res


@router.post("/cdn/scenarios")
async def cdn_scenarios(request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    cdn = _cdn(request)
    res = await cdn.lab.run_scenarios()
    await cdn.flush()
    await _store(request, "cdn:scenarios", res)
    return res


@router.post("/cdn/benchmark")
async def cdn_benchmark(request: Request, n: int = 30, p: Principal = Depends(principal)):
    p.need("superadmin")
    cdn = _cdn(request)
    res = await cdn.lab.benchmark(n)
    await _store(request, "cdn:benchmark", res)
    return res


class CanaryBody(BaseModel):
    preset: str | None = None
    raw: str | None = Field(default=None, max_length=200_000)


@router.post("/cdn/canary")
async def cdn_canary(body: CanaryBody, request: Request, p: Principal = Depends(principal)):
    """Config Vaccine + canary deployment with automatic rollback."""
    p.need("superadmin")
    cdn = _cdn(request)
    if body.preset:
        if body.preset not in PRESETS:
            raise HTTPException(400, "unknown preset")
        raw = json.dumps(PRESETS[body.preset]).encode()
    elif body.raw:
        raw = body.raw.encode()
    else:
        raise HTTPException(400, "preset or raw config required")
    res = await cdn.lab.deploy_config(raw)
    await request.app.state.node.audit(p.username, "canary_deploy", preset=body.preset, deployed=res["deployed"],
                                       rolled_back=res["rolled_back"])
    await _store(request, "cdn:canary", res)
    return res


@router.get("/cdn/presets")
async def cdn_presets(p: Principal = Depends(principal)):
    return {"presets": {k: v for k, v in PRESETS.items()}}


async def _store(request: Request, key: str, value: dict) -> None:
    node = request.app.state.node
    value = json.loads(json.dumps(value, default=str))
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            row = await s.get(Setting, key)
            if row:
                row.value = value
            else:
                s.add(Setting(key=key, value=value))


async def _load(request: Request, key: str) -> dict | None:
    async with request.app.state.node.db.sessions() as s:
        row = await s.get(Setting, key)
    return row.value if row else None


# ---------------------------------------------------------------------------- transparency log
@router.get("/log")
async def log_entries(request: Request, limit: int = 50, p: Principal = Depends(principal)):
    log = request.app.state.node.log
    sth = await log.signed_tree_head()
    entries = await log.entries(limit=max(1, min(limit, 200)))
    if p.org_id is not None:
        entries = [e for e in entries if e["entry"].get("org_id") in (None, p.org_id)]
    return {"sth": sth, "entries": entries}


@router.get("/log/proof/{index}")
async def log_proof(index: int, request: Request, p: Principal = Depends(principal)):
    log = request.app.state.node.log
    await log.sync()
    if not 0 <= index < log.size:
        raise HTTPException(404, "no such entry")
    return await log.proof(index)


@router.post("/log/verify")
async def log_verify(request: Request, p: Principal = Depends(principal)):
    res = await request.app.state.node.log.verify()
    await request.app.state.node.audit(p.username, "log_verify", ok=res["ok"], size=res["size"])
    return res


# ---------------------------------------------------------------------------- agent
class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


@router.get("/agent")
async def agent_state(request: Request, p: Principal = Depends(principal)):
    return await request.app.state.agent.state(p.ctx())


@router.get("/agent/chat")
async def agent_history(request: Request, p: Principal = Depends(principal)):
    return {"messages": await request.app.state.agent.history(p.user.id if p.user else 0)}


@router.post("/agent/chat")
async def agent_chat(body: ChatBody, request: Request, p: Principal = Depends(principal)):
    return await request.app.state.agent.chat(body.message, p.user.id if p.user else 0, p.ctx())


@router.delete("/agent/chat")
async def agent_clear(request: Request, p: Principal = Depends(principal)):
    await request.app.state.agent.clear(p.user.id if p.user else 0)
    return {"ok": True}


@router.post("/agent/actions/{aid}/{decision}")
async def agent_decide(aid: int, decision: str, request: Request, p: Principal = Depends(principal)):
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "approve or reject")
    res = await request.app.state.agent.decide(aid, decision == "approve", p.ctx())
    if res.get("status") == "denied":
        raise HTTPException(403, res["error"])
    return res


class AutonomyBody(BaseModel):
    level: str


@router.post("/agent/autonomy")
async def agent_autonomy(body: AutonomyBody, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    try:
        await request.app.state.agent.set_autonomy(body.level, p.ctx())
    except ValueError as exc:
        raise HTTPException(400, "level must be observe, assist or autonomous") from exc
    return {"ok": True}


@router.post("/agent/tick")
async def agent_tick(request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    await request.app.state.agent.tick()
    return {"ok": True}


# ---------------------------------------------------------------------------- experiments
@router.post("/experiments/run")
async def run_experiments(request: Request, n: int = 30, p: Principal = Depends(principal)):
    p.need("superadmin")
    if not request.app.state.node.cfg.lab_mode:
        raise HTTPException(403, "lab mode only")
    return await request.app.state.platform.run_experiments_bg(p.username, n=n)


@router.get("/experiments")
async def experiments(request: Request, p: Principal = Depends(principal)):
    run = request.app.state.platform.experiments
    live = None
    if run is not None and run.running:
        live = {"running": True, "lines": run.lines[-200:], "results": run.results,
                "started": run.started}
    return {"live": live, "last": await _load(request, "experiments:last")}


# ---------------------------------------------------------------------------- report & audit
@router.get("/report")
async def report(request: Request, p: Principal = Depends(principal)):
    st = request.app.state
    node = st.node
    async with node.db.sessions() as s:
        fnd = (await s.execute(_scoped(select(Finding), Finding.org_id, p).order_by(Finding.cvss.desc()))).scalars().all()
        incs = (await s.execute(_scoped(select(Incident), Incident.org_id, p)
                                .order_by(Incident.opened_at.desc()).limit(30))).scalars().all()
        scans = (await s.execute(_scoped(select(Scan), Scan.org_id, p).order_by(Scan.id.desc()).limit(20))).scalars().all()
        acts = (await s.execute(select(AgentAction).order_by(AgentAction.id.desc()).limit(30))).scalars().all()
        orgs = (await s.execute(_scoped(select(Organization), Organization.id, p))).scalars().all()
    return {
        "generated_at": time.time(), "generated_by": p.username, "node": node.name,
        "branding": st.branding.data(), "scope": [o.name for o in orgs],
        "overview": await st.platform.overview(p.org_id),
        "findings": [finding_dict(f) for f in fnd],
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "attack": i.attack,
                       "opened_at": i.opened_at, "steps": len(i.timeline or [])} for i in incs],
        "scans": [scan_dict(x) for x in scans],
        "agent_actions": [{"ts": a.ts, "tool": a.tool, "status": a.status, "actor": a.actor, "risk": a.risk}
                          for a in acts if p.org_id is None or a.org_id == p.org_id],
        "experiments": await _load(request, "experiments:last"),
        "cdn": {"scenarios": await _load(request, "cdn:scenarios"), "benchmark": await _load(request, "cdn:benchmark"),
                "canary": await _load(request, "cdn:canary")},
        "sth": await node.log.signed_tree_head(),
    }


@router.get("/audit")
async def audit(request: Request, limit: int = 100, p: Principal = Depends(principal)):
    p.need("org_admin")
    entries = await request.app.state.node.log.entries(limit=max(1, min(limit, 300)))
    entries = [e for e in entries if e["entry"].get("type") == "audit"]
    if p.org_id is not None:
        entries = [e for e in entries if e["entry"].get("org_id") in (None, p.org_id)]
    return {"entries": entries}


@router.get("/system")
async def system(request: Request, p: Principal = Depends(principal)):
    import platform as pf
    import sys

    from aegis import __version__
    node = request.app.state.node
    return {"version": __version__, "node": node.name, "python": sys.version.split()[0], "platform": pf.platform(),
            "database": "postgresql" if not node.db.is_sqlite else "sqlite", "lab_mode": node.cfg.lab_mode,
            "agent_brain": request.app.state.agent.brain, "cdn": request.app.state.cdn.enabled,
            "uptime_s": int(time.time() - node.started), "leader": node.is_leader,
            "attack_techniques": ATTACK}


@router.get("/networks/{nid}/map")
async def network_map(nid: int, request: Request, p: Principal = Depends(principal)):
    async with request.app.state.node.db.sessions() as s:
        n = await s.get(Network, nid)
        if n is None or (p.org_id is not None and n.org_id != p.org_id):
            raise HTTPException(404, "not found")
        assets = (await s.execute(select(Asset).where(Asset.network_id == nid))).scalars().all()
    return {"network": {"id": n.id, "name": n.name, "cidr": n.cidr},
            "assets": [{"id": a.id, "name": a.name, "host": a.host, "risk": a.risk} for a in assets]}
