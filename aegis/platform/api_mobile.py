"""API for the AEGIS Responder mobile app (the on-call security officer's phone).

Pairing (no passwords on the phone):
  1. In the web console a signed-in user asks for a one-time code -> shown as a QR code.
  2. The phone scans it, creates a P-256 key pair whose private key is non-extractable,
     and sends the code + its public key.
  3. The server returns a device bearer token. Every state-changing request from the
     phone must ALSO be signed with the device key (see deps.verify_device_signature):
     a stolen token alone cannot approve an action, block an IP or lock anything down.
Devices are listed and revoked from the web console or from the phone itself.
"""
from __future__ import annotations

import base64
import secrets
import time
from urllib.parse import quote

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from aegis.db.models import Event, Incident, MobileDevice, Organization, PairingCode, ProtectedApp, Setting, User
from aegis.platform.deps import Principal, client_ip, principal
from aegis.platform.security import token_hash

router = APIRouter(prefix="/api/mobile")
PAIR_TTL_S = 300
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I


def _code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(12))  # ~60 bits
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def _base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}"


def _dev_dict(d: MobileDevice, current: int | None = None) -> dict:
    return {"id": d.id, "user_id": d.user_id, "name": d.name, "platform": d.platform, "created_at": d.created_at,
            "last_seen": d.last_seen, "last_ip": d.last_ip, "revoked": d.revoked, "current": d.id == current}


# ---------------------------------------------------------------------------- pairing
@router.post("/pair/start")
async def pair_start(request: Request, p: Principal = Depends(principal)):
    if p.user is None or p.device_id is not None:
        raise HTTPException(403, "sign in to the web console to pair a phone")
    node = request.app.state.node
    code = _code()
    expires = time.time() + PAIR_TTL_S
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            s.add(PairingCode(code_hash=token_hash(code), user_id=p.user.id, expires_at=expires))
    await node.audit(p.username, "mobile_pair_start")
    url = _base_url(request)
    return {"code": code, "expires_at": expires, "url": url,
            "qr": f"aegis://pair?u={quote(url, safe='')}&c={code}"}


class PairBody(BaseModel):
    code: str = Field(min_length=6, max_length=20)
    name: str = Field(default="phone", max_length=80)
    platform: str = Field(default="android", pattern="^(android|ios|web)$")
    public_key: str = Field(min_length=40, max_length=400)  # SPKI DER, base64


@router.post("/pair/complete")
async def pair_complete(body: PairBody, request: Request):
    node = request.app.state.node
    try:
        key = serialization.load_der_public_key(base64.b64decode(body.public_key))
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            raise ValueError
    except ValueError as exc:
        raise HTTPException(400, "public_key must be a P-256 SPKI (base64)") from exc
    code = body.code.strip().upper()
    token = "aegm_" + secrets.token_urlsafe(32)
    refused = ""
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            pc = await s.get(PairingCode, token_hash(code))
            user = await s.get(User, pc.user_id) if pc else None
            if pc is None or pc.used or pc.expires_at < time.time():
                refused = "invalid or expired pairing code"
            elif user is None or not user.active:
                refused = "user disabled"
            if refused:
                dev_id = 0
            else:
                pc.used = True
                dev = MobileDevice(user_id=user.id, name=body.name.strip() or "phone", platform=body.platform,
                                   token_hash=token_hash(token), public_key=body.public_key, last_seen=time.time(),
                                   last_ip=client_ip(request)[:64])
                s.add(dev)
                await s.flush()
                dev_id, username, role = dev.id, user.username, user.role
    if refused:  # events are written outside the write lock (emit takes it itself)
        await node.emit("auth", f"mobile pairing refused from {client_ip(request)} ({refused})",
                        severity="medium", source_ip=client_ip(request))
        raise HTTPException(401, refused)
    await node.emit("auth", f"mobile device '{body.name}' paired for {username}", severity="info",
                    data={"device_id": dev_id}, audit=True)
    return {"token": token, "device_id": dev_id, "username": username, "role": role, "node": node.name}


# ---------------------------------------------------------------------------- devices
@router.get("/devices")
async def devices(request: Request, p: Principal = Depends(principal)):
    if p.user is None:
        return {"devices": []}
    async with request.app.state.node.db.sessions() as s:
        q = select(MobileDevice).order_by(MobileDevice.id.desc())
        if p.role != "superadmin":
            q = q.where(MobileDevice.user_id == p.user.id)
        rows = (await s.execute(q)).scalars().all()
    return {"devices": [_dev_dict(d, p.device_id) for d in rows]}


@router.delete("/devices/{did}")
async def revoke_device(did: int, request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            d = await s.get(MobileDevice, did)
            if d is None or (p.role != "superadmin" and (p.user is None or d.user_id != p.user.id)):
                raise HTTPException(404, "device not found")
            d.revoked = True
    await node.audit(p.username, "mobile_device_revoke", device=did)
    return {"ok": True}


# ---------------------------------------------------------------------------- responder views
@router.get("/summary")
async def summary(request: Request, p: Principal = Depends(principal)):
    """Everything the on-call responder needs on one screen."""
    node, platform, agent = request.app.state.node, request.app.state.platform, request.app.state.agent
    ov = await platform.overview(p.org_id)
    ag = await agent.state(p.ctx())
    async with node.db.sessions() as s:
        iq = select(Incident).where(Incident.status != "resolved")
        eq = select(Event).where(Event.severity.in_(("high", "critical")))
        if p.org_id is not None:
            iq, eq = iq.where(Incident.org_id == p.org_id), eq.where(Event.org_id == p.org_id)
        inc = (await s.execute(iq.order_by(Incident.updated_at.desc()).limit(10))).scalars().all()
        evs = (await s.execute(eq.order_by(Event.id.desc()).limit(15))).scalars().all()
    lockdown = await _lockdown_state(request, p)
    return {
        "node": node.name, "time": time.time(), "user": p.username, "role": p.role,
        "score": ov.get("kpis", {}).get("posture_score"), "kpis": ov.get("kpis", {}), "cluster": ov.get("cluster"),
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status,
                       "updated_at": i.updated_at, "attack": i.attack} for i in inc],
        "pending": ag.get("pending", []), "autonomy": ag.get("autonomy"),
        "alerts": [{"id": e.id, "ts": e.ts, "kind": e.kind, "severity": e.severity, "message": e.message,
                    "source_ip": e.source_ip} for e in evs],
        "lockdown": lockdown,
    }


@router.get("/feed")
async def feed(request: Request, after: int = 0, p: Principal = Depends(principal)):
    """Incremental live feed (polling-friendly: works through any proxy and on mobile networks)."""
    async with request.app.state.node.db.sessions() as s:
        q = select(Event).where(Event.id > after, Event.severity.in_(("low", "medium", "high", "critical")))
        if p.org_id is not None:
            q = q.where(Event.org_id == p.org_id)
        if after == 0:
            rows = list(reversed((await s.execute(q.order_by(Event.id.desc()).limit(30))).scalars().all()))
        else:
            rows = (await s.execute(q.order_by(Event.id).limit(100))).scalars().all()
    return {"events": [{"id": e.id, "ts": e.ts, "kind": e.kind, "severity": e.severity, "message": e.message,
                        "source_ip": e.source_ip, "attack": e.attack, "gateway": e.gateway} for e in rows],
            "last": rows[-1].id if rows else after}


# ---------------------------------------------------------------------------- emergency lockdown
async def _lockdown_state(request: Request, p: Principal) -> dict:
    async with request.app.state.node.db.sessions() as s:
        rows = (await s.execute(select(Setting).where(Setting.key.like("lockdown:%")))).scalars().all()
    active = [r.value for r in rows if r.value.get("on") and (p.org_id is None or r.value.get("org_id") == p.org_id)]
    return {"on": bool(active), "orgs": [a.get("org") for a in active]}


class LockdownBody(BaseModel):
    on: bool


@router.post("/lockdown")
async def lockdown(body: LockdownBody, request: Request, p: Principal = Depends(principal)):
    """Emergency switch: force every protected app of the tenant(s) into WAF BLOCK mode
    (saving the previous modes), or restore them."""
    p.need("org_admin")
    node = request.app.state.node
    changed = []
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            q = select(Organization)
            if p.org_id is not None:
                q = q.where(Organization.id == p.org_id)
            for org in (await s.execute(q)).scalars().all():
                key = f"lockdown:{org.slug}"
                row = await s.get(Setting, key)
                apps = (await s.execute(select(ProtectedApp).where(ProtectedApp.org_id == org.id))).scalars().all()
                if body.on:
                    if row and row.value.get("on"):
                        continue
                    saved = {"org": org.waf_mode, "apps": {str(a.id): a.waf_mode for a in apps}}
                    org.waf_mode = "block"
                    for a in apps:
                        a.waf_mode = "block"
                    val = {"on": True, "org": org.slug, "org_id": org.id, "saved": saved, "by": p.username,
                           "at": time.time()}
                else:
                    if not row or not row.value.get("on"):
                        continue
                    saved = row.value.get("saved", {})
                    org.waf_mode = saved.get("org", org.waf_mode)
                    for a in apps:
                        a.waf_mode = saved.get("apps", {}).get(str(a.id), a.waf_mode)
                    val = {"on": False, "org": org.slug, "org_id": org.id, "by": p.username, "at": time.time()}
                if row:
                    row.value = val
                else:
                    s.add(Setting(key=key, value=val))
                changed.append(org.slug)
    await node.refresh_cache(force=True)
    if changed:
        via = " from mobile" if p.device_id else ""
        await node.emit("waf", f"EMERGENCY LOCKDOWN {'ENABLED' if body.on else 'lifted'}{via} by {p.username}: "
                        + ", ".join(changed), severity="critical" if body.on else "medium",
                        data={"lockdown": body.on, "orgs": changed}, audit=True)
    return {"ok": True, "changed": changed, **(await _lockdown_state(request, p))}
