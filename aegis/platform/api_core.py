"""API: authentication, users, organizations, networks, assets and protected apps."""
from __future__ import annotations

import ipaddress
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select

from aegis.db.models import Asset, Finding, LoginGuard, Network, Organization, ProtectedApp, Session, User
from aegis.platform.deps import Principal, client_ip, principal
from aegis.platform.security import (
    COOKIE,
    DUMMY_HASH,
    RANK,
    ROLES,
    SESSION_MAX,
    SLUG_RE,
    USERNAME_RE,
    hash_password,
    new_token,
    password_problem,
    token_hash,
    totp_secret,
    totp_uri,
    totp_verify,
    verify_password,
)

router = APIRouter(prefix="/api")
USER_LOCK_AFTER, IP_LOCK_AFTER, LOCK_S = 5, 20, 300


# ---------------------------------------------------------------------------- serializers
def org_dict(o: Organization) -> dict:
    return {"id": o.id, "slug": o.slug, "name": o.name, "sector": o.sector, "country": o.country, "tier": o.tier,
            "waf_mode": o.waf_mode, "color": o.color, "created_at": o.created_at}


def user_dict(u: User, orgs: dict[int, str] | None = None) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role, "org_id": u.org_id,
            "org": (orgs or {}).get(u.org_id) if u.org_id else None, "active": u.active, "mfa": bool(u.totp_secret),
            "created_at": u.created_at, "last_login": u.last_login}


def net_dict(n: Network) -> dict:
    return {"id": n.id, "org_id": n.org_id, "name": n.name, "cidr": n.cidr, "kind": n.kind, "site": n.site,
            "trust_level": n.trust_level}


def asset_dict(a: Asset) -> dict:
    return {"id": a.id, "org_id": a.org_id, "network_id": a.network_id, "name": a.name, "host": a.host,
            "kind": a.kind, "os": a.os, "criticality": a.criticality, "risk": a.risk, "open_ports": a.open_ports,
            "last_scan": a.last_scan}


def app_dict(a: ProtectedApp, org_slug: str = "") -> dict:
    return {"id": a.id, "org_id": a.org_id, "slug": a.slug, "name": a.name, "upstream": a.upstream,
            "waf_mode": a.waf_mode, "harden_headers": a.harden_headers, "rate_limit": a.rate_limit,
            "enabled": a.enabled, "public_path": f"/p/{org_slug}/{a.slug}/" if org_slug else None}


# ---------------------------------------------------------------------------- auth
class LoginBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)
    otp: str | None = Field(default=None, max_length=10)


async def _guard(db, key: str, fail: bool | None, limit: int) -> bool:
    """fail=None: check only. Returns True if the key is locked."""
    now = time.time()
    async with db.write_lock:
        async with db.sessions() as s, s.begin():
            g = await s.get(LoginGuard, key)
            if fail is None:
                return bool(g and g.locked_until > now)
            if g is None:
                g = LoginGuard(key=key, fails=0, locked_until=0.0, updated_at=now)
                s.add(g)
            if fail:
                g.fails = (g.fails if now - g.updated_at < LOCK_S else 0) + 1
                if g.fails >= limit:
                    g.locked_until, g.fails = now + LOCK_S, 0
            else:
                g.fails = 0
            g.updated_at = now
            return g.locked_until > now


@router.post("/auth/login")
async def login(body: LoginBody, request: Request, response: Response):
    node = request.app.state.node
    ip = client_ip(request)
    uname = body.username.strip().lower()
    if await _guard(node.db, f"user:{uname}", None, USER_LOCK_AFTER) or \
            await _guard(node.db, f"ip:{ip}", None, IP_LOCK_AFTER):
        await node.emit("auth", f"login refused for '{uname}': temporarily locked", severity="medium",
                        source_ip=ip, attack="T1110")
        raise HTTPException(429, "too many failed attempts - try again in 5 minutes")
    async with node.db.sessions() as s:
        user = await s.scalar(select(User).where(func.lower(User.username) == uname))
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH) and bool(user and user.active)
    if ok and user.totp_secret:
        if not body.otp:
            return {"mfa_required": True}
        ok = totp_verify(user.totp_secret, body.otp)
    if not ok:
        await _guard(node.db, f"user:{uname}", True, USER_LOCK_AFTER)
        await _guard(node.db, f"ip:{ip}", True, IP_LOCK_AFTER)
        await node.emit("auth", f"failed login for '{uname[:40]}'", severity="low", source_ip=ip, attack="T1110.001",
                        org_id=user.org_id if user else None)
        raise HTTPException(401, "invalid username or password")
    await _guard(node.db, f"user:{uname}", False, USER_LOCK_AFTER)
    token, th = new_token()
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            s.add(Session(token_hash=th, user_id=user.id, ip=ip, user_agent=request.headers.get("user-agent", "")[:200]))
            u = await s.get(User, user.id)
            u.last_login = time.time()
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=node.cfg.secure_cookies,
                        max_age=SESSION_MAX, path="/")
    await node.audit(user.username, "login", ip=ip)
    await node.emit("auth", f"{user.username} signed in", severity="info", source_ip=ip, org_id=user.org_id)
    return {"ok": True, "user": user_dict(user)}


@router.post("/auth/logout")
async def logout(request: Request, response: Response):
    node = request.app.state.node
    raw = request.cookies.get(COOKIE)
    if raw:
        async with node.db.write_lock:
            async with node.db.sessions() as s, s.begin():
                await s.execute(delete(Session).where(Session.token_hash == token_hash(raw)))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
async def me(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        q = select(Organization).order_by(Organization.name)
        if p.home_org is not None:
            q = q.where(Organization.id == p.home_org)
        orgs = (await s.execute(q)).scalars().all()
    return {"username": p.username, "display_name": p.user.display_name if p.user else p.username, "role": p.role,
            "rank": p.rank, "home_org": p.home_org, "scope_org": p.org_id, "mfa": bool(p.user and p.user.totp_secret),
            "orgs": [org_dict(o) for o in orgs], "node": node.name, "lab_mode": node.cfg.lab_mode,
            "client_ip": client_ip(request)}


class PasswordBody(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(max_length=200)


@router.post("/auth/password")
async def change_password(body: PasswordBody, request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    if p.user is None or not verify_password(body.current, p.user.password_hash):
        raise HTTPException(400, "current password is wrong")
    if msg := password_problem(body.new):
        raise HTTPException(400, msg)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            u = await s.get(User, p.user.id)
            u.password_hash = hash_password(body.new)
            await s.execute(delete(Session).where(Session.user_id == u.id, Session.token_hash != token_hash(
                request.cookies.get(COOKIE, ""))))
    await node.audit(p.username, "password_change")
    return {"ok": True}


class MfaBody(BaseModel):
    secret: str | None = Field(default=None, max_length=64)
    code: str | None = Field(default=None, max_length=10)
    disable: bool = False


@router.post("/auth/mfa")
async def mfa(body: MfaBody, request: Request, p: Principal = Depends(principal)):
    """Step 1 (no code): returns a new secret + otpauth URI. Step 2: confirm with a code. Or disable."""
    node = request.app.state.node
    if p.user is None:
        raise HTTPException(400, "not available for token automation")
    if body.disable:
        if not (p.user.totp_secret and body.code and totp_verify(p.user.totp_secret, body.code)):
            raise HTTPException(400, "enter a valid current code to disable MFA")
        secret = None
    elif not body.code:
        sec = totp_secret()
        return {"secret": sec, "uri": totp_uri(sec, p.username)}
    else:
        if not body.secret or not totp_verify(body.secret, body.code):
            raise HTTPException(400, "code does not match - check the phone's clock")
        secret = body.secret
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            u = await s.get(User, p.user.id)
            u.totp_secret = secret
    await node.audit(p.username, "mfa_" + ("disabled" if secret is None else "enabled"))
    return {"ok": True, "mfa": secret is not None}


# ---------------------------------------------------------------------------- users
class UserBody(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=200)
    display_name: str = Field(default="", max_length=120)
    role: str = "viewer"
    org_id: int | None = None


@router.get("/users")
async def list_users(request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    node = request.app.state.node
    async with node.db.sessions() as s:
        q = select(User).order_by(User.username)
        if p.home_org is not None:
            q = q.where(User.org_id == p.home_org)
        elif p.org_id is not None:
            q = q.where(User.org_id == p.org_id)
        users = (await s.execute(q)).scalars().all()
        orgs = {o.id: o.name for o in (await s.execute(select(Organization))).scalars().all()}
    return {"users": [user_dict(u, orgs) for u in users], "roles": ROLES}


@router.post("/users")
async def create_user(body: UserBody, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    node = request.app.state.node
    if not USERNAME_RE.match(body.username):
        raise HTTPException(400, "username: 3-32 letters, digits, . _ -")
    if body.role not in ROLES or RANK[body.role] > p.rank:
        raise HTTPException(400, "invalid role")
    org_id = p.home_org if p.home_org is not None else body.org_id
    if body.role == "superadmin":
        org_id = None
    elif org_id is None:
        raise HTTPException(400, "choose the user's organization")
    if msg := password_problem(body.password):
        raise HTTPException(400, msg)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            if await s.scalar(select(User).where(func.lower(User.username) == body.username.lower())):
                raise HTTPException(409, "username already exists")
            s.add(User(username=body.username, display_name=body.display_name or body.username, role=body.role,
                       org_id=org_id, password_hash=hash_password(body.password)))
    await node.audit(p.username, "user_create", user=body.username, role=body.role, org=org_id)
    return {"ok": True}


class UserPatch(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = Field(default=None, max_length=200)


@router.patch("/users/{uid}")
async def update_user(uid: int, body: UserPatch, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            u = await s.get(User, uid)
            if u is None or (p.home_org is not None and u.org_id != p.home_org) or RANK[u.role] > p.rank:
                raise HTTPException(404, "user not found")
            if body.role is not None:
                if body.role not in ROLES or RANK[body.role] > p.rank:
                    raise HTTPException(400, "invalid role")
                u.role = body.role
            if body.active is not None:
                if u.id == (p.user.id if p.user else -1) and not body.active:
                    raise HTTPException(400, "you cannot disable yourself")
                u.active = body.active
                if not body.active:
                    await s.execute(delete(Session).where(Session.user_id == u.id))
            if body.password:
                if msg := password_problem(body.password):
                    raise HTTPException(400, msg)
                u.password_hash = hash_password(body.password)
    await node.audit(p.username, "user_update", user=uid)
    return {"ok": True}


@router.delete("/users/{uid}")
async def delete_user(uid: int, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            u = await s.get(User, uid)
            if u is None or (p.home_org is not None and u.org_id != p.home_org) or RANK[u.role] > p.rank:
                raise HTTPException(404, "user not found")
            if p.user and u.id == p.user.id:
                raise HTTPException(400, "you cannot delete yourself")
            if u.role == "superadmin" and await s.scalar(
                    select(func.count(User.id)).where(User.role == "superadmin")) <= 1:
                raise HTTPException(400, "cannot delete the last superadmin")
            await s.delete(u)
    await node.audit(p.username, "user_delete", user=uid)
    return {"ok": True}


# ---------------------------------------------------------------------------- organizations
class OrgBody(BaseModel):
    slug: str = Field(max_length=40)
    name: str = Field(max_length=120)
    sector: str = Field(default="enterprise", max_length=40)
    country: str = Field(default="", max_length=60)
    color: str = Field(default="#22d3ee", max_length=10)
    waf_mode: str = "block"


@router.get("/orgs")
async def list_orgs(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        q = select(Organization).order_by(Organization.name)
        if p.home_org is not None:
            q = q.where(Organization.id == p.home_org)
        orgs = (await s.execute(q)).scalars().all()
        stats = {}
        for o in orgs:
            stats[o.id] = {
                "networks": await s.scalar(select(func.count(Network.id)).where(Network.org_id == o.id)),
                "assets": await s.scalar(select(func.count(Asset.id)).where(Asset.org_id == o.id)),
                "apps": await s.scalar(select(func.count(ProtectedApp.id)).where(ProtectedApp.org_id == o.id)),
                "open_findings": await s.scalar(select(func.count(Finding.id)).where(
                    Finding.org_id == o.id, Finding.status == "open")),
                "users": await s.scalar(select(func.count(User.id)).where(User.org_id == o.id)),
            }
    return {"orgs": [{**org_dict(o), "stats": stats[o.id]} for o in orgs]}


@router.post("/orgs")
async def create_org(body: OrgBody, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    node = request.app.state.node
    if not SLUG_RE.match(body.slug):
        raise HTTPException(400, "slug: lowercase letters, digits and '-'")
    if body.waf_mode not in ("block", "monitor"):
        raise HTTPException(400, "waf_mode must be block or monitor")
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            if await s.scalar(select(Organization).where(Organization.slug == body.slug)):
                raise HTTPException(409, "slug already used")
            o = Organization(**body.model_dump())
            s.add(o)
            await s.flush()
            out = org_dict(o)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "org_create", org=body.slug)
    return out


class OrgPatch(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    waf_mode: str | None = None
    sector: str | None = Field(default=None, max_length=40)
    color: str | None = Field(default=None, max_length=10)


@router.patch("/orgs/{oid}")
async def update_org(oid: int, body: OrgPatch, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    if not p.can_see(oid):
        raise HTTPException(404, "not found")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            o = await s.get(Organization, oid)
            if o is None:
                raise HTTPException(404, "not found")
            for k, v in body.model_dump(exclude_none=True).items():
                if k == "waf_mode" and v not in ("block", "monitor"):
                    raise HTTPException(400, "bad waf_mode")
                setattr(o, k, v)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "org_update", org=oid, **body.model_dump(exclude_none=True))
    return {"ok": True}


@router.delete("/orgs/{oid}")
async def delete_org(oid: int, request: Request, p: Principal = Depends(principal)):
    p.need("superadmin")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            o = await s.get(Organization, oid)
            if o is None:
                raise HTTPException(404, "not found")
            for model in (Network, Asset, ProtectedApp, User):
                await s.execute(delete(model).where(model.org_id == oid))
            await s.delete(o)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "org_delete", org=oid)
    return {"ok": True}


# ---------------------------------------------------------------------------- networks / assets / apps
def _scoped(q, col, p: Principal):
    return q if p.org_id is None else q.where(col == p.org_id)


def _target_org(p: Principal, org_id: int | None) -> int:
    if p.org_id is not None:
        return p.org_id
    if org_id is None:
        raise HTTPException(400, "select an organization")
    return org_id


class NetBody(BaseModel):
    name: str = Field(max_length=80)
    cidr: str = Field(max_length=50)
    kind: str = Field(default="lan", max_length=20)
    site: str = Field(default="", max_length=80)
    trust_level: int = Field(default=1, ge=0, le=3)
    org_id: int | None = None


@router.get("/networks")
async def list_networks(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        nets = (await s.execute(_scoped(select(Network), Network.org_id, p).order_by(Network.org_id, Network.id)))
        nets = nets.scalars().all()
        counts = dict((await s.execute(select(Asset.network_id, func.count(Asset.id)).group_by(Asset.network_id))).all())
    return {"networks": [{**net_dict(n), "assets": counts.get(n.id, 0)} for n in nets]}


@router.post("/networks")
async def create_network(body: NetBody, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    try:
        cidr = str(ipaddress.ip_network(body.cidr, strict=False))
    except ValueError as exc:
        raise HTTPException(400, "invalid CIDR") from exc
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            n = Network(org_id=_target_org(p, body.org_id), name=body.name, cidr=cidr, kind=body.kind, site=body.site,
                        trust_level=body.trust_level)
            s.add(n)
            await s.flush()
            out = net_dict(n)
    await node.audit(p.username, "network_create", cidr=cidr)
    return out


@router.delete("/networks/{nid}")
async def delete_network(nid: int, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    return await _delete(request, p, Network, nid)


async def _delete(request: Request, p: Principal, model, oid: int):
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            obj = await s.get(model, oid)
            if obj is None or (p.org_id is not None and obj.org_id != p.org_id):
                raise HTTPException(404, "not found")
            await s.delete(obj)
    await node.refresh_cache(force=True)
    await node.audit(p.username, f"{model.__tablename__}_delete", id=oid)
    return {"ok": True}


class AssetBody(BaseModel):
    name: str = Field(max_length=80)
    host: str = Field(max_length=120, pattern=r"^[A-Za-z0-9.\-:]+$")
    kind: str = Field(default="server", max_length=20)
    os: str = Field(default="", max_length=60)
    criticality: int = Field(default=3, ge=1, le=5)
    network_id: int | None = None
    org_id: int | None = None


@router.get("/assets")
async def list_assets(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        rows = (await s.execute(_scoped(select(Asset), Asset.org_id, p).order_by(Asset.risk.desc(), Asset.id))).scalars()
        return {"assets": [asset_dict(a) for a in rows.all()]}


@router.post("/assets")
async def create_asset(body: AssetBody, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    node = request.app.state.node
    org_id = _target_org(p, body.org_id)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            if body.network_id is not None:
                net = await s.get(Network, body.network_id)
                if net is None or net.org_id != org_id:
                    raise HTTPException(400, "network not in this organization")
            a = Asset(org_id=org_id, **body.model_dump(exclude={"org_id"}))
            s.add(a)
            await s.flush()
            out = asset_dict(a)
    await node.audit(p.username, "asset_create", host=body.host)
    return out


@router.delete("/assets/{aid}")
async def delete_asset(aid: int, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    return await _delete(request, p, Asset, aid)


class AppBody(BaseModel):
    slug: str = Field(max_length=40)
    name: str = Field(max_length=120)
    upstream: str = Field(max_length=300, pattern=r"^https?://[A-Za-z0-9.\-:]+(/.*)?$")
    waf_mode: str = "inherit"
    rate_limit: int = Field(default=120, ge=0, le=100000)
    org_id: int | None = None


@router.get("/apps")
async def list_apps(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        apps = (await s.execute(_scoped(select(ProtectedApp), ProtectedApp.org_id, p))).scalars().all()
        slugs = {o.id: o.slug for o in (await s.execute(select(Organization))).scalars().all()}
        counts = dict((await s.execute(select(Finding.target_id, func.count(Finding.id))
                                       .where(Finding.target_type == "app", Finding.status == "open")
                                       .group_by(Finding.target_id))).all())
    return {"apps": [{**app_dict(a, slugs.get(a.org_id, "")), "open_findings": counts.get(a.id, 0)} for a in apps]}


@router.post("/apps")
async def create_app_route(body: AppBody, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    if not SLUG_RE.match(body.slug) or body.waf_mode not in ("inherit", "block", "monitor"):
        raise HTTPException(400, "invalid slug or waf_mode")
    node = request.app.state.node
    org_id = _target_org(p, body.org_id)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            if await s.scalar(select(ProtectedApp).where(ProtectedApp.org_id == org_id, ProtectedApp.slug == body.slug)):
                raise HTTPException(409, "slug already used")
            a = ProtectedApp(org_id=org_id, **body.model_dump(exclude={"org_id"}))
            s.add(a)
            await s.flush()
            out = app_dict(a)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "app_create", app=body.slug, upstream=body.upstream)
    return out


class AppPatch(BaseModel):
    waf_mode: str | None = None
    harden_headers: bool | None = None
    rate_limit: int | None = Field(default=None, ge=0, le=100000)
    enabled: bool | None = None


@router.patch("/apps/{aid}")
async def update_app(aid: int, body: AppPatch, request: Request, p: Principal = Depends(principal)):
    p.need("analyst")
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            a = await s.get(ProtectedApp, aid)
            if a is None or (p.org_id is not None and a.org_id != p.org_id):
                raise HTTPException(404, "not found")
            for k, v in body.model_dump(exclude_none=True).items():
                if k == "waf_mode" and v not in ("inherit", "block", "monitor"):
                    raise HTTPException(400, "bad waf_mode")
                setattr(a, k, v)
    await node.refresh_cache(force=True)
    await node.audit(p.username, "app_update", app=aid, **body.model_dump(exclude_none=True))
    return {"ok": True}


@router.delete("/apps/{aid}")
async def delete_app(aid: int, request: Request, p: Principal = Depends(principal)):
    p.need("org_admin")
    return await _delete(request, p, ProtectedApp, aid)
