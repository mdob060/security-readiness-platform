"""Request authentication & tenant scoping."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import os
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import HTTPException, Request
from sqlalchemy import select

from aegis.core import apikeys, jwt
from aegis.db.models import ApiKey, MobileDevice, Organization, Session, User
from aegis.platform.agent import Ctx
from aegis.platform.security import COOKIE, RANK, SESSION_IDLE, SESSION_MAX, token_hash


@dataclass
class Principal:
    user: User | None
    username: str
    role: str
    org_id: int | None  # the tenant the request is scoped to (None = all tenants)
    home_org: int | None  # the user's own organization
    device_id: int | None = None  # set when the request comes from a paired mobile device
    api_key_id: int | None = None  # set when the request is authenticated by a service-account API key
    scopes: list | None = None  # None = full access (human/session); a list = a scoped API key

    @property
    def rank(self) -> int:
        return RANK[self.role]

    def need_scope(self, scope: str) -> None:
        """Enforce a fine-grained scope. Human and session principals (scopes is
        None) have every scope; a scoped API key must list the scope explicitly."""
        if self.scopes is not None and scope not in self.scopes:
            raise HTTPException(403, f"API key missing scope '{scope}'")

    def ctx(self) -> Ctx:
        return Ctx(f"{self.role}:{self.username}", self.rank, self.org_id)

    def need(self, role: str) -> None:
        if self.rank < RANK[role]:
            raise HTTPException(403, f"requires role {role}")

    def require_org(self) -> int:
        if self.org_id is None:
            raise HTTPException(400, "select an organization first")
        return self.org_id

    def can_see(self, org_id: int | None) -> bool:
        return self.home_org is None and self.role == "superadmin" or org_id == self.home_org


def _parse_trusted_proxies() -> list:
    raw = os.environ.get("AEGIS_TRUSTED_PROXIES")
    # Default: loopback plus the private ranges where a reverse proxy / load
    # balancer (HAProxy, the internal balancer, the Docker network) lives. A
    # public client is never trusted, so it cannot spoof X-Forwarded-For.
    nets = raw.split(",") if raw else ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    out = []
    for n in nets:
        with contextlib.suppress(ValueError):
            out.append(ipaddress.ip_network(n.strip(), strict=False))
    return out


_TRUSTED_PROXIES = _parse_trusted_proxies()


def _is_trusted_proxy(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _TRUSTED_PROXIES)


def client_ip(request: Request) -> str:
    """The real client address.

    When the direct peer is a trusted proxy (a load balancer in front of the
    gateway), walk the ``X-Forwarded-For`` chain from right to left, skipping
    trusted hops, and return the first address the gateway did not add itself.
    This gives the WAF the attacker's true IP behind HAProxy instead of the
    balancer's address, while a directly-connected public client — whose peer
    is not trusted — can never spoof the header.
    """
    peer = request.client.host if request.client else "0.0.0.0"
    xff = request.headers.get("x-forwarded-for")
    if not xff or not _is_trusted_proxy(peer):
        return peer
    chain = [p.strip() for p in xff.split(",") if p.strip()]
    for hop in reversed(chain):
        if not _is_trusted_proxy(hop):
            return hop[:64]
    return (chain[0] if chain else peer)[:64]


async def principal(request: Request) -> Principal:
    node = request.app.state.node
    token = request.headers.get("x-aegis-admin-token")
    bearer = request.headers.get("authorization", "")
    api_key_raw = request.headers.get("x-api-key") or (
        bearer[7:] if bearer.startswith("Bearer aegk_") else "")
    if token and node.cfg.admin_token and hmac.compare_digest(token, node.cfg.admin_token):
        p = Principal(None, "automation", "superadmin", None, None)
    elif bearer.startswith("Bearer aegm_"):
        p = await _device_principal(request, bearer[7:])
    elif api_key_raw.startswith(apikeys.PREFIX):
        p = await _apikey_principal(request, api_key_raw)
    elif bearer.startswith("Bearer ") and bearer[7:].count(".") == 2:
        p = _jwt_principal(node, bearer[7:])
    else:
        raw = request.cookies.get(COOKIE)
        if not raw:
            raise HTTPException(401, "authentication required")
        now = time.time()
        async with node.db.sessions() as s:
            sess = await s.get(Session, token_hash(raw))
            user = await s.get(User, sess.user_id) if sess else None
        if not sess or not user or not user.active or now - sess.seen_at > SESSION_IDLE \
                or now - sess.created_at > SESSION_MAX:
            raise HTTPException(401, "session expired")
        if now - sess.seen_at > 60:  # sliding expiry, written at most once a minute
            async with node.db.write_lock:
                async with node.db.sessions() as s, s.begin():
                    row = await s.get(Session, sess.token_hash)
                    if row:
                        row.seen_at = now
        p = Principal(user, user.username, user.role, user.org_id, user.org_id)
    # superadmins may narrow the scope to one tenant
    if p.role == "superadmin" and p.home_org is None:
        slug = request.headers.get("x-aegis-org") or request.query_params.get("org")
        if slug and slug != "all":
            org = node.orgs.get(slug)
            if org is None:
                async with node.db.sessions() as s:
                    org = await s.scalar(select(Organization).where(Organization.slug == slug))
            if org is None:
                raise HTTPException(404, "unknown organization")
            p.org_id = org.id
    return p


async def ws_principal(websocket) -> Principal | None:
    """Authenticate a WebSocket from the session cookie (read-only live stream).

    Returns a scoped :class:`Principal`, or ``None`` when the caller is not
    authenticated so the endpoint can close with a policy-violation code.
    """
    node = websocket.app.state.node
    raw = websocket.cookies.get(COOKIE)
    if not raw:
        return None
    now = time.time()
    async with node.db.sessions() as s:
        sess = await s.get(Session, token_hash(raw))
        user = await s.get(User, sess.user_id) if sess else None
    if not sess or not user or not user.active or now - sess.seen_at > SESSION_IDLE \
            or now - sess.created_at > SESSION_MAX:
        return None
    p = Principal(user, user.username, user.role, user.org_id, user.org_id)
    if p.role == "superadmin" and p.home_org is None:
        slug = websocket.query_params.get("org")
        if slug and slug != "all":
            org = node.orgs.get(slug)
            if org is None:
                async with node.db.sessions() as s:
                    org = await s.scalar(select(Organization).where(Organization.slug == slug))
            if org is not None:
                p.org_id = org.id
    return p


# ---------------------------------------------------------------------------- paired mobile devices
SIG_WINDOW_S = 120


def device_signing_string(method: str, path: str, ts: str, body: bytes) -> bytes:
    return f"{method.upper()}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()


def verify_device_signature(public_key_b64: str, header: str, method: str, path: str, body: bytes) -> str | None:
    """Check `x-aegis-device-sig: t=<unix>;sig=<base64 ECDSA P-256 (IEEE P1363 r||s)>`. Returns an error or None."""
    try:
        parts = dict(x.split("=", 1) for x in header.split(";") if "=" in x)
        ts, sig = parts["t"].strip(), base64.b64decode(parts["sig"].strip())
    except (KeyError, ValueError):
        return "device signature required"
    if not ts.isdigit() or abs(time.time() - int(ts)) > SIG_WINDOW_S:
        return "device signature expired"
    if len(sig) != 64:
        return "bad device signature"
    try:
        key = serialization.load_der_public_key(base64.b64decode(public_key_b64))
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return "bad device key"
        der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        key.verify(der, device_signing_string(method, path, ts, body), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return "bad device signature"
    return None


def _jwt_principal(node, token: str) -> Principal:
    try:
        claims = jwt.decode(token, node.jwt_secret)
    except jwt.JWTError as e:
        raise HTTPException(401, f"invalid token: {e}")
    if claims.get("typ") != "access":
        raise HTTPException(401, "not an access token")
    role = claims.get("role", "viewer")
    if role not in RANK:
        raise HTTPException(401, "token has unknown role")
    org = claims.get("org")
    return Principal(None, str(claims.get("sub", "token")), role, org, org,
                     scopes=claims.get("scopes"))


async def _apikey_principal(request: Request, raw: str) -> Principal:
    node = request.app.state.node
    parsed = apikeys.parse(raw)
    if not parsed:
        raise HTTPException(401, "malformed API key")
    pid, secret = parsed
    now = time.time()
    async with node.db.sessions() as s:
        key = await s.scalar(select(ApiKey).where(ApiKey.prefix == pid, ApiKey.revoked.is_(False)))
    if key is None or not hmac.compare_digest(key.token_hash, apikeys.hash_secret(secret)):
        raise HTTPException(401, "invalid API key")
    if key.expires_at is not None and now > key.expires_at:
        raise HTTPException(401, "API key expired")
    if not key.last_used_at or now - key.last_used_at > 30:  # throttle the write
        async with node.db.write_lock:
            async with node.db.sessions() as s, s.begin():
                row = await s.get(ApiKey, key.id)
                if row:
                    row.last_used_at = now
    return Principal(None, f"apikey:{key.name}", key.role, key.org_id, key.org_id,
                     api_key_id=key.id, scopes=list(key.scopes or []))


async def _device_principal(request: Request, raw: str) -> Principal:
    node = request.app.state.node
    async with node.db.sessions() as s:
        dev = await s.scalar(select(MobileDevice).where(MobileDevice.token_hash == token_hash(raw)))
        user = await s.get(User, dev.user_id) if dev else None
    if not dev or dev.revoked or not user or not user.active:
        raise HTTPException(401, "device not paired or revoked")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        body = await request.body()
        err = verify_device_signature(dev.public_key, request.headers.get("x-aegis-device-sig", ""),
                                      request.method, request.url.path, body)
        if err:
            raise HTTPException(401, err)
    now = time.time()
    if not dev.last_seen or now - dev.last_seen > 30:
        async with node.db.write_lock:
            async with node.db.sessions() as s, s.begin():
                row = await s.get(MobileDevice, dev.id)
                if row:
                    row.last_seen, row.last_ip = now, client_ip(request)[:64]
    return Principal(user, user.username, user.role, user.org_id, user.org_id, device_id=dev.id)
