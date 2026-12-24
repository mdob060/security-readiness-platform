"""WebAuthn / FIDO2 passkeys - phishing-resistant, passwordless authentication.

Registration and authentication are two-step ceremonies: the server issues a
random challenge (/begin), the authenticator signs it with a private key that
never leaves the device, and the server verifies the signature (/complete). We
store only the credential id and public key; every login verifies a fresh
signature over a server challenge, so there is no shared secret to phish or
replay. Challenges live in the shared DB so the begin/complete pair can be
served by different gateways behind the load balancer.
"""
from __future__ import annotations

import secrets
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, func, select
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from aegis.db.models import Organization, Session, User, WebAuthnChallenge, WebAuthnCredential
from aegis.platform.api_core import user_dict
from aegis.platform.deps import Principal, client_ip, principal
from aegis.platform.security import COOKIE, SESSION_MAX, new_token

router = APIRouter(prefix="/api/webauthn", tags=["webauthn"])

RP_NAME = "AEGIS Sentinel"
CHALLENGE_TTL = 300  # seconds


def _origin(request: Request) -> str:
    o = request.headers.get("origin")
    if o:
        return o
    return str(request.base_url).rstrip("/")


def _rpid(origin: str) -> str:
    host = urlparse(origin).hostname or "localhost"
    return host


async def _store_challenge(node, challenge: bytes, kind: str, user_id: int | None) -> str:
    handle = secrets.token_urlsafe(24)
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            # opportunistic cleanup of expired challenges
            await s.execute(delete(WebAuthnChallenge).where(WebAuthnChallenge.expires_at < time.time()))
            s.add(WebAuthnChallenge(id=handle, challenge=bytes_to_base64url(challenge),
                                    user_id=user_id, kind=kind, expires_at=time.time() + CHALLENGE_TTL))
    return handle


async def _take_challenge(node, handle: str, kind: str) -> WebAuthnChallenge:
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            ch = await s.get(WebAuthnChallenge, handle)
            if ch is None or ch.kind != kind or ch.expires_at < time.time():
                raise HTTPException(400, "challenge expired - please try again")
            data = WebAuthnChallenge(id=ch.id, challenge=ch.challenge, user_id=ch.user_id,
                                     kind=ch.kind, expires_at=ch.expires_at)
            await s.delete(ch)
    return data


# --------------------------------------------------------------------- register
@router.post("/register/begin")
async def register_begin(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    origin = _origin(request)
    async with node.db.sessions() as s:
        creds = (await s.execute(select(WebAuthnCredential)
                                 .where(WebAuthnCredential.user_id == p.user.id))).scalars().all()
    opts = generate_registration_options(
        rp_id=_rpid(origin),
        rp_name=RP_NAME,
        user_id=str(p.user.id).encode(),
        user_name=p.username,
        user_display_name=p.user.display_name or p.username,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    handle = await _store_challenge(node, opts.challenge, "register", p.user.id)
    return {"handle": handle, "options": _json(opts)}


@router.post("/register/complete")
async def register_complete(body: dict, request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    origin = _origin(request)
    handle = body.get("handle", "")
    ch = await _take_challenge(node, handle, "register")
    if ch.user_id != p.user.id:
        raise HTTPException(400, "challenge does not belong to this user")
    try:
        reg = verify_registration_response(
            credential=body.get("credential"),
            expected_challenge=base64url_to_bytes(ch.challenge),
            expected_rp_id=_rpid(origin),
            expected_origin=origin,
            require_user_verification=False,
        )
    except Exception as e:  # noqa: BLE001 - surface a clean 400 to the client
        raise HTTPException(400, f"attestation verification failed: {type(e).__name__}")
    cid = bytes_to_base64url(reg.credential_id)
    name = (body.get("name") or "passkey").strip()[:80] or "passkey"
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            exists = await s.scalar(select(WebAuthnCredential)
                                    .where(WebAuthnCredential.credential_id == cid))
            if exists is None:
                s.add(WebAuthnCredential(
                    user_id=p.user.id, credential_id=cid,
                    public_key=bytes_to_base64url(reg.credential_public_key),
                    sign_count=reg.sign_count, name=name))
    await node.audit(p.username, "passkey_register", name=name)
    await node.emit("auth", f"{p.username} registered a passkey ({name})", severity="info",
                    source_ip=client_ip(request), org_id=p.user.org_id)
    return {"ok": True}


# ----------------------------------------------------------------- authenticate
@router.post("/login/begin")
async def login_begin(body: dict, request: Request):
    node = request.app.state.node
    origin = _origin(request)
    uname = (body.get("username") or "").strip().lower()
    allow: list[PublicKeyCredentialDescriptor] = []
    user_id: int | None = None
    if uname:
        async with node.db.sessions() as s:
            user = await s.scalar(select(User).where(func.lower(User.username) == uname))
            if user:
                user_id = user.id
                creds = (await s.execute(select(WebAuthnCredential)
                                         .where(WebAuthnCredential.user_id == user.id))).scalars().all()
                allow = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds]
    opts = generate_authentication_options(
        rp_id=_rpid(origin),
        allow_credentials=allow or None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    handle = await _store_challenge(node, opts.challenge, "login", user_id)
    return {"handle": handle, "options": _json(opts)}


@router.post("/login/complete")
async def login_complete(body: dict, request: Request, response: Response):
    node = request.app.state.node
    origin = _origin(request)
    ip = client_ip(request)
    ch = await _take_challenge(node, body.get("handle", ""), "login")
    cred_json = body.get("credential") or {}
    raw_id = cred_json.get("rawId") or cred_json.get("id")
    if not raw_id:
        raise HTTPException(400, "missing credential")
    cid = raw_id if isinstance(raw_id, str) else bytes_to_base64url(raw_id)
    async with node.db.sessions() as s:
        cred = await s.scalar(select(WebAuthnCredential).where(WebAuthnCredential.credential_id == cid))
        user = await s.get(User, cred.user_id) if cred else None
    if not cred or not user or not user.active:
        await node.emit("auth", "passkey login rejected: unknown credential", severity="medium",
                        source_ip=ip, attack="T1110")
        raise HTTPException(401, "unknown passkey")
    try:
        auth = verify_authentication_response(
            credential=cred_json,
            expected_challenge=base64url_to_bytes(ch.challenge),
            expected_rp_id=_rpid(origin),
            expected_origin=origin,
            credential_public_key=base64url_to_bytes(cred.public_key),
            credential_current_sign_count=cred.sign_count,
            require_user_verification=False,
        )
    except Exception as e:  # noqa: BLE001
        await node.emit("auth", f"passkey login failed for {user.username}", severity="low",
                        source_ip=ip, attack="T1110", org_id=user.org_id)
        raise HTTPException(401, f"passkey verification failed: {type(e).__name__}")
    token, th = new_token()
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            s.add(Session(token_hash=th, user_id=user.id, ip=ip,
                          user_agent=request.headers.get("user-agent", "")[:200]))
            c = await s.get(WebAuthnCredential, cred.id)
            c.sign_count, c.last_used = auth.new_sign_count, time.time()
            u = await s.get(User, user.id)
            u.last_login = time.time()
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict",
                        secure=node.cfg.secure_cookies, max_age=SESSION_MAX, path="/")
    await node.audit(user.username, "login_passkey", ip=ip)
    await node.emit("auth", f"{user.username} signed in with a passkey", severity="info",
                    source_ip=ip, org_id=user.org_id)
    async with node.db.sessions() as s:
        orgs = {o.id: o.name for o in (await s.execute(select(Organization))).scalars().all()}
    return {"ok": True, "user": user_dict(user, orgs)}


# ------------------------------------------------------------------- management
@router.get("/credentials")
async def list_credentials(request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.sessions() as s:
        creds = (await s.execute(select(WebAuthnCredential)
                                 .where(WebAuthnCredential.user_id == p.user.id)
                                 .order_by(WebAuthnCredential.id.desc()))).scalars().all()
    return {"credentials": [{"id": c.id, "name": c.name, "created_at": c.created_at,
                             "last_used": c.last_used} for c in creds]}


@router.delete("/credentials/{cid}")
async def delete_credential(cid: int, request: Request, p: Principal = Depends(principal)):
    node = request.app.state.node
    async with node.db.write_lock:
        async with node.db.sessions() as s, s.begin():
            c = await s.get(WebAuthnCredential, cid)
            if c is None or c.user_id != p.user.id:
                raise HTTPException(404, "not found")
            await s.delete(c)
    await node.audit(p.username, "passkey_delete", cred=cid)
    return {"ok": True}


def _json(opts) -> dict:
    import json
    return json.loads(options_to_json(opts))
