"""Request authentication & tenant scoping."""
from __future__ import annotations

import hmac
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request
from sqlalchemy import select

from aegis.db.models import Organization, Session, User
from aegis.platform.agent import Ctx
from aegis.platform.security import COOKIE, RANK, SESSION_IDLE, SESSION_MAX, token_hash


@dataclass
class Principal:
    user: User | None
    username: str
    role: str
    org_id: int | None  # the tenant the request is scoped to (None = all tenants)
    home_org: int | None  # the user's own organization

    @property
    def rank(self) -> int:
        return RANK[self.role]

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


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "0.0.0.0"


async def principal(request: Request) -> Principal:
    node = request.app.state.node
    token = request.headers.get("x-aegis-admin-token")
    if token and node.cfg.admin_token and hmac.compare_digest(token, node.cfg.admin_token):
        p = Principal(None, "automation", "superadmin", None, None)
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
