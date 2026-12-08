"""The whole AEGIS lab in one process: origin, 2 CDN edges, the vulnerable lab app and a
cluster of gateway nodes sharing one database. No sockets, no Docker."""
from __future__ import annotations

import contextlib
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.transport import RoutingASGITransport
from aegis.db.models import User
from aegis.edge.app import create_app as edge_app
from aegis.labapp.app import create_app as lab_app
from aegis.origin.app import create_app as origin_app
from aegis.platform.app import create_app as gateway_app
from aegis.platform.node import Config
from aegis.platform.security import hash_password

TOKEN = "test-admin-token"
ADMIN = ("admin", "Admin-Pass-12345!")
ANALYST = ("analyst", "Analyst-Pass-123!")
VIEWER = ("viewer", "Viewer-Pass-1234!")
HOSPITAL = ("nurse", "Hospital-Pass-12!")


@dataclass
class Lab:
    transport: RoutingASGITransport
    gateways: list = field(default_factory=list)
    stack: AsyncExitStack | None = None

    @property
    def gw(self):
        return self.gateways[0]

    def node(self, i: int = 0):
        return self.gateways[i].state.node

    def client(self, i: int = 0, ip: str = "127.0.0.1") -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateways[i], client=(ip, 40000)),
                                 base_url=f"http://gw-{i + 1}")

    async def login(self, who=ADMIN, i: int = 0) -> httpx.AsyncClient:
        c = self.client(i)
        r = await c.post("/api/auth/login", json={"username": who[0], "password": who[1]})
        assert r.status_code == 200, r.text
        return c


async def add_user(app, username, password, role, org_slug=None):
    node = app.state.node
    await node.refresh_cache(force=True)
    org_id = node.orgs[org_slug].id if org_slug else None
    async with node.db.sessions() as s, s.begin():
        s.add(User(username=username, password_hash=hash_password(password), role=role, org_id=org_id,
                   display_name=username))


@contextlib.asynccontextmanager
async def lab(tmp_path: Path, n: int = 3, background: bool = False, edge_timeout: float = 0.3):
    key = SigningKey.generate("origin-test")
    trust = TrustStore.of(key)
    audit = SigningKey.generate("aegis-audit")
    transport = RoutingASGITransport({})
    transport.add("origin", origin_app(key, content_ttl=300, admin_token=TOKEN, state_dir=None))
    transport.add("edge-a", edge_app("edge-a", "http://origin", transport=transport, admin_token=TOKEN))
    transport.add("edge-b", edge_app("edge-b", "http://origin", transport=transport, admin_token=TOKEN))
    transport.add("vulnapp", lab_app("Test Portal"))
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'aegis.db'}"
    L = Lab(transport)
    async with AsyncExitStack() as stack:
        L.stack = stack
        for i in range(n):
            cfg = Config(db_url=db_url, node_name=f"gw-{i + 1}", node_url=f"http://gw-{i + 1}",
                         node_priority=i + 1, edges=[("edge-a", "http://edge-a"), ("edge-b", "http://edge-b")],
                         trust=trust, audit_key=audit, admin_token=TOKEN, lab_mode=True,
                         origin_admin_url="http://origin", labapp_url="http://vulnapp", transport=transport,
                         agent_llm=None, background=background, heartbeat_s=0.15, lease_s=0.6,
                         seed_demo=(i == 0), edge_timeout=edge_timeout, branding_path=None,
                         initial_password_file=str(tmp_path / "pw.txt"))
            app = gateway_app(cfg)
            await stack.enter_async_context(app.router.lifespan_context(app))
            transport.add(f"gw-{i + 1}", app)
            L.gateways.append(app)
        g = L.gateways[0]
        async with g.state.node.db.sessions() as s, s.begin():
            from sqlalchemy import update
            await s.execute(update(User).where(User.username == "admin").values(password_hash=hash_password(ADMIN[1])))
        await add_user(g, *ANALYST, "analyst", "demo-bank")
        await add_user(g, *VIEWER, "viewer", "demo-bank")
        await add_user(g, *HOSPITAL, "org_admin", "city-hospital")
        for a in L.gateways:
            await a.state.node.refresh_cache(force=True)
        yield L
