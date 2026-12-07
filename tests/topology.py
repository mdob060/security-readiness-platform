"""Build the complete AEGIS topology in-process (no sockets, no Docker)."""
from __future__ import annotations

from dataclasses import dataclass

import httpx

from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.transport import RoutingASGITransport
from aegis.edge.app import create_app as edge_app
from aegis.gateway.app import create_app as gateway_app
from aegis.gateway.auth import UserStore
from aegis.origin.app import create_app as origin_app

TOKEN = "test-admin-token"
ADMIN = ("admin", "Admin-Pass-123!")
VIEWER = ("viewer", "Viewer-Pass-123!")


@dataclass
class Topology:
    key: SigningKey
    trust: TrustStore
    transport: RoutingASGITransport
    origin: object
    edge_a: object
    edge_b: object
    gateway: object

    @property
    def gw(self):
        return self.gateway.state.gw

    @property
    def lab(self):
        return self.gateway.state.lab

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway), base_url="http://gateway")

    async def login(self, who=ADMIN) -> httpx.AsyncClient:
        c = self.client()
        r = await c.post("/auth/login", json={"username": who[0], "password": who[1]})
        assert r.status_code == 200, r.text
        return c


def build_topology(*, edge_timeout: float = 0.5, hedge_ms: float = 0.0, content_ttl: int = 300,
                   log_path=None) -> Topology:
    key = SigningKey.generate("origin-test")
    trust = TrustStore.of(key)
    transport = RoutingASGITransport({})
    origin = origin_app(key, content_ttl=content_ttl, admin_token=TOKEN, state_dir=None)
    transport.add("origin", origin)
    edge_a = edge_app("edge-a", "http://origin", transport=transport, admin_token=TOKEN)
    edge_b = edge_app("edge-b", "http://origin", transport=transport, admin_token=TOKEN)
    transport.add("edge-a", edge_a)
    transport.add("edge-b", edge_b)
    users = UserStore(None)
    users.add(*ADMIN, role="admin")
    users.add(*VIEWER, role="viewer")
    gateway = gateway_app(
        edges=[("edge-a", "http://edge-a"), ("edge-b", "http://edge-b")],
        trust=trust, transport=transport, audit_key=SigningKey.generate("audit-test"),
        log_path=log_path, admin_token=TOKEN, origin_admin_url="http://origin",
        monitor_url="", lab_mode=True, edge_timeout=edge_timeout, hedge_ms=hedge_ms,
        users=users, branding_path=None, agent_llm=None, agent_loop=False,
    )
    return Topology(key, trust, transport, origin, edge_a, edge_b, gateway)
