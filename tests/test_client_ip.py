"""Real-client-IP attribution behind a trusted load balancer (anti-spoofing)."""
from __future__ import annotations

from aegis.platform.deps import client_ip


class _Req:
    def __init__(self, peer: str, xff: str | None = None):
        self.client = type("C", (), {"host": peer})()
        self.headers = {"x-forwarded-for": xff} if xff else {}


def test_trusted_proxy_reveals_real_client():
    assert client_ip(_Req("127.0.0.1", "203.0.113.9")) == "203.0.113.9"
    assert client_ip(_Req("10.0.0.5", "203.0.113.9, 10.0.0.9")) == "203.0.113.9"


def test_public_peer_cannot_spoof():
    # a directly-connected public client is not a trusted proxy, so its header is ignored
    assert client_ip(_Req("8.8.8.8", "1.2.3.4")) == "8.8.8.8"


def test_plain_peer_without_header():
    assert client_ip(_Req("172.16.0.3")) == "172.16.0.3"
    assert client_ip(_Req("198.51.100.7")) == "198.51.100.7"
