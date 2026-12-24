"""Security-headers / CSP hardening engine: policy, nonce CSP, end-to-end."""
from __future__ import annotations

import re

from aegis.core.headers import HeaderPolicy
from tests.topology import lab


def test_baseline_headers_and_banner_strip():
    pol = HeaderPolicy.from_config({"nonce_csp": False})
    out, _ = pol.apply({"server": "nginx/1.25", "x-powered-by": "PHP/8"}, b"", "application/json", https=True)
    assert "server" not in out and "x-powered-by" not in out      # banners stripped
    assert out["x-content-type-options"] == "nosniff"
    assert out["x-frame-options"] == "DENY"
    assert "content-security-policy" in out
    assert out["strict-transport-security"].startswith("max-age=")  # HSTS on https


def test_no_hsts_on_plain_http():
    pol = HeaderPolicy.from_config({})
    out, _ = pol.apply({}, b"", "text/plain", https=False)
    assert "strict-transport-security" not in out


def test_nonce_csp_rewrites_inline_tags():
    pol = HeaderPolicy.from_config({"nonce_csp": True})
    html = b"<html><head><style>b{}</style></head><body><script>alert(1)</script></body></html>"
    out, content = pol.apply({}, html, "text/html; charset=utf-8", https=True)
    m = re.search(r"'nonce-([^']+)'", out["content-security-policy"])
    assert m, out["content-security-policy"]
    nonce = m.group(1)
    # both inline tags now carry exactly that nonce, so they survive the strict CSP
    assert f'<script nonce="{nonce}">'.encode() in content
    assert f'<style nonce="{nonce}">'.encode() in content
    # every call mints a fresh nonce
    out2, _ = pol.apply({}, html, "text/html", https=True)
    assert out2["content-security-policy"] != out["content-security-policy"]


def test_wildcard_cors_dropped():
    pol = HeaderPolicy.from_config({})
    out, _ = pol.apply({"access-control-allow-origin": "*"}, b"", "text/html", https=False)
    assert "access-control-allow-origin" not in out


async def test_headers_applied_end_to_end(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        app = node.apps.get(("demo-bank", "portal"))
        if app is not None:
            app.harden_headers = True        # enable hardening for the demo app
        c = L.client(0, ip="203.0.113.10")
        try:
            r = await c.get("/p/demo-bank/portal")
            assert r.status_code == 200
            assert r.headers.get("x-content-type-options") == "nosniff"
            assert "content-security-policy" in r.headers
            assert "server" not in {k.lower() for k in r.headers}
        finally:
            await c.aclose()


async def test_headers_endpoint(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/headers")
            assert r.status_code == 200, r.text
            assert "content-security-policy" in r.json()["config"]["sample"]
            r2 = await c.patch("/api/headers", json={"level": "strict", "coep": True})
            assert r2.status_code == 200, r2.text
            assert r2.json()["config"]["coep"] is True
        finally:
            await c.aclose()
