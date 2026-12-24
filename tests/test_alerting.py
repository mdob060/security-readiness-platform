"""Real-time alerting: severity gating, webhook + e-mail dispatch, secret safety."""
from __future__ import annotations

import httpx

from aegis.core.alerting import Alert, Notifier
from tests.topology import lab


def test_severity_gating_and_sinks():
    n = Notifier.from_config({"enabled": True, "min_severity": "high",
                              "webhook_url": "https://hooks.example/x"})
    assert n.sinks() == ["webhook:generic"]
    assert n.should_fire("critical") is True
    assert n.should_fire("high") is True
    assert n.should_fire("medium") is False
    # dormant when disabled or unconfigured
    assert Notifier.from_config({"enabled": False, "webhook_url": "https://x"}).should_fire("critical") is False
    assert Notifier.from_config({"enabled": True}).sinks() == []


async def test_webhook_dispatch_generic_and_slack():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(httpx.Response(200))  # placeholder
        seen[-1] = request
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        n = Notifier.from_config({"enabled": True, "min_severity": "high",
                                  "webhook_url": "https://hooks.example/x", "webhook_format": "slack"},
                                 client=client)
        res = await n.dispatch(Alert(kind="waf", severity="critical", title="SQLi blocked",
                                     source_ip="5.6.7.8", message="union select"))
        assert res == {"webhook:slack": "ok"}
        body = seen[-1].read().decode()
        assert "AEGIS CRITICAL" in body and "5.6.7.8" in body   # slack text shape


async def test_email_dispatch_uses_env_password_not_config(monkeypatch):
    calls = {}

    def fake_smtp(host, port, use_tls, username, password, sender, recipients, subject, body):
        calls.update(host=host, password=password, recipients=recipients, subject=subject)

    monkeypatch.setenv("AEGIS_SMTP_PASSWORD", "env-secret")
    n = Notifier.from_config({"enabled": True, "min_severity": "high",
                              "email": {"host": "smtp.example", "from": "a@x", "to": ["soc@x"]}},
                             smtp_send=fake_smtp)
    assert n.sinks() == ["email"]
    res = await n.dispatch(Alert(kind="honeypot", severity="critical", title="trap hit"))
    assert res == {"email": "ok"}
    assert calls["password"] == "env-secret"            # secret came from the env, not config
    assert calls["recipients"] == ["soc@x"]


async def test_alerting_endpoint_never_leaks_password(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.patch("/api/alerting", json={
                "enabled": True, "min_severity": "high", "webhook_url": "https://hooks.example/y",
                "webhook_format": "generic"})
            assert r.status_code == 200, r.text
            cfg = r.json()["config"]
            assert cfg["enabled"] and cfg["sinks"] == ["webhook:generic"]
            assert "password" not in cfg.get("email", {})   # email config never carries a secret
            assert cfg["smtp_password_set"] is False         # only a presence flag is exposed
            g = await c.get("/api/alerting")
            assert g.json()["config"]["webhook_url"] == "https://hooks.example/y"
        finally:
            await c.aclose()
