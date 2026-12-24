"""Real-time alerting / notifications.

When a high-severity security event fires, AEGIS can push an alert to external
channels so responders are paged without watching the console: a generic JSON
webhook, a Slack-compatible webhook, and/or SMTP e-mail. The engine is:

- opt-in and dormant - with nothing configured it reports "no sinks" and does
  nothing, so the platform works unchanged out of the box;
- severity-gated - only events at or above a configurable floor are dispatched;
- fail-soft - a sink that errors or times out never propagates into the request
  path; each sink's outcome is reported independently;
- secret-safe - the SMTP password is read from the environment
  (``AEGIS_SMTP_PASSWORD``), never from the stored configuration, and is never
  echoed back by the API.

Transport is injectable (an ``httpx`` client for webhooks, a callable for SMTP)
so the whole dispatch path is unit-tested without touching the network.
"""
from __future__ import annotations

import asyncio
import os
import smtplib
import time
from dataclasses import dataclass, field
from email.message import EmailMessage

import httpx

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Alert:
    kind: str
    severity: str
    title: str
    message: str = ""
    source_ip: str = ""
    org_id: int | None = None
    gateway: str = ""
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity, "title": self.title,
                "message": self.message, "source_ip": self.source_ip, "org_id": self.org_id,
                "gateway": self.gateway, "ts": self.ts}


def _smtp_send(host: str, port: int, use_tls: bool, username: str, password: str,
               sender: str, recipients: list[str], subject: str, body: str) -> None:
    """Blocking SMTP send (run via asyncio.to_thread). Kept tiny and dependency-free."""
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(host, port, timeout=10) as s:
        if use_tls:
            s.starttls()
        if username and password:
            s.login(username, password)
        s.send_message(msg)


@dataclass
class Notifier:
    enabled: bool = False
    min_severity: str = "high"
    webhook_url: str = ""
    webhook_format: str = "generic"   # "generic" | "slack"
    email: dict = field(default_factory=dict)   # {host, port, tls, username, from, to:[...]}
    client: httpx.AsyncClient | None = None
    smtp_send = staticmethod(_smtp_send)

    @classmethod
    def from_config(cls, cfg: dict | None, *, client=None, smtp_send=None) -> "Notifier":
        cfg = cfg or {}
        n = cls(enabled=bool(cfg.get("enabled", False)),
                min_severity=cfg.get("min_severity", "high"),
                webhook_url=(cfg.get("webhook_url") or "").strip(),
                webhook_format=cfg.get("webhook_format", "generic"),
                email=dict(cfg.get("email") or {}),
                client=client)
        if smtp_send is not None:
            n.smtp_send = smtp_send
        return n

    # ------------------------------------------------------------------ status
    @property
    def email_ready(self) -> bool:
        e = self.email
        return bool(e.get("host") and e.get("from") and (e.get("to") or []))

    def sinks(self) -> list[str]:
        out = []
        if self.webhook_url:
            out.append(f"webhook:{self.webhook_format}")
        if self.email_ready:
            out.append("email")
        return out

    def should_fire(self, severity: str) -> bool:
        return (self.enabled and bool(self.sinks())
                and SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(self.min_severity, 3))

    # ------------------------------------------------------------------ dispatch
    def _webhook_payload(self, a: Alert) -> dict:
        if self.webhook_format == "slack":
            emoji = {"critical": ":rotating_light:", "high": ":warning:"}.get(a.severity, ":information_source:")
            text = f"{emoji} *AEGIS {a.severity.upper()}* - {a.title}"
            if a.source_ip:
                text += f"\n> source `{a.source_ip}`"
            if a.message:
                text += f"\n> {a.message}"
            return {"text": text}
        return {"source": "aegis", **a.as_dict()}

    async def dispatch(self, a: Alert) -> dict:
        """Send the alert to every configured sink. Never raises; returns per-sink outcome."""
        results: dict[str, str] = {}
        if self.webhook_url:
            key = f"webhook:{self.webhook_format}"
            try:
                client = self.client or httpx.AsyncClient(timeout=10)
                owns = self.client is None
                try:
                    r = await client.post(self.webhook_url, json=self._webhook_payload(a))
                    results[key] = "ok" if r.status_code < 400 else f"http {r.status_code}"
                finally:
                    if owns:
                        await client.aclose()
            except Exception as exc:  # fail-soft
                results[key] = f"error: {type(exc).__name__}"
        if self.email_ready:
            try:
                e = self.email
                subject = f"[AEGIS {a.severity.upper()}] {a.title}"
                body = (f"{a.title}\n\nSeverity: {a.severity}\nKind: {a.kind}\n"
                        f"Source IP: {a.source_ip or '-'}\nGateway: {a.gateway or '-'}\n"
                        f"Time: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(a.ts))}\n\n{a.message}")
                await asyncio.to_thread(
                    self.smtp_send, e.get("host"), int(e.get("port", 587)), bool(e.get("tls", True)),
                    e.get("username", ""), os.getenv("AEGIS_SMTP_PASSWORD", ""),
                    e.get("from"), list(e.get("to") or []), subject, body)
                results["email"] = "ok"
            except Exception as exc:  # fail-soft
                results["email"] = f"error: {type(exc).__name__}"
        return results
