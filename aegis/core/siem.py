"""SIEM integration and audit/event export.

Security teams rarely look at one tool in isolation; they correlate events across
many sources in a Security Information and Event Management (SIEM) platform such as
Splunk, Elastic/ELK or QRadar. AEGIS supports this in two ways:

- **Export**: recent events can be pulled in two machine-readable formats - the
  ArcSight Common Event Format (CEF), understood by most SIEMs, and newline-
  delimited JSON (JSON Lines) for ingestion into Elastic or any log pipeline.
- **Forwarding**: an optional, dormant-by-default syslog forwarder can push each
  event to a SIEM collector over UDP as it happens. It is fail-soft and its
  transport is injectable, so it is unit-tested without the network.

The formatters are pure functions, so correctness is tested directly.
"""
from __future__ import annotations

import json
import socket
import time
from dataclasses import dataclass

# CEF uses a 0-10 severity scale; map the platform's textual severities onto it.
CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 7, "critical": 9}
VENDOR, PRODUCT, VERSION = "AEGIS", "AEGIS-Gateway", "1.0"


def _cef_header(s: str) -> str:
    return s.replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def event_to_dict(ev) -> dict:
    """Normalise an ORM Event (or a plain object with the same attributes) to a dict."""
    g = lambda k, d="": getattr(ev, k, d)
    return {
        "ts": float(g("ts", 0.0) or 0.0), "kind": g("kind"), "severity": g("severity", "info"),
        "gateway": g("gateway"), "source_ip": g("source_ip"), "app": g("app"),
        "path": g("path"), "rule": g("rule"), "attack": g("attack"), "message": g("message"),
    }


def to_cef(ev) -> str:
    """Render an event as a single ArcSight CEF line."""
    d = event_to_dict(ev)
    sig = d["rule"] or d["kind"] or "event"
    name = d["message"] or d["kind"] or "event"
    sev = CEF_SEVERITY.get(d["severity"], 1)
    header = (f"CEF:0|{_cef_header(VENDOR)}|{_cef_header(PRODUCT)}|{VERSION}|"
              f"{_cef_header(sig)}|{_cef_header(name)[:200]}|{sev}|")
    ext = {
        "rt": int(d["ts"] * 1000), "cat": d["kind"], "dvc": d["gateway"],
        "src": d["source_ip"], "request": d["path"], "app": d["app"],
        "cs1Label": "attack", "cs1": d["attack"],
    }
    parts = " ".join(f"{k}={_cef_ext(v)}" for k, v in ext.items() if v not in ("", None))
    return header + parts


def to_jsonl(ev) -> str:
    """Render an event as one JSON object (a JSON Lines record)."""
    return json.dumps({"source": "aegis", **event_to_dict(ev)}, ensure_ascii=False, separators=(",", ":"))


def export(events, fmt: str = "jsonl") -> str:
    render = to_cef if fmt == "cef" else to_jsonl
    return "\n".join(render(e) for e in events)


def _udp_send(host: str, port: int, payload: bytes) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(payload, (host, port))
    finally:
        s.close()


@dataclass
class SyslogForwarder:
    enabled: bool = False
    host: str = ""
    port: int = 514
    facility: int = 16            # local0
    min_severity: str = "medium"
    _send = staticmethod(_udp_send)

    @classmethod
    def from_config(cls, cfg: dict | None, *, send=None) -> "SyslogForwarder":
        cfg = cfg or {}
        f = cls(enabled=bool(cfg.get("enabled", False)), host=(cfg.get("host") or "").strip(),
                port=int(cfg.get("port", 514)), facility=int(cfg.get("facility", 16)),
                min_severity=cfg.get("min_severity", "medium"))
        if send is not None:
            f._send = send
        return f

    @property
    def active(self) -> bool:
        return self.enabled and bool(self.host)

    def should_forward(self, severity: str) -> bool:
        return self.active and CEF_SEVERITY.get(severity, 1) >= CEF_SEVERITY.get(self.min_severity, 5)

    def forward(self, ev) -> bool:
        """Best-effort RFC 3164-framed syslog line carrying the CEF event. Never raises."""
        if not self.active:
            return False
        try:
            d = event_to_dict(ev)
            sev = {"info": 6, "low": 5, "medium": 4, "high": 3, "critical": 2}.get(d["severity"], 5)
            pri = self.facility * 8 + sev
            ts = time.strftime("%b %d %H:%M:%S", time.gmtime(d["ts"] or time.time()))
            host = (d["gateway"] or "aegis").replace(" ", "-")
            line = f"<{pri}>{ts} {host} aegis: {to_cef(ev)}"
            self._send(self.host, self.port, line.encode("utf-8", "replace"))
            return True
        except Exception:  # fail-soft: forwarding must never break the request path
            return False
