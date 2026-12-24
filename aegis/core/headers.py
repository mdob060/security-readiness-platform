"""Security-headers / Content-Security-Policy hardening engine.

AEGIS can rewrite the response headers of a protected application to add a strong
set of browser security controls without the application itself being changed - a
form of positive-security virtual patching applied on the delivery path. The
engine is configurable per platform and supports two policy levels, optional
HSTS, cross-origin isolation (COOP/COEP), and, most usefully, a *nonce-based*
Content-Security-Policy: for HTML responses it mints a fresh random nonce, places
it in the CSP, and rewrites the inline <script> and <style> tags of the response
so that they carry the nonce and keep working under a strict policy that would
otherwise block all inline code.

The module is pure and deterministic given its nonce, so it is fully unit-tested
offline; the data plane supplies the nonce, the HTTPS flag and the body.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

# Banner headers that leak implementation detail and are stripped.
STRIP = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")

# Base headers common to both levels (CSP is built separately so a nonce can be injected).
BASE_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
    "x-frame-options": "DENY",
}

_TAG_RE = re.compile(rb"<(script|style)(?![a-zA-Z0-9])((?:[^>\"']|\"[^\"]*\"|'[^']*')*?)>", re.I)


def new_nonce() -> str:
    return secrets.token_urlsafe(16)


@dataclass
class HeaderPolicy:
    enabled: bool = True
    level: str = "baseline"          # "baseline" | "strict"
    hsts: bool = True                # only emitted on HTTPS
    hsts_max_age: int = 31536000
    coep: bool = False               # cross-origin embedder policy (can break third-party embeds)
    nonce_csp: bool = True           # nonce-based CSP for HTML (rewrites inline script/style)
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_config(cls, cfg: dict | None) -> "HeaderPolicy":
        cfg = cfg or {}
        return cls(
            enabled=bool(cfg.get("enabled", True)),
            level=cfg.get("level", "baseline"),
            hsts=bool(cfg.get("hsts", True)),
            hsts_max_age=int(cfg.get("hsts_max_age", 31536000)),
            coep=bool(cfg.get("coep", False)),
            nonce_csp=bool(cfg.get("nonce_csp", True)),
            extra=dict(cfg.get("extra") or {}),
        )

    # ------------------------------------------------------------------ CSP
    def _csp(self, nonce: str | None) -> str:
        if nonce:
            script = f"'self' 'nonce-{nonce}'"
            style = f"'self' 'nonce-{nonce}'"
        elif self.level == "strict":
            script = style = "'self'"
        else:
            script = "'self'"
            style = "'self' 'unsafe-inline'"   # baseline tolerates inline styles
        return ("default-src 'self'; "
                f"script-src {script}; style-src {style}; "
                "img-src 'self' data:; object-src 'none'; base-uri 'self'; "
                "frame-ancestors 'none'; form-action 'self'")

    # ------------------------------------------------------------------ apply
    def apply(self, headers: dict[str, str], content: bytes | None = None,
              content_type: str = "", https: bool = False) -> tuple[dict[str, str], bytes | None]:
        """Return (hardened_headers, possibly-rewritten_content).

        headers keys are assumed lower-cased (as the data plane normalises them)."""
        out = {k: v for k, v in headers.items() if k.lower() not in STRIP}
        is_html = "text/html" in content_type.lower()
        nonce = new_nonce() if (self.nonce_csp and is_html) else None

        for k, v in BASE_HEADERS.items():
            out[k] = v
        out["content-security-policy"] = self._csp(nonce)
        if self.coep:
            out["cross-origin-embedder-policy"] = "require-corp"
            out["cross-origin-resource-policy"] = "same-origin"
        if self.hsts and https:
            out["strict-transport-security"] = f"max-age={self.hsts_max_age}; includeSubDomains"
        # a wildcard CORS header undermines isolation; drop it (as the old hardener did)
        if out.get("access-control-allow-origin") == "*":
            out.pop("access-control-allow-origin", None)
        for k, v in self.extra.items():
            out[str(k).lower()] = str(v)

        # rewrite inline tags so a nonce CSP does not break the page
        if nonce and content:
            n = nonce.encode()

            def add_nonce(m: "re.Match[bytes]") -> bytes:
                tag, attrs = m.group(1), m.group(2)
                if b"nonce=" in attrs.lower():
                    return m.group(0)
                return b"<" + tag + attrs + b" nonce=\"" + n + b"\">"

            content = _TAG_RE.sub(add_nonce, content)
        return out, content
