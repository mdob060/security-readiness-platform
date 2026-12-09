"""AEGIS WAF: inspects every request published through the gateway cluster.

Two layers:

1. **Signatures (negative model)** - an OWASP-CRS-style rule set (SQLi, XSS,
   traversal, command injection, scanners, sensitive files). In ``block`` mode
   a match is rejected with 403; in ``monitor`` mode it is only logged.
2. **Virtual patches (positive model)** - created by the vulnerability scanner
   for one finding: they pin a single endpoint/parameter to a strict allow-list
   pattern (e.g. "``id`` on ``/products`` must be digits"). Virtual patches are
   always enforced, whatever the mode, because a human or the agent created them
   on purpose for a confirmed vulnerability.

Plus per-IP rate limiting and tenant/global IP block lists (CIDR).
"""
from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus, urlsplit


@dataclass
class Signature:
    id: str
    category: str
    pattern: re.Pattern
    severity: str
    attack: str
    where: tuple[str, ...] = ("args",)  # args path ua


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


SIGNATURES: list[Signature] = [
    Signature("942100", "sqli", _rx(r"(\bunion\b[\s/*]+(all[\s/*]+)?select\b)"), "critical", "T1190"),
    Signature("942130", "sqli", _rx(r"['\"`]\s*(or|and|\|\||&&)\s*['\"`]?\s*[\w'\"]+\s*(=|like|>|<)"), "critical", "T1190"),
    Signature("942140", "sqli", _rx(r"(\bor\b|\band\b)\s+\d+\s*=\s*\d+"), "high", "T1190"),
    Signature("942150", "sqli", _rx(r"(;\s*(drop|delete|insert|update|alter|create)\b)|(\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b)"), "critical", "T1190"),
    Signature("942160", "sqli", _rx(r"(['\"]\s*(--|#|/\*))|(\binformation_schema\b)"), "high", "T1190"),
    Signature("941100", "xss", _rx(r"<\s*script\b|javascript\s*:|<\s*(svg|img|iframe|body|details)\b[^>]*\bon\w+\s*="), "high", "T1185"),
    Signature("941110", "xss", _rx(r"\bon(error|load|mouseover|focus|toggle)\s*=|<\s*/?\s*(script|iframe|object|embed)\b"), "high", "T1185"),
    Signature("930100", "traversal", _rx(r"(\.\./|\.\.\\|%2e%2e(%2f|/|%5c))"), "high", "T1083", ("args", "path")),
    Signature("930120", "traversal", _rx(r"(/etc/(passwd|shadow|hosts)|c:\\windows\\|boot\.ini)"), "high", "T1083", ("args", "path")),
    Signature("932100", "cmdi", _rx(r"(;|\|\||&&|\||`|\$\()\s*(id|whoami|uname|cat|ls|wget|curl|nc|bash|sh|ping)\b"), "critical", "T1059"),
    # Log4Shell (CVE-2021-44228) incl. nested-lookup obfuscation: ${jndi:..}, ${${lower:j}ndi:..}, ${env:..}
    Signature("944150", "log4shell", _rx(r"\$\{\s*(jndi\s*:|\$\{|(lower|upper|env|sys|java|date|base64|main|ctx)\s*:)"), "critical", "T1190", ("args", "path", "ua")),
    Signature("934110", "ssrf", _rx(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\b(gopher|dict|file|ldap|tftp)://)"), "high", "T1552.005"),
    Signature("934130", "ssti", _rx(r"(\{\{[^}]{0,80}(__class__|__globals__|config|self\.|\d+\s*\*\s*\d+)[^}]{0,80}\}\})|(\$\{\s*\d+\s*\*\s*\d+\s*\})|(<%=?[^%]{0,80}%>)"), "high", "T1203"),
    Signature("933100", "code_injection", _rx(r"(<\?php|\b(phpinfo|system|passthru|shell_exec|assert)\s*\(|<!ENTITY\s+\S+\s+SYSTEM)"), "critical", "T1059"),
    Signature("913100", "scanner", _rx(r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|dirbuster|gobuster|wpscan|nuclei)"), "medium", "T1595.002", ("ua",)),
    Signature("930130", "sensitive_file", _rx(r"(^|/)(\.env|\.git/|\.svn/|\.htpasswd|wp-config\.php|backup\.(sql|zip|tar)|id_rsa)"), "high", "T1552.001", ("path",)),
]

# Positive model for virtual patches: the value must FULLY match.
PATCH_ALLOW = {
    "sqli": re.compile(r"[\w\s\-.,@:]{0,128}"),
    "xss": re.compile(r"[^<>\"'`]{0,512}"),
    "traversal": re.compile(r"[\w\-][\w\-. ]{0,100}"),
    "cmdi": re.compile(r"[A-Za-z0-9.\-:]{1,100}"),
}
DEFAULT_CREDS = {("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("root", "root"),
                 ("administrator", "administrator"), ("admin", "admin123")}


@dataclass
class Verdict:
    action: str = "allow"  # allow | block | log | ratelimit | ipblock
    rule: str = ""
    category: str = ""
    severity: str = "info"
    attack: str = ""
    message: str = ""
    patch_id: int | None = None
    block_id: int | None = None

    @property
    def blocked(self) -> bool:
        return self.action in ("block", "ratelimit", "ipblock")


@dataclass
class RequestView:
    method: str
    path: str  # path inside the application, starts with "/"
    args: list[tuple[str, str]]  # query + form fields
    user_agent: str
    client_ip: str


@dataclass
class PatchRule:
    id: int
    kind: str
    path: str
    param: str


@dataclass
class BlockRule:
    id: int
    net: ipaddress._BaseNetwork
    org_id: int | None
    expires_at: float | None


@dataclass
class RateLimiter:
    window: float = 60.0
    hits: dict = field(default_factory=lambda: defaultdict(deque))

    def allow(self, key: str, limit: int, now: float | None = None) -> bool:
        if limit <= 0:
            return True
        now = now or time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        if len(self.hits) > 50_000:  # memory guard
            self.hits.clear()
        return True


def _norm(value: str) -> str:
    v = value
    for _ in range(2):  # double-decoding evasion
        v = unquote_plus(v)
    return v


def _path_matches(rule_path: str, path: str) -> bool:
    rule_path = rule_path.rstrip("/") or "/"
    return path == rule_path or path.rstrip("/") == rule_path or (rule_path != "/" and path.startswith(rule_path + "/"))


class WafEngine:
    def __init__(self) -> None:
        self.limiter = RateLimiter()

    def inspect(self, req: RequestView, *, mode: str, patches: list[PatchRule], blocks: list[BlockRule],
                org_id: int, rate_limit: int, rate_key: str) -> Verdict:
        # 1. IP block lists
        try:
            ip = ipaddress.ip_address(req.client_ip)
        except ValueError:
            ip = None
        if ip is not None:
            now = time.time()
            for b in blocks:
                if (b.org_id in (None, org_id)) and (b.expires_at is None or b.expires_at > now) and ip in b.net:
                    return Verdict("ipblock", "ip-block", "ip_block", "medium", "T1190",
                                   f"source {req.client_ip} is on the block list", block_id=b.id)
        # 2. rate limit
        if not self.limiter.allow(f"{rate_key}:{req.client_ip}", rate_limit):
            return Verdict("ratelimit", "rate-limit", "dos", "medium", "T1499",
                           f"more than {rate_limit} requests/min from {req.client_ip}")
        # 3. virtual patches (always enforced)
        args = [(k, _norm(v)) for k, v in req.args]
        for p in patches:
            if not _path_matches(p.path, req.path):
                continue
            v = self._check_patch(p, req, args)
            if v:
                return v
        # 4. signatures
        targets = {"args": [v for _, v in args] + [_norm(k) for k, _ in args], "path": [_norm(req.path)],
                   "ua": [req.user_agent or ""]}
        for sig in SIGNATURES:
            for where in sig.where:
                for value in targets[where]:
                    m = sig.pattern.search(value)
                    if m:
                        action = "block" if mode == "block" else "log"
                        return Verdict(action, sig.id, sig.category, sig.severity, sig.attack,
                                       f"{sig.category} signature {sig.id} matched '{m.group(0)[:60]}' in {where}")
        return Verdict()

    @staticmethod
    def _check_patch(p: PatchRule, req: RequestView, args: list[tuple[str, str]]) -> Verdict | None:
        def hit(msg: str, cat: str, sev: str = "high", attack: str = "T1190") -> Verdict:
            return Verdict("block", f"vpatch-{p.id}", cat, sev, attack, msg, patch_id=p.id)

        if p.kind == "path_block":
            return hit(f"virtual patch #{p.id}: {req.path} is not exposed", "sensitive_file", "high", "T1552.001")
        if p.kind == "creds":
            d = {k.lower(): v for k, v in args}
            user, pw = d.get("username", d.get("user", "")), d.get("password", d.get("pass", ""))
            if (user.strip().lower(), pw) in DEFAULT_CREDS:
                return hit(f"virtual patch #{p.id}: default credentials refused", "default_creds", "critical", "T1078")
            return None
        if p.kind == "redirect":
            for k, v in args:
                if (not p.param or k == p.param) and urlsplit(v.strip()).netloc:
                    return hit(f"virtual patch #{p.id}: external redirect in '{k}'", "open_redirect", "medium", "T1204")
            return None
        allow = PATCH_ALLOW.get(p.kind)
        if allow is None:
            return None
        for k, v in args:
            if p.param and k != p.param:
                continue
            if not allow.fullmatch(v) or (p.kind == "traversal" and ".." in v):
                return hit(f"virtual patch #{p.id}: '{k}' rejected by positive {p.kind} policy", p.kind,
                           "critical" if p.kind in ("sqli", "cmdi") else "high",
                           {"xss": "T1185", "traversal": "T1083", "cmdi": "T1059"}.get(p.kind, "T1190"))
        return None


SECURITY_HEADERS = {
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
}


def harden_response_headers(headers: dict[str, str]) -> dict[str, str]:
    """Header hardening virtual patch: add security headers, hide banners, fix cookie flags."""
    out = {k: v for k, v in headers.items() if k.lower() not in ("server", "x-powered-by", "x-aspnet-version")}
    for k, v in SECURITY_HEADERS.items():
        out[k] = v
    if out.get("access-control-allow-origin") == "*":
        out.pop("access-control-allow-origin")
    return out


def harden_cookie(value: str) -> str:
    low = value.lower()
    if "httponly" not in low:
        value += "; HttpOnly"
    if "samesite" not in low:
        value += "; SameSite=Strict"
    return value
