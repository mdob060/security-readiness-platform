"""Policy-as-Code: a declarative detection-as-code engine.

Beyond the built-in WAF signatures, operators can express their own detection and
access rules as data - versioned, reviewable and testable like code. Each rule is
a small object with a ``match`` block (method, path prefix/glob/regex, header
present/absent/equals, query substring, User-Agent substring, source-IP CIDR
include/exclude) and an ``action`` (``block`` or ``monitor``). All conditions in a
rule are ANDed; rules are ORed. A rule with a bad regex or CIDR is reported as an
error and left disabled rather than silently ignored, so a broken policy never
fails open without a trace.

The engine is pure and compiles its matchers once; the data plane evaluates it per
request and the API layer exposes get/update/dry-run endpoints.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field

ACTIONS = ("block", "monitor")
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class RequestCtx:
    method: str = "GET"
    path: str = "/"
    query: str = ""
    headers: dict = field(default_factory=dict)
    ip: str = ""


@dataclass
class Rule:
    id: str
    description: str
    severity: str
    action: str
    match: dict
    enabled: bool = True
    _rx: object = None            # compiled path_regex
    _cidrs: tuple = ()            # compiled ip_cidr
    _not_cidrs: tuple = ()        # compiled ip_not_cidr

    def matches(self, ctx: RequestCtx) -> bool:
        m = self.match
        h = {k.lower(): str(v) for k, v in dict(ctx.headers).items()}
        if "methods" in m and ctx.method.upper() not in [x.upper() for x in m["methods"]]:
            return False
        if "path_prefix" in m and not ctx.path.startswith(m["path_prefix"]):
            return False
        if "path_glob" in m and not fnmatch.fnmatch(ctx.path, m["path_glob"]):
            return False
        if self._rx is not None and not self._rx.search(ctx.path):
            return False
        if "ua_contains" in m and m["ua_contains"].lower() not in h.get("user-agent", "").lower():
            return False
        if "query_contains" in m and m["query_contains"].lower() not in (ctx.query or "").lower():
            return False
        if "header_present" in m and m["header_present"].lower() not in h:
            return False
        if "header_absent" in m and m["header_absent"].lower() in h:
            return False
        if "header_equals" in m:
            he = m["header_equals"]
            if h.get(str(he.get("name", "")).lower()) != str(he.get("value", "")):
                return False
        if (self._cidrs or self._not_cidrs):
            try:
                addr = ipaddress.ip_address(ctx.ip)
            except ValueError:
                return False
            if self._cidrs and not any(addr in n for n in self._cidrs):
                return False
            if self._not_cidrs and any(addr in n for n in self._not_cidrs):
                return False
        return True


def _compile_cidrs(values) -> tuple:
    out = []
    for v in values or []:
        out.append(ipaddress.ip_network(v, strict=False))
    return tuple(out)


@dataclass
class PolicyEngine:
    enabled: bool = False
    rules: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @classmethod
    def from_config(cls, cfg: dict | None) -> "PolicyEngine":
        cfg = cfg or {}
        rules, errors = [], []
        for i, raw in enumerate(cfg.get("rules", []) or []):
            rid = str(raw.get("id") or f"rule-{i + 1}")
            try:
                action = raw.get("action", "monitor")
                if action not in ACTIONS:
                    raise ValueError(f"action must be one of {ACTIONS}")
                sev = raw.get("severity", "medium")
                if sev not in SEVERITIES:
                    raise ValueError(f"severity must be one of {SEVERITIES}")
                match = raw.get("match") or {}
                if not isinstance(match, dict) or not match:
                    raise ValueError("match block is empty")
                rule = Rule(id=rid, description=str(raw.get("description", "")), severity=sev,
                            action=action, match=match, enabled=bool(raw.get("enabled", True)))
                if "path_regex" in match:
                    rule._rx = re.compile(match["path_regex"])
                rule._cidrs = _compile_cidrs(match.get("ip_cidr"))
                rule._not_cidrs = _compile_cidrs(match.get("ip_not_cidr"))
                rules.append(rule)
            except (re.error, ValueError, TypeError) as e:
                errors.append({"id": rid, "error": str(e)})
        return cls(enabled=bool(cfg.get("enabled", False)), rules=rules, errors=errors)

    def evaluate(self, ctx: RequestCtx) -> dict:
        """Return the decision for a request: action, the first blocking rule, and all hits."""
        matched = [r for r in self.rules if r.enabled and r.matches(ctx)]
        blocking = next((r for r in matched if r.action == "block"), None)
        if blocking is not None:
            action = "block"
            rule = blocking
        elif matched:
            action, rule = "monitor", matched[0]
        else:
            return {"action": "allow", "rule": None, "matched": []}
        return {"action": action, "rule": rule.id, "severity": rule.severity,
                "matched": [{"id": r.id, "action": r.action, "severity": r.severity} for r in matched]}

    def summary(self) -> dict:
        return {"enabled": self.enabled, "rule_count": len(self.rules), "errors": self.errors,
                "rules": [{"id": r.id, "action": r.action, "severity": r.severity,
                           "enabled": r.enabled, "description": r.description} for r in self.rules]}
