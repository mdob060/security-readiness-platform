"""AI detection-rule copilot: natural language -> a validated policy-as-code rule.

Writing a correct detection rule by hand means knowing the exact match grammar
of the policy engine (:mod:`aegis.core.policy`). This copilot lets an operator
describe a threat in plain Arabic or English and proposes a candidate rule in
that grammar. Crucially, the proposal is never trusted blindly: every candidate
is compiled by the real :class:`PolicyEngine` and can be dry-run against sample
requests *before* an operator chooses to enforce it, so a malformed or
over-broad suggestion is caught at the door.

Two engines:

* **Claude** - when a model is configured, it is asked to emit a strict-JSON
  rule using only the allowed match keys; the output is whitelisted and
  compiled, and anything invalid falls back to the rules engine.
* **Heuristic** - a deterministic extractor pulls methods, paths, file globs,
  user-agent tokens, CIDRs and the intended action/severity straight from the
  description. Always available, no API key required, fully testable.

The copilot only *suggests*. Adding a rule to the active policy remains a
separate, authenticated action taken by an operator.
"""
from __future__ import annotations

import ipaddress
import json
import re

from aegis.core.policy import ACTIONS, SEVERITIES, PolicyEngine, RequestCtx

# The match keys the policy engine understands - used to whitelist LLM output.
MATCH_KEYS = {"methods", "path_prefix", "path_glob", "path_regex", "ua_contains",
              "query_contains", "header_present", "header_absent", "header_equals",
              "ip_cidr", "ip_not_cidr"}
_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
_SCANNERS = ("sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus", "dirbuster",
             "gobuster", "wpscan", "nuclei", "curl", "wget", "python-requests")
_CIDR_RX = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\b")
_PATH_RX = re.compile(r"(?<!\w)(/[A-Za-z0-9_\-./*]+)")
_EXT_RX = re.compile(r"\.([a-z0-9]{1,6})\b")


def _slug(text: str, n: int = 4) -> str:
    words = re.findall(r"[A-Za-z0-9]+", text.lower())
    skip = {"the", "a", "an", "to", "of", "for", "and", "any", "all", "that", "with", "from", "when"}
    pick = [w for w in words if w not in skip][:n]
    return ("-".join(pick) or "custom-rule")[:48]


def heuristic_rule(description: str) -> dict:
    """Deterministically extract a candidate rule from a free-text description."""
    d = description or ""
    low = d.lower()
    match: dict = {}

    methods = [m for m in _METHODS if re.search(rf"\b{m}\b", d, re.I)]
    # map common verbs to methods
    if "delete" in low and "DELETE" not in methods:
        methods.append("DELETE")
    if ("write" in low or "upload" in low or "submit" in low) and "POST" not in methods:
        methods.append("POST")
    if methods:
        match["methods"] = sorted(set(methods))

    # file extension -> glob (take the first); else a path prefix from any /token
    ext = _EXT_RX.search(low)
    paths = [p for p in _PATH_RX.findall(d) if len(p) > 1]
    if ext and ext.group(1) not in ("com", "org", "net", "html", "php") or (ext and "file" in low):
        match["path_glob"] = f"/*.{ext.group(1)}"
    elif paths:
        p0 = paths[0].rstrip("*")
        if "*" in paths[0] or "glob" in low:
            match["path_glob"] = paths[0]
        else:
            match["path_prefix"] = "/" + p0.lstrip("/")

    cidr = _CIDR_RX.search(d)
    if cidr:
        try:
            ipaddress.ip_network(cidr.group(1), strict=False)
            key = "ip_not_cidr" if ("except" in low or "not from" in low) else "ip_cidr"
            match[key] = [cidr.group(1)]
        except ValueError:
            pass

    for tok in _SCANNERS:
        if tok in low:
            match["ua_contains"] = tok
            break
    if "ua_contains" not in match:
        m = re.search(r"user[- ]?agent[^A-Za-z0-9]+([A-Za-z0-9_.\-/]+)", low)
        if m:
            match["ua_contains"] = m.group(1)

    m = re.search(r"(query|parameter|param)[^A-Za-z0-9]+(contains|has|with)[^A-Za-z0-9]+([A-Za-z0-9_.\-]+)", low)
    if m:
        match["query_contains"] = m.group(3)

    m = re.search(r"missing\s+(?:the\s+)?([A-Za-z0-9\-]+)\s+header|without\s+(?:the\s+)?([A-Za-z0-9\-]+)\s+header", low)
    if m:
        match["header_absent"] = (m.group(1) or m.group(2))

    if not match:  # never emit an empty match (the engine rejects it) - default safe monitor on any path
        match["path_prefix"] = paths[0] if paths else "/"

    action = "block" if re.search(r"\bblock(ed|ing)?\b|\bdeny\b|\breject\b", low) else "monitor"
    sev = "medium"
    for s in SEVERITIES:
        if re.search(rf"\b{s}\b", low):
            sev = s
            break
    if action == "block" and sev in ("info", "low"):
        sev = "high"

    return {"id": _slug(d), "description": d.strip()[:200], "action": action,
            "severity": sev, "match": match, "enabled": True}


def _sanitize(rule: dict) -> dict:
    """Keep only the keys the engine understands; coerce types."""
    out = {
        "id": str(rule.get("id") or "custom-rule")[:48],
        "description": str(rule.get("description", ""))[:200],
        "action": rule.get("action") if rule.get("action") in ACTIONS else "monitor",
        "severity": rule.get("severity") if rule.get("severity") in SEVERITIES else "medium",
        "enabled": bool(rule.get("enabled", True)),
        "match": {},
    }
    m = rule.get("match") or {}
    if isinstance(m, dict):
        for k, v in m.items():
            if k not in MATCH_KEYS:
                continue
            if k == "methods":
                out["match"]["methods"] = [str(x).upper() for x in (v if isinstance(v, list) else [v])][:8]
            elif k in ("ip_cidr", "ip_not_cidr"):
                out["match"][k] = [str(x) for x in (v if isinstance(v, list) else [v])][:16]
            elif k == "header_equals" and isinstance(v, dict):
                out["match"]["header_equals"] = {"name": str(v.get("name", "")), "value": str(v.get("value", ""))}
            else:
                out["match"][k] = str(v)
    return out


def validate_rule(rule: dict) -> dict:
    """Compile the rule with the REAL policy engine; report whether it is valid."""
    eng = PolicyEngine.from_config({"enabled": True, "rules": [rule]})
    ok = not eng.errors and len(eng.rules) == 1
    return {"valid": ok, "errors": eng.errors, "summary": eng.summary()}


def dry_run(rule: dict, samples: list[dict]) -> list[dict]:
    """Evaluate the candidate rule against sample requests (no traffic affected)."""
    eng = PolicyEngine.from_config({"enabled": True, "rules": [rule]})
    out = []
    for sp in samples or []:
        ctx = RequestCtx(method=sp.get("method", "GET"), path=sp.get("path", "/"),
                         query=sp.get("query", ""), headers=sp.get("headers", {}) or {}, ip=sp.get("ip", ""))
        out.append({"request": {"method": ctx.method, "path": ctx.path}, "decision": eng.evaluate(ctx)})
    return out


_SYSTEM = (
    "You translate a plain-language description of a web threat into ONE detection rule for the "
    "AEGIS policy engine. Return STRICT JSON only, with keys: id (short kebab-case), description, "
    "action ('block' or 'monitor'), severity ('info'|'low'|'medium'|'high'|'critical'), enabled (true), "
    "and match (object). The match object may use ONLY these keys: methods (array of HTTP methods), "
    "path_prefix, path_glob, path_regex, ua_contains, query_contains, header_present, header_absent, "
    "header_equals ({name,value}), ip_cidr, ip_not_cidr. Include only the keys the description implies, "
    "and never invent an IP address or path that is not implied. The match object must not be empty. "
    "Output the JSON object and nothing else."
)


def _parse(text: str) -> dict | None:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) and obj.get("match") else None


async def llm_rule(llm, model: str, description: str) -> dict | None:
    if llm is None:
        return None
    try:
        resp = await llm.beta.messages.create(
            model=model, max_tokens=800, system=_SYSTEM,
            messages=[{"role": "user", "content": f"Threat description:\n{description}\n\nReturn the rule JSON."}],
            output_config={"effort": "low"}, betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        )
        text = "\n".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    except Exception:
        return None
    return _parse(text)


async def propose_rule(description: str, *, llm=None, model: str = "",
                       samples: list[dict] | None = None) -> dict:
    """Propose a validated candidate rule from a description, preferring Claude."""
    engine = "claude"
    raw = await llm_rule(llm, model, description) if llm is not None else None
    if raw is None:
        raw, engine = heuristic_rule(description), "heuristic"
    rule = _sanitize(raw)
    v = validate_rule(rule)
    if not v["valid"] and engine == "claude":  # LLM produced junk -> deterministic fallback
        rule, engine = _sanitize(heuristic_rule(description)), "heuristic"
        v = validate_rule(rule)
    return {"engine": engine, "rule": rule, "valid": v["valid"], "errors": v["errors"],
            "dry_run": dry_run(rule, samples) if samples else []}
