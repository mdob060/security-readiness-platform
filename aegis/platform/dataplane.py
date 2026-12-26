"""Data plane: /p/<org>/<app>/... -> WAF -> upstream application (reverse proxy)."""
from __future__ import annotations

import time
from urllib.parse import parse_qsl

import httpx
from fastapi import APIRouter, Request, Response

from aegis.core.policy import RequestCtx
from aegis.core import mlwaf
from aegis.platform.deps import client_ip
from aegis.platform.waf import RequestView, harden_cookie, harden_response_headers

router = APIRouter()
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization",
       "proxy-authenticate", "content-length", "host", "content-encoding"}
MAX_BODY = 2_000_000


def blocked_page(reason: str, ref: str, status: int = 403) -> Response:
    body = f"""<!doctype html><html><head><meta charset="utf-8"><title>Blocked by AEGIS</title></head>
<body style="background:#05070d;color:#e2e8f0;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0">
<div style="text-align:center;border:1px solid #22d3ee55;padding:40px 56px;border-radius:16px;background:#0b1220">
<div style="font-size:48px">&#128737;</div><h1 style="color:#22d3ee;margin:8px 0">Request blocked by AEGIS</h1>
<p>{reason}</p><p style="color:#64748b">Reference: {ref}</p></div></body></html>"""
    return Response(body, status_code=status, media_type="text/html",
                    headers={"x-aegis-waf": "blocked", "x-aegis-ref": ref, "cache-control": "no-store"})


@router.api_route("/p/{org}/{app}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                  include_in_schema=False)
@router.api_route("/p/{org}/{app}", methods=["GET", "POST"], include_in_schema=False)
async def proxy(org: str, app: str, request: Request, path: str = ""):
    node = request.app.state.node
    t0 = time.perf_counter()
    if node.chaos:  # simulated crash: the balancer retries on the next gateway
        return Response("gateway unavailable (failure drill)", status_code=503, headers={"retry-after": "1"})
    await node.refresh_cache()
    a = node.apps.get((org, app))
    o = node.orgs.get(org)
    if a is None or o is None or not a.enabled:
        return Response("unknown application", status_code=404)
    ip = client_ip(request)
    is_scan = request.headers.get("x-aegis-scanner") == node.scanner_token
    # Honeypot / deception: a request for a decoy path is hostile by construction;
    # block the source cluster-wide, open an incident, and return a plain 404 so the
    # attacker cannot tell the trap from a missing page. Scanner traffic is exempt.
    if node.honeypot_enabled and not is_scan:
        decoy = node.honeypot.match("/" + path)
        if decoy is not None:
            await node.honeypot_trip(ip, o.id, decoy, app=a.slug)
            node.count(o.id, True, (time.perf_counter() - t0) * 1000)
            return Response("Not Found", status_code=404,
                            headers={"x-aegis-waf": "blocked", "cache-control": "no-store"})
    # Inline DDoS guard: a source flooding the gateway is auto-blocked cluster-wide.
    if node.ddos_enabled and not is_scan and node.ddos.check(ip):
        await node.ddos_block(ip, o.id, rate=node.ddos.threshold)
        node.count(o.id, True, (time.perf_counter() - t0) * 1000)
        ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
        return blocked_page("Too many requests - automatically blocked (DDoS guard).", ref, 429)
    # Bot / automation detection: classify the client from its User-Agent and the
    # browser headers a genuine browser sends. In 'block' mode disallowed categories
    # are refused; in 'monitor' mode the verdict is only recorded. Scanner is exempt.
    if node.bot_policy.enabled and not is_scan:
        bv = node.bot_policy.classify(request.headers)
        if bv.is_bot:
            if node.bot_policy.should_block(bv):
                await node.emit("bot", f"Automated client blocked: {bv.category}", severity="medium",
                                source_ip=ip, app=a.slug, path="/" + path, rule=bv.category, attack="T1595")
                node.count(o.id, True, (time.perf_counter() - t0) * 1000)
                ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
                return blocked_page("Automated client blocked by bot policy.", ref, 403)
            if node.bot_policy.mode == "monitor":
                await node.emit("bot", f"Automation detected: {bv.category}", severity="low",
                                source_ip=ip, app=a.slug, path="/" + path, rule=bv.category)
    # Policy-as-Code: operator-defined detection rules. A 'block' decision refuses
    # the request; a 'monitor' decision only records it. Scanner traffic is exempt.
    if node.policy.enabled and not is_scan:
        decision = node.policy.evaluate(RequestCtx(
            method=request.method, path="/" + path, query=request.url.query,
            headers=request.headers, ip=ip))
        if decision["action"] != "allow":
            sev = decision.get("severity", "medium")
            await node.emit("policy", f"Policy rule '{decision['rule']}' matched ({decision['action']})",
                            severity=sev if decision["action"] == "block" else "low",
                            source_ip=ip, app=a.slug, path="/" + path, rule=decision["rule"])
            if decision["action"] == "block":
                node.count(o.id, True, (time.perf_counter() - t0) * 1000)
                ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
                return blocked_page("Blocked by security policy.", ref, 403)
    body = await request.body()
    if len(body) > MAX_BODY:
        return blocked_page("request body too large", "size", 413)
    args = list(parse_qsl(request.url.query, keep_blank_values=True))
    ctype = request.headers.get("content-type", "")
    if body and "application/x-www-form-urlencoded" in ctype:
        args += parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
    rel = "/" + path
    mode = a.waf_mode if a.waf_mode in ("block", "monitor") else o.waf_mode
    verdict = node.waf.inspect(RequestView(request.method, rel, args, request.headers.get("user-agent", ""), ip),
                               mode=mode, patches=node.patches.get(a.id, []), blocks=[] if is_scan else node.blocks, org_id=o.id,
                               rate_limit=0 if is_scan else a.rate_limit, rate_key=f"{o.id}:{a.id}")
    if verdict.action != "allow":
        sev = verdict.severity if verdict.action != "log" else "low"
        await node.emit("waf", verdict.message, severity=sev, org_id=o.id, source_ip=ip, app=a.slug, path=rel,
                        rule=verdict.rule, attack=verdict.attack,
                        data={"action": verdict.action, "category": verdict.category, "method": request.method,
                              "mode": mode, "scan": is_scan, "patch_id": verdict.patch_id})
    if verdict.blocked:
        node.count(o.id, True, (time.perf_counter() - t0) * 1000)
        ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
        if verdict.action == "ratelimit":
            return blocked_page("Too many requests - slow down.", ref, 429)
        return blocked_page(f"{verdict.category.upper()} - {verdict.message}", ref)
    # AI WAF: supervised payload scoring (advisory; complements the signature WAF
    # by catching obfuscated or novel variants it let through).
    if node.mlwaf_enabled and not is_scan:
        snippet = ""
        if body and any(t in ctype for t in ("json", "text", "xml")):
            snippet = body[:2000].decode("utf-8", "replace")
        mlv = node.mlwaf.assess(mlwaf.payload_text(request.method, rel, args, snippet))
        if mlv["flagged"]:
            block_ml = node.mlwaf_mode == "block"
            await node.emit("mlwaf", f"AI WAF flagged a request (score {mlv['score']}, {mlv['engine']})",
                            severity="high" if block_ml else "low", org_id=o.id, source_ip=ip, app=a.slug,
                            path=rel, rule="ai-waf", attack="T1190",
                            data={"score": mlv["score"], "engine": mlv["engine"], "indicators": mlv["indicators"],
                                  "mode": node.mlwaf_mode, "action": "block" if block_ml else "monitor",
                                  "method": request.method, "scan": is_scan})
            if block_ml:
                node.count(o.id, True, (time.perf_counter() - t0) * 1000)
                ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
                return blocked_page("Request blocked by the AI WAF classifier.", ref)
    # AI Shield: prompt-injection firewall for protected AI/LLM endpoints.
    if node.aishield.enabled and not is_scan and node.aishield.targets(rel):
        snippet = ""
        if body and any(t in ctype for t in ("json", "text", "plain")):
            snippet = body[:4000].decode("utf-8", "replace")
        sv = node.aishield.inspect(rel, args, snippet)
        if sv.flagged:
            block_ai = node.aishield.should_block(sv)
            await node.emit("aishield", f"Prompt-injection attempt: {sv.category} (score {sv.score})",
                            severity="high" if block_ai else "medium", org_id=o.id, source_ip=ip, app=a.slug,
                            path=rel, rule="prompt-injection", attack="T1059",
                            data={"score": sv.score, "category": sv.category, "reasons": sv.reasons,
                                  "mode": node.aishield.mode, "action": "block" if block_ai else "monitor",
                                  "method": request.method, "scan": is_scan})
            if block_ai:
                node.count(o.id, True, (time.perf_counter() - t0) * 1000)
                ref = f"{node.name}-{int(time.time() * 1000) % 10**8}"
                return blocked_page("Request blocked by the AI prompt-injection shield.", ref)
    # forward
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP and k.lower() != "cookie"
               and not k.lower().startswith("x-aegis")}
    if "cookie" in request.headers:
        headers["cookie"] = request.headers["cookie"]
    headers["x-forwarded-for"] = ip
    headers["x-forwarded-proto"] = request.url.scheme
    headers["x-aegis-gateway"] = node.name
    url = a.upstream.rstrip("/") + rel + (f"?{request.url.query}" if request.url.query else "")
    try:
        r = await node.client.request(request.method, url, headers=headers, content=body or None, timeout=15)
    except httpx.HTTPError as exc:
        node.count(o.id, False, (time.perf_counter() - t0) * 1000)
        return Response(f"upstream unavailable: {type(exc).__name__}", status_code=502)
    out_headers = {k.lower(): v for k, v in r.headers.items() if k.lower() not in HOP and k.lower() != "set-cookie"}
    cookies = r.headers.get_list("set-cookie")
    if a.harden_headers:
        cookies = [harden_cookie(c) for c in cookies]
    loc = out_headers.get("location")
    if loc and loc.startswith("/") and not loc.startswith("//"):
        out_headers["location"] = f"/p/{org}/{app}{loc}"
    out_headers["x-aegis-gateway"] = node.name
    out_headers["x-aegis-waf"] = "monitored" if verdict.action == "log" else "passed"
    content = r.content
    if "text/html" in out_headers.get("content-type", ""):  # rewrite root-relative links (like nginx sub_filter)
        prefix = f"/p/{org}/{app}".encode()
        for attr in (b'href="/', b"href='/", b'action="/', b"action='/", b'src="/', b"src='/"):
            content = content.replace(attr, attr[:-1] + prefix + b"/")
    if a.harden_headers and node.header_policy.enabled:
        out_headers, content = node.header_policy.apply(
            out_headers, content, out_headers.get("content-type", ""),
            https=request.url.scheme == "https")
    resp = Response(content, status_code=r.status_code, headers=out_headers)
    for c in cookies:
        resp.headers.append("set-cookie", c)
    node.count(o.id, False, (time.perf_counter() - t0) * 1000)
    return resp
