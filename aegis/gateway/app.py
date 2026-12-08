"""AEGIS Verification Gateway (HTTP layer + dashboard)."""
from __future__ import annotations

import asyncio
import contextlib
import csv
import hmac
import io
import json
import logging
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from aegis import __version__
from aegis.core.config_vaccine import PRESETS, vaccinate
from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.merkle import TransparencyLog
from aegis.core.settings import env_bool, env_float, env_str, parse_edges

from .agent import SOCAgent
from .auth import COOKIE, ROLES, LoginLimiter, SessionManager, UserStore
from .branding import Branding
from .core import Gateway, Outcome
from .lab import LabController
from .security_scan import SCANNER_IP, run_scan

log = logging.getLogger("aegis.gateway")
STATIC = Path(__file__).parent / "static"
PASS_THROUGH = ("content-type", "content-digest", "signature", "signature-input", "x-aegis-version")
SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "SAMEORIGIN",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}
DASHBOARD_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                 "img-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; "
                 "base-uri 'none'; form-action 'none'")


PUBLIC_EXACT = {"/welcome", "/login", "/auth/login", "/aegis/branding", "/branding/logo", "/healthz",
                "/metrics", "/fetch", "/sw.js", "/aegis/keys", "/favicon.ico"}
PUBLIC_PREFIXES = ("/static/", "/c/", "/api/")


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class NewUser(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    role: str = "viewer"
    display_name: str = Field(default="", max_length=64)


class RuntimeSettings(BaseModel):
    edge_timeout_s: float | None = Field(default=None, ge=0.1, le=30)
    hedge_ms: float | None = Field(default=None, ge=0, le=10000)
    strict_freshness: bool | None = None
    breaker_cooldown_s: float | None = Field(default=None, ge=1, le=3600)
    security_cooldown_s: float | None = Field(default=None, ge=1, le=86400)


class ChatMessage(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class AgentAutonomy(BaseModel):
    level: str


class AgentRun(BaseModel):
    tool: str = Field(max_length=64)
    args: dict = Field(default_factory=dict)


class EdgeControl(BaseModel):
    offline: bool | None = None
    blackhole: bool | None = None
    latency_ms: int | None = Field(default=None, ge=0, le=20000)
    tamper: str | None = None


def _load_audit_key() -> SigningKey:
    path = Path(env_str("AEGIS_AUDIT_KEY", "keys/audit/audit.pem"))
    if path.exists():
        return SigningKey.load(path, "aegis-audit")
    log.warning("audit key %s missing - using an ephemeral key (STHs will not survive restarts)", path)
    return SigningKey.generate("aegis-audit-ephemeral")


def create_app(
    *,
    edges: list[tuple[str, str]] | None = None,
    trust: TrustStore | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    audit_key: SigningKey | None = None,
    log_path: Path | None | str = "env",
    admin_token: str | None = None,
    origin_admin_url: str | None = None,
    monitor_url: str | None = None,
    lab_mode: bool | None = None,
    edge_timeout: float | None = None,
    hedge_ms: float | None = None,
    users: UserStore | None = None,
    branding_path: Path | None | str = "env",
    agent_llm: object | None = "env",
    agent_interval: float = 3.0,
    agent_loop: bool = True,
) -> FastAPI:
    edges = edges or parse_edges(env_str("AEGIS_EDGES", "edge-a=http://edge-a:8000,edge-b=http://edge-b:8000"))
    trust = trust or TrustStore.load(Path(env_str("AEGIS_TRUST_STORE", "keys/public/trusted_keys.json")))
    audit_key = audit_key or _load_audit_key()
    if log_path == "env":
        log_path = Path(env_str("AEGIS_LOG_PATH", "data/transparency.jsonl"))
    admin_token = admin_token if admin_token is not None else env_str("AEGIS_ADMIN_TOKEN", "")
    origin_admin_url = origin_admin_url or env_str("ORIGIN_ADMIN_URL", "http://origin:8000")
    monitor_url = monitor_url if monitor_url is not None else env_str("MONITOR_URL", "")
    lab_mode = lab_mode if lab_mode is not None else env_bool("AEGIS_LAB_MODE", True)
    edge_timeout = edge_timeout if edge_timeout is not None else env_float("AEGIS_EDGE_TIMEOUT", 2.0)
    hedge_ms = hedge_ms if hedge_ms is not None else env_float("AEGIS_HEDGE_MS", 0.0)

    if users is None:
        users = UserStore(Path(env_str("AEGIS_USERS", "data/users.json")))
        first = users.ensure_admin(Path(env_str("AEGIS_INITIAL_PASSWORD_FILE", "data/initial_admin_password.txt")))
        if first:
            log.warning("created initial user 'admin' - password saved in data/initial_admin_password.txt")
    if branding_path == "env":
        branding_path = Path(env_str("AEGIS_BRANDING", "config/branding.json"))
    branding = Branding(Path(branding_path) if branding_path else None)
    sessions = SessionManager()
    limiter = LoginLimiter()
    alerts: deque[dict] = deque(maxlen=200)
    secure_cookie = env_bool("AEGIS_SECURE_COOKIE", False)

    client = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(10.0))
    tlog = TransparencyLog(Path(log_path) if log_path else None, audit_key)
    gw = Gateway(edges, trust, client, tlog, edge_timeout=edge_timeout, hedge_ms=hedge_ms,
                 strict_freshness=env_bool("AEGIS_STRICT_FRESHNESS"))
    lab = LabController(gw, client, admin_token, origin_admin_url)
    last: dict = {"scenarios": None, "benchmark": None, "security": None}

    def agent_audit(entry: dict) -> None:
        gw.log.append({"ts": int(time.time()), "type": "audit", "user": "agent", "ip": "-", **entry})
        gw.metrics.log_size.set(gw.log.size)

    def report_snapshot() -> dict:
        return {"branding": branding.data(), "status": gw.status(), "version": __version__,
                "scenarios": last["scenarios"], "benchmark": last["benchmark"],
                "security": last["security"], "sth": gw.log.signed_tree_head(), "generated_at": int(time.time())}

    agent = SOCAgent(gw, lab, audit=agent_audit, report=report_snapshot, lab_mode=lab_mode,
                     llm=agent_llm, interval=agent_interval)
    agent.report_store = last.__setitem__

    async def poll_monitor():
        while True:
            try:
                r = await client.get(f"{monitor_url}/consensus", timeout=3)
                data = r.json()
                gw.monitor_verdicts = {e: v["verdict"] for e, v in data.get("edges", {}).items()}
            except Exception:
                pass
            await asyncio.sleep(5)

    @asynccontextmanager
    async def lifespan(_app):
        tasks = [asyncio.create_task(poll_monitor())] if monitor_url else []
        if agent_loop:
            tasks.append(asyncio.create_task(agent.run_forever()))
        yield
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await client.aclose()

    app = FastAPI(title="AEGIS Verification Gateway", version=__version__, lifespan=lifespan,
                  docs_url="/aegis/docs", openapi_url="/aegis/openapi.json")
    app.state.gw, app.state.lab, app.state.users, app.state.sessions = gw, lab, users, sessions
    app.state.last = last
    app.state.agent = agent
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def audit(event: str, request: Request, user: str | None, **extra) -> None:
        entry = {"ts": int(time.time()), "type": "audit", "event": event, "user": user or "-",
                 "ip": client_ip(request), **extra}
        gw.log.append(entry)
        gw.metrics.log_size.set(gw.log.size)

    def is_public(path: str) -> bool:
        return path in PUBLIC_EXACT or path.startswith(PUBLIC_PREFIXES)

    def same_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        if not origin or origin == "null":
            return origin is None
        return urlparse(origin).netloc == request.headers.get("host", "")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path, method = request.url.path, request.method
        request.state.user = None
        if not is_public(path):
            token = request.headers.get("x-aegis-admin-token")
            if token and admin_token and hmac.compare_digest(token, admin_token):
                request.state.user = {"username": "automation", "role": "admin", "display_name": "API token"}
            else:
                s = sessions.get(request.cookies.get(COOKIE))
                if s is None:
                    wants_html = method == "GET" and (path == "/" or "text/html" in request.headers.get("accept", ""))
                    if wants_html:
                        return RedirectResponse("/welcome", status_code=303)
                    return JSONResponse({"error": "authentication required"}, status_code=401)
                request.state.user = {"username": s.username, "role": s.role, "display_name": s.display_name}
                if method not in ("GET", "HEAD") and not same_origin(request):
                    return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
            if method not in ("GET", "HEAD") and request.state.user["role"] != "admin" \
                    and path not in ("/auth/logout", "/auth/password", "/aegis/agent/chat"):
                return JSONResponse({"error": "admin role required"}, status_code=403)
            if method not in ("GET", "HEAD") and path.startswith(("/aegis/lab", "/aegis/config/deploy",
                                                                  "/aegis/settings", "/aegis/users",
                                                                  "/aegis/agent/")) \
                    and path != "/aegis/agent/chat":
                audit("admin_action", request, request.state.user["username"], action=f"{method} {path}")
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        if not path.startswith("/c/"):
            resp.headers.setdefault("content-security-policy", DASHBOARD_CSP)
        return resp

    # ------------------------------------------------------------------ identity, splash & login
    @app.get("/aegis/branding")
    async def get_branding():
        return branding.data()

    @app.get("/branding/logo", include_in_schema=False)
    async def logo():
        p = branding.logo()
        if not p:
            raise HTTPException(404, "no logo")
        return FileResponse(p, headers={"cache-control": "max-age=300"})

    @app.get("/welcome", include_in_schema=False)
    async def welcome():
        return FileResponse(STATIC / "welcome.html")

    @app.get("/login", include_in_schema=False)
    async def login_page():
        return FileResponse(STATIC / "login.html")

    @app.post("/auth/login")
    async def login(req: LoginRequest, request: Request):
        if not same_origin(request):
            return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
        ip, uname = client_ip(request), req.username.strip()
        keys = (f"ip:{ip}", f"user:{uname.lower()}")
        wait = limiter.locked_for(*keys)
        if wait:
            if ip != SCANNER_IP:
                alerts.appendleft({"ts": time.time(), "severity": "warning", "kind": "auth",
                                   "title": "Login locked", "detail": f"{uname} from {ip}: locked {int(wait)} s"})
            return JSONResponse({"error": "locked", "retry_after_s": int(wait) + 1}, status_code=429)
        user = await asyncio.to_thread(users.authenticate, uname, req.password)
        if not user:
            limiter.failure(*keys)
            audit("login_failed", request, uname)
            if ip != SCANNER_IP:
                alerts.appendleft({"ts": time.time(), "severity": "warning", "kind": "auth",
                                   "title": "Failed login", "detail": f"user '{uname}' from {ip}"})
            return JSONResponse({"error": "invalid username or password"}, status_code=401)
        limiter.success(*keys)
        s = sessions.create(user, ip)
        audit("login_success", request, uname)
        resp = JSONResponse({"ok": True, "user": user})
        resp.set_cookie(COOKIE, s.token, httponly=True, samesite="strict", secure=secure_cookie,
                        max_age=int(sessions.absolute), path="/")
        return resp

    @app.post("/auth/logout")
    async def logout(request: Request):
        sessions.destroy(request.cookies.get(COOKIE))
        audit("logout", request, request.state.user["username"])
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @app.get("/auth/me")
    async def me(request: Request):
        return request.state.user

    @app.post("/auth/password")
    async def change_password(req: PasswordChange, request: Request):
        uname = request.state.user["username"]
        if uname == "automation":
            raise HTTPException(400, "API token has no password")
        if not await asyncio.to_thread(users.authenticate, uname, req.current_password):
            raise HTTPException(400, "current password is wrong")
        try:
            users.set_password(uname, req.new_password)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        audit("password_changed", request, uname)
        return {"ok": True}

    # ------------------------------------------------------------------ user management (admin)
    @app.get("/aegis/users")
    async def list_users(request: Request):
        if request.state.user["role"] != "admin":
            raise HTTPException(403, "admin role required")
        return {"users": users.public(), "sessions": sessions.active(), "roles": ROLES}

    @app.post("/aegis/users")
    async def create_user(req: NewUser):
        try:
            users.add(req.username.strip(), req.password, req.role, display_name=req.display_name.strip())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"ok": True}

    @app.delete("/aegis/users/{username}")
    async def delete_user(username: str, request: Request):
        if username == request.state.user["username"]:
            raise HTTPException(400, "you cannot delete yourself")
        try:
            users.delete(username)
        except KeyError:
            raise HTTPException(404, "no such user") from None
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        sessions.destroy_user(username)
        return {"ok": True}

    # ------------------------------------------------------------------ runtime settings, alerts, exports
    @app.get("/aegis/settings")
    async def get_settings():
        b = gw.edges[0].breaker
        return {"edge_timeout_s": gw.edge_timeout, "hedge_ms": gw.hedge_s * 1000,
                "strict_freshness": gw.strict, "breaker_cooldown_s": b.cooldown,
                "security_cooldown_s": b.security_cooldown, "lab_mode": lab_mode}

    @app.post("/aegis/settings")
    async def set_settings(req: RuntimeSettings):
        if req.edge_timeout_s is not None:
            gw.edge_timeout = req.edge_timeout_s
        if req.hedge_ms is not None:
            gw.hedge_s = req.hedge_ms / 1000
        if req.strict_freshness is not None:
            gw.strict = req.strict_freshness
        for e in gw.edges:
            if req.breaker_cooldown_s is not None:
                e.breaker.cooldown = req.breaker_cooldown_s
            if req.security_cooldown_s is not None:
                e.breaker.security_cooldown = req.security_cooldown_s
        return await get_settings()

    @app.get("/aegis/alerts")
    async def get_alerts(since: float = 0, limit: int = 50):
        out = [a for a in alerts if a["ts"] > since]
        for ev in gw.events:
            if ev["ts"] <= since:
                break
            if ev.get("drill"):
                continue  # deliberate lab attacks are shown in the scenarios view, not as alerts
            for a in ev["attempts"]:
                if a["outcome"] == "rejected":
                    out.append({"ts": ev["ts"], "severity": "critical", "kind": "integrity",
                                "title": f"Forged content rejected from {a['edge']}",
                                "detail": f"{ev['path']}: {a['reason']}"})
            if not ev["ok"]:
                out.append({"ts": ev["ts"], "severity": "critical", "kind": "availability",
                            "title": "Fail-closed (502)", "detail": f"{ev['path']}: no verified response"})
        out.sort(key=lambda a: -a["ts"])
        return out[: max(1, min(limit, 200))]

    @app.get("/aegis/report")
    async def report_data():
        r = report_snapshot()
        st = agent.state()
        r["agent"] = {"autonomy": st["autonomy"], "brain": st["brain"], "incidents": st["incidents"],
                      "actions": st["actions"][:30]}
        return r

    @app.get("/report", include_in_schema=False)
    async def report_page():
        return FileResponse(STATIC / "report.html")

    @app.get("/aegis/export/{what}")
    async def export(what: str):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        if what == "log.jsonl":
            body = "\n".join(json.dumps(e, ensure_ascii=False) for e in gw.log.entries(0, gw.log.size))
            return Response(body, media_type="application/x-ndjson",
                            headers={"content-disposition": f'attachment; filename="aegis-log-{stamp}.jsonl"'})
        if what == "scenarios.csv":
            sc = app.state.last["scenarios"]
            if not sc:
                raise HTTPException(404, "run the scenarios first")
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["#", "scenario", "scenario_ar", "expected_ok", "expected_edge", "expected_reason",
                        "observed_ok", "observed_edge", "reasons", "total_ms", "passed"])
            for i, x in enumerate(sc["scenarios"], 1):
                e, o = x["expected"], x["observed"]
                w.writerow([i, x["title"], x["title_ar"], e["ok"], e["edge"], e["reason"], o["ok"], o["edge"],
                            ";".join(o["reasons"]), o["total_ms"], x["passed"]])
            return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                            headers={"content-disposition": f'attachment; filename="aegis-scenarios-{stamp}.csv"'})
        if what == "benchmark.json":
            bm = app.state.last["benchmark"]
            if not bm:
                raise HTTPException(404, "run the benchmark first")
            return JSONResponse(bm, headers={"content-disposition": f'attachment; filename="aegis-benchmark-{stamp}.json"'})
        raise HTTPException(404, "unknown export")

    # ------------------------------------------------------------------ AI SOC agent
    @app.get("/aegis/agent")
    async def agent_state():
        return agent.state()

    @app.get("/aegis/agent/chat")
    async def agent_history(request: Request):
        return {"messages": agent.history(request.state.user["username"]), "brain": agent.brain}

    @app.post("/aegis/agent/chat")
    async def agent_chat(req: ChatMessage, request: Request):
        u = request.state.user
        return await agent.chat(req.message, user=u["username"], role=u["role"])

    @app.delete("/aegis/agent/chat")
    async def agent_clear(request: Request):
        agent.clear_chat(request.state.user["username"])
        return {"ok": True}

    @app.post("/aegis/agent/approve/{pid}")
    async def agent_approve(pid: str, request: Request):
        try:
            return await agent.approve(pid, request.state.user["username"])
        except KeyError:
            raise HTTPException(404, "no such pending approval") from None

    @app.post("/aegis/agent/reject/{pid}")
    async def agent_reject(pid: str, request: Request):
        try:
            return agent.reject(pid, request.state.user["username"])
        except KeyError:
            raise HTTPException(404, "no such pending approval") from None

    @app.post("/aegis/agent/autonomy")
    async def agent_autonomy(req: AgentAutonomy, request: Request):
        try:
            agent.set_autonomy(req.level, request.state.user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"autonomy": agent.autonomy}

    @app.post("/aegis/agent/run")
    async def agent_run(req: AgentRun, request: Request):
        return await agent.execute(req.tool, req.args, actor=f"admin:{request.state.user['username']}",
                                   reason="run from dashboard")

    @app.post("/aegis/agent/tick")
    async def agent_tick():
        await agent.tick()
        return {"ok": True}

    # ------------------------------------------------------------------ attack simulation (self-scan)
    async def security_scan() -> dict:
        audit_entry = {"ts": int(time.time()), "type": "audit", "event": "security_scan_started",
                       "user": "scanner", "ip": SCANNER_IP}
        gw.log.append(audit_entry)
        try:
            result = await run_scan(app, admin_token=admin_token)
            limiter.forget(*(f"user:{u.strip().lower()}" for u in result["usernames_tried"]))
        finally:
            limiter.forget(f"ip:{SCANNER_IP}")
            sessions.destroy_user("scanner")
        gw.log.append({"ts": int(time.time()), "type": "audit", "event": "security_scan_finished",
                       "user": "scanner", "ip": SCANNER_IP, "score": result["score"],
                       "passed": f"{result['passed']}/{result['total']}"})
        gw.metrics.log_size.set(gw.log.size)
        last["security"] = result
        return result

    agent.scan_fn = security_scan

    @app.get("/aegis/security/scan")
    async def last_scan():
        return last["security"] or {}

    @app.post("/aegis/security/scan")
    async def new_scan():
        return await security_scan()

    def require_lab():
        if not lab_mode:
            raise HTTPException(403, "lab endpoints disabled (AEGIS_LAB_MODE=false)")

    # ------------------------------------------------------------------ verified data plane
    def render(out: Outcome) -> Response:
        if not out.ok:
            body = {
                "error": "no_verified_response",
                "message": "AEGIS refused to serve content that could not be verified (fail-closed).",
                "path": out.path,
                "attempts": [a.as_dict() for a in out.attempts],
            }
            return JSONResponse(body, status_code=502, headers={"x-aegis-verified": "false",
                                                                "cache-control": "no-store"})
        h = {k: out.headers[k] for k in PASS_THROUGH if k in out.headers}
        h.update({
            "x-aegis-verified": "true",
            "x-aegis-edge": out.edge or "",
            "x-aegis-key-id": out.result.kid if out.result else "",
            "x-aegis-verify-ms": f"{out.verify_ms:.3f}",
            "x-aegis-total-ms": f"{out.total_ms:.3f}",
            "x-aegis-attempts": str(len(out.attempts)),
            "x-aegis-failover": "true" if out.failover else "false",
            "cache-control": "no-store" if Gateway.is_dynamic(out.path) else "no-cache",
            "access-control-expose-headers": "*",
        })
        if out.log_index is not None:
            h["x-aegis-log-index"] = str(out.log_index)
        return Response(content=out.body, status_code=out.status, headers=h)

    def edge_hint(request: Request) -> str | None:
        e = request.query_params.get("edge")
        return e if e and any(x.name == e for x in gw.edges) else None

    @app.get("/fetch")
    async def fetch_index(request: Request):
        return render(await gw.fetch("/content/index.html", prefer=edge_hint(request)))

    @app.get("/c/{path:path}")
    async def content(path: str, request: Request):
        return render(await gw.fetch(f"/content/{path or 'index.html'}", prefer=edge_hint(request),
                                     client_headers=dict(request.headers)))

    @app.get("/api/{path:path}")
    async def api(path: str, request: Request):
        return render(await gw.fetch(f"/api/{path}", prefer=edge_hint(request),
                                     client_headers=dict(request.headers)))

    @app.get("/raw/{edge}/{path:path}", include_in_schema=False)
    async def raw(edge: str, path: str):
        """LAB ONLY: unverified pass-through from one edge, so the Service Worker is
        the only verifier (simulates a browser talking to CDNs directly)."""
        require_lab()
        try:
            e = gw.edge(edge)
        except KeyError:
            raise HTTPException(404, "unknown edge") from None
        if not path.startswith("content/"):
            raise HTTPException(400, "only content/ paths")
        try:
            r = await asyncio.wait_for(client.get(f"{e.url}/{path}"), timeout=gw.edge_timeout)
        except (TimeoutError, httpx.HTTPError):
            return JSONResponse({"error": "edge unavailable"}, status_code=504)
        h = {k: r.headers[k] for k in PASS_THROUGH if k in r.headers}
        h.update({"x-aegis-verified": "false", "x-aegis-edge": edge, "cache-control": "no-store"})
        return Response(content=r.content, status_code=r.status_code, headers=h)

    # ------------------------------------------------------------------ dashboard & SW
    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/sw.js", include_in_schema=False)
    async def sw():
        return FileResponse(STATIC / "sw.js", media_type="application/javascript",
                            headers={"service-worker-allowed": "/", "cache-control": "no-cache"})

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    async def metrics():
        return PlainTextResponse(generate_latest(gw.metrics.registry), media_type=CONTENT_TYPE_LATEST)

    # ------------------------------------------------------------------ AEGIS API
    @app.get("/aegis/keys")
    async def keys():
        gw.trust.maybe_reload()
        return gw.trust.as_dict()

    @app.get("/aegis/status")
    async def status(request: Request):
        return {**gw.status(), "version": __version__, "lab_mode": lab_mode,
                "monitor": bool(monitor_url), "user": request.state.user}

    @app.get("/aegis/events")
    async def events(limit: int = 50):
        return list(gw.events)[: max(1, min(limit, 300))]

    @app.get("/aegis/log")
    async def log_entries(start: int | None = None, limit: int = 25):
        limit = max(1, min(limit, 200))
        if start is None:
            start = max(0, gw.log.size - limit)
        return {"size": gw.log.size, "entries": gw.log.entries(start, limit)}

    @app.get("/aegis/log/sth")
    async def sth():
        return gw.log.signed_tree_head()

    @app.get("/aegis/log/proof/{index}")
    async def proof(index: int, tree_size: int | None = None):
        size = tree_size or gw.log.size
        if not 0 <= index < size <= gw.log.size:
            raise HTTPException(404, "index out of range")
        return gw.log.proof(index, size)

    @app.get("/aegis/log/consistency")
    async def consistency(first: int, second: int | None = None):
        second = second or gw.log.size
        if not 0 < first <= second <= gw.log.size:
            raise HTTPException(400, "invalid sizes")
        return gw.log.consistency(first, second)

    @app.get("/aegis/anomaly")
    async def anomaly():
        return await asyncio.to_thread(gw.anomaly.analyze)

    @app.get("/aegis/monitor")
    async def monitor():
        if not monitor_url:
            return {"enabled": False}
        try:
            r = await client.get(f"{monitor_url}/consensus", timeout=3)
            return {"enabled": True, **r.json()}
        except httpx.HTTPError as exc:
            return {"enabled": True, "error": f"monitor unreachable: {type(exc).__name__}"}

    @app.get("/aegis/config/presets")
    async def presets():
        return PRESETS

    @app.post("/aegis/config/validate")
    async def validate_config(request: Request):
        raw = await request.body()
        return (await asyncio.to_thread(vaccinate, raw)).as_dict()

    # ------------------------------------------------------------------ lab (demo) control plane
    @app.post("/aegis/lab/edge/{name}")
    async def lab_edge(name: str, ctl: EdgeControl):
        require_lab()
        try:
            gw.edge(name)
        except KeyError:
            raise HTTPException(404, "unknown edge") from None
        try:
            return await lab.set_edge(name, **ctl.model_dump(exclude_none=True))
        except (RuntimeError, httpx.HTTPError) as exc:
            raise HTTPException(502, str(exc)) from None

    @app.get("/aegis/lab/edges")
    async def lab_edges():
        require_lab()
        out = {}
        for e in gw.edges:
            try:
                r = await client.get(f"{e.url}/__edge/state", timeout=2)
                out[e.name] = r.json()
            except httpx.HTTPError as exc:
                out[e.name] = {"error": type(exc).__name__}
        return out

    @app.post("/aegis/lab/reset")
    async def lab_reset():
        require_lab()
        return await lab.reset()

    @app.post("/aegis/lab/origin/publish-next")
    async def lab_publish():
        require_lab()
        try:
            return await lab.publish_next()
        except httpx.HTTPError as exc:
            raise HTTPException(502, f"origin admin unreachable: {exc}") from None

    @app.post("/aegis/lab/scenarios")
    async def lab_scenarios():
        require_lab()
        last["scenarios"] = await lab.run_scenarios()
        return last["scenarios"]

    @app.post("/aegis/lab/benchmark")
    async def lab_benchmark(n: int = 50):
        require_lab()
        last["benchmark"] = await lab.benchmark(n)
        return last["benchmark"]

    @app.post("/aegis/config/deploy")
    async def deploy_config(request: Request):
        require_lab()
        return await lab.deploy_config(await request.body())

    return app


def app_factory() -> FastAPI:
    logging.basicConfig(level=os.environ.get("AEGIS_LOG_LEVEL", "INFO"))
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return create_app()
