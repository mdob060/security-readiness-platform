"""AEGIS gateway node - FastAPI application factory.

Each container of the gateway cluster runs this app. Endpoints:

* ``/``             React console (single-page app)
* ``/api/*``        REST API (OpenAPI docs at ``/api/docs``)
* ``/p/<org>/<app>``  protected applications (WAF + reverse proxy)
* ``/cdn/<path>``   zero-trust Multi-CDN content (verified Ed25519 signatures)
* ``/healthz``      balancer health check, ``/metrics`` Prometheus
"""
from __future__ import annotations

import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.middleware.cors import CORSMiddleware

from aegis import __version__
from aegis.cdn.service import CdnService
from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.settings import env_bool, env_float, env_int, env_str, parse_edges
from aegis.db.session import Database
from aegis.platform import api_core, api_mobile, api_ops, api_webauthn, dataplane
from aegis.platform.api_metrics import platform_metrics_lines
from aegis.platform.agent import SOCAgent
from aegis.platform.branding import Branding
from aegis.platform.node import Config, Node
from aegis.platform.service import Platform

log = logging.getLogger("aegis.app")
STATIC = Path(__file__).resolve().parent.parent / "web"
CONSOLE_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
               "font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
               "form-action 'self'; object-src 'none'")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def create_app(cfg: Config) -> FastAPI:
    db = Database(cfg.db_url)
    node = Node(cfg, db)
    cdn = CdnService(node, cfg.edges, cfg.trust, admin_token=cfg.admin_token, origin_admin_url=cfg.origin_admin_url,
                     monitor_url=cfg.monitor_url, edge_timeout=cfg.edge_timeout)
    platform = Platform(node, cdn)
    agent = SOCAgent(node, cdn, platform, llm=cfg.agent_llm)
    branding = Branding(Path(cfg.branding_path) if cfg.branding_path else None)
    static_dir = Path(cfg.static_dir) if cfg.static_dir else STATIC

    node.every(1.0, node.detect_failures)
    node.every(3.0, agent.tick)
    node.every(5.0, cdn.poll_monitor)
    node.every(20.0, node.log.checkpoint)
    node.every(60.0, platform.fail_stale_scans)
    node.every(3600.0, node.prune)

    @asynccontextmanager
    async def lifespan(_app):
        await db.create_schema()
        await platform.ensure_admin(cfg.initial_password_file)
        if cfg.seed_demo:
            await platform.seed_demo(cfg.labapp_url)
        await node.tick()
        if cfg.background:
            node.start()
        try:
            yield
        finally:
            for t in list(platform.tasks):
                t.cancel()
            await node.stop()
            await db.dispose()

    app = FastAPI(title="AEGIS Sentinel - Zero-Trust Enterprise Security Platform", version=__version__,
                  lifespan=lifespan, docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    app.state.node, app.state.cdn, app.state.platform = node, cdn, platform
    app.state.agent, app.state.branding = agent, branding

    # The AEGIS Responder app (Capacitor: https://localhost / capacitor://localhost) calls the API
    # cross-origin with a device bearer token - never with cookies, so credentials stay disabled.
    app.add_middleware(CORSMiddleware, allow_origin_regex=env_str(
        "AEGIS_MOBILE_ORIGINS", r"^(capacitor://localhost|https?://localhost(:\d+)?|https?://127\.0\.0\.1(:\d+)?)$"),
        allow_credentials=False, allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["authorization", "content-type", "x-aegis-device-sig", "x-aegis-org"], max_age=600)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        # CSRF: cookie-authenticated state changes must come from our own origin
        if request.method not in SAFE_METHODS and path.startswith("/api/") and "aegis_session" in request.cookies \
                and "x-aegis-admin-token" not in request.headers:
            origin = request.headers.get("origin") or request.headers.get("referer") or ""
            host = request.headers.get("host", "")
            if origin and not origin.split("//", 1)[-1].startswith(host):
                return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        resp: Response = await call_next(request)
        if not path.startswith("/p/"):
            resp.headers.setdefault("content-security-policy", CONSOLE_CSP)
            resp.headers.setdefault("x-frame-options", "DENY")
            resp.headers.setdefault("x-content-type-options", "nosniff")
            resp.headers.setdefault("referrer-policy", "no-referrer")
            resp.headers.setdefault("permissions-policy", "camera=(), microphone=(), geolocation=()")
            resp.headers.setdefault("cross-origin-opener-policy", "same-origin")
        resp.headers["x-aegis-node"] = node.name
        if path.startswith("/api/"):
            resp.headers.setdefault("cache-control", "no-store")
        return resp

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        if node.chaos:
            return JSONResponse({"status": "failed", "node": node.name, "reason": "failure drill"}, status_code=503)
        if not await db.ping():
            return JSONResponse({"status": "degraded", "node": node.name, "reason": "database"}, status_code=503)
        return {"status": "ok", "node": node.name, "leader": node.is_leader, "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request):
        # Optional token gate: if an admin token is configured, require it (unless
        # AEGIS_METRICS_OPEN=true) so platform telemetry is not world-readable.
        if node.cfg.admin_token and not env_bool("AEGIS_METRICS_OPEN", False):
            auth = request.headers.get("authorization", "")
            expected = f"Bearer {node.cfg.admin_token}"
            if not (len(auth) == len(expected) and hmac.compare_digest(auth, expected)):
                return Response("unauthorized\n", status_code=401, media_type="text/plain")
        body = generate_latest(cdn.gw.metrics.registry) if cdn.enabled else b""
        extra = (f"# HELP aegis_node_requests_total Requests through this gateway\n"
                 f"# TYPE aegis_node_requests_total counter\n"
                 f"aegis_node_requests_total{{node=\"{node.name}\"}} {node.totals['requests']}\n"
                 f"# TYPE aegis_node_blocked_total counter\n"
                 f"aegis_node_blocked_total{{node=\"{node.name}\"}} {node.totals['blocked']}\n"
                 f"# TYPE aegis_node_leader gauge\naegis_node_leader{{node=\"{node.name}\"}} {int(node.is_leader)}\n")
        platform_lines = await platform_metrics_lines(node, platform)
        return Response(body + extra.encode() + platform_lines.encode(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/api/branding", include_in_schema=False)
    async def get_branding():
        return branding.data()

    @app.get("/api/branding/logo", include_in_schema=False)
    async def get_logo():
        p = branding.logo()
        if not p:
            raise HTTPException(404)
        return FileResponse(p)

    @app.get("/cdn/{path:path}", include_in_schema=False)
    async def cdn_content(path: str, request: Request):
        """Zero-trust Multi-CDN: the body is returned only if its Ed25519 signature verified (fail-closed)."""
        if not cdn.enabled:
            raise HTTPException(503, "CDN plane not configured")
        out = await cdn.fetch("/" + path, query=request.url.query,
                              headers={k: v for k, v in request.headers.items() if k.lower().startswith("x-aegis-c")})
        if not out.ok:
            await node.emit("cdn", f"fail-closed: no edge produced a verified response for /{path}", severity="high",
                            path="/" + path, attack="T1565.002",
                            data={"attempts": [a.as_dict() for a in out.attempts]})
            return JSONResponse({"error": "no verified response", "attempts": [a.as_dict() for a in out.attempts]},
                                status_code=502)
        keep = {"content-type", "cache-control", "etag", "last-modified"}
        headers = {k: v for k, v in out.headers.items() if k in keep}
        headers.update({"x-aegis-verified": "ed25519", "x-aegis-edge": out.edge or "",
                        "x-aegis-kid": out.result.kid if out.result else "", "x-aegis-log-index": str(out.log_index)})
        return Response(out.body, status_code=out.status, headers=headers)

    app.include_router(api_core.router)
    app.include_router(api_webauthn.router)
    app.include_router(api_mobile.router)
    app.include_router(api_ops.router)
    app.include_router(dataplane.router)

    @app.websocket("/api/stream")
    async def live_stream(websocket: WebSocket):
        """Real-time security-event feed. Each client receives only events for
        the tenant it is scoped to (superadmins see every tenant)."""
        from aegis.platform.deps import ws_principal
        p = await ws_principal(websocket)
        if p is None:
            await websocket.close(code=1008)  # policy violation: not authenticated
            return
        await websocket.accept()
        sub = node.bus.subscribe()
        await websocket.send_json({"type": "hello", "node": node.name, "leader": node.is_leader,
                                   "scope": p.org_id, "ts": time.time()})
        try:
            while True:
                event = await sub.get(timeout=20.0)
                if event is None:  # keep-alive so proxies do not drop an idle socket
                    await websocket.send_json({"type": "ping", "subs": node.bus.subscribers})
                    continue
                if p.org_id is not None and event.get("org_id") not in (None, p.org_id):
                    continue  # tenant isolation on the live stream
                await websocket.send_json({"type": "event", **event})
        except WebSocketDisconnect:
            pass
        except Exception as exc:  # pragma: no cover - client vanished mid-send
            log.debug("live stream closed: %s", exc)
        finally:
            sub.close()

    # ------------------------------------------------------------------ single-page app
    index = static_dir / "index.html"

    @app.get("/{full:path}", include_in_schema=False)
    async def spa(full: str):
        if full.startswith(("api/", "p/", "cdn/")):
            raise HTTPException(404)
        target = (static_dir / full).resolve()
        if full and target.is_file() and static_dir.resolve() in target.parents:
            headers = {"cache-control": "public, max-age=31536000, immutable"} if full.startswith("assets/") else {}
            media = None
            if full in ("sw.js", "manifest.webmanifest"):  # PWA: always revalidate
                headers = {"cache-control": "no-cache"}
                if full == "sw.js":
                    headers["service-worker-allowed"] = "/"
                else:
                    media = "application/manifest+json"
            return FileResponse(target, headers=headers, media_type=media)
        if index.exists():
            return FileResponse(index, headers={"cache-control": "no-cache"})
        return JSONResponse({"detail": "console not built - run `make web`"}, status_code=404)

    # Optional OpenTelemetry tracing (no-op unless an exporter is configured).
    try:
        from aegis.core.tracing import setup_tracing
        setup_tracing(app, service_name=f"aegis-{node.name}")
    except Exception as exc:  # tracing must never break the gateway
        logging.getLogger("aegis.platform").warning("tracing disabled: %s", exc)

    return app


def config_from_env() -> Config:
    trust_path = Path(env_str("AEGIS_TRUST_STORE", "keys/public/trusted_keys.json"))
    audit_path = Path(env_str("AEGIS_AUDIT_KEY", "keys/audit/audit.pem"))
    edges = parse_edges(env_str("AEGIS_EDGES", ""))
    token = env_str("AEGIS_ADMIN_TOKEN", "")
    token_file = env_str("AEGIS_ADMIN_TOKEN_FILE", "")
    if not token and token_file and Path(token_file).exists():
        token = Path(token_file).read_text().strip()
    # File-mounted secrets (CSI driver, Docker/K8s secret files): a *_FILE path
    # takes precedence so the cleartext URL need not appear in an env var.
    db_url = env_str("AEGIS_DB_URL", "sqlite+aiosqlite:///data/aegis.db")
    db_url_file = env_str("AEGIS_DB_URL_FILE", "")
    if db_url_file and Path(db_url_file).exists():
        db_url = Path(db_url_file).read_text().strip()
    return Config(
        db_url=db_url,
        node_name=env_str("AEGIS_NODE_NAME", "gw-1"),
        node_url=env_str("AEGIS_NODE_URL", "http://127.0.0.1:8000"),
        zone=env_str("AEGIS_ZONE", "zone-a"),
        node_priority=env_int("AEGIS_NODE_PRIORITY", 1),
        lb_url=env_str("AEGIS_LB_URL", ""),
        edges=edges,
        trust=TrustStore.load(trust_path) if edges and trust_path.exists() else None,
        audit_key=SigningKey.load(audit_path, "aegis-audit") if audit_path.exists() else None,
        admin_token=token,
        lab_mode=env_bool("AEGIS_LAB_MODE", True),
        origin_admin_url=env_str("ORIGIN_ADMIN_URL", ""),
        monitor_url=env_str("MONITOR_URL", ""),
        labapp_url=env_str("AEGIS_LABAPP_URL", "http://vulnapp:8000"),
        branding_path=env_str("AEGIS_BRANDING", "config/branding.json"),
        initial_password_file=env_str("AEGIS_INITIAL_PASSWORD_FILE", "data/initial_admin_password.txt"),
        static_dir=env_str("AEGIS_STATIC_DIR", "") or None,
        heartbeat_s=env_float("AEGIS_HEARTBEAT_S", 1.0),
        lease_s=env_float("AEGIS_LEASE_S", 4.0),
        seed_demo=env_bool("AEGIS_SEED_DEMO", True),
        edge_timeout=env_float("AEGIS_EDGE_TIMEOUT", 2.0),
        secure_cookies=env_bool("AEGIS_SECURE_COOKIES", False),
        agent_llm="env" if os.environ.get("ANTHROPIC_API_KEY") else None,
    )


def app_factory() -> FastAPI:  # uvicorn --factory entry point
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return create_app(config_from_env())
