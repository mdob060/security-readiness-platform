"""AEGIS Verification Gateway (HTTP layer + dashboard)."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from aegis import __version__
from aegis.core.config_vaccine import PRESETS, vaccinate
from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.merkle import TransparencyLog
from aegis.core.settings import env_bool, env_float, env_str, parse_edges

from .core import Gateway, Outcome
from .lab import LabController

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

    client = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(10.0))
    tlog = TransparencyLog(Path(log_path) if log_path else None, audit_key)
    gw = Gateway(edges, trust, client, tlog, edge_timeout=edge_timeout, hedge_ms=hedge_ms,
                 strict_freshness=env_bool("AEGIS_STRICT_FRESHNESS"))
    lab = LabController(gw, client, admin_token, origin_admin_url)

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
        task = asyncio.create_task(poll_monitor()) if monitor_url else None
        yield
        if task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await client.aclose()

    app = FastAPI(title="AEGIS Verification Gateway", version=__version__, lifespan=lifespan,
                  docs_url="/aegis/docs", openapi_url="/aegis/openapi.json")
    app.state.gw, app.state.lab = gw, lab
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        if not request.url.path.startswith("/c/"):
            resp.headers.setdefault("content-security-policy", DASHBOARD_CSP)
        return resp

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
    async def status():
        return {**gw.status(), "version": __version__, "lab_mode": lab_mode,
                "monitor": bool(monitor_url)}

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
        return await lab.run_scenarios()

    @app.post("/aegis/lab/benchmark")
    async def lab_benchmark(n: int = 50):
        require_lab()
        return await lab.benchmark(n)

    @app.post("/aegis/config/deploy")
    async def deploy_config(request: Request):
        require_lab()
        return await lab.deploy_config(await request.body())

    return app


def app_factory() -> FastAPI:
    logging.basicConfig(level=os.environ.get("AEGIS_LOG_LEVEL", "INFO"))
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return create_app()
