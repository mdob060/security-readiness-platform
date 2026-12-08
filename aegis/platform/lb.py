"""Minimal priority-failover load balancer (used by run_local.py when HAProxy is absent).

Same policy as deploy/haproxy.cfg: health-check every backend's /healthz every
second, mark it DOWN after 2 failures and UP after 2 successes, and send every
request to the first healthy backend in priority order. A request that fails on
one backend (connection error or 503) is retried on the next one.

    AEGIS_LB_BACKENDS=gw-1=http://127.0.0.1:8081,gw-2=...,gw-3=... \
    uvicorn --factory aegis.platform.lb:app_factory --port 8080
"""
from __future__ import annotations

import asyncio
import contextlib
import os

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization",
       "proxy-authenticate", "host", "content-length"}


class Backend:
    def __init__(self, name: str, url: str):
        self.name, self.url = name, url.rstrip("/")
        self.up = True
        self.ok_streak = 0
        self.fail_streak = 0


def create_lb(backends: list[tuple[str, str]], interval: float = 1.0, fall: int = 2, rise: int = 2) -> Starlette:
    pool = [Backend(n, u) for n, u in backends]
    client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=2.0))

    async def check_loop():
        while True:
            for b in pool:
                try:
                    ok = (await client.get(b.url + "/healthz", timeout=1.5)).status_code == 200
                except httpx.HTTPError:
                    ok = False
                if ok:
                    b.ok_streak, b.fail_streak = b.ok_streak + 1, 0
                    if not b.up and b.ok_streak >= rise:
                        b.up = True
                        print(f"[lb] {b.name} UP")
                else:
                    b.fail_streak, b.ok_streak = b.fail_streak + 1, 0
                    if b.up and b.fail_streak >= fall:
                        b.up = False
                        print(f"[lb] {b.name} DOWN -> traffic moves to the next healthy gateway")
            await asyncio.sleep(interval)

    async def stats(_: Request):
        return JSONResponse([{"name": b.name, "url": b.url, "up": b.up} for b in pool])

    async def proxy(request: Request):
        body = await request.body()
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        client_ip = request.client.host if request.client else ""
        headers["x-forwarded-for"] = ", ".join(x for x in (request.headers.get("x-forwarded-for"), client_ip) if x)
        headers["x-forwarded-proto"] = request.url.scheme
        url_tail = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        order = [b for b in pool if b.up] or pool
        last = None
        for b in order:
            try:
                req = client.build_request(request.method, b.url + url_tail, headers=headers, content=body)
                r = await client.send(req, stream=True)
            except httpx.HTTPError as exc:
                last = exc
                continue
            if r.status_code == 503 and b is not order[-1]:
                await r.aclose()
                continue
            out = {k: v for k, v in r.headers.items() if k.lower() not in HOP}
            out["x-aegis-lb"] = "aegis-mini-lb"

            async def stream(resp=r):
                try:
                    async for chunk in resp.aiter_raw():
                        yield chunk
                finally:
                    await resp.aclose()
            return StreamingResponse(stream(), status_code=r.status_code, headers=out)
        return Response(f"no healthy gateway ({last})", status_code=503)

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(check_loop())
        yield
        task.cancel()
        await client.aclose()

    return Starlette(routes=[Route("/__lb", stats), Route("/{path:path}", proxy, methods=[
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])], lifespan=lifespan)


def app_factory() -> Starlette:
    spec = os.environ.get("AEGIS_LB_BACKENDS", "gw-1=http://127.0.0.1:8081")
    return create_lb([tuple(x.split("=", 1)) for x in spec.split(",") if "=" in x])  # type: ignore[misc]
