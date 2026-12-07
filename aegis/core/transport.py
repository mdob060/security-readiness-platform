"""In-process HTTP routing so the whole topology runs inside one Python process.

Used by the test-suite and by the in-process benchmark: ``http://edge-a/...``
is dispatched to the edge-a ASGI app, and so on, with no sockets involved.
"""
from __future__ import annotations

import httpx


class RoutingASGITransport(httpx.AsyncBaseTransport):
    def __init__(self, routes: dict[str, object]):
        self.routes = {host: httpx.ASGITransport(app=app) for host, app in routes.items()}

    def add(self, host: str, app) -> None:
        self.routes[host] = httpx.ASGITransport(app=app)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        target = self.routes.get(request.url.host)
        if target is None:
            raise httpx.ConnectError(f"no route to host {request.url.host}", request=request)
        return await target.handle_async_request(request)
