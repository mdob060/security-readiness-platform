"""OpenTelemetry tracing: FastAPI requests become spans; disabled by default."""
from __future__ import annotations

import httpx
from fastapi import FastAPI
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from aegis.core.tracing import enabled, setup_tracing


def test_tracing_disabled_by_default(monkeypatch):
    for var in ("AEGIS_OTEL_ENABLED", "AEGIS_OTLP_ENDPOINT", "AEGIS_TRACE_CONSOLE"):
        monkeypatch.delenv(var, raising=False)
    assert enabled() is False
    app = FastAPI()
    assert setup_tracing(app) is None  # no overhead when off


async def test_requests_produce_spans():
    exporter = InMemorySpanExporter()
    app = FastAPI()

    @app.get("/ping")
    async def ping():
        return {"ok": True}

    provider = setup_tracing(app, service_name="aegis-test", exporter=exporter)
    assert provider is not None
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get("/ping")
            assert r.status_code == 200
        provider.force_flush()
        spans = exporter.get_finished_spans()
        assert spans, "no spans recorded"
        # the HTTP server span carries the route and a 200 status
        names = [s.name for s in spans]
        assert any("/ping" in n or "ping" in n.lower() for n in names), names
        codes = [s.attributes.get("http.status_code") or s.attributes.get("http.response.status_code")
                 for s in spans]
        assert 200 in [c for c in codes if c is not None]
    finally:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        FastAPIInstrumentor.uninstrument_app(app)
