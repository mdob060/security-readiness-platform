"""OpenTelemetry distributed tracing for the AEGIS gateways.

Tracing is opt-in and has no cost when disabled. It is enabled by any of:

  AEGIS_OTLP_ENDPOINT   e.g. http://otel-collector:4318/v1/traces  (OTLP/HTTP)
  AEGIS_TRACE_CONSOLE=1 print spans to stderr (local debugging)
  AEGIS_OTEL_ENABLED=1  create a provider even with no exporter configured

When enabled, every HTTP request handled by a gateway becomes a span (route,
method, status), and the W3C traceparent header is extracted and injected so a
trace follows a request across the gateway cluster and the CDN tier. A per-app
tracer provider is used (not the global one) so instrumentation is isolated and
testable.
"""
from __future__ import annotations

import os

from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import SERVICE_NAME, SERVICE_VERSION, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter, SimpleSpanProcessor

from aegis import __version__


def _truthy(v: str | None) -> bool:
    return bool(v) and v.lower() not in ("0", "false", "no", "off", "")


def enabled() -> bool:
    return (_truthy(os.environ.get("AEGIS_OTEL_ENABLED"))
            or bool(os.environ.get("AEGIS_OTLP_ENDPOINT"))
            or _truthy(os.environ.get("AEGIS_TRACE_CONSOLE")))


def _env_exporter():
    endpoint = os.environ.get("AEGIS_OTLP_ENDPOINT")
    if endpoint:
        # imported lazily so the OTLP exporter is only required when used
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        return OTLPSpanExporter(endpoint=endpoint), True
    if _truthy(os.environ.get("AEGIS_TRACE_CONSOLE")):
        return ConsoleSpanExporter(), False
    return None, False


def build_provider(service_name: str = "aegis-gateway", exporter=None, batch: bool = True) -> TracerProvider:
    resource = Resource.create({SERVICE_NAME: service_name, SERVICE_VERSION: __version__})
    provider = TracerProvider(resource=resource)
    if exporter is None:
        exporter, batch = _env_exporter()
    if exporter is not None:
        processor = BatchSpanProcessor(exporter) if batch else SimpleSpanProcessor(exporter)
        provider.add_span_processor(processor)
    return provider


def setup_tracing(app, service_name: str = "aegis-gateway", exporter=None):
    """Instrument a FastAPI app. Returns the TracerProvider, or None when tracing
    is disabled and no explicit exporter was supplied."""
    if exporter is None and not enabled():
        return None
    provider = build_provider(service_name, exporter, batch=exporter is None)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    app.state.tracer_provider = provider
    return provider
