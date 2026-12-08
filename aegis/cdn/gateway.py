"""Verification gateway engine: multi-edge fetch, verification, failover.

Security invariant (fail-closed): a body is returned to the client **only** if
it passed every check in :func:`aegis.core.signatures.verify_response` plus the
anti-rollback guard. Every accept/reject decision is appended to the Merkle
transparency log.
"""
from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from dataclasses import dataclass, field

import httpx
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from aegis.core.anomaly import AnomalyDetector, Sample
from aegis.core.breaker import OPEN, CircuitBreaker
from aegis.core.crypto import TrustStore
from aegis.core.merkle import TransparencyLog
from aegis.core.signatures import (
    REQUIRED_COMPONENTS,
    RollbackGuard,
    VerificationError,
    VerificationPolicy,
    VerificationResult,
    lower_headers,
    new_nonce,
    verify_response,
)

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
SECURITY = "rejected"
UNAVAILABLE = "unavailable"
ACCEPTED = "accepted"


@dataclass
class Edge:
    name: str
    url: str
    priority: int
    breaker: CircuitBreaker


@dataclass
class Attempt:
    edge: str
    outcome: str  # accepted | rejected | unavailable | skipped | cancelled
    reason: str = ""
    status: int | None = None
    ms: float = 0.0
    verify_ms: float = 0.0
    started_ms: float = 0.0
    log_index: int | None = None

    def as_dict(self) -> dict:
        return {k: (round(v, 3) if isinstance(v, float) else v) for k, v in self.__dict__.items()}


@dataclass
class Outcome:
    ok: bool
    path: str
    status: int = 502
    body: bytes = b""
    headers: dict = field(default_factory=dict)
    edge: str | None = None
    result: VerificationResult | None = None
    attempts: list[Attempt] = field(default_factory=list)
    total_ms: float = 0.0
    verify_ms: float = 0.0
    log_index: int | None = None

    @property
    def failover(self) -> bool:
        return self.ok and any(a.outcome in (SECURITY, UNAVAILABLE) for a in self.attempts)

    @property
    def failover_ms(self) -> float | None:
        """Time from the first failed attempt finishing to the verified response."""
        if not self.failover:
            return None
        first_fail = min(a.started_ms + a.ms for a in self.attempts if a.outcome in (SECURITY, UNAVAILABLE))
        return max(0.0, self.total_ms - first_fail)

    def summary(self) -> dict:
        return {
            "ok": self.ok, "path": self.path, "status": self.status, "edge": self.edge,
            "kid": self.result.kid if self.result else None,
            "version": self.result.version if self.result else None,
            "total_ms": round(self.total_ms, 3), "verify_ms": round(self.verify_ms, 3),
            "failover": self.failover,
            "failover_ms": round(self.failover_ms, 3) if self.failover_ms is not None else None,
            "attempts": [a.as_dict() for a in self.attempts],
            "log_index": self.log_index,
            "ts": time.time(),
        }


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        r = self.registry
        self.requests = Counter("aegis_requests_total", "Gateway requests", ["result"], registry=r)
        self.attempts = Counter("aegis_edge_attempts_total", "Edge attempts", ["edge", "outcome", "reason"], registry=r)
        self.failovers = Counter("aegis_failovers_total", "Requests served after a failed attempt", registry=r)
        self.verify = Histogram("aegis_verify_seconds", "Verification time",
                                buckets=(.0001, .00025, .0005, .001, .0025, .005, .01, .05), registry=r)
        self.latency = Histogram("aegis_request_seconds", "End-to-end gateway latency",
                                 buckets=(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5), registry=r)
        self.failover_latency = Histogram("aegis_failover_seconds", "Failover latency",
                                          buckets=(.001, .005, .01, .05, .1, .5, 1, 2, 5), registry=r)
        self.breaker = Gauge("aegis_edge_breaker_open", "1 if the circuit is open", ["edge"], registry=r)
        self.log_size = Gauge("aegis_transparency_log_size", "Merkle log entries", registry=r)


class Gateway:
    def __init__(
        self,
        edges: list[tuple[str, str]],
        trust: TrustStore,
        client: httpx.AsyncClient,
        log: TransparencyLog,
        *,
        edge_timeout: float = 2.0,
        hedge_ms: float = 0.0,
        strict_freshness: bool = False,
        breaker_cooldown: float = 10.0,
        security_cooldown: float = 30.0,
        max_body: int = 10_000_000,
    ):
        self.edges = [Edge(n, u, i, CircuitBreaker(n, cooldown=breaker_cooldown,
                                                    security_cooldown=security_cooldown))
                      for i, (n, u) in enumerate(edges)]
        self.trust = trust
        self.client = client
        self.log = log
        self.edge_timeout = edge_timeout
        self.hedge_s = hedge_ms / 1000 if hedge_ms else 0.0
        self.strict = strict_freshness
        self.max_body = max_body
        self.rollback = RollbackGuard()
        self.metrics = Metrics()
        self.events: deque[dict] = deque(maxlen=300)
        self.anomaly = AnomalyDetector()
        self.monitor_verdicts: dict[str, str] = {}
        self.drill = 0  # >0 while the lab injects attacks on purpose (agent ignores those events)

    # ------------------------------------------------------------------ helpers
    def edge(self, name: str) -> Edge:
        for e in self.edges:
            if e.name == name:
                return e
        raise KeyError(name)

    def plan(self, prefer: str | None, only: str | None, use_breaker: bool,
             use_monitor: bool = True) -> tuple[list[Edge], list[Attempt]]:
        if only:
            return [self.edge(only)], []
        ranked = sorted(self.edges, key=lambda e: (
            0 if e.name == prefer else 1,
            1 if use_monitor and self.monitor_verdicts.get(e.name) == "tampered" else 0,
            e.priority,
        ))
        if not use_breaker:
            return ranked, []
        allowed = [e for e in ranked if e.breaker.allow()]
        tripped = [e for e in ranked if not e.breaker.allow()]
        skipped = [Attempt(e.name, "skipped", f"circuit_open:{e.breaker.last_reason}") for e in tripped]
        # Last resort: try tripped edges too - every response is verified anyway.
        return allowed + tripped, skipped

    @staticmethod
    def is_dynamic(path: str) -> bool:
        return path.startswith("/api/")

    # ------------------------------------------------------------------ one attempt
    async def _attempt(self, edge: Edge, path: str, query: str, client_headers: dict, t0: float):
        dynamic = self.is_dynamic(path)
        challenge = client_headers.get("x-aegis-challenge")
        if challenge is not None and not _HEX32.match(challenge):
            challenge = None
        if challenge is None and (dynamic or self.strict):
            challenge = new_nonce()
        send = {}
        if challenge:
            send["x-aegis-challenge"] = challenge
        if "x-aegis-client-key" in client_headers:
            send["x-aegis-client-key"] = client_headers["x-aegis-client-key"][:128]
        url = edge.url + path + (f"?{query}" if query else "")
        start = time.perf_counter()
        att = Attempt(edge.name, UNAVAILABLE, started_ms=(start - t0) * 1000)
        try:
            r = await asyncio.wait_for(self.client.get(url, headers=send), timeout=self.edge_timeout)
        except TimeoutError:
            att.reason, att.ms = "timeout", (time.perf_counter() - start) * 1000
            return att, None
        except httpx.HTTPError as exc:
            att.reason, att.ms = f"connect_error:{type(exc).__name__}", (time.perf_counter() - start) * 1000
            return att, None
        att.status = r.status_code
        body = r.content
        if r.status_code >= 500:
            att.reason, att.ms = f"upstream_{r.status_code}", (time.perf_counter() - start) * 1000
            return att, None
        if len(body) > self.max_body:
            att.reason, att.ms = "body_too_large", (time.perf_counter() - start) * 1000
            return att, None
        headers = lower_headers(r.headers)
        components = REQUIRED_COMPONENTS + (('"x-aegis-client-key";req',) if "x-aegis-client-key" in send else ())
        policy = VerificationPolicy(required_components=components, expected_nonce=challenge,
                                    require_nonce=challenge is not None)
        vstart = time.perf_counter()
        try:
            result = verify_response(self.trust, method="GET", path=path, status=r.status_code,
                                     headers=headers, body=body, policy=policy, request_headers=send)
            self.rollback.check(path, result.version)
        except VerificationError as exc:
            att.verify_ms = (time.perf_counter() - vstart) * 1000
            att.outcome, att.reason = SECURITY, exc.code
            att.ms = (time.perf_counter() - start) * 1000
            return att, None
        att.verify_ms = (time.perf_counter() - vstart) * 1000
        att.outcome = ACCEPTED
        att.ms = (time.perf_counter() - start) * 1000
        return att, (r.status_code, headers, body, result)

    # ------------------------------------------------------------------ fetch
    async def fetch(
        self,
        path: str,
        *,
        query: str = "",
        client_headers: dict | None = None,
        prefer: str | None = None,
        only: str | None = None,
        use_breaker: bool = True,
        record: bool = True,
        use_monitor: bool | None = None,
    ) -> Outcome:
        client_headers = {k.lower(): v for k, v in (client_headers or {}).items()}
        t0 = time.perf_counter()
        # Deterministic lab runs (breaker off) also ignore advisory monitor ordering.
        queue, attempts = self.plan(prefer, only, use_breaker, use_breaker if use_monitor is None else use_monitor)
        attempts = list(attempts)
        pending: dict[asyncio.Task, Edge] = {}
        winner = None
        launch_next = True
        try:
            while winner is None and (queue or pending):
                if launch_next and queue:
                    e = queue.pop(0)
                    pending[asyncio.create_task(self._attempt(e, path, query, client_headers, t0))] = e
                launch_next = False
                timeout = self.hedge_s if (self.hedge_s and queue) else None
                done, _ = await asyncio.wait(pending, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                if not done:  # hedge: the current edge is slow, race the next one
                    launch_next = True
                    continue
                for task in done:
                    e = pending.pop(task)
                    att, payload = task.result()
                    attempts.append(att)
                    self._account(e, att, path, payload, use_breaker)
                    if att.outcome == ACCEPTED and winner is None:
                        winner = (e, att, payload)
                    elif att.outcome != ACCEPTED:
                        launch_next = True
        finally:
            for task, e in pending.items():
                task.cancel()
                attempts.append(Attempt(e.name, "cancelled", "hedge_loser"))

        out = Outcome(ok=False, path=path, attempts=attempts)
        out.total_ms = (time.perf_counter() - t0) * 1000
        if winner:
            e, att, (status, headers, body, result) = winner
            self.rollback.commit(path, result.version)
            out.ok, out.status, out.body, out.headers = True, status, body, headers
            out.edge, out.result, out.verify_ms = e.name, result, att.verify_ms
        if record:
            self._record(out)
        return out

    # ------------------------------------------------------------------ bookkeeping
    def _account(self, e: Edge, att: Attempt, path: str, payload, use_breaker: bool) -> None:
        self.metrics.attempts.labels(e.name, att.outcome, att.reason or "-").inc()
        if att.verify_ms:
            self.metrics.verify.observe(att.verify_ms / 1000)
        if use_breaker:
            if att.outcome == ACCEPTED:
                e.breaker.record_success()
            elif att.outcome == SECURITY:
                e.breaker.record_security_failure(att.reason)
            elif att.outcome == UNAVAILABLE:
                e.breaker.record_failure(att.reason)
        self.metrics.breaker.labels(e.name).set(1 if e.breaker.current_state() == OPEN else 0)
        if att.outcome in (ACCEPTED, SECURITY):
            entry = {
                "ts": int(time.time()), "type": "verification", "decision": att.outcome,
                "path": path, "edge": e.name, "reason": att.reason or "ok",
            }
            if payload:
                status, headers, _body, result = payload
                entry.update({"kid": result.kid, "version": result.version, "status": status,
                              "content_digest": headers.get("content-digest", "")})
            idx = self.log.append(entry)
            att.log_index = idx
            self.metrics.log_size.set(self.log.size)

    def _record(self, out: Outcome) -> None:
        self.metrics.requests.labels("verified" if out.ok else "failed_closed").inc()
        self.metrics.latency.observe(out.total_ms / 1000)
        if out.failover:
            self.metrics.failovers.inc()
            self.metrics.failover_latency.observe((out.failover_ms or 0) / 1000)
        for a in out.attempts:
            if a.outcome == ACCEPTED:
                out.log_index = a.log_index
        summary = out.summary()
        summary["drill"] = self.drill > 0
        self.events.appendleft(summary)
        self.anomaly.record(Sample(
            ts=time.time(), path=out.path, edge=out.edge or "none", latency_ms=out.total_ms,
            verify_ms=out.verify_ms, attempts=len(out.attempts),
            rejected=sum(1 for a in out.attempts if a.outcome == SECURITY),
            upstream_error=sum(1 for a in out.attempts if a.outcome == UNAVAILABLE),
            ok=out.ok,
        ))

    def reset_breakers(self) -> None:
        for e in self.edges:
            e.breaker.reset()
            self.metrics.breaker.labels(e.name).set(0)

    def status(self) -> dict:
        return {
            "edges": [{"name": e.name, "url": e.url, "priority": e.priority,
                       "breaker": e.breaker.snapshot(),
                       "monitor_verdict": self.monitor_verdicts.get(e.name)} for e in self.edges],
            "trust_store": [k.as_dict() for k in self.trust.keys.values()],
            "rollback_guard": self.rollback.snapshot(),
            "log": {"size": self.log.size, "integrity_ok": self.log.integrity_ok,
                    "integrity_detail": self.log.integrity_detail},
            "settings": {"edge_timeout_s": self.edge_timeout, "hedge_ms": self.hedge_s * 1000,
                         "strict_freshness": self.strict},
        }
