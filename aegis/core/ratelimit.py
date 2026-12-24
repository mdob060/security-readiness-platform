"""Inline DDoS flood guard.

Complements the per-application sliding-window rate limiter in the WAF. The WAF
limiter enforces a configured requests-per-minute ceiling for a single app on a
single gateway; this guard watches the *global* per-source-IP request rate in the
data plane and, when a source crosses a flood threshold, reports it once so the
caller can install a short cluster-wide IP block in the shared database. Because
every gateway reloads the block list from that database about once a second, a
flood detected on one gateway is contained across the whole cluster within seconds
- an inline, immediate complement to the SOC agent's out-of-band burst playbook.

The guard is pure and in-memory (per gateway); it does no I/O, which keeps the
hot path cheap. State is a bounded sliding window of recent hit timestamps per IP
plus a short suppression table so a flooding IP is reported only once per cooldown.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class DdosGuard:
    window: float = 10.0        # sliding observation window, seconds
    threshold: int = 150        # hits within the window that constitute a flood
    cooldown: float = 60.0      # suppress repeat flood signals for one IP, seconds
    hits: dict = field(default_factory=lambda: defaultdict(deque))
    tripped: dict = field(default_factory=dict)

    def configure(self, *, threshold=None, window=None, cooldown=None) -> None:
        if threshold is not None:
            self.threshold = max(1, int(threshold))
        if window is not None:
            self.window = max(1.0, float(window))
        if cooldown is not None:
            self.cooldown = max(1.0, float(cooldown))

    def _trim(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.window:
            q.popleft()

    def check(self, ip: str, now: float | None = None) -> bool:
        """Record one request from ``ip``; return True exactly once when it crosses
        the flood threshold, then stay quiet for ``cooldown`` seconds."""
        now = now if now is not None else time.monotonic()
        trip = self.tripped.get(ip)
        if trip is not None:
            if now - trip < self.cooldown:
                return False
            del self.tripped[ip]
        q = self.hits[ip]
        q.append(now)
        self._trim(q, now)
        if len(self.hits) > 100_000:          # memory guard
            self.hits.clear()
        if len(q) > self.threshold:
            self.tripped[ip] = now
            q.clear()
            return True
        return False

    def rate(self, ip: str, now: float | None = None) -> int:
        """Current number of hits from ``ip`` inside the window (for telemetry)."""
        now = now if now is not None else time.monotonic()
        q = self.hits.get(ip)
        if not q:
            return 0
        self._trim(q, now)
        return len(q)
