"""Per-edge circuit breaker with separate handling of security failures.

* Availability failures (timeouts, 5xx, connection errors) open the circuit
  after ``failure_threshold`` consecutive failures.
* A *security* failure (any verification error) opens it immediately and for a
  longer ``security_cooldown`` - a provider that served forged bytes once is
  not trusted again for a while.
* After the cooldown the breaker is half-open: one probe decides.

Because every response is verified anyway, an open breaker is a performance /
availability optimisation, never a safety requirement: if every edge is open
the gateway still tries them (last resort), and still verifies.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

CLOSED, OPEN, HALF_OPEN = "closed", "open", "half_open"


@dataclass
class CircuitBreaker:
    name: str
    failure_threshold: int = 3
    cooldown: float = 10.0
    security_cooldown: float = 30.0
    state: str = CLOSED
    consecutive_failures: int = 0
    opened_at: float = 0.0
    open_for: float = 0.0
    last_reason: str = ""
    totals: dict = field(default_factory=lambda: {"success": 0, "failure": 0, "security": 0})

    def _now(self) -> float:
        return time.monotonic()

    def current_state(self) -> str:
        if self.state == OPEN and self._now() - self.opened_at >= self.open_for:
            self.state = HALF_OPEN
        return self.state

    def allow(self) -> bool:
        return self.current_state() != OPEN

    def record_success(self) -> None:
        self.totals["success"] += 1
        self.consecutive_failures = 0
        self.state = CLOSED
        self.last_reason = ""

    def _open(self, duration: float, reason: str) -> None:
        self.state = OPEN
        self.opened_at = self._now()
        self.open_for = duration
        self.last_reason = reason

    def record_failure(self, reason: str) -> None:
        self.totals["failure"] += 1
        self.consecutive_failures += 1
        self.last_reason = reason
        if self.current_state() == HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
            self._open(self.cooldown, reason)

    def record_security_failure(self, reason: str) -> None:
        self.totals["security"] += 1
        self.consecutive_failures += 1
        self._open(self.security_cooldown, reason)

    def quarantine(self, duration: float, reason: str) -> None:
        """Operator/agent containment: take the edge out of rotation for ``duration``.
        Like any open breaker this is an availability decision only - verification
        still runs on every response, and a quarantined edge is still the last resort."""
        self._open(duration, reason)

    def reset(self) -> None:
        self.state = CLOSED
        self.consecutive_failures = 0
        self.last_reason = ""

    def snapshot(self) -> dict:
        state = self.current_state()
        remaining = max(0.0, self.open_for - (self._now() - self.opened_at)) if state == OPEN else 0.0
        return {
            "state": state,
            "consecutive_failures": self.consecutive_failures,
            "last_reason": self.last_reason,
            "reopens_in_s": round(remaining, 1),
            "totals": dict(self.totals),
        }
