"""Safety guardrails for the agent system: scope, audit, kill switch, approval.

These are the hard limits that let the agents have broad autonomy *safely*. They
are deliberately simple and dependency-free so they are easy to audit and hard to
accidentally disable.
"""
from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path

# درع / AEGIS and its lab only. Anything outside this set is refused outright.
DEFAULT_SCOPE = {"aegis", "dara", "درع", "lab"}


def allowed_targets() -> set[str]:
    """Scope set, extendable via AEGIS_AGENT_SCOPE (comma-separated lab targets)."""
    raw = os.environ.get("AEGIS_AGENT_SCOPE", "")
    extra = {t.strip() for t in raw.split(",") if t.strip()}
    return DEFAULT_SCOPE | extra


class ScopeError(RuntimeError):
    """Raised when an agent is pointed at a target outside the authorized lab."""


def enforce_scope(target: str) -> str:
    """Return the normalised target, or raise if it is out of scope."""
    t = (target or "").strip()
    allowed = {s.lower() for s in allowed_targets()}
    if t.lower() not in allowed:
        raise ScopeError(f"target out of scope (AEGIS/درع lab only): {target!r}")
    return t


def kill_switch_engaged() -> bool:
    """True if the operator has halted the agents (env flag or a sentinel file)."""
    if os.environ.get("AEGIS_AGENT_STOP", "").strip().lower() in {"1", "true", "yes", "on"}:
        return True
    path = os.environ.get("AEGIS_AGENT_KILL_FILE", "results/AGENTS_STOP")
    return Path(path).exists()


class AuditLog:
    """Append-only JSONL audit trail. It only ever appends; it never rewrites."""

    def __init__(self, path: str | None = None) -> None:
        self.path = Path(path or os.environ.get("AEGIS_AGENT_AUDIT", "results/agents-audit.jsonl"))

    def record(self, agent: str, event: str, **fields) -> dict:
        entry = {"ts": time.time(), "agent": agent, "event": event, **fields}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            print(json.dumps(entry, ensure_ascii=False), file=f)
        return entry


# An approver decides whether one proposed action may proceed. Human-in-the-loop.
Approver = Callable[[object], bool]


def deny_all(action: object) -> bool:
    """Safe default: nothing acts without an explicit, separate approval."""
    return False
