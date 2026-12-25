"""AEGIS multi-agent SOC.

Four specialised agents tied together by a guarded orchestrator:

- ``red``      - attack *simulation* planning (never executes),
- ``blue``     - detection (read-only) and *proposed* response,
- ``reporter`` - a bilingual run report and SIEM export,
- ``improver`` - concrete, reversible improvement proposals.

Guardrails are structural, not optional: every run is scoped to the AEGIS /
درع lab, every acting proposal is held behind a human approval gate, every step
is written to an append-only audit log, and a kill switch halts the whole run.
No agent executes an attack or mutates a live system - acting is proposed only,
and execution stays on the platform's own vetted path behind an explicit human
approval.
"""
from __future__ import annotations

from . import guardrails
from .orchestrator import Orchestrator
from .state import Finding, ProposedAction, RunState

__all__ = ["Orchestrator", "Finding", "ProposedAction", "RunState", "guardrails"]
