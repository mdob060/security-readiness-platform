# AEGIS Multi-Agent SOC

A guarded, multi-agent layer over the existing AEGIS platform. Four specialised
agents, tied together by an orchestrator, run a Security Operations loop against
**the AEGIS / درع lab only**.

> Scope: this system targets only your own AEGIS platform and lab. It never acts
> against a live system on its own.

## Agents

| Agent | Role | Reuses | Acts? |
| --- | --- | --- | --- |
| `red` | Attack **simulation** planning, mapped to MITRE ATT&CK | `platform.scanner` (behind approval) | No - plans only |
| `blue` | Detection (read-only) and **proposed** response | `core.ml_threat`, `core.soar` | No - proposes only |
| `reporter` | Bilingual run report + SIEM export | `core.siem` | No |
| `improver` | Concrete, reversible improvement proposals | - | No |

The `Orchestrator` runs `red -> blue -> gate -> report -> improve`, threading one
shared `RunState`.

## Guardrails (always on)

- **Scope** - every agent calls `enforce_scope()`; a target outside the AEGIS/درع
  lab raises `ScopeError` and the run refuses to start.
- **Approval gate** - every acting proposal has `requires_approval=True`. The
  orchestrator's `approver` defaults to `deny_all`. Approval records *intent
  only*; execution against a live system stays on the platform's own vetted path.
- **Audit log** - every step appends one JSON line to `results/agents-audit.jsonl`
  (append-only; configurable via `AEGIS_AGENT_AUDIT`).
- **Kill switch** - set `AEGIS_AGENT_STOP=1` or create `results/AGENTS_STOP`
  (configurable via `AEGIS_AGENT_KILL_FILE`) to halt a run between nodes.

## Run

```bash
# denies every proposed action by default (nothing acts)
python -m aegis.agents.run --target aegis --events results/events.jsonl

# lab-only: approve proposals (still does NOT execute against a live system)
python -m aegis.agents.run --target aegis --events results/events.jsonl --approve-all
```

Optional: `pip install langgraph` to run the orchestration as a LangGraph graph;
without it, an identical sequential runner is used. Optional: set
`ANTHROPIC_API_KEY` and `AEGIS_AGENT_MODEL` to enable the advisory LLM reasoner.

### Run or embed a single agent

Each agent is a plain function, so you can run one on its own or wire it into the
platform. All stay read/propose-only:

```python
from aegis.agents import blue, improver, red, reporter
from aegis.agents.guardrails import AuditLog

audit = AuditLog()
events = [...]  # recent security-event dicts (source_ip, severity, attack, path, ts)

plan_findings, plan_actions = red.plan("aegis", audit=audit)               # attack-sim plan (no exec)
det_findings, det_actions = blue.detect_and_respond("aegis", events, audit=audit)  # detect + propose
report = reporter.build_report(
    "aegis", events, plan_findings + det_findings, plan_actions + det_actions, audit=audit
)
ideas = improver.propose_improvements("aegis", plan_findings + det_findings, audit=audit)
```

## Test

```bash
pytest tests/test_agents.py -q
```

## Acceptance criteria

- A run on `aegis` produces findings and a bilingual report; nothing is executed.
- Every acting proposal is denied unless an approver explicitly allows it, and
  approval never sets `executed`.
- An out-of-scope target is refused with `ScopeError`.
- The kill switch halts a run; the audit log only ever grows.

## Next (needs a human decision per action)

Wiring any proposal to a real effect - running the scanner, applying a SOAR
containment, opening a pull request from an `improver` proposal - is a separate,
per-action, human-approved step on the platform's own audited path.
