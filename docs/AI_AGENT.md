# AEGIS SOC Agent — design and safety

## Role
The agent is the platform's operator. Every 3 seconds it:

1. reads new gateway decisions (lab drills are tagged and ignored);
2. opens or updates **incidents** (forged content per edge, fail-closed, log integrity, advisory anomalies);
3. runs the **playbook**: investigate → contain (quarantine the forging edge) → verify (probe every edge) →
   recover (when the quarantine ends it re-probes; releases the edge if it verifies, extends otherwise) → resolve;
4. records every step in the incident timeline and every action in the signed transparency log (`type: audit`).

Administrators can talk to it (Arabic or English) on the **AI Agent** page.

## Guardrails (engineering guide §6.8)

| Rule | How it is enforced |
|---|---|
| No authority over cryptography | The tool registry contains no tool that disables verification, edits keys, the log or freshness rules. Unknown tool names are refused. |
| Containment is availability-only | Quarantine opens an edge's circuit breaker; responses are still verified and the edge stays a last resort. |
| Risk levels | `read` always runs; `low` runs automatically (unless autonomy = observe); `high` waits for a human click (unless autonomy = autonomous). Isolating the **last healthy** edge is automatically upgraded to `high`. |
| Roles | viewers can only trigger read-only tools; autonomy and approvals are admin-only. |
| Schema validation | Tool arguments are validated (types, enums, ranges) before execution, for every brain. |
| Audit | `agent_action`, `agent_approval_requested/rejected`, `agent_incident_opened`, `agent_autonomy_changed` entries in the Merkle log. |

## Brains

* **rules** (default, offline): deterministic playbooks + an Arabic/English intent matcher for chat.
* **claude** (optional): set `ANTHROPIC_API_KEY`. Chat goes through the Claude Messages API (`claude-opus-5-5`,
  manual tool loop, strict tool schemas, server-side refusal fallback). The model calls the *same gated* tools,
  so it gains no extra power. If the API is unreachable the agent falls back to the rules brain automatically.
  Model override: `AEGIS_AGENT_MODEL`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_AGENT` | `on` | turn the monitoring loop off with `off` |
| `AEGIS_AGENT_AUTONOMY` | `assist` | `observe` / `assist` / `autonomous` (also switchable live in the UI) |
| `ANTHROPIC_API_KEY` | – | enables the Claude brain |
| `AEGIS_AGENT_MODEL` | `claude-opus-5-5` | Claude model id |

## API
`GET /aegis/agent` · `GET|POST|DELETE /aegis/agent/chat` · `POST /aegis/agent/approve/{id}` ·
`POST /aegis/agent/reject/{id}` · `POST /aegis/agent/autonomy` · `POST /aegis/agent/run` · `POST /aegis/agent/tick`

## Demo for the committee
1. Overview → set edge-a tamper mode `inject_script` → click "Send 20 requests".
2. Within seconds: alert toast, the agent opens an incident, isolates edge-a, probes, and traffic is served by edge-b.
3. AI Agent page → read the incident timeline; ask «هل هناك هجمات؟».
4. Set edge-a back to `none`; when the quarantine ends the agent re-probes and releases it (incident → resolved).
5. Ask «افحص الثغرات» → the agent runs the attack-simulation scan and reports the score.
6. Ask «شغّل سيناريوهات الهجوم» → high-risk → approve → 15/15.
7. Transparency log → the agent's actions are signed audit entries.
