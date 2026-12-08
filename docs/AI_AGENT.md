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

## API (v3, behind every gateway)
`GET /api/agent` (status, autonomy, pending approvals) · `GET|POST|DELETE /api/agent/chat` ·
`POST /api/agent/actions/{id}/{approve|reject}` · `POST /api/agent/autonomy` · `POST /api/agent/tick`

All calls need a session cookie + `X-CSRF-Token`; approvals and autonomy are admin-only and tenant-scoped.

## v3 playbooks
* **Attack burst** – ≥ N WAF blocks from one IP in a short window → block the IP for 30 min on *all three gateways*
  (shared through the database). Scanner traffic (`data.scan`) is never counted, so the platform never blocks itself.
* **Gateway failure** – a `failover` event opens an incident with the old/new leader and the fencing term.
* **Critical finding** – a new critical scanner finding → proposes `autofix` (high risk → approval in assist mode).
* **CDN forgery** – quarantine the forging edge, probe, release when it verifies again.

## Demo for the committee
1. Attack the bank portal from Kali (`docs/DEMO_SCRIPT.md`) → the agent blocks the IP; see the Incidents page.
2. AI Agent page → ask «من يهاجمنا الآن؟» / «ما حالة البوابات؟» / «افحص الثغرات».
3. Ask «أصلح كل الثغرات» → high-risk → approve → score 100.
4. Cluster page → stop gw-1 → the agent reports the failover in the incident timeline.
5. Transparency log → the agent's actions are signed audit entries.
