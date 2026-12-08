# AEGIS v3: Architecture and answers to the open questions in the discussion document

## 1. Components

| Component | Technology | Role |
|---|---|---|
| `lb` | HAProxy 2.8 | The single entry point (127.0.0.1:8080). Health checks, retries and automatic failover. |
| `gw-1/2/3` | FastAPI + uvicorn (Python 3.12) | Stateless gateway nodes. Each one serves the console, the API, the data plane `/p/...` and verified content `/cdn/...`. |
| `postgres` | PostgreSQL 16 | The only shared state: tenants, users, sessions, WAF rules, findings, events, the leader lease, and the Merkle log. |
| `origin` | FastAPI + Ed25519 | Signs every response (RFC 9421 + Content-Digest RFC 9530). It is the only service that holds the private key. |
| `edge-a/edge-b` | FastAPI | Simulates two independent CDN providers on two isolated networks (net-a / net-b). In the lab you can make them fail or tamper with content. |
| `monitor` | FastAPI | BFT monitoring: 7 nodes vote with signed votes and a 2f+1 quorum (f=2). |
| `vulnapp` | FastAPI + SQLite | The tenants' deliberately vulnerable demo application, reachable only on the internal labnet network. |
| Web console | React 19 + Vite 7 + Tailwind 4 | Built into `aegis/web` and served by every gateway. |

Docker networks: `public` (lb ↔ gateways), `backend` (internal: gateways ↔ PostgreSQL), `net-a` and `net-b` (internal: each edge on its own network), and `labnet` (internal: the vulnerable app). Only HAProxy publishes ports, and only on `127.0.0.1`.
Every Python container runs with `read_only`, `cap_drop: ALL`, `no-new-privileges` and a non-root user.

## 2. Request flow

**1) A protected application request**, `GET /p/demo-bank/portal/products?id=1`:
1. HAProxy → the first healthy gateway in priority order (gw-1).
2. The gateway looks up the organization and the app (from a local cache refreshed from PostgreSQL every ≤1 s).
3. `WafEngine.inspect`: shared IP blocks → rate limit → **virtual patches** (positive model, always enforced) → CRS-style signatures (negative model) mapped to MITRE ATT&CK.
4. In **block** mode a malicious request gets a 403 page. In **monitor** mode it passes and is logged. Either way a `waf` event is written.
5. A clean request is forwarded to the upstream with `X-Forwarded-*`. On the way back, links and `Location` headers are rewritten under `/p/org/app`, and security headers are added (CSP, HSTS, X-Frame-Options...) if the hardening option is on.

**2) Zero-trust CDN content**, `GET /cdn/content/index.html`:
1. The gateway sends a fresh nonce to edge-a (by priority).
2. It verifies: the RFC 9530 digest → the Ed25519 signature over the covered fields → the validity window (created/expires) → the nonce → the rollback guard.
3. On any failure, the edge's **circuit breaker** opens and the request moves to edge-b. If both fail, the result is **fail-closed** (502) and unverified content is never served.
4. Every decision is appended to the Merkle log.

## 3. Answers to the open questions (section 6 of the discussion document)

### 3.1 Detecting a gateway failure
* **Active check (HAProxy):** `GET /healthz` every **1 s**; 2 consecutive failures mark the node DOWN, and 2 successes bring it back (`inter 1s fall 2 rise 2`).
  `/healthz` returns 503 if the database can't be reached or if the node is in a drill.
* **Passive check (HAProxy):** `observe layer7 error-limit 2 on-error mark-down`. Two real requests failing (5xx or a connection error) take the node out **immediately**, without waiting for the periodic check.
* **Heartbeats (in the cluster):** each node updates `gateway_nodes.heartbeat_at` every 1 s. Missing 3 heartbeats (>3 s) puts it in the `down` state shown in the UI.
  The leader detects the transition and emits a `failover` event and an incident, exactly once.

### 3.2 Failover method
HAProxy with `balance first`: gw-1 is the main server, and gw-2 and gw-3 are `backup` servers in order. **No DNS changes are involved**, so there's no TTL delay.
`retry-on conn-failure empty-response response-timeout 503` plus `option redispatch` retry an in-flight request on the next gateway.
**Measured:** ~2.2–2.9 s for a full failover, with ~98 % of requests completing during the switch window. The rest were in-flight on the TCP connection that died.

### 3.3 Split-brain, leader election and fencing
* All gateways serve traffic at the same time (active/passive only from the balancer's point of view), so the **data plane needs no leader**: PostgreSQL is the single source of truth.
* Singleton jobs (agent playbooks, checkpoint signing, failure detection, cleanup) run **only** on the leader.
* **Election:** the `leases` row is updated by a conditional atomic transaction (`WHERE term = :seen AND (holder = me OR expired OR priority > mine)`). Only one candidate can win a given round.
* **Lease:** 4 s, renewed every 1 s. A higher-priority node (gw-1) takes back the lead after 3 healthy ticks.
* **Fencing token:** `term` goes up with every change of leader. Sensitive writes are conditional on `term = current`, so a stale leader that comes back after a pause has its writes refused (experiment E7: 20/20).

### 3.4 State synchronization
The gateways keep no local state: sessions (stored as `token_hash`), users, WAF rules, IP blocks and the log are all in PostgreSQL.
The only local caches are the WAF rules/apps (≤1 s old) and the edge circuit breakers (local by design: each node judges its own path).
The result: when a node goes down, the user **stays logged in** on the next node (`test_session_works_on_every_gateway`).

### 3.5 Key management
* The origin's private key lives only in `keys/private` (0600, mounted read-only into the origin alone).
* The public trust store (`keys/public/trusted_keys.json`) is distributed **out-of-band** at deploy time and is never fetched from an edge.
* Rotation: `scripts/rotate_keys.py rotate` adds a new `active` key, moves the old one to `retired` (verification only, until existing content expires), and `revoke` turns it into `revoked`, which is always rejected.
* The log key (`keys/audit/audit.pem`) is separate from the content-signing key.
* The AI agent is barred from touching keys or the trust store (a hard-coded rule).

### 3.6 Replay attacks
Three layers: a signed `created/expires` window (`expired`); a signed `nonce` tied to the gateway's request (`nonce_mismatch`); and a rollback guard (`rollback`) that keeps the highest version seen for each path. Experiment E4 tests this.

### 3.7 Scope of the WAF and DDoS protection
* **Inside the scope:** L7. CRS-style signatures, virtual patches, per-app rate limiting, IP/CIDR blocks shared across nodes, body size limits, and HTTP timeouts in HAProxy (slowloris).
* **Outside the scope:** volumetric DDoS at L3/L4. That needs Anycast and network capacity beyond a graduation project.

### 3.8 CDN independence
edge-a and edge-b are on separate, isolated networks and know nothing about each other. Each one has its own breaker. In production they would be two different providers (different ASNs and control planes).
An edge failure never affects the gateways, because content is verified and fails over (E1 and E8).

### 3.9 BFT assumptions
* n = 7 monitoring nodes, tolerating f = 2 Byzantine nodes (a quorum is 2f+1 = 5). This sits above the n ≥ 3f+1 requirement (3f+1 = 7).
* Each vote is Ed25519-signed. Equivocation (two conflicting votes from the same node) is detected and the vote is discarded.
* Two quorums always share at least one honest node. Without a quorum the result is `no_quorum`, and no action is taken.
* The protocol is a single-round signed-vote aggregation (the core of PBFT/HotStuff voting), not a full replicated state machine.

### 3.10 The Merkle trusted reference
RFC 9162 (with 0x00/0x01 prefixes). The leader signs the STH (size, root, time) every 20 s and stores it as a checkpoint.
`verify` rebuilds the tree from the leaves and checks every checkpoint. It detects: a modified entry (leaf mismatch), a rewritten history (root ≠ the signed checkpoint), and truncation (the size dropped below a checkpoint).
**Protection against wholesale replacement:** the attacker doesn't hold the signing key. The STH can also be exported from the report and published outside the system (a printed report, email, witnesses).

### 3.11 Config Vaccine and canary
Pre-deploy checks: schema validation, unknown fields, size limits (e.g. the maximum number of features in a file), and a ban on removing signature headers.
The canary then rolls out to a single edge with live probing. Success requires verified responses with no security failures. Otherwise there's an **automatic rollback**.
The test presets are on the CDN page: `valid`, `oversized_feature_file`, `protected_header`, `unknown_field`, `canary_breaker`.

### 3.12 Performance
Ed25519 verification costs ~0.1–0.2 ms per response. The total verification overhead in E9 is ~5–12 ms under concurrent load on a single machine (this includes origin signing and two internal network hops).
Throughput is ~500–830 req/s on a laptop running all the containers. Run `make bench` to regenerate the numbers on your own hardware.

## 4. The vulnerability scanner and auto-fix
The **ScanRunner** works in 4 phases:
1. Crawl (links and forms).
2. Payloads for each parameter: SQLi (error and boolean), XSS reflection, traversal, cmdi, open redirect.
3. Sensitive files: `.env`, `.git/config`, `backup.sql`.
4. Headers, banners, CORS and cookies.

For a network asset, it does a TCP connect scan against 29 common ports plus rules for dangerous ports (Telnet, SMB, RDP, Redis, MongoDB...).
Each finding gets CVSS, CWE and MITRE ATT&CK ratings and a fix in Arabic and English.

**remediate()** converts each finding into:
* a **virtual patch** (a positive model per parameter: numeric only, no HTML characters, no path traversal, an allow-listed redirect target, or a block on default credentials),
* or **header hardening**,
* or a **firewall rule** (DROP on the port from outside trusted networks), exportable as `nftables`.

Then it **re-scans through the gateway** to prove each fix. The status becomes `mitigated` (the patch blocks the attack) or `fixed` (the vulnerability is gone).

## 5. The SOC agent
Covered in detail in [AI_AGENT.md](AI_AGENT.md).

## 6. The ten experiments (section 7)

| ID | Experiment | How it runs |
|---|---|---|
| E1 | CDN failure | edge-a offline → n requests → all served by edge-b. Measures the failover time. |
| E2 | Modified content | 5 tampering techniques on edge-a → the rejection rate. |
| E3 | Bad signature | forged_key and unknown_key → the rejection rate. |
| E4 | Replay | an old response with a changed nonce, plus an older version → nonce_mismatch / rollback. |
| E5 | Gateway 1 down | a drill on gw-1 + a probe through HAProxy every 50 ms → detection time, failover time, continuity. |
| E6 | Gateway 2 down | while gw-1 is down → moves to gw-3, then everything is restored. |
| E7 | Split-brain | 20 rounds of simultaneous contention for the lease + a write by the deposed leader. |
| E8 | Multiple failures | edge-a + gw-1 together → the CDN and the entry point keep working. |
| E9 | Load test | concurrent requests with and without verification → throughput, latency, false-positive rate. |
| E10 | Log integrity | modify, rewrite and truncate a copy of the log → each one is detected. |
