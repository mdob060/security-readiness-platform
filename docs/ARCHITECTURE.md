# AEGIS Architecture

## 1. Components

| Service | Holds | Talks to | Port (Docker) |
|---|---|---|---|
| **origin** | the only Ed25519 *private* key; content store (versions persisted in `/state`) | nobody (answers edges) | internal only |
| **edge-a / edge-b** | cache, hostile-mode switches | origin | internal only (`net-a` / `net-b`) |
| **gateway** | pinned trust store (public keys), audit key, Merkle log | edges (data plane), origin admin + monitor (lab control plane) | `127.0.0.1:8080` |
| **monitor** | 7 node keys (generated at start) | edges (each node probes directly) | internal only |
| prometheus / grafana | – | gateway `/metrics` | `127.0.0.1:9090` / `:3000` (profile `monitoring`) |

Networks: `net-a` (origin, edge-a, gateway, monitor) and `net-b` (origin, edge-b, gateway, monitor) are
`internal: true` (no internet, no host ports), so edge-a cannot reach edge-b. Only the gateway is published,
and only on localhost. Containers run as an unprivileged UID, read-only root FS, `cap_drop: ALL`,
`no-new-privileges`.

## 2. Request path

```
GET /fetch
  gateway.plan(): order edges by preference → monitor verdict → priority; skip open circuits (last resort: try them anyway)
  for each edge (sequential; or hedged after AEGIS_HEDGE_MS):
     send GET /content/index.html  [+ x-aegis-challenge for /api/*]
     5xx / timeout / connection error  → "unavailable" → breaker.record_failure → next edge
     verify_response()                  → any error → "rejected" → breaker opens immediately → log → next edge
     RollbackGuard.check(version)       → older than seen → "rejected: rollback"
     success → log "accepted" → return body + X-AEGIS-* headers
  nothing accepted → 502 JSON (fail-closed), never the unverified body
```

## 3. Signature format

Origin response headers:

```
Content-Type:    text/html; charset=utf-8
X-AEGIS-Version: 2
Content-Digest:  sha-256=:9nvdRByfrrTpzjpJprpAhry+caL+PEAw1W4zZVZu2xw=:
Signature-Input: aegis=("@status" "content-digest" "content-type" "x-aegis-version" "@method";req "@path";req)
                 ;created=1796587821;expires=1796588121;nonce="…";keyid="origin-20261206-201016";alg="ed25519";tag="aegis-v1"
Signature:       aegis=:<64-byte Ed25519 signature, base64>:
```

Signature base (exactly what is signed, one component per line):

```
"@status": 200
"content-digest": sha-256=:…:
"content-type": text/html; charset=utf-8
"x-aegis-version": 2
"@method";req: GET
"@path";req: /content/index.html
"@signature-params": ("@status" … "@path";req);created=…;expires=…;keyid="…";alg="ed25519";tag="aegis-v1"
```

Why each component is covered:

| Component | Attack it prevents |
|---|---|
| `content-digest` | body modification (RFC 9421 does not cover the body by itself) |
| `@status` | turning a 200 into a 404, or the reverse |
| `content-type` | MIME confusion (serving HTML as script, charset tricks) |
| `x-aegis-version` | downgrade, together with the gateway's `RollbackGuard` |
| `@method`/`@path` `;req` | object substitution: serving another *validly signed* file |
| `created`/`expires` | replay of stale content; `ttl_too_long` caps the window |
| `nonce` (challenge) | replay of dynamic responses: bound to one request |
| `keyid` + pinned trust store | forged keys; supports rotation and revocation |
| `"x-aegis-client-key";req` | for E2E responses: binds ciphertext to the requesting key |

Verification order: presence → digest (cheap) → parse / alg / tag → required coverage → key lookup
(unknown / revoked) → freshness → nonce → Ed25519. Each failure has a stable reason code that appears
in logs, metrics and the dashboard.

## 4. Static vs dynamic content

* `/content/*` is cacheable: no challenge, `Cache-Control: public, max-age=60`, signature valid for
  `AEGIS_CONTENT_TTL` (default 300 s). Edges cache it, as a CDN should.
* `/api/*` is dynamic: the gateway (or the browser) sends a fresh 128-bit `X-AEGIS-Challenge`. The origin
  signs it as `nonce` and sets `no-store`. Edges do not cache it.
* `AEGIS_STRICT_FRESHNESS=true` challenges every request (strongest freshness, no CDN caching).
* A release (`publish-next`) triggers cache purge on edges. Otherwise an honest edge's stale cache would
  (correctly) trip the anti-rollback guard.

## 5. Transparency log

Leaf = `SHA-256(0x00 ‖ canonical_json(entry))`, node = `SHA-256(0x01 ‖ L ‖ R)` (RFC 6962/9162).
Entries are appended for every accepted / rejected attempt and persisted in `data/transparency.jsonl`.
On start-up every stored leaf hash is recomputed. An edited line sets `integrity_ok=false`.
API: `GET /aegis/log`, `/aegis/log/sth` (signed tree head), `/aegis/log/proof/{i}`,
`/aegis/log/consistency?first=m&second=n`. The dashboard re-verifies STH signatures and inclusion
proofs in the browser.

## 6. BFT monitoring

N = 7 permissioned nodes, f = 2, N ≥ 3f + 1. Each round every node probes every edge with its own
challenge, verifies independently, and signs `(node, round, edge, verdict, evidence)`. The aggregator
needs 2f + 1 = 5 valid, distinct, non-equivocating votes for a verdict. Otherwise the result is
`no_quorum`. Two quorums intersect in at least f + 1 nodes, so at least one honest node is in both,
and conflicting verdicts cannot both be certified. The gateway uses certified `tampered` verdicts only
to *re-order* edges. Verification is still mandatory on every response.

## 7. Config Vaccine

`size (64 KiB) → parse (strict JSON, depth ≤ 6, duplicate keys rejected) → schema (pydantic strict,
extra=forbid, ranges, ≤ 200 features) → semantic (duplicates, protected headers) → fuzz (300 mutants
through validator + loader) → canary (edge-a, 10 verified probes, error rate ≤ 10 %) → promote | rollback`.
Edges re-validate on receipt (defence in depth).

## 8. HTTP API (gateway)

| Method & path | Purpose |
|---|---|
| `GET /fetch`, `/c/{path}`, `/api/{path}` | verified content (`?edge=` sets a preferred edge) |
| `GET /aegis/keys` | pinned trust store (for browser / SW) |
| `GET /aegis/status`, `/aegis/events` | state, breakers, recent decisions |
| `GET /aegis/log…` | transparency log & proofs |
| `GET /aegis/monitor` | BFT consensus snapshot |
| `GET /aegis/anomaly` | AI advisory report |
| `GET /aegis/config/presets`, `POST /aegis/config/validate` | Config Vaccine |
| `POST /aegis/config/deploy` | vaccine + canary + rollback (lab) |
| `POST /aegis/lab/edge/{name}`, `/aegis/lab/reset`, `/aegis/lab/origin/publish-next` | lab control |
| `POST /aegis/lab/scenarios`, `/aegis/lab/benchmark?n=` | automated demo & measurement |
| `GET /raw/{edge}/content/…` | lab only: unverified pass-through for the Service Worker demo |
| `GET /metrics`, `/healthz`, `/aegis/docs` | Prometheus, health, OpenAPI UI |

## 9. Configuration (environment)

| Variable | Default | Service |
|---|---|---|
| `AEGIS_KEY_DIR` | `keys/private` | origin |
| `AEGIS_STATE_DIR` | – | origin (persist content versions) |
| `AEGIS_CONTENT_TTL` / `AEGIS_DYNAMIC_TTL` | 300 / 30 s | origin |
| `AEGIS_ADMIN_TOKEN` | from `.env` | origin, edges, gateway |
| `EDGE_NAME`, `ORIGIN_URL` | – | edge |
| `EDGE_TAMPER`, `EDGE_TAMPER_MODE`, `EDGE_OFFLINE`, `EDGE_BLACKHOLE`, `EDGE_LATENCY_MS` | off | edge (boot-time faults) |
| `AEGIS_EDGES` | `edge-a=…,edge-b=…` | gateway, monitor |
| `AEGIS_TRUST_STORE` | `keys/public/trusted_keys.json` | gateway, monitor |
| `AEGIS_AUDIT_KEY`, `AEGIS_LOG_PATH` | `keys/audit/audit.pem`, `data/transparency.jsonl` | gateway |
| `AEGIS_EDGE_TIMEOUT`, `AEGIS_HEDGE_MS` | 2.0 s, 0 (off) | gateway |
| `AEGIS_STRICT_FRESHNESS` | false | gateway |
| `AEGIS_LAB_MODE` | true | gateway |
| `MONITOR_URL` | – | gateway |
| `MONITOR_NODES`, `MONITOR_F`, `MONITOR_BYZANTINE`, `MONITOR_INTERVAL` | 7, 2, 2, 5 s | monitor |
