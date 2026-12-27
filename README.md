# AEGIS v4: Zero-Trust Multi-CDN & Multi-Tenant Security Platform

[![CI](https://github.com/mdob060/security-readiness-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/mdob060/security-readiness-platform/actions/workflows/ci.yml)

**Graduation project 2027.** Student: **Mohamed Ahmed Ammar Dob** (محمد أحمد عمار الدب), ID 0121231123886.

> **منصة حماية للمؤسسات وشبكاتها.** It has three gateways at least: if one fails, the next one takes over automatically.
> The origin signs all content cryptographically, and the platform distrusts every CDN provider.
> It also includes a WAF with virtual patching, a Strix-style vulnerability scanner that fixes what it finds automatically, an AI SOC agent, and a tamper-evident transparency log.

```
            ┌──────────── 127.0.0.1:8080 ────────────┐
 browser ──►│ HAProxy  (health check /healthz every 1s,│   passive check: 2 failed requests ⇒ DOWN
            │           retry-on 503 + redispatch)     │
            └───┬────────────────┬────────────────┬────┘
                ▼                ▼ backup         ▼ backup
            ┌──────┐         ┌──────┐         ┌──────┐
            │ gw-1 │ active  │ gw-2 │ standby │ gw-3 │ standby      stateless FastAPI nodes
            └──┬───┘         └──┬───┘         └──┬───┘
               └───────┬────────┴────────┬───────┘
                       ▼                 ▼
               PostgreSQL 16       zero-trust CDN: edge-a / edge-b ──► origin (Ed25519 signer)
     (sessions, tenants, WAF rules,  every response verified (RFC 9421 + RFC 9530) at the gateway,
      leader lease + fencing term,   BFT monitor (n=7, f=2) cross-checks the edges
      Merkle transparency log)
                       ▲
     tenants' apps  /p/<org>/<app>/ ──► WAF + virtual patches + rate limit ──► upstream app
```

## What's inside

| Area | What it does |
|---|---|
| **High availability** | 3 gateways behind HAProxy (`gw-1` active, `gw-2`/`gw-3` ordered backups). Failure detection uses heartbeats plus active and passive health checks. A DB lease handles leader election, and a **fencing token** prevents split-brain. Chaos drills can run from the UI, or you can `docker stop aegis-gw-1` for a real crash. |
| **Multi-tenant** | Organizations → networks (LAN/DMZ/OT/Cloud, trust levels) → assets → protected web apps. RBAC roles are viewer < analyst < org_admin < superadmin, and tenants are strictly isolated. |
| **WAF / data plane** | Reverse proxy at `/p/<org>/<app>/`. It has CRS-style signatures mapped to **MITRE ATT&CK**, positive-model **virtual patches**, IP/CIDR blocks shared by all gateways, rate limiting and security-header hardening. Each organization runs in block or monitor mode. |
| **Scanner + auto-fix** | Strix-style scanner. It crawls the app, then tests SQLi (error, boolean, auth bypass), XSS, path traversal, command injection, open redirects, default credentials, exposed `.env`/`.git`/backups, headers, banners, CORS and cookies, plus TCP port scans of assets. **Auto-fix** creates a virtual patch, header hardening or a firewall rule (exportable as **nftables**), then **re-scans to prove** the fix worked. |
| **AI SOC agent** | Has 18 risk-rated tools, a lead-only playbook loop (attack burst → incident + IP block, failover incidents, BFT tampering → isolate edge), and three autonomy levels: observe / assist / autonomous. High-risk actions need human approval. It chats in Arabic and English, with offline rules or Claude (optional `ANTHROPIC_API_KEY`). |
| **Multi-agent SOC** (`aegis/agents/`) | A guarded orchestration layer over the platform: `red` (ATT&CK-mapped attack *simulation* planning), `blue` (read-only detection via `ml_threat`, *proposed* SOAR response), `reporter` (bilingual report + SIEM export) and `improver` (reversible improvement proposals), tied together by a LangGraph-or-sequential orchestrator. Scope-locked to the lab, with an append-only audit log, a kill switch and a human approval gate; no agent executes an attack or mutates a live system. Run `python -m aegis.agents.run --target aegis`. See [docs/agents.md](docs/agents.md). |
| **Zero-trust CDN** | Every response is Ed25519-signed by the origin. The gateway verifies the digest, signature, freshness and nonce, and has a rollback guard. Each edge has a circuit breaker with failover, and a **BFT quorum** monitor checks the edges. Config Vaccine and canary rollout protect configuration changes. |
| **Transparency log** | An RFC 9162 Merkle tree shared by all gateways. The leader signs checkpoints every 20 s. Verification detects modified, rewritten or truncated history, and you can request inclusion proofs. |
| **Experiments** | The **10 experiments** in section 7 of the discussion document run automatically and produce the **section 8 metrics table** (UI page, `make bench`, `results/report-*.md`). |
| **Console** | React 19 + Tailwind 4 sci-fi console, Arabic RTL / English. It has a 20 s splash, TOTP MFA, live SSE alerts, a printable executive report, and a *defense preparation* page that answers the committee questions. |
| **Advanced capabilities** | Eight hardening and integration capabilities, surfaced on the **Advanced Security** console page (`/advanced`): response-header / CSP engine, bot & automation detection, policy-as-code (detection-as-code), SIEM export (CEF / JSON-lines), scoped API service accounts, stateless JWT access tokens, an operationalised (persisted) anomaly model, and HMAC-signed backup / restore. Repeated bot or policy blocks from one source escalate through the SOAR `automation_abuse` playbook to a platform-wide block. |

## Advanced security API

These endpoints back the **Advanced Security** console page. All require an authenticated session, API key or JWT; writes are role-checked (`org_admin`/`superadmin`) and scope-checked.

| Capability | Endpoints |
|---|---|
| Response headers / CSP | `GET`,`PATCH /api/headers` |
| SIEM export | `GET`,`PATCH /api/siem` · `GET /api/export/events?format=cef\|jsonl` (scope `export`) |
| API service accounts | `GET`,`POST`,`DELETE /api/apikeys` (keys carry a role and scopes; only a hash is stored) |
| MLOps anomaly model | `GET /api/ml/model` · `POST /api/ml/train` (superadmin) · `GET /api/ml/score` |
| Bot detection | `GET`,`PATCH /api/bots` (modes: off / monitor / block) |
| JWT access tokens | `POST /api/tokens` (HS256; `alg:none` and algorithm-confusion rejected) |
| Signed backup / DR | `GET /api/backup/export` · `POST /api/backup/restore` (signature verified before apply) |
| Policy-as-code | `GET`,`PATCH /api/policy` · `POST /api/policy/test` (dry-run; a ruleset that fails to compile is rejected) |

The interactive OpenAPI/Swagger reference lists every parameter at `http://127.0.0.1:8080/api/docs`.

## Quick start (Kali Linux + Docker)

**One command.** Put `kali_install.sh` and `AEGIS-v4.0.0-source.zip` in `~/Downloads`, then run:
```bash
cd ~/Downloads && bash kali_install.sh
```
The script does the whole setup:
1. Installs Docker and Compose v2.
2. Unpacks the project to `~/security-readiness-platform` and removes old AEGIS versions.
3. Builds and starts 12 containers. If Docker Hub rate-limits, it falls back to `mirror.gcr.io`.
4. Runs the **live self-test** (19 checks) and prints the admin password.

Manual steps (same result):
```bash
unzip AEGIS-v4.0.0-source.zip -d ~ && cd ~/security-readiness-platform
python3 scripts/generate_keys.py          # keys, admin token, PostgreSQL password -> .env
docker compose up --build -d              # 12 containers
sleep 15 && cat data/initial_admin_password.txt
make verify                               # live PASS/FAIL check of every part
firefox http://127.0.0.1:8080             # login: admin / <that password>
```

### Live verification (`make verify` / `aegis verify`)
The command makes real requests against the running deployment, with no mocks. It checks:
* the load balancer, the 3 gateways and leader election;
* security headers, authentication and the HttpOnly session;
* PostgreSQL and multi-tenant data;
* the WAF on 8 attack classes: SQLi, XSS, traversal, command injection, Log4Shell, SSRF, SSTI and PHP injection;
* MITRE ATT&CK event logging, and the SOC agent auto-blocking the attacker with an incident;
* the dashboard KPIs;
* the scanner with auto-fix (virtual patches, verified by a re-scan);
* IP block → zero-trust policy → nftables;
* signed Multi-CDN content and the Merkle log;
* the audit trail and the AI agent;
* the mobile API (QR pairing, P-256 signed writes, emergency lockdown, revocation);
* a live gateway failover.

The report is written to `results/verify-*.md`.

* HAProxy live stats: http://127.0.0.1:8404
* API docs (Swagger): http://127.0.0.1:8080/api/docs
* Real crash test: `docker stop aegis-gw-1` → the console keeps working (served by gw-2) → `docker start aegis-gw-1`
* Full guide with troubleshooting: [docs/KALI_SETUP.md](docs/KALI_SETUP.md). Presentation walkthrough: [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)

### As a real application
| Goal | Command |
|---|---|
| Kali desktop app (menu icon, own window) | `make deb && sudo apt install ./dist/aegis_4.0.0_all.deb` → **AEGIS Sentinel** |
| Discover and scan the devices of a real network | Networks → add your CIDR → **Discover** |
| Enforce blocks/rules in this host's kernel (nftables) | `aegis shield on` (or `make shield`) |
| Public HTTPS (Let's Encrypt, production mode) | `aegis public aegis.example.com you@example.com` |
| Phones on the same Wi-Fi (HTTPS, installable PWA) | `aegis lan` |
| **Mobile app AEGIS Responder** (separate Android app, APK) | `make apk` → pair from Account → *Pair the mobile app* |
| Remove every old AEGIS version from Kali | `make clean-old` |

### Two separate apps
* **AEGIS Console (web, `web/`)**: the full SOC/admin workstation. It covers multi-tenancy, the scanner with auto-fix, network discovery, the zero-trust firewall, the 3-gateway cluster, the AI agent and audit.
* **AEGIS Responder (mobile, `mobile/`)**: an on-call Android app built with Capacitor. It provides live alerts, agent approvals, IP blocking and a hold-to-engage emergency lockdown.
  * Pairing is done with a one-time QR code.
  * Every command is signed by a non-extractable P-256 device key.
  * It also has a biometric lock and instant revocation.

  Guide: [docs/APPS.md](docs/APPS.md).

Guide: [docs/REAL_DEPLOYMENT.md](docs/REAL_DEPLOYMENT.md).

**Without Docker:** `pip install -r requirements.txt && python3 scripts/run_local.py` (uses SQLite, plus HAProxy if `apt install haproxy`, else a built-in failover balancer).

## Measured results (local run, n = 20)

| Metric | Value |
|---|---|
| Gateway failure detection (heartbeats) | ≈ 2.2–2.9 s |
| Gateway failover (gw-1 → gw-2, real HAProxy) | ≈ 2.2–2.9 s |
| Service continuity during gateway failure | ≈ 98 % (all requests retried by HAProxy except a few in the switch window) |
| CDN edge failover (median) | ≈ 1 ms |
| Tamper detection / bad-signature rejection | 100 % / 100 % |
| False positives | 0 % |
| Single leader in 20 contested elections | 20/20 |
| Throughput with verification (one laptop) | ≈ 500–830 req/s |

Regenerate on your machine with `make bench`. The numbers depend on the hardware.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest -q                      # 66 tests: cluster/fencing, tenancy, WAF, scanner+autofix, agent, log, MFA, 10 experiments
make e2e                                  # Playwright browser tests against the running platform
```

## Documentation

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design and answers every open question in the discussion document
* [docs/KALI_SETUP.md](docs/KALI_SETUP.md) covers installation on Kali / VMware
* [docs/APPS.md](docs/APPS.md) describes the web app vs the mobile app: features, security, APK build and cleanup of old versions
* [docs/REAL_DEPLOYMENT.md](docs/REAL_DEPLOYMENT.md) covers the desktop app, real networks, the nftables shield, internet HTTPS and the mobile app
* [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) is a 15-minute live demo script for the defense
* [docs/TESTING.md](docs/TESTING.md) covers the test strategy, experiments and how to reproduce the numbers
* [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/AI_AGENT.md](docs/AI_AGENT.md)
* [docs/agents.md](docs/agents.md) describes the multi-agent SOC layer (red / blue / reporter / improver), its guardrails, and how to run and test each agent

## Scope (honest limits)

This is an academic, runnable prototype, not a global CDN. It has no Anycast and cannot absorb volumetric L3/L4 DDoS: protection is at L7, plus per-host nftables enforcement (drop lists and a SYN-flood guard) through the optional shield. The WAF rules are CRS-inspired, not CRS-sized. The scanner covers the main OWASP classes and is not a replacement for a professional penetration test. `vulnapp` is **deliberately vulnerable**: it is only reachable on an internal Docker network, through the gateways.
