# Testing strategy

## Levels

| Level | Files | Count | What it covers |
|---|---|---|---|
| Unit + property | `tests/test_signatures.py`, `test_merkle.py`, `test_bft.py`, `test_config_vaccine.py` | 44 | RFC 9421/9530, Merkle inclusion/consistency proofs, BFT quorum and equivocation, Config Vaccine (Hypothesis fuzzing) |
| Platform integration | `tests/test_platform.py` | 20 | The 3 gateways: priority, failover gw-1 → gw-2 → gw-3, fencing, failure detection from heartbeats; tenant isolation and RBAC; WAF in monitor and block modes; IP blocks shared across nodes; scanner + autofix + verification; network scanning + nftables; the agent (burst playbook, Arabic/English, approvals); log tamper detection; brute-force lockout; MFA; CSRF; the session staying valid across all gateways; verified CDN with tamper failover |
| Experiments | `tests/test_experiments.py` | 1 | All 10 section 7 experiments must pass |
| Browser (e2e) | `tests/e2e/test_console.py` | 5 | Welcome screen, rejected bad login, dashboard and cluster, every page renders with no JS errors, the agent answers |

The integration tests run **the whole lab inside a single process**: origin, two edges, the vulnerable app and 3 gateways sharing one SQLite file, wired through an ASGI router with no sockets. They're fast (~15 s) and deterministic.

```bash
python3 -m pytest -q                # everything except e2e
python3 -m pytest tests/test_platform.py -k failover -v
make e2e                            # needs the platform running + pip install playwright && playwright install chromium
```

## Testing on the real system (Docker)
* `make bench` runs the 10 experiments through the real HAProxy and PostgreSQL and saves `results/report-*.md` (the table to put in the thesis).
* **Real crash:** `docker stop aegis-gw-1` while running a request loop:
  ```bash
  while true; do curl -s -m 2 127.0.0.1:8080/api/cluster/ping; echo; sleep 0.1; done
  ```
  You'll see `"node":"gw-1"` turn into `"node":"gw-2"`. In our run, 116 requests succeeded and 2 failed (the in-flight requests at the moment of the kill).

## Bugs these tests caught during development
* The agent blocked `127.0.0.1` because it counted the scanner's own probes as an attack → the scanner's traffic is now excluded and IP blocks don't apply to it (`test_scanner_is_never_auto_blocked`).
* During the failover window ~37 % of requests failed → adding passive checking (`observe layer7`) to HAProxy raised continuity to ~98 %.
* A `TypeError` in the brute-force counter on the first failed attempt → fixed (`test_login_lockout`).
* A new leader didn't report the failure of the previous leader → fixed (`test_failover_gw1_then_gw2`).
* The `python-multipart` dependency was missing from the Docker image → caught by running the real stack.
