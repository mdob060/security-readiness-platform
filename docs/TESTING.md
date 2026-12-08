# Testing & Measurement

## Test suite (`pytest -q`: 73 tests, ~4 s, no Docker required)

The whole topology (origin, two edges, gateway, monitor) runs **in-process** through
`aegis.core.transport.RoutingASGITransport`, so integration tests use real HTTP semantics without sockets.

| File | Covers |
|---|---|
| `test_signatures.py` | round-trip, every rejection code, key status, expiry/skew, nonce, coverage, malformed inputs; **Hypothesis**: any body round-trips, *any* single-bit flip is rejected, parser never crashes |
| `test_merkle.py` | inclusion & consistency proofs for all tree sizes 1–70 (Hypothesis), forged leaves/paths, STH signature, on-disk tamper detection |
| `test_bft.py` | N ≥ 3f+1, honest quorum despite f liars, split → no_quorum, duplicate votes, equivocation, forged & outsider votes, round/edge isolation |
| `test_config_vaccine.py` | each preset fails at the right stage, strict types, duplicate keys, depth, size; Hypothesis fuzzing over random bytes & random JSON |
| `test_e2e_anomaly_breaker.py` | E2E round-trip + AAD binding + wrong key; breaker state machine; anomaly detector flags the right samples |
| `test_integration.py` | every guide scenario through HTTP, breaker skip, client challenge binding, signed 404, transparency proofs, the 15-scenario suite, benchmark metrics, canary rollback / promote, metrics, auth on edge control, CSP, version persistence |
| `test_monitor.py` | BFT monitor certifies a tampering edge with ≥ 5 signatures while 2 nodes lie |

## Measurement methodology (guide section 11)

`python scripts/benchmark.py -n 200` (against the running lab) or `--inprocess`:

1. Each scenario starts from a **reset** lab (edges honest, caches purged, breakers closed).
2. The circuit breaker is **disabled** during measurement, so every request hits edge A first and every
   tampered response is counted (otherwise the breaker would hide later detections).
3. For every request: total latency, verification time, per-attempt outcomes.
4. Reported per scenario: n, mean, median, P95, min, max, stdev, availability, detection rate
   (`rejected/attempted` at the tampering edge), FPR (rejected/attempted in the honest scenario),
   failover latency.
5. Baseline: the same path fetched directly from edge A **without** verification, to quantify overhead.
6. Output: `results/benchmark-*.json`, `results/scenarios-*.json`, `results/report-*.md`, with the
   environment (OS, Python, timestamp). Keep these files as evidence. Do not quote numbers without them.

Note: lab numbers (everything on one host, loopback network) are not CDN numbers. Present them as
"verification overhead in a local lab", not as Internet latency.

## Security scanning (your own lab only)

* `nmap -sV -p- 127.0.0.1`: only 8080 (and 9090/3000 with the monitoring profile) should be open.
* OWASP ZAP baseline against `http://127.0.0.1:8080/` with `AEGIS_LAB_MODE=false`.
* `ruff check aegis tests scripts`: static checks.


## Browser end-to-end tests (Playwright)

`tests/e2e/test_browser.py` starts the gateway on a free port and drives a real Chromium:

1. splash screen (20 s countdown, student / university / supervisor) → skip → login (wrong password shown, then success);
2. attack edge-a (`inject_script`) → the AI agent opens an incident visible in the browser → chat «هل هناك هجمات؟»;
3. Security scan page → score 100;
4. viewer account sees no admin controls;
5. language switch and the printable report.

```bash
pip install playwright && python -m playwright install chromium
make e2e          # or: pytest tests/e2e -v
```
They are skipped automatically when Playwright is not installed. `AEGIS_CHROMIUM=/path/to/chrome` reuses an existing browser.

## Security self-scan (attack simulation)

`POST /aegis/security/scan` (or `make scan`, the Security scan page, or ask the agent «افحص الثغرات») runs 9 checks
with ~40 attack probes against the live app, from a reserved address (198.51.100.77) so no real user gets locked out:
authentication bypass, SQL injection, reflected XSS + CSP, CSRF, brute-force lockout, path traversal, security headers,
fail-closed verification, secret disclosure. `tests/test_security_scan.py` also plants a weakness and checks that the
scanner reports it (the scanner is itself tested).
