# Live demo script for the defense (~15 minutes)

**Before the session:** run `docker compose up -d`, open Firefox at 127.0.0.1:8080, and in a second tab open HAProxy at 127.0.0.1:8404.
Keep a terminal open in the project folder. Run the experiments once in advance so the numbers are ready.

| # | Time | What you show | What you say |
|---|---|---|---|
| 1 | 1 min | **The welcome screen** (20 s) → login | "AEGIS protects organizations and their networks, without trusting the CDN provider and without relying on a single gateway." |
| 2 | 2 min | **The command center**: the readiness index, the HAProxy → gw-1/gw-2/gw-3 path, attacks, ATT&CK | "Three gateways. gw-1 is active and the other two are standbys. Everything is live." |
| 3 | 2 min | **Organizations → Networks**: the bank and the hospital, their networks and trust levels | "Each organization is fully isolated. The bank's analyst can't see the hospital's data." |
| 4 | 3 min | **Vulnerability scan**: target "Internet Banking Portal" → start the scan → the live terminal → 14 vulnerabilities, score 0 | "The scanner works like an attacker: it found SQLi, XSS, command injection, default credentials, and a leaked .env file." |
| 5 | 1 min | **Automatic fix for everything** → score 100 → open `/p/demo-bank/portal/products?id=1' OR '1'='1` → 403 | "Each vulnerability gets a virtual patch on all three gateways in about a second, and the platform re-scans to prove it. The permanent fix in the code appears next to each vulnerability." |
| 6 | 2 min | **Gateway cluster** → stop gw-1 (or `docker stop aegis-gw-1` in the terminal) → watch HAProxy stats → gw-2 serves and becomes leader, the term goes up | "Detection takes ~2 s, and HAProxy retries the request on the next gateway. Sessions live in PostgreSQL, so I stay logged in. The fencing term prevents split-brain." Then restore gw-1. |
| 7 | 1 min | **Zero-Trust CDN** → tamper with edge-a (body) → verified fetch → served by edge-b with `digest_mismatch` | "A single changed byte is detected through the SHA-256 digest and the Ed25519 signature." |
| 8 | 1 min | **AI agent**: «ما حالة البوابات؟» then «من يهاجمنا الآن؟» + the action log (IP block by the playbook) | "The agent watches around the clock, and sensitive actions need human approval." |
| 9 | 1 min | **Transparency log** → verify integrity → inclusion proof | "No one can edit the log without detection, not even an administrator." |
| 10 | 1 min | **Experiments** → the section 8 metrics table (10/10) → **Reports** → print PDF | "These numbers are measured on the live system, not assumed." |

**If you get a question:** open the **Defense preparation** page, which has answers to all 13 questions in section 9, each linked to the live proof.

### One-command attack demo (recommended)
```bash
make redteam          # or:  aegis redteam   /   python3 scripts/redteam_demo.py
```
Fires 17 real attacks across 8 categories (SQLi, XSS, path traversal, command injection, Log4Shell,
SSRF, SSTI, PHP) at your own AEGIS, shows each one blocked **403**, proves benign traffic still passes
**200**, then shows the SOC agent auto-blocking the attacker and opening an incident — and a 60-request
resilience burst across the 3 gateways. Prints a scorecard and writes `results/redteam-<time>.md`.
Safe to run live: it only targets your own instance and cleans up its own containment afterwards.

### Manual attack commands from Kali (optional)
```bash
curl -i "http://127.0.0.1:8080/p/demo-bank/portal/search?q=<script>alert(1)</script>"
curl -i "http://127.0.0.1:8080/p/demo-bank/portal/download?file=../../etc/passwd"
for i in $(seq 1 12); do curl -s -o /dev/null "http://127.0.0.1:8080/p/demo-bank/portal/products?id=1'"; done
# then: Threats page, Incidents page, and the agent's action log (it blocks your IP for 30 minutes; you can lift the block from the WAF page)
```
