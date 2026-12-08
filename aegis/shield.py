"""aegis-shield: enforce the platform's decisions in the Linux kernel of a real host.

Runs on the machine you want to protect (or on the Linux box that routes your LAN).
Every few seconds it pulls the policy from the gateway cluster, through HAProxy,
so it follows failover from gw-1 to gw-2 to gw-3:

* every source IP the WAF or the SOC agent blocked  -> dropped in INPUT and FORWARD
* every zero-trust firewall rule (micro-segmentation) -> FORWARD (when the host routes traffic)

It writes ONE nftables table, ``inet aegis_shield``, replaced atomically with
``nft -f``. Nothing else on the host is touched, and ``--cleanup`` removes it.
Everything received is re-validated here (IP/CIDR, port range, action), so even a
compromised API cannot inject arbitrary nft syntax.

    python3 -m aegis.shield --url http://127.0.0.1:8080 --token-file keys/admin_token   # as root
    python3 -m aegis.shield --dry-run     # print the ruleset, change nothing
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

TABLE = "aegis_shield"
log = logging.getLogger("aegis.shield")


def _net(v: str):
    try:
        return ipaddress.ip_network(v.strip(), strict=False)
    except ValueError:
        return None


def build_ruleset(policy: dict, protect_ports: list[int] | None = None) -> tuple[str, int, int]:
    """Policy JSON -> nftables script. Returns (script, n_blocks, n_rules)."""
    v4, v6 = [], []
    for c in policy.get("blocks", []):
        n = _net(str(c))
        if n is None or n.prefixlen == 0:  # never drop the whole internet
            continue
        (v4 if n.version == 4 else v6).append(str(n))
    fwd: list[str] = []
    n_rules = 0
    for r in policy.get("rules", []):
        action = r.get("action")
        proto = r.get("proto", "tcp")
        if action not in ("drop", "accept") or proto not in ("tcp", "udp", "any"):
            continue
        parts = []
        fam = None
        for key, word in (("src", "saddr"), ("dst", "daddr")):
            val = str(r.get(key, "any"))
            if val in ("any", ""):
                continue
            n = _net(val)
            if n is None:
                parts = None
                break
            if fam and fam != n.version:
                parts = None
                break
            fam = n.version
            parts.append(f"{'ip' if n.version == 4 else 'ip6'} {word} {n}")
        if parts is None:
            continue
        port = r.get("port")
        if port is not None:
            if not isinstance(port, int) or not 0 < port < 65536:
                continue
            parts.append(f"{'tcp' if proto == 'any' else proto} dport {port}")
        elif proto != "any":
            parts.append(f"meta l4proto {proto}")
        rid = int(r.get("id", 0))
        fwd.append(f"    {' '.join(parts)} counter {action} comment \"aegis rule {rid}\"")
        n_rules += 1

    def elements(items):
        return f" elements = {{ {', '.join(items)} }}" if items else ""

    lines = [
        f"table inet {TABLE} {{",
        f"  set blocked4 {{ type ipv4_addr; flags interval; auto-merge;{elements(v4)} }}",
        f"  set blocked6 {{ type ipv6_addr; flags interval; auto-merge;{elements(v6)} }}",
        "  chain input {",
        "    type filter hook input priority -10; policy accept;",
        "    iif lo accept",
        "    ip saddr @blocked4 counter drop comment \"aegis: blocked by WAF/SOC\"",
        "    ip6 saddr @blocked6 counter drop comment \"aegis: blocked by WAF/SOC\"",
    ]
    for p in protect_ports or []:
        lines.append(f"    tcp dport {int(p)} ct state new limit rate over 50/second burst 100 packets "
                     f"counter drop comment \"aegis: flood guard\"")
    lines += [
        "  }",
        "  chain forward {",
        "    type filter hook forward priority -10; policy accept;",
        "    ct state established,related accept",
        "    ip saddr @blocked4 counter drop",
        "    ip6 saddr @blocked6 counter drop",
        *fwd,
        "  }",
        "}",
    ]
    # create-if-missing, delete, re-create: one atomic transaction
    script = f"table inet {TABLE}\ndelete table inet {TABLE}\n" + "\n".join(lines) + "\n"
    return script, len(v4) + len(v6), n_rules


class Shield:
    def __init__(self, url: str, token: str, *, dry_run: bool = False, interval: float = 3.0,
                 host: str | None = None, protect_ports: list[int] | None = None):
        self.url = url.rstrip("/")
        self.token = token
        self.dry_run = dry_run
        self.interval = interval
        self.host = host or socket.gethostname()
        self.protect_ports = protect_ports or []
        self.version = ""
        self.report: dict = {}
        self.nft = shutil.which("nft")

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"x-aegis-admin-token": self.token, "content-type": "application/json",
                                              "user-agent": "aegis-shield/3.0"})
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310 - operator-provided URL
            return json.loads(r.read() or b"{}")

    def apply(self, script: str) -> str:
        if self.dry_run:
            print(script)
            return ""
        if not self.nft:
            return "nft binary not found (apt install nftables)"
        r = subprocess.run([self.nft, "-f", "-"], input=script, text=True, capture_output=True, timeout=15)
        return r.stderr.strip()[:400] if r.returncode else ""

    def once(self) -> bool:
        policy = self._call("GET", "/api/firewall/enforce")
        ver = str(policy.get("version", ""))
        if ver == self.version:
            return False
        script, nb, nr = build_ruleset(policy, self.protect_ports)
        err = self.apply(script)
        if not err:
            self.version = ver
            log.info("applied policy %s: %d blocked source(s), %d rule(s)", ver, nb, nr)
        else:
            log.error("nft failed: %s", err)
        self.report = {"host": self.host, "version": ver, "blocks": nb, "rules": nr,
                       "mode": "dry-run" if self.dry_run else "enforce", "error": err}
        self._call("POST", "/api/firewall/shield", self.report)
        return True

    def cleanup(self) -> None:
        if self.nft and not self.dry_run:
            subprocess.run([self.nft, "delete", "table", "inet", TABLE], capture_output=True)
            log.info("removed table inet %s", TABLE)

    def run(self) -> None:
        last_beat = 0.0
        while True:
            try:
                changed = self.once()
                if not changed and self.report and time.time() - last_beat > 15:  # heartbeat for the console
                    self._call("POST", "/api/firewall/shield", self.report)
                    last_beat = time.time()
                elif changed:
                    last_beat = time.time()
            except (urllib.error.URLError, OSError, ValueError) as exc:
                log.warning("platform unreachable (%s) - keeping the last applied policy", exc)
            time.sleep(self.interval)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aegis-shield", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=os.environ.get("AEGIS_URL", "http://127.0.0.1:8080"))
    ap.add_argument("--token-file", default=os.environ.get("AEGIS_ADMIN_TOKEN_FILE", "keys/admin_token"))
    ap.add_argument("--interval", type=float, default=float(os.environ.get("AEGIS_SHIELD_INTERVAL", "3")))
    ap.add_argument("--protect-port", type=int, action="append", default=[],
                    help="add a SYN-flood guard for this local TCP port (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="print the nftables ruleset instead of applying it")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--cleanup", action="store_true", help="remove the aegis_shield table and exit")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s aegis-shield %(levelname)s %(message)s")
    token = os.environ.get("AEGIS_ADMIN_TOKEN", "")
    if not token and os.path.exists(a.token_file):
        token = open(a.token_file).read().strip()
    sh = Shield(a.url, token, dry_run=a.dry_run, interval=a.interval, protect_ports=a.protect_port)
    if a.cleanup:
        sh.cleanup()
        return 0
    if not token:
        print("no admin token: set AEGIS_ADMIN_TOKEN or --token-file", file=sys.stderr)
        return 2
    if not a.dry_run and os.geteuid() != 0:
        print("aegis-shield must run as root to program nftables (or use --dry-run)", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: (sh.cleanup() if os.environ.get("AEGIS_SHIELD_CLEANUP") else None,
                                              sys.exit(0)))
    if a.once or a.dry_run:
        sh.once()
        return 0
    sh.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
