#!/usr/bin/env python3
"""Run the whole AEGIS v4 topology locally WITHOUT Docker (one process per service).

    python3 scripts/run_local.py               # platform on http://127.0.0.1:8080
    python3 scripts/run_local.py --gateways 3 --port 8080

Ports (all bound to 127.0.0.1):
    8080  load balancer (HAProxy if installed, else the built-in failover balancer)
    8081+ gateway nodes gw-1, gw-2, gw-3 (priority 1, 2, 3)
    9100 origin · 9101 edge-a · 9102 edge-b · 9103 BFT monitor · 9104 vulnerable demo app
State is a shared SQLite file (data/aegis.db); Docker uses PostgreSQL instead.
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--gateways", type=int, default=3)
    ap.add_argument("--base", type=int, default=9100)
    ap.add_argument("--db", default="sqlite+aiosqlite:///data/aegis.db")
    args = ap.parse_args()
    if not (ROOT / "keys/public/trusted_keys.json").exists():
        subprocess.check_call([sys.executable, str(ROOT / "scripts/generate_keys.py")], cwd=ROOT)
    (ROOT / "data" / "origin").mkdir(parents=True, exist_ok=True)
    token = (ROOT / "keys/admin_token").read_text().strip()
    b = args.base
    edges = f"edge-a=http://127.0.0.1:{b + 1},edge-b=http://127.0.0.1:{b + 2}"
    common = {**os.environ, "PYTHONPATH": str(ROOT), "AEGIS_ADMIN_TOKEN": token,
              "AEGIS_TRUST_STORE": "keys/public/trusted_keys.json"}
    services = [
        ("origin", "aegis.origin.app:app_factory", b, {"AEGIS_KEY_DIR": "keys/private", "AEGIS_STATE_DIR": "data/origin"}),
        ("edge-a", "aegis.edge.app:app_factory", b + 1, {"EDGE_NAME": "edge-a", "ORIGIN_URL": f"http://127.0.0.1:{b}"}),
        ("edge-b", "aegis.edge.app:app_factory", b + 2, {"EDGE_NAME": "edge-b", "ORIGIN_URL": f"http://127.0.0.1:{b}"}),
        ("monitor", "aegis.monitor.app:app_factory", b + 3, {"AEGIS_EDGES": edges}),
        ("vulnapp", "aegis.labapp.app:app_factory", b + 4, {}),
    ]
    gws = []
    for i in range(1, args.gateways + 1):
        port = args.port + i
        gws.append((f"gw-{i}", f"http://127.0.0.1:{port}"))
        services.append((f"gw-{i}", "aegis.platform.app:app_factory", port, {
            "AEGIS_DB_URL": args.db, "AEGIS_NODE_NAME": f"gw-{i}", "AEGIS_NODE_URL": f"http://127.0.0.1:{port}",
            "AEGIS_NODE_PRIORITY": str(i), "AEGIS_ZONE": f"zone-{'abc'[(i - 1) % 3]}",
            "AEGIS_LB_URL": f"http://127.0.0.1:{args.port}", "AEGIS_EDGES": edges,
            "ORIGIN_ADMIN_URL": f"http://127.0.0.1:{b}", "MONITOR_URL": f"http://127.0.0.1:{b + 3}",
            "AEGIS_LABAPP_URL": f"http://127.0.0.1:{b + 4}", "AEGIS_LAB_MODE": "true"}))

    procs: list[tuple[str, subprocess.Popen]] = []

    def spawn(name, cmd, env=None):
        procs.append((name, subprocess.Popen(cmd, cwd=ROOT, env={**common, **(env or {})})))

    for name, target, port, env in services:
        spawn(name, [sys.executable, "-m", "uvicorn", "--factory", target, "--host", "127.0.0.1",
                     "--port", str(port), "--log-level", "warning"], env)
        print(f"[+] {name:8} http://127.0.0.1:{port}")
        time.sleep(1.2 if name == "gw-1" else 0.3)  # gw-1 creates the schema and seeds the demo first

    haproxy = shutil.which("haproxy")
    if haproxy:
        cfg = (ROOT / "deploy/haproxy.cfg").read_text()
        cfg = "\n".join(ln for ln in cfg.splitlines()
                        if not ln.startswith(("resolvers docker", "    nameserver dns", "    hold ")))
        cfg = cfg.replace(" resolvers docker init-addr last,libc,none", "").replace("bind :8080", f"bind 127.0.0.1:{args.port}")
        cfg = cfg.replace("bind :8090", "bind 127.0.0.1:8090")
        cfg = cfg.replace("bind :8404", "bind 127.0.0.1:8404")
        for i in range(1, 4):
            cfg = cfg.replace(f"gw-{i}:8000 check", f"127.0.0.1:{args.port + i} check")
        for i in range(args.gateways + 1, 4):
            cfg = "\n".join(ln for ln in cfg.splitlines() if f"server gw-{i} " not in ln)
        tmp = Path(tempfile.gettempdir()) / "aegis-haproxy.cfg"
        tmp.write_text(cfg + "\n")
        spawn("haproxy", [haproxy, "-db", "-f", str(tmp)])
        print(f"[+] haproxy  http://127.0.0.1:{args.port}  (stats http://127.0.0.1:8404)")
    else:
        spawn("lb", [sys.executable, "-m", "uvicorn", "--factory", "aegis.platform.lb:app_factory",
                     "--host", "127.0.0.1", "--port", str(args.port), "--log-level", "warning"],
              {"AEGIS_LB_BACKENDS": ",".join(f"{n}={u}" for n, u in gws)})
        print(f"[+] lb       http://127.0.0.1:{args.port}  (built-in failover balancer; install haproxy for the real one)")
    pw = ROOT / "data/initial_admin_password.txt"
    time.sleep(1.5)
    print(f"\nConsole: http://127.0.0.1:{args.port}/   user: admin   password: "
          f"{pw.read_text().strip() if pw.exists() else '(see ' + str(pw) + ')'}   (Ctrl-C to stop)")

    def stop(*_):
        for _, p in procs:
            p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        for name, p in procs:
            if p.poll() is not None and not name.startswith("gw-"):
                print(f"[!] {name} exited with {p.returncode}; stopping")
                stop()
        time.sleep(1)


if __name__ == "__main__":
    main()
