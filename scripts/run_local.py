#!/usr/bin/env python3
"""Run the whole AEGIS topology locally WITHOUT Docker (one process per service).

    python scripts/run_local.py            # gateway on http://127.0.0.1:8080
    python scripts/run_local.py --port 8081

Ports: origin 9100, edge-a 9101, edge-b 9102, monitor 9103 (all bound to 127.0.0.1).
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--base", type=int, default=9100)
    args = ap.parse_args()
    if not (ROOT / "keys/public/trusted_keys.json").exists():
        subprocess.check_call([sys.executable, str(ROOT / "scripts/generate_keys.py")], cwd=ROOT)
    token = (ROOT / "keys/admin_token").read_text().strip()
    b = args.base
    edges = f"edge-a=http://127.0.0.1:{b + 1},edge-b=http://127.0.0.1:{b + 2}"
    common = {**os.environ, "PYTHONPATH": str(ROOT), "AEGIS_ADMIN_TOKEN": token}
    services = [
        ("origin", "aegis.origin.app:app_factory", b, {"AEGIS_KEY_DIR": "keys/private", "AEGIS_STATE_DIR": "data/origin"}),
        ("edge-a", "aegis.edge.app:app_factory", b + 1, {"EDGE_NAME": "edge-a", "ORIGIN_URL": f"http://127.0.0.1:{b}"}),
        ("edge-b", "aegis.edge.app:app_factory", b + 2, {"EDGE_NAME": "edge-b", "ORIGIN_URL": f"http://127.0.0.1:{b}"}),
        ("monitor", "aegis.monitor.app:app_factory", b + 3, {"AEGIS_EDGES": edges}),
        ("gateway", "aegis.gateway.app:app_factory", args.port, {
            "AEGIS_EDGES": edges, "ORIGIN_ADMIN_URL": f"http://127.0.0.1:{b}",
            "MONITOR_URL": f"http://127.0.0.1:{b + 3}", "AEGIS_LAB_MODE": "true"}),
    ]
    procs = []
    for name, target, port, env in services:
        cmd = [sys.executable, "-m", "uvicorn", "--factory", target, "--host", "127.0.0.1",
               "--port", str(port), "--log-level", "warning"]
        procs.append((name, subprocess.Popen(cmd, cwd=ROOT, env={**common, **env})))
        print(f"[+] {name:8} http://127.0.0.1:{port}")
        time.sleep(0.4)
    print(f"\nDashboard: http://127.0.0.1:{args.port}/   (Ctrl-C to stop)")

    def stop(*_):
        for _, p in procs:
            p.terminate()
        for _, p in procs:
            p.wait(timeout=10)
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        for name, p in procs:
            if p.poll() is not None:
                print(f"[!] {name} exited with {p.returncode}; stopping")
                stop()
        time.sleep(1)


if __name__ == "__main__":
    main()
