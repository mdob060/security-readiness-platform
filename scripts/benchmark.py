#!/usr/bin/env python3
"""Run the 10 experiments (section 7) and export the metrics table (section 8) to results/.

    python3 scripts/benchmark.py                  # against the running platform (http://127.0.0.1:8080)
    python3 scripts/benchmark.py --inprocess      # no servers: the whole lab inside this process
    python3 scripts/benchmark.py -n 50 --url http://127.0.0.1:8080

Writes results/experiments-<time>.json and results/report-<time>.md (paste the table into the thesis).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

METRICS = [
    ("gateway_failure_detection_ms", "Gateway failure detection time", "ms"),
    ("gateway_failover_ms", "Gateway failover time", "ms"),
    ("cdn_failover_ms_median", "CDN edge failover time (median)", "ms"),
    ("latency_verified_ms_median", "Latency with verification (median)", "ms"),
    ("latency_unverified_ms_median", "Latency without verification (median)", "ms"),
    ("verification_overhead_ms", "Verification overhead", "ms"),
    ("throughput_rps", "Throughput", "req/s"),
    ("tamper_detection_rate", "Tamper detection rate", "%"),
    ("invalid_signature_rejection_rate", "Invalid signature rejection rate", "%"),
    ("false_positive_rate", "False-positive rate", "%"),
    ("continuity_cdn_failure", "Service continuity - CDN failure", "%"),
    ("continuity_gateway_failure", "Service continuity - gateway failure", "%"),
    ("continuity_multi_failure", "Service continuity - multiple failures", "%"),
    ("split_brain_rounds_single_leader", "Election rounds with a single leader", ""),
]


async def run(c, n: int) -> dict:
    r = await c.post("/api/experiments/run", params={"n": n})
    r.raise_for_status()
    await asyncio.sleep(1)
    started = time.time()
    while True:
        e = (await c.get("/api/experiments")).json()
        last = e.get("last")
        if last and last["ts"] > started - 5 and not e.get("live"):
            return last
        await asyncio.sleep(1)


def fmt(v, unit):
    if v is None:
        return "-"
    if unit == "%" and isinstance(v, (int, float)):
        return f"{v * 100:.2f} %"
    return f"{v} {unit}".strip()


def save(report: dict) -> None:
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out / f"experiments-{stamp}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    lines = [f"# AEGIS experiments - {report['passed']}/{report['total']} passed", "",
             f"n = {report['n']} per experiment, duration {report['duration_s']} s, {report['environment']}", "",
             "| ID | Experiment | Result | Detail |", "|---|---|---|---|"]
    lines += [f"| {r['id']} | {r['title_en']} | {'PASS' if r['passed'] else 'FAIL'} | {r['detail']} |"
              for r in report["results"]]
    lines += ["", "| Metric | Value |", "|---|---|"]
    lines += [f"| {label} | {fmt(report['summary'].get(k), unit)} |" for k, label, unit in METRICS]
    md = out / f"report-{stamp}.md"
    md.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\n[+] saved {md}")


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", type=int, default=30)
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--inprocess", action="store_true")
    args = ap.parse_args()
    import httpx
    if args.inprocess:
        from tests.topology import lab
        with tempfile.TemporaryDirectory() as d:
            async with lab(Path(d), n=3, background=True) as L:
                c = await L.login()
                save(await run(c, args.n))
        return
    tok = (ROOT / "keys/admin_token")
    headers = {"x-aegis-admin-token": tok.read_text().strip()} if tok.exists() else {}
    async with httpx.AsyncClient(base_url=args.url, headers=headers, timeout=60) as c:
        save(await run(c, args.n))


if __name__ == "__main__":
    asyncio.run(main())
