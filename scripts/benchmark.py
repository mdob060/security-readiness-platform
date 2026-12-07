#!/usr/bin/env python3
"""Measure AEGIS and save reproducible evidence under results/.

  python scripts/benchmark.py --url http://127.0.0.1:8080 -n 200
  python scripts/benchmark.py --inprocess -n 200        # no servers needed

Writes results/benchmark-<timestamp>.json, results/scenarios-<timestamp>.json
and a Markdown summary. Report mean, median, P95, n and environment - never a
single headline number.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


async def remote(url: str, n: int) -> tuple[dict, dict]:
    import httpx
    tok_file = ROOT / "keys" / "admin_token"
    headers = {"x-aegis-admin-token": tok_file.read_text().strip()} if tok_file.exists() else {}
    async with httpx.AsyncClient(base_url=url, timeout=600, headers=headers) as c:
        sc = (await c.post("/aegis/lab/scenarios")).json()
        bm = (await c.post("/aegis/lab/benchmark", params={"n": n})).json()
    return sc, bm


async def inprocess(n: int) -> tuple[dict, dict]:
    from tests.topology import build_topology
    topo = build_topology(edge_timeout=0.5)
    sc = await topo.lab.run_scenarios()
    bm = await topo.lab.benchmark(n)
    return sc, bm


def markdown(sc: dict, bm: dict) -> str:
    env = bm["environment"]
    lines = ["# AEGIS measured results", "",
             f"- Generated: {env['timestamp']}  |  Python {env['python']}  |  {env['platform']}",
             f"- Requests per scenario: n = {bm['n_per_scenario']}", "",
             f"## Committee scenarios: {sc['passed']}/{sc['total']} passed", "",
             "| Scenario | Expected | Observed | Pass |", "|---|---|---|---|"]
    for s in sc["scenarios"]:
        exp = "502 fail-closed" if not s["expected"]["ok"] else f"served by {s['expected']['edge']}"
        if s["expected"]["reason"]:
            exp += f" (reject: {s['expected']['reason']})"
        o = s["observed"]
        obs = f"{o['status']} via {o['edge']}" if o["ok"] else "502"
        if o["reasons"]:
            obs += f" ({', '.join(o['reasons'])})"
        lines.append(f"| {s['title']} | {exp} | {obs} | {'PASS' if s['passed'] else 'FAIL'} |")
    lines += ["", "## Latency (ms)", "",
              "| Scenario | n | mean | median | P95 | availability | detection / FPR | failover median |",
              "|---|---|---|---|---|---|---|---|"]
    for k, v in bm["scenarios"].items():
        lat = v["latency_ms"]
        det = v.get("detected") or v.get("false_positives") or "-"
        fo = v.get("failover_ms", {}).get("median", "-")
        lines.append(f"| {k} | {lat['n']} | {lat['mean']} | {lat['median']} | {lat['p95']} | {v['availability']} | {det} | {fo} |")
    b = bm["baseline_unverified_latency_ms"]
    lines += ["", f"Baseline (edge A, no verification): median {b['median']} ms, P95 {b['p95']} ms.",
              f"Median verification overhead: {bm['verification_overhead_ms_median']} ms.", ""]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("-n", type=int, default=100)
    ap.add_argument("--inprocess", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    sc, bm = asyncio.run(inprocess(a.n) if a.inprocess else remote(a.url, a.n))
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out / f"scenarios-{stamp}.json").write_text(json.dumps(sc, indent=2, ensure_ascii=False))
    (out / f"benchmark-{stamp}.json").write_text(json.dumps(bm, indent=2))
    md = markdown(sc, bm)
    (out / f"report-{stamp}.md").write_text(md)
    print(md)
    print(f"[+] saved to {out}/*-{stamp}.*")


if __name__ == "__main__":
    main()
