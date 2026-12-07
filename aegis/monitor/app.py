"""AEGIS independent monitoring service (N nodes, BFT quorum certificates).

In the lab all N nodes run inside one container, so their network paths are
*not* actually independent - this service demonstrates the protocol and its
fault tolerance (Byzantine nodes are simulated), not physical diversity.
In production each node runs in a different network / account / region.
"""
from __future__ import annotations

import asyncio
import contextlib
import random
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI

from aegis import __version__
from aegis.core.bft import Observation, QuorumAggregator, SignedObservation
from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.settings import env_float, env_int, env_str, parse_edges
from aegis.core.signatures import VerificationError, VerificationPolicy, lower_headers, new_nonce, verify_response


class MonitorNode:
    def __init__(self, node_id: str, byzantine: bool = False):
        self.node_id = node_id
        self.key = SigningKey.generate(node_id)
        self.byzantine = byzantine

    async def observe(self, client: httpx.AsyncClient, trust: TrustStore, round_no: int,
                      edge: str, url: str, timeout: float) -> SignedObservation:
        path = "/content/index.html"
        challenge = new_nonce()
        verdict, evidence = "healthy", ""
        try:
            r = await asyncio.wait_for(client.get(url + path, headers={"x-aegis-challenge": challenge}), timeout)
            if r.status_code >= 500:
                verdict, evidence = "unavailable", f"http_{r.status_code}"
            else:
                res = verify_response(trust, method="GET", path=path, status=r.status_code,
                                      headers=lower_headers(r.headers), body=r.content,
                                      policy=VerificationPolicy(expected_nonce=challenge, require_nonce=True))
                evidence = f"kid={res.kid};v={res.version}"
        except VerificationError as exc:
            verdict, evidence = "tampered", exc.code
        except (TimeoutError, httpx.HTTPError) as exc:
            verdict, evidence = "unavailable", type(exc).__name__
        if self.byzantine:  # a lying node: invert the truth, sometimes equivocate
            verdict = {"healthy": "tampered", "tampered": "healthy", "unavailable": "healthy"}[verdict]
            evidence = "byzantine"
        return SignedObservation.create(self.key, Observation(self.node_id, round_no, edge, verdict, evidence))


def create_app(*, edges=None, trust: TrustStore | None = None, transport=None,
               nodes: int | None = None, f: int | None = None, byzantine: int | None = None,
               interval: float | None = None) -> FastAPI:
    edges = edges or parse_edges(env_str("AEGIS_EDGES", "edge-a=http://edge-a:8000,edge-b=http://edge-b:8000"))
    trust = trust or TrustStore.load(Path(env_str("AEGIS_TRUST_STORE", "keys/public/trusted_keys.json")))
    n = nodes or env_int("MONITOR_NODES", 7)
    f = f if f is not None else env_int("MONITOR_F", 2)
    byz = byzantine if byzantine is not None else env_int("MONITOR_BYZANTINE", 2)
    interval = interval or env_float("MONITOR_INTERVAL", 5.0)
    timeout = env_float("MONITOR_TIMEOUT", 2.0)

    members = [MonitorNode(f"node-{i + 1}", byzantine=i >= n - byz) for i in range(n)]
    agg = QuorumAggregator({m.node_id: m.key.public_key for m in members}, f)
    client = httpx.AsyncClient(transport=transport, timeout=10)
    state = {"round": 0, "latest": {}, "history": deque(maxlen=50), "observations": []}

    async def run_round() -> dict:
        state["round"] += 1
        rnd = state["round"]
        results = {}
        all_obs = []
        for name, url in edges:
            votes = await asyncio.gather(*(m.observe(client, trust, rnd, name, url, timeout) for m in members))
            votes = list(votes)
            # Simulated equivocation: one Byzantine node also signs the opposite verdict.
            byz_nodes = [m for m in members if m.byzantine]
            if byz_nodes and random.random() < 0.3:
                m = byz_nodes[0]
                votes.append(SignedObservation.create(m.key, Observation(m.node_id, rnd, name, "unavailable", "equivocation")))
            res = agg.aggregate(rnd, name, votes)
            results[name] = res.as_dict()
            all_obs.extend(v.as_dict() for v in votes)
        snapshot = {"round": rnd, "ts": int(time.time()), "edges": results}
        state["latest"] = snapshot
        state["observations"] = all_obs
        state["history"].appendleft({"round": rnd, "ts": snapshot["ts"],
                                     "verdicts": {k: v["verdict"] for k, v in results.items()}})
        return snapshot

    async def loop():
        while True:
            with contextlib.suppress(Exception):
                await run_round()
            await asyncio.sleep(interval)

    @asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(loop())
        yield
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await client.aclose()

    app = FastAPI(title="AEGIS Monitor (BFT)", version=__version__, lifespan=lifespan)
    app.state.run_round = run_round

    @app.get("/consensus")
    async def consensus():
        return {
            "n": n, "f": f, "quorum": agg.quorum, "byzantine_simulated": byz,
            "model": "permissioned, N>=3f+1, quorum certificate of 2f+1 signed votes",
            "nodes": [{"node_id": m.node_id, "public_key": m.key.public_b64, "byzantine": m.byzantine}
                      for m in members],
            **state["latest"],
            "observations": state["observations"],
            "history": list(state["history"])[:10],
        }

    @app.post("/round")
    async def force_round():
        return await run_round()

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "round": state["round"]}

    return app


def app_factory() -> FastAPI:
    return create_app()
