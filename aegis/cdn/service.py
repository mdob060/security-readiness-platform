"""Zero-trust Multi-CDN service of a gateway node.

Wraps the verification engine (:mod:`aegis.cdn.gateway`) so that its accept /
reject decisions land in the cluster-wide transparency log, and exposes the
lab controller (attack scenarios, benchmark, canary deploys).
"""
from __future__ import annotations

import time

import httpx

from aegis.cdn.gateway import Gateway
from aegis.cdn.lab import LabController
from aegis.core.crypto import TrustStore
from aegis.platform.translog import SharedLog


class BufferedLog:
    """Synchronous facade expected by the engine; entries are flushed to the shared log."""

    def __init__(self, shared: SharedLog):
        self.shared = shared
        self.pending: list[dict] = []
        self.integrity_ok = True
        self.integrity_detail = "cluster log (database)"

    def append(self, entry: dict) -> int:
        self.pending.append(entry)
        return -1

    @property
    def size(self) -> int:
        return self.shared.size + len(self.pending)

    async def flush(self) -> list[int]:
        batch, self.pending = self.pending, []
        return await self.shared.append_many(batch) if batch else []


class CdnService:
    def __init__(self, node, edges: list[tuple[str, str]], trust: TrustStore | None, *,
                 admin_token: str, origin_admin_url: str, monitor_url: str, edge_timeout: float):
        self.node = node
        self.enabled = bool(edges and trust)
        self.monitor_url = monitor_url.rstrip("/") if monitor_url else ""
        self.blog = BufferedLog(node.log)
        self.consensus: dict = {}
        if not self.enabled:
            self.gw = None
            self.lab = None
            return
        self.gw = Gateway(edges, trust, node.client, self.blog, edge_timeout=edge_timeout)
        self.lab = LabController(self.gw, node.client, admin_token, origin_admin_url)

    async def fetch(self, path: str, *, query: str = "", headers: dict | None = None, **kw):
        out = self.gw.fetch(path, query=query, client_headers=headers, **kw)
        out = await out
        idx = await self.blog.flush()
        if idx and out.ok:
            out.log_index = idx[-1]
        return out

    async def flush(self) -> None:
        await self.blog.flush()

    async def poll_monitor(self) -> None:
        """Leader job: pull the BFT quorum verdicts and feed them to edge ranking."""
        if not self.enabled or not self.monitor_url:
            return
        try:
            r = await self.node.client.get(self.monitor_url + "/consensus", timeout=3)
            data = r.json()
        except (httpx.HTTPError, ValueError):
            return
        self.consensus = data
        prev = dict(self.gw.monitor_verdicts)
        for edge, res in (data.get("edges") or {}).items():
            self.gw.monitor_verdicts[edge] = res.get("verdict")
            if res.get("verdict") == "tampered" and prev.get(edge) != "tampered":
                await self.node.emit("bft", f"BFT quorum certificate: edge {edge} is TAMPERING "
                                     f"({res.get('votes_for', '?')} signed votes)", severity="critical",
                                     attack="T1565.002", data={"edge": edge, "round": data.get("round")}, audit=True)

    def status(self) -> dict:
        if not self.enabled:
            return {"enabled": False}
        st = self.gw.status()
        st["enabled"] = True
        st["log"] = {"size": self.node.log.size}
        st["events"] = list(self.gw.events)[:30]
        st["consensus_round"] = self.consensus.get("round")
        st["ts"] = time.time()
        return st
