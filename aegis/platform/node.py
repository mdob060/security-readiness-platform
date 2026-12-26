"""One AEGIS gateway node: shared state, cluster membership, leader election, events.

Every node is identical and stateless apart from caches: the database is the
source of truth. The cluster needs at least one healthy node; with three, any
two may fail. HAProxy (or any L4/L7 balancer) health-checks ``/healthz`` and
stops sending traffic to a failed node within ~2 seconds.

Leader election uses a lease row in the database (works on PostgreSQL and
SQLite): the holder renews it every heartbeat; if it stops (crash, network
partition, chaos drill) another node takes over once the lease expires.
Only the leader runs cluster-wide jobs (agent, BFT polling, checkpoints,
failure detection), so they never run twice.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import os
import platform
import secrets
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from aegis import __version__
from aegis.core.crypto import SigningKey, TrustStore
from aegis.core.eventbus import EventBus
from aegis.core.ratelimit import DdosGuard
from aegis.core.alerting import Alert, Notifier
from aegis.core.headers import HeaderPolicy
from aegis.core.honeypot import Honeypot, MITRE_TECHNIQUE as HONEYPOT_MITRE
from aegis.core.botdetect import BotPolicy
from aegis.core.mlops import AnomalyModelRegistry
from aegis.core.mlwaf import PayloadClassifier
from aegis.core.aishield import AIShield
from aegis.core.policy import PolicyEngine, RequestCtx
from aegis.core.siem import SyslogForwarder
from aegis.core.threatfeeds import ThreatIntelAggregator
from aegis.db.models import Event, GatewayNode, Incident, IpBlock, Lease, Organization, ProtectedApp, Setting, Traffic, VirtualPatch
from aegis.db.session import Database
from aegis.platform.translog import SharedLog
from aegis.platform.waf import BlockRule, PatchRule, WafEngine

log = logging.getLogger("aegis.node")


async def acquire_lease(db: Database, name: str, holder: str, priority: int, lease_s: float,
                        may_preempt: bool = True) -> tuple[bool, int, str | None]:
    """Atomically take or renew a lease. Returns (won, term, current_holder).

    The UPDATE is conditional on the term read in the same transaction
    (optimistic concurrency), so two candidates can never both win a round:
    the second UPDATE matches no row. ``term`` is the fencing token.
    """
    now = time.time()
    try:
        async with db.write_lock:
            async with db.sessions() as s, s.begin():
                lease = await s.get(Lease, name)
                if lease is None:
                    s.add(Lease(name=name, holder=holder, priority=priority, expires_at=now + lease_s, term=1))
                    await s.flush()
                    return True, 1, holder
                cond = (Lease.holder == holder) | (Lease.expires_at < now)
                if may_preempt:
                    cond = cond | (Lease.priority > priority)
                changing = lease.holder != holder
                new_term = lease.term + (1 if changing else 0)
                res = await s.execute(
                    update(Lease).where(Lease.name == name).where(Lease.term == lease.term).where(cond)
                    .values(holder=holder, priority=priority, expires_at=now + lease_s, term=new_term))
                if res.rowcount == 1:
                    return True, new_term, holder
                return False, lease.term, lease.holder
    except IntegrityError:  # another candidate inserted the lease first
        return False, 0, None


async def fenced_write(db: Database, name: str, holder: str, term: int) -> bool:
    """A write guarded by the fencing token: accepted only if (holder, term) still own the lease."""
    async with db.write_lock:
        async with db.sessions() as s, s.begin():
            res = await s.execute(update(Lease).where(Lease.name == name).where(Lease.holder == holder)
                                  .where(Lease.term == term).where(Lease.expires_at > time.time())
                                  .values(expires_at=Lease.expires_at))
            return res.rowcount == 1


@dataclass
class Config:
    db_url: str = "sqlite+aiosqlite:///data/aegis.db"
    node_name: str = "gw-1"
    node_url: str = ""
    zone: str = "zone-a"
    node_priority: int = 1  # 1 = active, 2 = first standby, 3 = second standby
    lb_url: str = ""  # entry point (HAProxy) used by the failover experiments
    edges: list[tuple[str, str]] = field(default_factory=list)
    trust: TrustStore | None = None
    audit_key: SigningKey | None = None
    admin_token: str = ""
    lab_mode: bool = True
    origin_admin_url: str = ""
    monitor_url: str = ""
    labapp_url: str = "http://vulnapp:8000"
    branding_path: str | None = None
    initial_password_file: str | None = None
    static_dir: str | None = None
    transport: httpx.AsyncBaseTransport | None = None
    agent_llm: str | None = "env"
    background: bool = True
    heartbeat_s: float = 1.5
    lease_s: float = 5.0
    seed_demo: bool = True
    edge_timeout: float = 2.0
    secure_cookies: bool = False


class Node:
    def __init__(self, cfg: Config, db: Database):
        self.cfg = cfg
        self.name = cfg.node_name
        self.db = db
        self.log = SharedLog(db, cfg.audit_key or SigningKey.generate("aegis-audit"))
        self.waf = WafEngine()
        self.ddos = DdosGuard()
        self.threatfeeds = ThreatIntelAggregator.from_env()
        self.honeypot = Honeypot()
        self.honeypot_enabled = True
        self.honeypot_block_minutes = 60
        self.notifier = Notifier()
        self._alert_tasks: set = set()
        self.header_policy = HeaderPolicy()
        self.siem = SyslogForwarder()
        self.ml_registry = AnomalyModelRegistry()
        self.mlwaf = PayloadClassifier()
        self.mlwaf_enabled = False
        self.mlwaf_mode = "monitor"
        self.aishield = AIShield()
        self.bot_policy = BotPolicy()
        self.policy = PolicyEngine()
        self.ddos_enabled = True
        self.ddos_block_minutes = 15
        self.client = httpx.AsyncClient(transport=cfg.transport, timeout=10, follow_redirects=False)
        self.started = time.time()
        self.chaos = False
        self.is_leader = False
        self.term = 0
        self.healthy_ticks = 0  # consecutive healthy heartbeats ("rise" before pre-empting a standby)
        self.scanner_token = secrets.token_hex(16)
        # JWT signing secret for stateless access tokens. Set AEGIS_JWT_SECRET so
        # every gateway in the cluster shares it; otherwise a per-process secret is
        # used (tokens then verify only on the node that issued them).
        self.jwt_secret = os.getenv("AEGIS_JWT_SECRET") or secrets.token_urlsafe(32)
        self.jwt_ttl = int(os.getenv("AEGIS_JWT_TTL", "3600"))
        # HMAC secret that seals configuration backups (DR). Shared via env across
        # the cluster; falls back to the JWT secret.
        self.backup_secret = os.getenv("AEGIS_BACKUP_SECRET") or self.jwt_secret
        self.tasks: list[asyncio.Task] = []
        self.leader_jobs: list[tuple[float, Callable[[], Awaitable[None]]]] = []
        self._last_job: dict[int, float] = {}
        # policy caches (refreshed every few seconds and after local writes)
        self.orgs: dict[str, Organization] = {}
        self.apps: dict[tuple[str, str], ProtectedApp] = {}
        self.patches: dict[int, list[PatchRule]] = {}
        self.blocks: list[BlockRule] = []
        self._cache_at = 0.0
        # traffic counters (flushed to the DB)
        self.counters: dict[int | None, list[float]] = defaultdict(lambda: [0, 0, 0.0])
        self.totals = {"requests": 0, "blocked": 0}
        self.node_states: dict[str, str] = {}
        self.leader_name: str | None = None
        # real-time fan-out of security events to the live console (WebSocket) stream
        self.bus = EventBus()

    def gateway_url(self, org_slug: str, app_slug: str) -> str:
        """Public path of a protected app on this very node (used by the scanner's 'gateway' route)."""
        return f"{self.cfg.node_url.rstrip('/')}/p/{org_slug}/{app_slug}"

    # ------------------------------------------------------------------ events
    async def emit(self, kind: str, message: str, *, severity: str = "info", org_id: int | None = None,
                   source_ip: str = "", app: str = "", path: str = "", rule: str = "", attack: str = "",
                   data: dict | None = None, audit: bool = False) -> None:
        ev = Event(ts=time.time(), org_id=org_id, kind=kind, severity=severity, gateway=self.name,
                   source_ip=source_ip[:64], app=app[:80], path=path[:300], rule=rule[:80], attack=attack,
                   message=message[:2000], data=data or {})
        try:
            async with self.db.write_lock:
                async with self.db.sessions() as s, s.begin():
                    s.add(ev)
            if audit:
                await self.log.append({"type": "audit", "kind": kind, "org_id": org_id, "gateway": self.name,
                                       "message": message[:300], **({"data": data} if data else {})})
        except Exception as exc:  # never let logging break the request path
            log.warning("emit failed: %s", exc)
        # real-time fan-out to the live console stream (never blocks the request path)
        try:
            self.bus.publish({"ts": ev.ts, "org_id": org_id, "kind": kind, "severity": severity,
                              "gateway": self.name, "source_ip": ev.source_ip, "app": ev.app, "path": ev.path,
                              "rule": ev.rule, "attack": attack, "message": ev.message})
        except Exception:  # pragma: no cover - fan-out is best-effort
            pass
        # outbound alerting (webhook / e-mail) for high-severity events; fire-and-forget
        try:
            if self.notifier.should_fire(severity):
                alert = Alert(kind=kind, severity=severity, title=message[:200], message=message,
                              source_ip=ev.source_ip, org_id=org_id, gateway=self.name, ts=ev.ts)
                task = asyncio.ensure_future(self.notifier.dispatch(alert))
                self._alert_tasks.add(task)
                task.add_done_callback(self._alert_tasks.discard)
        except Exception:  # pragma: no cover - alerting must never break the request path
            pass
        # optional SIEM syslog forwarding (dormant unless configured); fire-and-forget
        try:
            if self.siem.should_forward(severity):
                t = asyncio.ensure_future(asyncio.to_thread(self.siem.forward, ev))
                self._alert_tasks.add(t)
                t.add_done_callback(self._alert_tasks.discard)
        except Exception:  # pragma: no cover - forwarding must never break the request path
            pass

    async def audit(self, actor: str, action: str, **data) -> None:
        await self.log.append({"type": "audit", "actor": actor, "action": action, "gateway": self.name,
                               **{k: v for k, v in data.items() if v is not None}})

    # ------------------------------------------------------------------ caches
    async def refresh_cache(self, force: bool = False) -> None:
        if not force and time.time() - self._cache_at < 1.0:
            return
        async with self.db.sessions() as s:
            orgs = (await s.execute(select(Organization))).scalars().all()
            apps = (await s.execute(select(ProtectedApp))).scalars().all()
            patches = (await s.execute(select(VirtualPatch).where(VirtualPatch.enabled.is_(True)))).scalars().all()
            blocks = (await s.execute(select(IpBlock))).scalars().all()
            ddos_cfg = await s.get(Setting, "ddos")
            hp_cfg = await s.get(Setting, "honeypot")
            alert_cfg = await s.get(Setting, "alerting")
            hdr_cfg = await s.get(Setting, "headers")
            siem_cfg = await s.get(Setting, "siem")
            bots_cfg = await s.get(Setting, "bots")
            policy_cfg = await s.get(Setting, "policy")
            mlwaf_cfg = await s.get(Setting, "mlwaf")
            aishield_cfg = await s.get(Setting, "aishield")
        cfg = (ddos_cfg.value if ddos_cfg else None) or {}
        self.ddos_enabled = bool(cfg.get("enabled", True))
        self.ddos_block_minutes = max(1, int(cfg.get("block_minutes", 15)))
        self.ddos.configure(threshold=cfg.get("threshold"), window=cfg.get("window_s"),
                            cooldown=cfg.get("cooldown_s"))
        hcfg = (hp_cfg.value if hp_cfg else None) or {}
        self.honeypot_enabled = bool(hcfg.get("enabled", True))
        self.honeypot_block_minutes = max(1, int(hcfg.get("block_minutes", 60)))
        self.honeypot.configure(enabled=self.honeypot_enabled, extra=hcfg.get("extra_decoys") or ())
        self.notifier = Notifier.from_config(alert_cfg.value if alert_cfg else None,
                                             client=getattr(self.notifier, "client", None))
        self.header_policy = HeaderPolicy.from_config(hdr_cfg.value if hdr_cfg else None)
        self.siem = SyslogForwarder.from_config(siem_cfg.value if siem_cfg else None)
        self.bot_policy = BotPolicy.from_config(bots_cfg.value if bots_cfg else None)
        self.policy = PolicyEngine.from_config(policy_cfg.value if policy_cfg else None)
        mwc = (mlwaf_cfg.value if mlwaf_cfg else None) or {}
        self.mlwaf_enabled = bool(mwc.get("enabled", False))
        self.mlwaf_mode = mwc.get("mode", "monitor") if mwc.get("mode") in ("monitor", "block") else "monitor"
        if "threshold" in mwc:
            try:
                self.mlwaf.threshold = max(0.5, min(0.99, float(mwc["threshold"])))
            except (TypeError, ValueError):
                pass
        self.aishield = AIShield.from_config(aishield_cfg.value if aishield_cfg else None)
        by_id = {o.id: o for o in orgs}
        self.orgs = {o.slug: o for o in orgs}
        self.apps = {(by_id[a.org_id].slug, a.slug): a for a in apps if a.org_id in by_id}
        pat: dict[int, list[PatchRule]] = defaultdict(list)
        for p in patches:
            if p.app_id is not None:
                pat[p.app_id].append(PatchRule(p.id, p.kind, p.path, p.param))
        self.patches = pat
        rules = []
        for b in blocks:
            with contextlib.suppress(ValueError):
                rules.append(BlockRule(b.id, ipaddress.ip_network(b.cidr, strict=False), b.org_id, b.expires_at))
        self.blocks = rules
        self._cache_at = time.time()

    async def ddos_block(self, ip: str, org_id: int | None, rate: int = 0) -> int | None:
        """Install a short, cluster-wide block for a flooding source IP and record
        it. Idempotent at the data layer: a near-identical active block is reused."""
        try:
            net = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            return None
        now = time.time()
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                existing = (await s.execute(
                    select(IpBlock).where(IpBlock.cidr == str(net), IpBlock.created_by == "ddos-guard")
                    .where((IpBlock.expires_at.is_(None)) | (IpBlock.expires_at > now)))).scalars().first()
                if existing is not None:
                    bid = existing.id
                else:
                    b = IpBlock(org_id=org_id, cidr=str(net),
                                reason=f"auto: DDoS flood ({rate}+ req in {int(self.ddos.window)}s)",
                                expires_at=now + self.ddos_block_minutes * 60, created_by="ddos-guard")
                    s.add(b)
                    await s.flush()
                    bid = b.id
        await self.refresh_cache(force=True)
        await self.emit("block", f"DDoS flood auto-blocked {ip} for {self.ddos_block_minutes}m",
                        severity="high", org_id=org_id, source_ip=ip)
        return bid

    async def honeypot_trip(self, ip: str, org_id: int | None, decoy: str, app: str = "") -> int | None:
        """A source touched a decoy path: block it cluster-wide, record a critical
        threat, and open (or update) a deception incident. Returns the block id."""
        try:
            net = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            net = None
        now = time.time()
        bid = None
        key = f"honeypot:{ip}"
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                if net is not None:
                    existing = (await s.execute(
                        select(IpBlock).where(IpBlock.cidr == str(net), IpBlock.created_by == "honeypot")
                        .where((IpBlock.expires_at.is_(None)) | (IpBlock.expires_at > now)))).scalars().first()
                    if existing is not None:
                        bid = existing.id
                    else:
                        b = IpBlock(org_id=org_id, cidr=str(net),
                                    reason=f"auto: honeypot decoy touched ({decoy})",
                                    expires_at=now + self.honeypot_block_minutes * 60, created_by="honeypot")
                        s.add(b)
                        await s.flush()
                        bid = b.id
                inc = (await s.execute(select(Incident).where(Incident.key == key)
                                       .where(Incident.status != "resolved"))).scalars().first()
                if inc is None:
                    s.add(Incident(org_id=org_id, key=key, kind="deception",
                                   title=f"Honeypot triggered by {ip}", severity="critical",
                                   status="open", attack="recon", opened_at=now, updated_at=now,
                                   timeline=[{"ts": now, "event": f"decoy {decoy} touched", "ip": ip}]))
                else:
                    inc.updated_at = now
                    inc.timeline = (inc.timeline or []) + [{"ts": now, "event": f"decoy {decoy} touched", "ip": ip}]
        await self.refresh_cache(force=True)
        await self.emit("honeypot", f"Honeypot decoy {decoy} touched by {ip} - source blocked for "
                        f"{self.honeypot_block_minutes}m", severity="critical", org_id=org_id,
                        source_ip=ip, app=app, path=decoy, rule="honeypot", attack=HONEYPOT_MITRE,
                        data={"decoy": decoy, "action": "ipblock"}, audit=True)
        return bid

    def count(self, org_id: int | None, blocked: bool, ms: float) -> None:
        c = self.counters[org_id]
        c[0] += 1
        c[1] += 1 if blocked else 0
        c[2] += ms
        self.totals["requests"] += 1
        self.totals["blocked"] += 1 if blocked else 0

    async def flush_traffic(self) -> None:
        if not self.counters:
            return
        snap, self.counters = self.counters, defaultdict(lambda: [0, 0, 0.0])
        now = time.time()
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                for org_id, (req, blk, ms) in snap.items():
                    s.add(Traffic(ts=now, gateway=self.name, org_id=org_id, requests=int(req), blocked=int(blk),
                                  latency_ms=round(ms / req, 2) if req else 0))

    # ------------------------------------------------------------------ cluster
    async def heartbeat(self) -> None:
        now = time.time()
        stats = {"requests": self.totals["requests"], "blocked": self.totals["blocked"],
                 "uptime_s": int(now - self.started), "pid": os.getpid(), "host": platform.node(),
                 "leader": self.is_leader}
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                row = await s.get(GatewayNode, self.name)
                if row is None:
                    s.add(GatewayNode(name=self.name, url=self.cfg.node_url, zone=self.cfg.zone,
                                      priority=self.cfg.node_priority, version=__version__, started_at=self.started, heartbeat_at=now, stats=stats))
                    self.chaos = False
                else:
                    self.chaos = bool(row.chaos)
                    if not self.chaos:  # a node in a chaos drill behaves as crashed: no heartbeat
                        row.heartbeat_at, row.stats, row.version = now, stats, __version__
                        row.url, row.zone, row.priority = self.cfg.node_url, self.cfg.zone, self.cfg.node_priority
                        if row.started_at < self.started - 1:
                            row.started_at = self.started

    async def elect(self) -> None:
        """Lease-based leader election with priority pre-emption and a fencing token.

        * A node may take the lease when it is free/expired, or when the current
          holder has a *lower* priority (gw-1 > gw-2 > gw-3) and this node has
          been healthy for ``rise`` consecutive heartbeats (no flapping).
        * Every change of holder increments ``term`` - the fencing token. A
          deposed leader's renewal (WHERE holder = me) matches no row, so it
          learns it lost leadership on its next heartbeat and stops leader jobs;
          leader-only writes re-check the term (``fenced``) before committing.
        """
        if self.chaos:
            self.is_leader, self.healthy_ticks = False, 0
            return
        self.healthy_ticks += 1
        prio = self.cfg.node_priority
        won, term, holder = await acquire_lease(self.db, "leader", self.name, prio, self.cfg.lease_s,
                                                may_preempt=self.healthy_ticks >= 3)
        became = won and not self.is_leader
        self.is_leader, self.leader_name = won, holder
        if won:
            self.term = term
        if became:
            await self.emit("cluster", f"{self.name} (priority {prio}) is now the ACTIVE leader - term {term}",
                            severity="info", data={"term": term, "priority": prio}, audit=True)

    async def fenced(self) -> bool:
        """True if this node still holds the lease with the same fencing token."""
        async with self.db.sessions() as s:
            lease = await s.get(Lease, "leader")
        return bool(lease and lease.holder == self.name and lease.term == self.term and lease.expires_at > time.time())

    async def cluster(self) -> dict:
        now = time.time()
        async with self.db.sessions() as s:
            nodes = (await s.execute(select(GatewayNode).order_by(GatewayNode.priority, GatewayNode.name))).scalars().all()
            lease = await s.get(Lease, "leader")
        out = []
        for n in nodes:
            age = now - n.heartbeat_at
            # failure detection = missed heartbeats (3 intervals), exactly like a real crash
            status = "healthy" if age < self.cfg.heartbeat_s * 3 else "down"
            out.append({"name": n.name, "url": n.url, "zone": n.zone, "priority": n.priority,
                        "role": "active" if n.priority == min((x.priority for x in nodes), default=1) else "standby",
                        "version": n.version, "status": status, "drill": bool(n.chaos),
                        "heartbeat_age_s": round(age, 1), "started_at": n.started_at,
                        "leader": bool(lease and lease.holder == n.name and lease.expires_at > now),
                        "stats": n.stats or {}})
        healthy = sum(1 for n in out if n["status"] == "healthy")
        serving = next((n["name"] for n in out if n["status"] == "healthy"), None)  # HAProxy: first healthy by priority
        for n in out:
            n["serving"] = n["name"] == serving
        return {"nodes": out, "healthy": healthy, "total": len(out),
                "leader": lease.holder if lease and lease.expires_at > now else None,
                "term": lease.term if lease else 0, "served_by": self.name, "serving": serving,
                "quorum_ok": healthy >= 1, "redundancy": max(healthy - 1, 0)}

    async def detect_failures(self) -> None:
        """Leader job: report node failures and recoveries exactly once."""
        state = await self.cluster()
        for n in state["nodes"]:
            prev = self.node_states.get(n["name"])
            cur = "up" if n["status"] == "healthy" else "down"
            # a node that is already down when this leader takes over (e.g. the old leader itself) counts too
            if (prev is not None and prev != cur) or (prev is None and cur == "down" and n["heartbeat_age_s"] < 30):
                if cur == "down":
                    survivors = [x["name"] for x in state["nodes"] if x["status"] == "healthy"]
                    await self.emit("failover", f"gateway {n['name']} is DOWN ({n['status']}); traffic is served by "
                                    f"{', '.join(survivors) or 'nobody'}", severity="high",
                                    data={"node": n["name"], "survivors": survivors}, audit=True)
                else:
                    await self.emit("failover", f"gateway {n['name']} recovered and rejoined the cluster",
                                    severity="info", data={"node": n["name"]}, audit=True)
            self.node_states[n["name"]] = cur

    async def set_chaos(self, node: str, on: bool) -> bool:
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                res = await s.execute(update(GatewayNode).where(GatewayNode.name == node).values(chaos=on))
                if on:
                    await s.execute(update(Lease).where(Lease.name == "leader").where(Lease.holder == node)
                                    .values(expires_at=0))
        if node == self.name:
            self.chaos = on
            if on:
                self.is_leader = False
        return res.rowcount == 1

    async def prune(self) -> None:
        cutoff = time.time() - 7 * 86400
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                await s.execute(delete(Traffic).where(Traffic.ts < cutoff))
                await s.execute(delete(Event).where(Event.ts < cutoff))
                await s.execute(delete(GatewayNode).where(GatewayNode.heartbeat_at < time.time() - 86400))
                await s.execute(delete(IpBlock).where(IpBlock.expires_at.is_not(None))
                                .where(IpBlock.expires_at < time.time()))

    def every(self, seconds: float, job: Callable[[], Awaitable[None]]) -> None:
        self.leader_jobs.append((seconds, job))

    async def tick(self) -> None:
        """One heartbeat cycle (also called directly by tests)."""
        await self.heartbeat()
        await self.elect()
        await self.refresh_cache()
        if not self.chaos:
            await self.flush_traffic()
        if self.is_leader:
            now = time.monotonic()
            for i, (period, job) in enumerate(self.leader_jobs):
                if now - self._last_job.get(i, 0) >= period:
                    self._last_job[i] = now
                    try:
                        await job()
                    except Exception as exc:
                        log.exception("leader job failed: %s", exc)

    async def run(self) -> None:
        while True:
            try:
                await self.tick()
            except Exception as exc:
                log.warning("cluster tick failed: %s", exc)
            await asyncio.sleep(self.cfg.heartbeat_s)

    def start(self) -> None:
        self.tasks.append(asyncio.create_task(self.run()))

    async def stop(self) -> None:
        for t in self.tasks:
            t.cancel()
        for t in self.tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await t
        await self.client.aclose()
