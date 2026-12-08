"""Platform services shared by the API, the agent and the leader jobs."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from pathlib import Path

from sqlalchemy import func, select

from aegis.db.models import Asset, Event, Finding, Incident, Network, Organization, ProtectedApp, Scan, Traffic, User
from aegis.platform.scanner import TARGET_MODELS, ScanRunner, remediate
from aegis.platform.security import generate_password, hash_password

log = logging.getLogger("aegis.platform")


class Platform:
    def __init__(self, node, cdn):
        self.node, self.cdn = node, cdn
        self.db = node.db
        self.tasks: set[asyncio.Task] = set()
        self.experiments = None  # ExperimentRunner while running

    def spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self.tasks.add(t)
        t.add_done_callback(self.tasks.discard)
        return t

    # ------------------------------------------------------------------ overview
    async def overview(self, org_id: int | None) -> dict:
        now = time.time()
        day = now - 86400

        def scope(q, col):
            return q if org_id is None else q.where(col == org_id)
        async with self.db.sessions() as s:
            req, blk = (await s.execute(scope(select(func.coalesce(func.sum(Traffic.requests), 0),
                                                     func.coalesce(func.sum(Traffic.blocked), 0))
                                              .where(Traffic.ts > day), Traffic.org_id))).one()
            open_inc = await s.scalar(scope(select(func.count(Incident.id)).where(Incident.status != "resolved"),
                                            Incident.org_id))
            sev_rows = (await s.execute(scope(select(Finding.severity, func.count(Finding.id))
                                              .where(Finding.status == "open").group_by(Finding.severity),
                                              Finding.org_id))).all()
            shielded = await s.scalar(scope(select(func.count(Finding.id))
                                            .where(Finding.status.in_(("patched", "mitigated", "fixed"))),
                                            Finding.org_id))
            n_orgs = await s.scalar(scope(select(func.count(Organization.id)), Organization.id))
            n_apps = await s.scalar(scope(select(func.count(ProtectedApp.id)), ProtectedApp.org_id))
            n_assets = await s.scalar(scope(select(func.count(Asset.id)), Asset.org_id))
            n_nets = await s.scalar(scope(select(func.count(Network.id)), Network.org_id))
            attacks = (await s.execute(scope(select(Event.rule, Event.attack, func.count(Event.id))
                                             .where(Event.kind == "waf", Event.ts > day)
                                             .group_by(Event.rule, Event.attack)
                                             .order_by(func.count(Event.id).desc()).limit(8), Event.org_id))).all()
            top_ips = (await s.execute(scope(select(Event.source_ip, func.count(Event.id))
                                             .where(Event.kind == "waf", Event.ts > day)
                                             .group_by(Event.source_ip).order_by(func.count(Event.id).desc())
                                             .limit(6), Event.org_id))).all()
            last_scan = await s.scalar(scope(select(Scan).where(Scan.status == "done")
                                             .order_by(Scan.id.desc()).limit(1), Scan.org_id))
        cluster = await self.node.cluster()
        sev = {k: v for k, v in sev_rows}
        open_findings = sum(sev.values())
        posture = max(0, 100 - sev.get("critical", 0) * 15 - sev.get("high", 0) * 8 - sev.get("medium", 0) * 3
                      - sev.get("low", 0) - (0 if cluster["healthy"] >= 2 else 15) - min(int(open_inc or 0) * 4, 20))
        return {
            "kpis": {"requests_24h": int(req or 0), "blocked_24h": int(blk or 0), "open_incidents": int(open_inc or 0),
                     "open_findings": open_findings, "shielded_findings": int(shielded or 0),
                     "findings_by_severity": sev, "organizations": int(n_orgs or 0), "apps": int(n_apps or 0),
                     "assets": int(n_assets or 0), "networks": int(n_nets or 0),
                     "gateways_healthy": cluster["healthy"], "gateways_total": cluster["total"],
                     "posture_score": posture, "last_scan_score": last_scan.score if last_scan else None},
            "top_attacks": [{"rule": r, "attack": a, "count": c} for r, a, c in attacks],
            "top_sources": [{"ip": ip, "count": c} for ip, c in top_ips],
            "cluster": cluster,
        }

    async def traffic_series(self, org_id: int | None, minutes: int = 30, bucket: int = 30) -> list[dict]:
        since = time.time() - minutes * 60
        async with self.db.sessions() as s:
            q = select(Traffic).where(Traffic.ts > since)
            if org_id is not None:
                q = q.where(Traffic.org_id == org_id)
            rows = (await s.execute(q)).scalars().all()
        series: dict[int, dict] = {}
        start = int(since // bucket * bucket)
        for t in range(start, int(time.time()) + 1, bucket):
            series[t] = {"t": t, "requests": 0, "blocked": 0, "lat_sum": 0.0, "lat_n": 0, "by_gateway": {}}
        for r in rows:
            b = series.get(int(r.ts // bucket * bucket))
            if b is None:
                continue
            b["requests"] += r.requests
            b["blocked"] += r.blocked
            if r.requests:
                b["lat_sum"] += r.latency_ms * r.requests
                b["lat_n"] += r.requests
            b["by_gateway"][r.gateway] = b["by_gateway"].get(r.gateway, 0) + r.requests
        out = []
        for b in series.values():
            out.append({"t": b["t"], "requests": b["requests"], "blocked": b["blocked"],
                        "latency_ms": round(b["lat_sum"] / b["lat_n"], 2) if b["lat_n"] else 0,
                        "by_gateway": b["by_gateway"]})
        return out

    # ------------------------------------------------------------------ scans
    async def start_scan(self, org_id: int, target_type: str, target_id: int, route: str, actor: str) -> int:
        async with self.db.sessions() as s:
            obj = await s.get(TARGET_MODELS[target_type], target_id)
            if obj is None or obj.org_id != org_id:
                raise LookupError("target not in this organization")
            where = {"app": lambda o: "/p/…/" + o.slug, "asset": lambda o: o.host,
                     "network": lambda o: o.cidr}[target_type](obj)
            label = f"{obj.name} ({where})"
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                sc = Scan(org_id=org_id, target_type=target_type, target_id=target_id, target_label=label,
                          route=route if target_type == "app" else "direct", status="queued", requested_by=actor)
                s.add(sc)
                await s.flush()
                sid = sc.id
        await self.node.audit(actor, "scan_start", scan=sid, target=label, route=route)
        self.spawn(ScanRunner(self.node, sid).run())
        return sid

    async def wait_scan(self, sid: int, timeout: float = 120) -> Scan:
        t0 = time.time()
        while time.time() - t0 < timeout:
            async with self.db.sessions() as s:
                sc = await s.get(Scan, sid)
            if sc.status in ("done", "failed"):
                return sc
            await asyncio.sleep(0.2)
        return sc

    async def autofix(self, finding_ids: list[int], actor: str, verify: bool = True) -> dict:
        """Strix-style loop: shield every finding, then re-scan through the gateway to verify."""
        done = await remediate(self.node, finding_ids, actor)
        out = {"patched": len(done), "patches": done, "verified": 0, "rescans": []}
        if not (done and verify):
            return out
        targets = {(d["target_type"], d["target_id"]) for d in done}
        async with self.db.sessions() as s:
            org_of = {}
            for tt, tid in targets:
                obj = await s.get(ProtectedApp if tt == "app" else Asset, tid)
                org_of[(tt, tid)] = obj.org_id
        for (tt, tid) in targets:
            sid = await self.start_scan(org_of[(tt, tid)], tt, tid, "gateway", actor + " (verify)")
            sc = await self.wait_scan(sid)
            out["rescans"].append({"scan_id": sid, "score": sc.score})
        async with self.db.sessions() as s:
            rows = (await s.execute(select(Finding).where(Finding.id.in_(finding_ids)))).scalars().all()
        out["verified"] = sum(1 for f in rows if f.status in ("mitigated", "fixed"))
        out["still_open"] = [f.id for f in rows if f.status in ("open", "patched") and f.target_type == "app"]
        await self.node.emit("patch", f"{out['patched']} virtual patch(es) applied, {out['verified']} verified by "
                             "re-scan", severity="info", org_id=next(iter(org_of.values()), None),
                             data={"patched": out["patched"], "verified": out["verified"]}, audit=True)
        return out

    async def fail_stale_scans(self) -> None:
        from sqlalchemy import update
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                await s.execute(update(Scan).where(Scan.status.in_(("queued", "running")))
                                .where(Scan.started_at < time.time() - 900).values(status="failed"))

    # ------------------------------------------------------------------ experiments
    async def run_experiments_bg(self, actor: str, n: int = 30) -> dict:
        from aegis.platform.experiments import ExperimentRunner
        if not self.cdn.enabled:
            return {"error": "CDN plane disabled"}
        if self.experiments and self.experiments.running:
            return {"status": "already running"}
        self.experiments = ExperimentRunner(self.node, self.cdn, n=n)
        await self.node.audit(actor, "experiments_start", n=n)
        self.spawn(self.experiments.run())
        return {"status": "started", "n": n}

    # ------------------------------------------------------------------ bootstrap
    async def ensure_admin(self, password_file: str | None) -> str | None:
        async with self.db.sessions() as s:
            if await s.scalar(select(func.count(User.id))):
                return None
        pw = generate_password()
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                if await s.scalar(select(func.count(User.id))):
                    return None
                s.add(User(username="admin", display_name="Platform Administrator", password_hash=hash_password(pw),
                           role="superadmin", org_id=None))
        if password_file:
            with contextlib.suppress(OSError):
                p = Path(password_file)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(pw + "\n")
                p.chmod(0o600)
        log.warning("initial superadmin created: user 'admin' password '%s'", pw)
        return pw

    async def seed_demo(self, labapp_url: str) -> bool:
        """Two demo tenants with networks, assets and a protected (vulnerable) app each."""
        async with self.db.sessions() as s:
            if await s.scalar(select(func.count(Organization.id))):
                return False
        demo = [
            ("demo-bank", "Demo National Bank", "finance", "#22d3ee",
             [("HQ Core LAN", "10.10.0.0/16", "lan", "Head office", 3), ("DMZ", "172.16.10.0/24", "dmz", "Data center", 1),
              ("Branch WAN", "10.20.0.0/16", "wan", "Branches", 2), ("Cloud VPC", "10.50.0.0/20", "cloud", "Cloud", 2)],
             [("Internet banking portal", "vulnapp", "app", "Linux", 5, 1), ("Core banking DB", "postgres", "db", "Linux", 5, 0),
              ("Edge CDN A", "edge-a", "server", "Linux", 3, 1), ("Signing origin", "origin", "server", "Linux", 5, 0)],
             ("portal", "Internet Banking Portal")),
            ("city-hospital", "City Hospital", "healthcare", "#a78bfa",
             [("Clinical LAN", "10.30.0.0/16", "lan", "Main building", 3), ("Medical IoT (OT)", "10.31.0.0/22", "ot", "Wards", 3),
              ("Guest Wi-Fi", "192.168.50.0/24", "guest", "Lobby", 0)],
             [("Patient portal", "vulnapp", "app", "Linux", 4, 0), ("PACS imaging server", "edge-b", "server", "Linux", 4, 0)],
             ("patients", "Patient Portal")),
        ]
        async with self.db.write_lock:
            async with self.db.sessions() as s, s.begin():
                for slug, name, sector, color, nets, assets, (app_slug, app_name) in demo:
                    org = Organization(slug=slug, name=name, sector=sector, color=color, waf_mode="monitor",
                                       country="")
                    s.add(org)
                    await s.flush()
                    nobjs = []
                    for nname, cidr, kind, site, trust in nets:
                        n = Network(org_id=org.id, name=nname, cidr=cidr, kind=kind, site=site, trust_level=trust)
                        s.add(n)
                        nobjs.append(n)
                    await s.flush()
                    for aname, host, kind, os_, crit, net_i in assets:
                        s.add(Asset(org_id=org.id, network_id=nobjs[net_i].id, name=aname, host=host, kind=kind,
                                    os=os_, criticality=crit))
                    s.add(ProtectedApp(org_id=org.id, slug=app_slug, name=app_name, upstream=labapp_url,
                                       waf_mode="inherit", rate_limit=600))
        await self.node.refresh_cache(force=True)
        return True
