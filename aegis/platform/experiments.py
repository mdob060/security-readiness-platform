"""Resilience & security experiments (the test plan of the project discussion, section 7).

Each experiment injects a real fault into the running lab, measures what
happens and restores the system. The summary maps directly to the metrics the
final report must show (section 8): failure-detection time, failover time,
latency with/without verification, throughput, tamper-detection rate, false
positive rate, invalid-signature rejection rate and service continuity.

All numbers are measured on the machine running the lab and are reported with
n, median and P95 - never invented.
"""
from __future__ import annotations

import asyncio
import contextlib
import resource
import time

import httpx

from aegis.cdn.gateway import ACCEPTED, SECURITY
from aegis.cdn.lab import environment, stats
from aegis.db.models import LogEntry, Setting
from aegis.db.session import Database
from aegis.platform.node import acquire_lease, fenced_write
from aegis.platform.translog import SharedLog

PAGE = "/content/index.html"


def _rss_mb() -> float:
    with contextlib.suppress(OSError, ValueError):
        for line in open("/proc/self/status"):
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


class ExperimentRunner:
    def __init__(self, node, cdn, *, n: int = 30):
        self.node = node
        self.cdn = cdn
        self.n = max(5, min(n, 500))
        self.lines: list[dict] = []
        self.results: list[dict] = []
        self.running = False
        self.started = 0.0

    # ------------------------------------------------------------------ helpers
    def say(self, text: str, kind: str = "info") -> None:
        self.lines.append({"t": round(time.time(), 2), "kind": kind, "text": text})

    def record(self, eid: str, title_en: str, title_ar: str, passed: bool, metrics: dict, detail: str) -> None:
        self.results.append({"id": eid, "title_en": title_en, "title_ar": title_ar, "passed": passed,
                             "metrics": metrics, "detail": detail})
        self.say(f"{'✓' if passed else '✗'} {eid} {title_en}: {detail}", "ok" if passed else "found")

    async def fetch_many(self, n: int) -> list:
        outs = []
        for _ in range(n):
            outs.append(await self.cdn.gw.fetch(PAGE, use_breaker=False, record=False))
        await self.cdn.flush()
        return outs

    async def entry_probe(self) -> tuple[bool, str]:
        """One request through the public entry point (HAProxy) or, without it, priority failover."""
        if self.node.cfg.lb_url:
            try:
                r = await self.node.client.get(self.node.cfg.lb_url.rstrip("/") + "/api/cluster/ping", timeout=2)
                return r.status_code == 200, r.json().get("node", "?") if r.status_code == 200 else "-"
            except (httpx.HTTPError, ValueError):
                return False, "-"
        # no balancer configured (tests/dev): emulate HAProxy's priority order using live cluster state
        cl = await self.node.cluster()
        return (cl["serving"] is not None), cl["serving"] or "-"

    # ------------------------------------------------------------------ run
    async def run(self) -> dict:
        self.running, self.started = True, time.time()
        self.lines, self.results = [], []
        gw = self.cdn.gw
        gw.drill += 1
        # The resilience suite deliberately generates burst/stress traffic from one
        # source; suppress the inline DDoS guard for the duration so it measures the
        # gateway's own behaviour rather than auto-blocking the benchmark client.
        _ddos_prev = getattr(self.node, "ddos_enabled", True)
        self.node.ddos_enabled = False
        try:
            self.say(f"$ aegis-lab experiments --n {self.n}", "cmd")
            for exp in (self.e1_cdn_failover, self.e2_tamper, self.e3_bad_signature, self.e4_replay,
                        self.e5_e6_gateway_failover, self.e7_split_brain, self.e8_multi_failure,
                        self.e9_stress, self.e10_log_integrity):
                self.say(f"[{exp.__name__.split('_')[0].upper()}] {exp.__doc__.strip().splitlines()[0]}", "phase")
                try:
                    await exp()
                except Exception as exc:
                    self.record(exp.__name__.split("_")[0].upper(), exp.__name__, exp.__name__, False, {},
                                f"error: {exc}")
                with contextlib.suppress(Exception):
                    await self.cdn.lab.reset()
        finally:
            gw.drill -= 1
            self.node.ddos_enabled = _ddos_prev
            self.running = False
        summary = self.summary()
        report = {"ts": time.time(), "duration_s": round(time.time() - self.started, 1), "n": self.n,
                  "passed": sum(r["passed"] for r in self.results), "total": len(self.results),
                  "results": self.results, "summary": summary, "environment": environment(),
                  "lines": self.lines[-300:]}
        async with self.node.db.write_lock:
            async with self.node.db.sessions() as s, s.begin():
                row = await s.get(Setting, "experiments:last")
                if row:
                    row.value = report
                else:
                    s.add(Setting(key="experiments:last", value=report))
        await self.node.emit("experiment", f"experiments finished: {report['passed']}/{report['total']} passed",
                             severity="info", data={"passed": report["passed"], "total": report["total"]},
                             audit=True)
        self.say(f"done: {report['passed']}/{report['total']} experiments passed in {report['duration_s']}s", "done")
        return report

    def metric(self, key: str):
        for r in self.results:
            if key in r["metrics"]:
                return r["metrics"][key]
        return None

    def summary(self) -> dict:
        return {
            "gateway_failure_detection_ms": self.metric("detection_ms"),
            "gateway_failover_ms": self.metric("failover_ms"),
            "cdn_failover_ms_median": self.metric("cdn_failover_ms_median"),
            "latency_verified_ms_median": self.metric("latency_verified_ms_median"),
            "latency_unverified_ms_median": self.metric("latency_unverified_ms_median"),
            "verification_overhead_ms": self.metric("overhead_ms"),
            "throughput_rps": self.metric("throughput_rps"),
            "tamper_detection_rate": self.metric("tamper_detection_rate"),
            "invalid_signature_rejection_rate": self.metric("invalid_signature_rejection_rate"),
            "false_positive_rate": self.metric("false_positive_rate"),
            "continuity_cdn_failure": self.metric("availability"),
            "continuity_gateway_failure": self.metric("continuity"),
            "continuity_multi_failure": self.metric("multi_failure_continuity"),
            "split_brain_rounds_single_leader": self.metric("single_leader_rounds"),
        }

    # ------------------------------------------------------------------ experiments
    async def e1_cdn_failover(self):
        """CDN outage: Edge A stopped - requests must move to Edge B (failover time)."""
        a = self.cdn.gw.edges[0].name
        await self.cdn.lab.set_edge(a, offline=True)
        outs = await self.fetch_many(self.n)
        ok = sum(o.ok for o in outs)
        fo = [o.failover_ms for o in outs if o.failover_ms is not None]
        st = stats(fo)
        self.record("E1", "CDN failover (Edge A down)", "تعطل CDN والتحويل إلى Edge B", ok == len(outs),
                    {"availability": round(ok / len(outs), 4), "cdn_failover_ms_median": st.get("median"),
                     "cdn_failover_ms_p95": st.get("p95"), "n": len(outs)},
                    f"{ok}/{len(outs)} served by the other edge, failover median {st.get('median')} ms")

    async def e2_tamper(self):
        """Tampered content: one byte changed after signing must be rejected."""
        a = self.cdn.gw.edges[0].name
        detected = total = 0
        for mode in ("body", "inject_script", "header", "swap_path", "strip_signature"):
            await self.cdn.lab.reset()
            await self.cdn.lab.set_edge(a, tamper=mode)
            for o in await self.fetch_many(max(5, self.n // 5)):
                for x in o.attempts:
                    if x.edge == a and x.outcome in (ACCEPTED, SECURITY):
                        total += 1
                        detected += x.outcome == SECURITY
        rate = round(detected / total, 4) if total else 0
        self.record("E2", "Tampered content detection", "كشف المحتوى المعدّل", rate == 1.0,
                    {"tamper_detection_rate": rate, "tampered_responses": total},
                    f"{detected}/{total} tampered responses rejected (5 tamper techniques)")

    async def e3_bad_signature(self):
        """Invalid signature / untrusted key must be rejected."""
        a = self.cdn.gw.edges[0].name
        rejected = total = 0
        for mode in ("forged_key", "unknown_key"):
            await self.cdn.lab.reset()
            await self.cdn.lab.set_edge(a, tamper=mode)
            for o in await self.fetch_many(max(5, self.n // 2)):
                for x in o.attempts:
                    if x.edge == a and x.outcome in (ACCEPTED, SECURITY):
                        total += 1
                        rejected += x.outcome == SECURITY
        rate = round(rejected / total, 4) if total else 0
        self.record("E3", "Invalid signature / untrusted key", "توقيع غير صالح أو مفتاح غير موثوق", rate == 1.0,
                    {"invalid_signature_rejection_rate": rate, "n": total},
                    f"{rejected}/{total} forged or untrusted signatures rejected")

    async def e4_replay(self):
        """Replay attack: an old, validly signed response must be refused."""
        gw, lab = self.cdn.gw, self.cdn.lab
        a = gw.edges[0].name
        await lab.reset()
        await gw.fetch("/api/time", only=a, use_breaker=False, record=False)
        await lab.set_edge(a, tamper="replay")
        out = await gw.fetch("/api/time", use_breaker=False, record=False)
        reasons = [x.reason for x in out.attempts if x.outcome == SECURITY]
        dyn_ok = any(r in ("nonce_mismatch", "expired", "rollback") for r in reasons)
        await lab.reset()
        await gw.fetch(PAGE, only=a, use_breaker=False, record=False)
        await lab.publish_next()
        await gw.fetch(PAGE, only=gw.edges[-1].name, use_breaker=False, record=False)
        await lab.set_edge(a, tamper="replay")
        out2 = await gw.fetch(PAGE, use_breaker=False, record=False)
        reasons2 = [x.reason for x in out2.attempts if x.outcome == SECURITY]
        await self.cdn.flush()
        passed = dyn_ok and "rollback" in reasons2
        self.record("E4", "Replay & downgrade attacks", "إعادة الإرسال والرجوع لنسخة أقدم", passed,
                    {"replay_reasons": reasons, "downgrade_reasons": reasons2},
                    f"dynamic replay -> {', '.join(reasons) or 'accepted!'}; old release -> "
                    f"{', '.join(reasons2) or 'accepted!'}")

    async def _wait(self, cond, timeout: float = 20.0, step: float = 0.05) -> float | None:
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < timeout:
            if await cond():
                return (time.perf_counter() - t0) * 1000
            await asyncio.sleep(step)
        return None

    async def e5_e6_gateway_failover(self):
        """Gateway 1 down -> Gateway 2 takes over; then Gateway 2 down -> Gateway 3."""
        cl = await self.node.cluster()
        order = [n["name"] for n in cl["nodes"] if n["status"] == "healthy"]
        if len(order) < 2:
            self.record("E5", "Gateway failover", "سقوط البوابات والتحويل", False, {},
                        "needs at least 2 healthy gateways")
            return
        probes = {"ok": 0, "total": 0, "served": []}
        stop = asyncio.Event()

        async def traffic():
            while not stop.is_set():
                ok, who = await self.entry_probe()
                probes["total"] += 1
                probes["ok"] += ok
                if not probes["served"] or probes["served"][-1] != who:
                    probes["served"].append(who)
                await asyncio.sleep(0.05)

        task = asyncio.create_task(traffic())
        steps, killed = [], []
        try:
            for i, victim in enumerate(order[:-1][:2]):
                expected_next = order[i + 1]
                t0 = time.perf_counter()
                await self.node.set_chaos(victim, True)
                killed.append(victim)

                async def detected(v=victim):
                    cl = await self.node.cluster()
                    return any(n["name"] == v and n["status"] != "healthy" for n in cl["nodes"])

                async def failed_over(nxt=expected_next):
                    cl = await self.node.cluster()
                    return cl["serving"] == nxt and cl["leader"] is not None and cl["leader"] != killed[-1]

                det = await self._wait(detected)
                fo = await self._wait(failed_over, timeout=30)
                total = (time.perf_counter() - t0) * 1000
                cl = await self.node.cluster()
                steps.append({"down": victim, "expected": expected_next, "serving": cl["serving"],
                              "leader": cl["leader"], "detection_ms": round(det or 0, 1),
                              "failover_ms": round(total, 1) if fo is not None else None})
                self.say(f"  {victim} DOWN -> serving={cl['serving']} leader={cl['leader']} "
                         f"(detected {det and round(det)} ms, failover {round(total)} ms)", "info")
                await asyncio.sleep(0.5)
        finally:
            stop.set()
            await task
            for v in killed:
                await self.node.set_chaos(v, False)
        restored = await self._wait(lambda: self._all_healthy(len(order)), timeout=30)
        cont = round(probes["ok"] / probes["total"], 4) if probes["total"] else None
        ok1 = steps and steps[0]["serving"] == steps[0]["expected"] and steps[0]["failover_ms"] is not None
        self.record("E5", "Gateway 1 down -> Gateway 2", "سقوط البوابة 1 وتولي البوابة 2", bool(ok1),
                    {"detection_ms": steps[0]["detection_ms"] if steps else None,
                     "failover_ms": steps[0]["failover_ms"] if steps else None,
                     "continuity": cont, "entry_requests": probes["total"],
                     "via": "haproxy" if self.node.cfg.lb_url else "priority-emulation"},
                    f"{steps[0]['down']} down -> {steps[0]['serving']} serving in {steps[0]['failover_ms']} ms; "
                    f"entry-point continuity {cont}" if steps else "no step")
        if len(steps) > 1:
            s2 = steps[1]
            self.record("E6", "Gateway 2 down -> Gateway 3", "سقوط البوابة 2 وتولي البوابة 3",
                        s2["serving"] == s2["expected"] and s2["failover_ms"] is not None,
                        {"detection_ms_2": s2["detection_ms"], "failover_ms_2": s2["failover_ms"],
                         "path": " -> ".join(probes["served"])},
                        f"{s2['down']} down -> {s2['serving']} serving in {s2['failover_ms']} ms; cluster restored "
                        f"{'yes' if restored is not None else 'no'}")

    async def _all_healthy(self, n: int) -> bool:
        cl = await self.node.cluster()
        return cl["healthy"] >= n and cl["serving"] == cl["nodes"][0]["name"]

    async def e7_split_brain(self):
        """Split-brain: candidates race for the lease; exactly one may lead (fencing token)."""
        db, lease = self.node.db, "drill-splitbrain"
        rounds, single = 20, 0
        for _ in range(rounds):
            # expire the drill lease to simulate a partition healing / everybody thinking the leader is dead
            async with db.write_lock:
                async with db.sessions() as s, s.begin():
                    from aegis.db.models import Lease
                    row = await s.get(Lease, lease)
                    if row:
                        row.expires_at = 0
            res = await asyncio.gather(*(acquire_lease(db, lease, f"cand-{i}", i + 1, 5, may_preempt=False)
                                         for i in range(3)))
            single += sum(1 for won, _t, _h in res if won) == 1
        # fencing: a deposed leader's write must be refused
        await acquire_lease(db, lease, "cand-old", 9, 5, may_preempt=False)
        async with db.write_lock:
            async with db.sessions() as s, s.begin():
                from aegis.db.models import Lease
                row = await s.get(Lease, lease)
                row.expires_at = 0
        won_old, old_term, _ = await acquire_lease(db, lease, "cand-old", 9, 5, may_preempt=False)
        won_new, new_term, _ = await acquire_lease(db, lease, "cand-new", 1, 5, may_preempt=True)
        stale_accepted = await fenced_write(db, lease, "cand-old", old_term)
        fresh_accepted = await fenced_write(db, lease, "cand-new", new_term)
        passed = single == rounds and won_new and not stale_accepted and fresh_accepted
        self.record("E7", "Split-brain prevention", "منع ازدواج القيادة (Split-Brain)", passed,
                    {"single_leader_rounds": f"{single}/{rounds}", "fencing_term_old": old_term,
                     "fencing_term_new": new_term, "stale_write_refused": not stale_accepted},
                    f"{single}/{rounds} election rounds produced exactly one leader; deposed leader's write "
                    f"(term {old_term}) {'refused' if not stale_accepted else 'ACCEPTED!'}; new term {new_term}")

    async def e8_multi_failure(self):
        """Multiple failures: an edge AND a gateway down at the same time."""
        cl = await self.node.cluster()
        healthy = [n["name"] for n in cl["nodes"] if n["status"] == "healthy"]
        a = self.cdn.gw.edges[0].name
        await self.cdn.lab.set_edge(a, offline=True)
        victim = healthy[0] if len(healthy) > 1 else None
        if victim:
            await self.node.set_chaos(victim, True)
        try:
            await asyncio.sleep(self.node.cfg.heartbeat_s * 3 + 0.5)
            outs = await self.fetch_many(max(5, self.n // 2))
            entry = [await self.entry_probe() for _ in range(10)]
        finally:
            if victim:
                await self.node.set_chaos(victim, False)
        cdn_ok = sum(o.ok for o in outs) / len(outs)
        entry_ok = sum(ok for ok, _ in entry) / len(entry)
        cont = round(min(cdn_ok, entry_ok), 4)
        self.record("E8", "Edge + gateway down together", "تعطل مزود وبوابة معًا", cont == 1.0,
                    {"multi_failure_continuity": cont, "cdn": round(cdn_ok, 4), "entry": round(entry_ok, 4),
                     "limit": "service stops only if all edges or all gateways fail"},
                    f"{a} offline + {victim or 'no gateway'} down: CDN {cdn_ok:.0%}, entry point {entry_ok:.0%}")
        await self._wait(lambda: self._all_healthy(len(healthy)), timeout=20)

    async def e9_stress(self):
        """Load: latency & throughput with verification vs. without; CPU and memory."""
        gw, client = self.cdn.gw, self.node.client
        n = self.n * 2
        await self.cdn.lab.reset()
        cpu0, rss0 = time.process_time(), _rss_mb()
        t0 = time.perf_counter()
        lat, fp, att = [], 0, 0
        sem = asyncio.Semaphore(8)

        async def one():
            nonlocal fp, att
            async with sem:
                o = await gw.fetch(PAGE, use_breaker=False, record=False)
                lat.append(o.total_ms)
                for x in o.attempts:
                    if x.outcome in (ACCEPTED, SECURITY):
                        att += 1
                        fp += x.outcome == SECURITY
        await asyncio.gather(*(one() for _ in range(n)))
        wall = time.perf_counter() - t0
        cpu = time.process_time() - cpu0
        await self.cdn.flush()
        base = []
        url = gw.edges[0].url + PAGE
        for _ in range(self.n):
            t = time.perf_counter()
            r = await client.get(url)
            r.read()
            base.append((time.perf_counter() - t) * 1000)
        sv, sb = stats(lat), stats(base)
        self.record("E9", "Load test (verification on/off)", "اختبار الضغط مع التحقق وبدونه", fp == 0,
                    {"latency_verified_ms_median": sv["median"], "latency_verified_ms_p95": sv["p95"],
                     "latency_unverified_ms_median": sb["median"],
                     "overhead_ms": round(sv["median"] - sb["median"], 3),
                     "throughput_rps": round(n / wall, 1), "concurrency": 8, "requests": n,
                     "cpu_s": round(cpu, 3), "rss_mb": _rss_mb(), "rss_delta_mb": round(_rss_mb() - rss0, 1),
                     "false_positive_rate": round(fp / att, 4) if att else 0.0},
                    f"{n / wall:.0f} req/s, median {sv['median']} ms verified vs {sb['median']} ms raw, "
                    f"false positives {fp}/{att}")

    async def e10_log_integrity(self):
        """Audit-log integrity: modifying, rewriting or deleting an entry must be detected."""
        from aegis.core.crypto import SigningKey
        from aegis.core.merkle import leaf_hash
        tmp = Database("sqlite+aiosqlite:///:memory:")
        await tmp.create_schema()
        log = SharedLog(tmp, SigningKey.generate("drill-audit"))
        for i in range(40):
            await log.append({"type": "drill", "i": i})
        await log.checkpoint()
        clean = await log.verify()
        out = {}
        async with tmp.sessions() as s, s.begin():
            row = await s.get(LogEntry, 7)
            row.entry = row.entry.replace('"i":7', '"i":700')
        out["modified"] = await log.verify()
        async with tmp.sessions() as s, s.begin():
            row = await s.get(LogEntry, 7)
            row.leaf = leaf_hash(row.entry.encode()).hex()  # attacker recomputes the leaf too
        out["rewritten"] = await log.verify()
        async with tmp.sessions() as s, s.begin():
            await s.delete(await s.get(LogEntry, 39))
        out["truncated"] = await log.verify()
        await tmp.dispose()
        detected = {k: not v["ok"] for k, v in out.items()}
        self.record("E10", "Audit log tampering", "سلامة سجل التدقيق (Merkle)", clean["ok"] and all(detected.values()),
                    {"clean_ok": clean["ok"], **{f"{k}_detected": v for k, v in detected.items()}},
                    "clean log verified; " + "; ".join(f"{k}: {(out[k]['problems'] or ['-'])[0]}" for k in out))
