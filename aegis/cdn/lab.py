"""Lab automation: committee scenarios, measured benchmarks, canary deploys.

All numbers produced here are *measured* on the machine running the lab; the
report always carries n, mean, median, P95 and the environment so nothing is
presented without its context (engineering guide, section 11).
"""
from __future__ import annotations

import contextlib
import json
import platform
import statistics
import sys
import time

import httpx

from aegis import __version__
from aegis.core import e2e
from aegis.core.config_vaccine import vaccinate

from .gateway import ACCEPTED, SECURITY, UNAVAILABLE, Gateway


class LabController:
    def __init__(self, gw: Gateway, client: httpx.AsyncClient, admin_token: str, origin_admin_url: str):
        self.gw = gw
        self.client = client
        self.token = admin_token
        self.origin = origin_admin_url.rstrip("/")

    @property
    def _h(self) -> dict:
        return {"x-aegis-admin-token": self.token}

    # ------------------------------------------------------------------ primitives
    async def edge_call(self, name: str, op: str, payload: dict | None = None, method: str = "POST",
                        raw: bytes | None = None) -> dict:
        e = self.gw.edge(name)
        url = f"{e.url}/__edge/{op}"
        if method == "GET":
            r = await self.client.get(url, headers=self._h, timeout=5)
        elif raw is not None:
            r = await self.client.post(url, headers={**self._h, "content-type": "application/json"},
                                       content=raw, timeout=5)
        else:
            r = await self.client.post(url, headers=self._h, json=payload or {}, timeout=5)
        try:
            data = r.json()
        except ValueError:
            data = {"raw": r.text[:200]}
        if r.status_code >= 400:
            raise RuntimeError(f"{name} {op} -> {r.status_code}: {data}")
        return data

    async def set_edge(self, name: str, **modes) -> dict:
        return await self.edge_call(name, "control", modes)

    async def reset(self) -> dict:
        out = {}
        for e in self.gw.edges:
            try:
                out[e.name] = await self.edge_call(e.name, "reset")
            except Exception as exc:  # an edge may genuinely be down
                out[e.name] = {"error": str(exc)}
        self.gw.reset_breakers()
        return out

    async def publish_next(self) -> dict:
        r = await self.client.post(f"{self.origin}/__origin/publish-next", headers=self._h, timeout=5)
        r.raise_for_status()
        for e in self.gw.edges:  # CDN invalidation after a release
            try:
                await self.edge_call(e.name, "purge")
            except Exception:
                pass
        return r.json()

    # ------------------------------------------------------------------ scenarios
    @contextlib.contextmanager
    def drill(self):
        self.gw.drill += 1
        try:
            yield
        finally:
            self.gw.drill -= 1

    async def run_scenarios(self) -> dict:
        with self.drill():
            return await self._run_scenarios()

    async def _run_scenarios(self) -> dict:
        names = [e.name for e in self.gw.edges]
        a = names[0]
        b = names[1] if len(names) > 1 else names[0]
        results = []

        async def scenario(title, ar, modes_a=None, modes_b=None, path="/content/index.html",
                           expect_ok=True, expect_edge=None, expect_reason=None, warmup=None, headers=None):
            await self.reset()
            if warmup:
                await warmup()
            if modes_a:
                await self.set_edge(a, **modes_a)
            if modes_b:
                await self.set_edge(b, **modes_b)
            out = await self.gw.fetch(path, client_headers=headers, use_breaker=False)
            reasons = [x.reason for x in out.attempts if x.outcome in (SECURITY, UNAVAILABLE)]
            passed = out.ok == expect_ok and (expect_edge is None or out.edge == expect_edge) and \
                (expect_reason is None or expect_reason in reasons)
            results.append({
                "title": title, "title_ar": ar, "path": path,
                "expected": {"ok": expect_ok, "edge": expect_edge, "reason": expect_reason},
                "observed": {"ok": out.ok, "status": out.status if out.ok else 502, "edge": out.edge,
                             "reasons": reasons, "total_ms": round(out.total_ms, 2),
                             "failover_ms": round(out.failover_ms, 2) if out.failover_ms is not None else None},
                "passed": passed,
                "attempts": [x.as_dict() for x in out.attempts],
            })
            return out

        await scenario("Normal response", "استجابة سليمة", expect_edge=a)
        await scenario("Tampered body", "تعديل جسم الاستجابة", {"tamper": "body"},
                       expect_edge=b, expect_reason="digest_mismatch")
        await scenario("Script injection + recomputed digest", "حقن سكربت مع إعادة حساب التجزئة",
                       {"tamper": "inject_script"}, expect_edge=b, expect_reason="bad_signature")
        await scenario("Signed header rewritten", "تعديل ترويسة موقّعة", {"tamper": "header"},
                       expect_edge=b, expect_reason="bad_signature")
        await scenario("Signature stripped", "إزالة التوقيع", {"tamper": "strip_signature"},
                       expect_edge=b, expect_reason="missing_signature")
        await scenario("Object substitution (other signed page)", "استبدال صفحة موقّعة أخرى",
                       {"tamper": "swap_path"}, expect_edge=b, expect_reason="bad_signature")
        await scenario("Forged signature (claims origin kid)", "توقيع مزوّر بمفتاح المزوّد",
                       {"tamper": "forged_key"}, expect_edge=b, expect_reason="bad_signature")
        await scenario("Untrusted signing key", "مفتاح غير موثوق", {"tamper": "unknown_key"},
                       expect_edge=b, expect_reason="unknown_key")

        async def warm_dynamic():
            await self.gw.fetch("/api/time", only=a, use_breaker=False, record=False)
        await scenario("Replay of dynamic response", "إعادة تشغيل استجابة قديمة", {"tamper": "replay"},
                       path="/api/time", expect_edge=b, expect_reason="nonce_mismatch", warmup=warm_dynamic)

        async def warm_rollback():
            await self.gw.fetch("/content/index.html", only=a, use_breaker=False, record=False)
            await self.publish_next()
            await self.gw.fetch("/content/index.html", only=b, use_breaker=False, record=False)
        await scenario("Downgrade to older release", "الرجوع إلى نسخة أقدم (downgrade)", {"tamper": "replay"},
                       expect_edge=b, expect_reason="rollback", warmup=warm_rollback)

        await scenario("Provider outage (503)", "تعطل المزوّد", {"offline": True},
                       expect_edge=b, expect_reason="upstream_503")
        await scenario("Provider black-hole (timeout)", "مزوّد لا يستجيب", {"blackhole": True},
                       expect_edge=b, expect_reason="timeout")
        await scenario("Both edges offline", "تعطل المزوّدَين", {"offline": True}, {"offline": True},
                       expect_ok=False)
        await scenario("Both edges tampering", "تلاعب المزوّدَين", {"tamper": "inject_script"},
                       {"tamper": "body"}, expect_ok=False)

        priv, pub = e2e.new_client_key()
        out = await scenario("E2E field encryption", "تشفير الحقول الحساسة من طرف لطرف",
                             path="/api/secure-note", headers={"x-aegis-client-key": pub}, expect_edge=a)
        e2e_ok = False
        if out.ok:
            env = json.loads(out.body)["sensitive"]
            try:
                plain = e2e.decrypt(priv, env, b"/api/secure-note")
                e2e_ok = b"LAB-0001" in plain and b"LAB-0001" not in out.body
            except Exception:
                e2e_ok = False
        results[-1]["passed"] = results[-1]["passed"] and e2e_ok
        results[-1]["observed"]["intermediaries_saw_plaintext"] = not e2e_ok

        await self.reset()
        passed = sum(1 for r in results if r["passed"])
        return {"passed": passed, "total": len(results), "scenarios": results,
                "environment": environment()}

    # ------------------------------------------------------------------ benchmark
    async def benchmark(self, n: int = 50) -> dict:
        with self.drill():
            return await self._benchmark(n)

    async def _benchmark(self, n: int = 50) -> dict:
        n = max(5, min(n, 2000))
        names = [e.name for e in self.gw.edges]
        a = names[0]
        report = {"n_per_scenario": n, "environment": environment(), "scenarios": {}}
        plan = [
            ("normal", {}),
            ("tamper_body", {"tamper": "body"}),
            ("tamper_inject_script", {"tamper": "inject_script"}),
            ("tamper_forged_key", {"tamper": "forged_key"}),
            ("outage_503", {"offline": True}),
        ]
        for label, modes in plan:
            await self.reset()
            if modes:
                await self.set_edge(a, **modes)
            totals, verify, failover = [], [], []
            a_attempts = a_rejected = ok = 0
            for _ in range(n):
                out = await self.gw.fetch("/content/index.html", use_breaker=False, record=False)
                totals.append(out.total_ms)
                if out.ok:
                    ok += 1
                    verify.append(out.verify_ms)
                if out.failover_ms is not None:
                    failover.append(out.failover_ms)
                for x in out.attempts:
                    if x.edge == a and x.outcome in (ACCEPTED, SECURITY):
                        a_attempts += 1
                        a_rejected += x.outcome == SECURITY
            entry = {
                "requests": n, "verified_responses": ok, "availability": round(ok / n, 4),
                "latency_ms": stats(totals), "verify_ms": stats(verify),
            }
            if label == "normal":
                entry["false_positive_rate"] = round(a_rejected / a_attempts, 4) if a_attempts else None
                entry["false_positives"] = f"{a_rejected}/{a_attempts}"
            elif label.startswith("tamper"):
                entry["detection_rate"] = round(a_rejected / a_attempts, 4) if a_attempts else None
                entry["detected"] = f"{a_rejected}/{a_attempts}"
            if failover:
                entry["failover_ms"] = stats(failover)
            report["scenarios"][label] = entry

        # Baseline: same path through edge A without any verification (overhead reference).
        await self.reset()
        base = []
        for _ in range(n):
            t = time.perf_counter()
            r = await self.client.get(self.gw.edge(a).url + "/content/index.html")
            r.read()
            base.append((time.perf_counter() - t) * 1000)
        report["baseline_unverified_latency_ms"] = stats(base)
        report["verification_overhead_ms_median"] = round(
            report["scenarios"]["normal"]["latency_ms"]["median"] - stats(base)["median"], 3)
        await self.reset()
        return report

    # ------------------------------------------------------------------ canary
    async def deploy_config(self, raw: bytes, probes: int = 10, max_error_rate: float = 0.1) -> dict:
        with self.drill():
            return await self._deploy_config(raw, probes, max_error_rate)

    async def _deploy_config(self, raw: bytes, probes: int, max_error_rate: float) -> dict:
        timeline = []
        report = vaccinate(raw)
        timeline.extend({"stage": s.stage, "ok": s.ok, "detail": s.detail} for s in report.stages)
        if not report.ok:
            return {"deployed": False, "rolled_back": False, "timeline": timeline}

        edges = [e.name for e in self.gw.edges]
        previous = {}
        for name in edges:
            previous[name] = (await self.edge_call(name, "config", method="GET"))["config"]

        async def probe(name: str) -> float:
            errors = 0
            for _ in range(probes):
                out = await self.gw.fetch("/content/index.html", only=name, use_breaker=False, record=False)
                errors += not out.ok
            return errors / probes

        async def rollback(names):
            for name in names:
                await self.edge_call(name, "config", raw=json.dumps(previous[name]).encode())

        canary, rest = edges[0], edges[1:]
        await self.edge_call(canary, "config", raw=raw)
        rate = await probe(canary)
        ok = rate <= max_error_rate
        timeline.append({"stage": "canary", "ok": ok, "detail": f"{canary}: error rate {rate:.0%} over {probes} verified probes"})
        if not ok:
            await rollback([canary])
            timeline.append({"stage": "rollback", "ok": True, "detail": f"{canary} restored to version {previous[canary]['version']}"})
            return {"deployed": False, "rolled_back": True, "timeline": timeline}
        for name in rest:
            await self.edge_call(name, "config", raw=raw)
            rate = await probe(name)
            if rate > max_error_rate:
                await rollback([canary, *rest])
                timeline.append({"stage": "promote", "ok": False, "detail": f"{name}: error rate {rate:.0%}"})
                timeline.append({"stage": "rollback", "ok": True, "detail": "all edges restored"})
                return {"deployed": False, "rolled_back": True, "timeline": timeline}
        timeline.append({"stage": "promote", "ok": True, "detail": f"applied to {', '.join(edges)}"})
        return {"deployed": True, "rolled_back": False, "timeline": timeline}


def stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    v = sorted(values)
    p95 = v[min(len(v) - 1, int(round(0.95 * (len(v) - 1))))]
    return {
        "n": len(v), "mean": round(statistics.fmean(v), 3), "median": round(statistics.median(v), 3),
        "p95": round(p95, 3), "min": round(v[0], 3), "max": round(v[-1], 3),
        "stdev": round(statistics.pstdev(v), 3),
    }


def environment() -> dict:
    return {
        "aegis_version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
