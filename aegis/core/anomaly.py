"""AI Security Intelligence (advisory only).

The detector looks at per-request telemetry from the gateway and produces
*findings* with a plain-language summary and suggested actions. It has no
authority: signing, verification, rejection and failover remain deterministic
rules in the gateway. Every report says so explicitly (``advisory_only``).

Model: scikit-learn ``IsolationForest`` over
``[latency_ms, verify_ms, attempts, rejected, upstream_error]`` when available
and enough samples exist; otherwise a robust median/MAD z-score fallback.
Rule-based signals (per-edge rejection rates, latency drift) are added on top
so that the output is explainable.
"""
from __future__ import annotations

import statistics
import time
from collections import deque
from dataclasses import dataclass

try:  # optional dependency
    import numpy as np
    from sklearn.ensemble import IsolationForest
    HAVE_SKLEARN = True
except Exception:  # pragma: no cover - exercised when sklearn missing
    HAVE_SKLEARN = False


@dataclass
class Sample:
    ts: float
    path: str
    edge: str
    latency_ms: float
    verify_ms: float
    attempts: int
    rejected: int        # verification failures in this request
    upstream_error: int  # availability failures in this request
    ok: bool


class AnomalyDetector:
    def __init__(self, window: int = 2000, min_samples: int = 40):
        self.samples: deque[Sample] = deque(maxlen=window)
        self.min_samples = min_samples

    def record(self, sample: Sample) -> None:
        self.samples.append(sample)

    @staticmethod
    def _features(s: Sample) -> list[float]:
        return [s.latency_ms, s.verify_ms, float(s.attempts), float(s.rejected), float(s.upstream_error)]

    def _model_scores(self, data: list[Sample]) -> tuple[str, list[float]]:
        X = [self._features(s) for s in data]
        if HAVE_SKLEARN and len(data) >= self.min_samples:
            model = IsolationForest(n_estimators=100, contamination="auto", random_state=7)
            arr = np.asarray(X)
            model.fit(arr)
            # higher = more anomalous, roughly in [0, 1]
            return "isolation_forest", [float(-s) for s in model.score_samples(arr)]
        # Robust z-score on latency combined with failure indicators.
        lat = [x[0] for x in X]
        med = statistics.median(lat) if lat else 0.0
        mad = statistics.median([abs(v - med) for v in lat]) if lat else 0.0
        scale = mad * 1.4826 or 1.0
        return "robust_zscore", [abs(x[0] - med) / scale / 10 + 0.3 * x[3] + 0.2 * x[4] for x in X]

    def analyze(self, last: int = 500) -> dict:
        data = list(self.samples)[-last:]
        report = {
            "advisory_only": True,
            "authority": "none - decisions are made by deterministic verification rules",
            "generated_at": int(time.time()),
            "samples": len(data),
            "model": None,
            "findings": [],
            "anomalies": [],
            "summary": "",
        }
        if not data:
            report["summary"] = "No traffic observed yet."
            return report

        model, scores = self._model_scores(data)
        report["model"] = model
        ordered = sorted(scores)
        threshold = ordered[int(len(ordered) * 0.95)] if len(ordered) >= 20 else max(scores) + 1
        ranked = sorted(zip(data, scores, strict=True), key=lambda x: -x[1])
        for s, sc in ranked:
            if sc <= threshold or len(report["anomalies"]) >= 15:
                break
            report["anomalies"].append({
                "ts": s.ts, "path": s.path, "edge": s.edge, "score": round(sc, 3),
                "latency_ms": round(s.latency_ms, 1), "attempts": s.attempts,
                "rejected": s.rejected, "upstream_error": s.upstream_error,
            })

        # Explainable rule-based signals
        edges: dict[str, dict] = {}
        for s in data:
            e = edges.setdefault(s.edge or "none", {"n": 0, "lat": []})
            e["n"] += 1
            e["lat"].append(s.latency_ms)
        rejected_total = sum(s.rejected for s in data)
        errors_total = sum(s.upstream_error for s in data)
        failed = sum(1 for s in data if not s.ok)
        findings = report["findings"]
        if rejected_total:
            findings.append({
                "severity": "critical",
                "title": "Forged or altered responses detected",
                "evidence": f"{rejected_total} verification failure(s) in last {len(data)} requests",
                "suggestion": "Inspect the transparency log for the edge and reason codes; "
                              "consider removing the provider from rotation and rotating cache keys.",
            })
        if errors_total:
            findings.append({
                "severity": "warning",
                "title": "Provider availability degraded",
                "evidence": f"{errors_total} timeout/5xx/connection failure(s)",
                "suggestion": "Check provider status and the BFT monitor's certified verdicts "
                              "before changing DNS weights.",
            })
        if failed:
            findings.append({
                "severity": "critical",
                "title": "Requests with no verified response",
                "evidence": f"{failed} request(s) returned 502 (fail-closed)",
                "suggestion": "All paths failed verification or were down; users saw an error "
                              "instead of unverified content (expected behaviour).",
            })
        half = len(data) // 2
        if half >= 10:
            first = statistics.median([s.latency_ms for s in data[:half]])
            second = statistics.median([s.latency_ms for s in data[half:]])
            if first > 0 and second > first * 1.8 and second - first > 20:
                findings.append({
                    "severity": "warning",
                    "title": "Latency drift",
                    "evidence": f"median latency {first:.1f} ms -> {second:.1f} ms",
                    "suggestion": "Possible throttling or slow-loris behaviour by a provider; "
                                  "compare per-edge latency below.",
                })
        report["per_edge"] = {
            k: {"requests": v["n"], "median_latency_ms": round(statistics.median(v["lat"]), 2)}
            for k, v in edges.items()
        }
        if not findings:
            report["summary"] = (f"{len(data)} requests analysed with {model}; no security-relevant "
                                 "anomalies. All accepted responses were cryptographically verified.")
        else:
            worst = "critical" if any(f["severity"] == "critical" for f in findings) else "warning"
            report["summary"] = (f"{len(findings)} finding(s), highest severity {worst}. "
                                 + " ".join(f["title"] + "." for f in findings)
                                 + " Suggestions are advisory; no automatic action was taken by the model.")
        return report
