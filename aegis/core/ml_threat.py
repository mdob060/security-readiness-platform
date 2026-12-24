"""AI threat analytics (advisory).

Unsupervised profiling of attacker behaviour. The analyzer groups recent
security events by source IP, derives a behavioural feature vector for each
one, and ranks the sources by how anomalous they are relative to the rest of
the traffic. When scikit-learn is available and there are enough distinct
sources it uses an ``IsolationForest``; otherwise it falls back to a robust
median/MAD z-score so the page always has a result.

Like the CDN anomaly detector, this is *advisory only*: it never blocks or
changes policy. Blocking remains a deterministic decision of the WAF. Every
report carries ``advisory_only: true`` and an explainable reason for each
flagged source.
"""
from __future__ import annotations

import math
import statistics
import time

try:  # optional dependency (declared in requirements.txt)
    import numpy as np
    from sklearn.ensemble import IsolationForest
    HAVE_SKLEARN = True
except Exception:  # pragma: no cover
    HAVE_SKLEARN = False

SEV_WEIGHT = {"info": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
# feature order kept explicit so the UI can label each axis
FEATURES = ["events", "distinct_attacks", "distinct_paths", "severity_mean", "blocked_ratio", "burst_rate"]


def _profile(ip: str, evs: list[dict]) -> dict:
    ts = [float(e.get("ts") or 0.0) for e in evs]
    span = (max(ts) - min(ts)) if len(ts) >= 2 else 0.0
    attacks = {e.get("attack") for e in evs if e.get("attack")}
    paths = {e.get("path") for e in evs if e.get("path")}
    sev = [SEV_WEIGHT.get(e.get("severity", "info"), 0.0) for e in evs]
    blocked = sum(1 for e in evs if SEV_WEIGHT.get(e.get("severity", "info"), 0.0) >= 3.0)
    n = len(evs)
    burst = n / span if span > 1.0 else float(n)  # requests/second within the active window
    return {
        "source_ip": ip,
        "events": n,
        "distinct_attacks": len(attacks),
        "distinct_paths": len(paths),
        "severity_mean": round(statistics.fmean(sev), 3) if sev else 0.0,
        "blocked_ratio": round(blocked / n, 3) if n else 0.0,
        "burst_rate": round(burst, 3),
        "attacks": sorted(a for a in attacks if a),
        "last_seen": max(ts) if ts else 0.0,
    }


def _vector(p: dict) -> list[float]:
    # log-scale the heavy-tailed counts so one noisy IP does not dominate the model
    return [
        math.log1p(p["events"]),
        float(p["distinct_attacks"]),
        math.log1p(p["distinct_paths"]),
        p["severity_mean"],
        p["blocked_ratio"],
        math.log1p(p["burst_rate"]),
    ]


def _reason(p: dict) -> str:
    bits = []
    if p["distinct_attacks"] >= 3:
        bits.append(f"{p['distinct_attacks']} distinct attack techniques")
    if p["burst_rate"] >= 3:
        bits.append(f"high request burst (~{p['burst_rate']:.1f}/s)")
    if p["blocked_ratio"] >= 0.5:
        bits.append(f"{int(p['blocked_ratio'] * 100)}% of its requests blocked")
    if p["distinct_paths"] >= 8:
        bits.append(f"probing {p['distinct_paths']} different paths")
    if p["severity_mean"] >= 3:
        bits.append("high average severity")
    if not bits:
        bits.append("behaviour differs from the rest of the traffic")
    return "; ".join(bits)


def analyze_threats(events: list[dict], top: int = 12) -> dict:
    """Build an attacker-anomaly report from recent event dicts."""
    report: dict = {
        "advisory_only": True,
        "authority": "none - blocking is decided by the deterministic WAF",
        "generated_at": int(time.time()),
        "model": None,
        "features": FEATURES,
        "sources_analysed": 0,
        "events_analysed": len(events),
        "anomalies": [],
        "scatter": [],
        "summary": "",
    }
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        ip = (e.get("source_ip") or "").strip()
        if ip and ip != "0.0.0.0":
            by_ip.setdefault(ip, []).append(e)
    if not by_ip:
        report["summary"] = "No attacker telemetry with a source address yet."
        return report

    profiles = [_profile(ip, evs) for ip, evs in by_ip.items()]
    report["sources_analysed"] = len(profiles)
    X = [_vector(p) for p in profiles]

    if HAVE_SKLEARN and len(profiles) >= 8:
        model = IsolationForest(n_estimators=150, contamination="auto", random_state=7)
        arr = np.asarray(X, dtype=float)
        model.fit(arr)
        raw = [float(-s) for s in model.score_samples(arr)]  # higher = more anomalous
        lo, hi = min(raw), max(raw)
        scores = [(r - lo) / (hi - lo) if hi > lo else 0.0 for r in raw]
        report["model"] = "IsolationForest (scikit-learn)"
    else:
        # robust z-score over the weighted sum of the standardised features
        agg = [sum(v) for v in X]
        med = statistics.median(agg)
        mad = statistics.median([abs(a - med) for a in agg]) or 1.0
        scale = mad * 1.4826
        z = [max(0.0, (a - med) / scale) for a in agg]
        hi = max(z) or 1.0
        scores = [v / hi for v in z]
        report["model"] = "robust z-score (median/MAD fallback)"

    ranked = sorted(zip(profiles, scores, strict=True), key=lambda x: -x[1])
    report["scatter"] = [{
        "source_ip": p["source_ip"], "events": p["events"], "burst_rate": p["burst_rate"],
        "distinct_attacks": p["distinct_attacks"], "score": round(sc, 3),
    } for p, sc in ranked]
    anomalous = [(p, sc) for p, sc in ranked if sc >= 0.6][:top] or ranked[:min(3, len(ranked))]
    for p, sc in anomalous:
        report["anomalies"].append({
            "source_ip": p["source_ip"], "score": round(sc, 3), "events": p["events"],
            "distinct_attacks": p["distinct_attacks"], "distinct_paths": p["distinct_paths"],
            "severity_mean": p["severity_mean"], "blocked_ratio": p["blocked_ratio"],
            "burst_rate": p["burst_rate"], "attacks": p["attacks"], "last_seen": p["last_seen"],
            "reason": _reason(p),
        })
    flagged = sum(1 for _, sc in ranked if sc >= 0.6)
    report["summary"] = (
        f"{len(profiles)} source(s) profiled over {len(events)} events with "
        f"{report['model']}; {flagged} flagged as anomalous. Results are advisory - "
        "no automatic action was taken."
    )
    return report
