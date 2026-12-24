"""Threat-intelligence reputation engine.

Builds a per-source-IP dossier from the platform's own security telemetry
across every tenant and derives an explainable reputation score (0-100) and a
verdict. Unlike the ML anomaly analyzer (which ranks sources against each other
with an Isolation Forest), this is a deterministic, auditable rule set so an
analyst can see exactly why an address is rated the way it is - a classic SOC
reputation view that needs no external feed.
"""
from __future__ import annotations

import time

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _verdict(score: int) -> str:
    if score >= 70:
        return "malicious"
    if score >= 40:
        return "suspicious"
    if score >= 15:
        return "low"
    return "benign"


def _dossier(ip: str, evs: list[dict], blocked: bool) -> dict:
    ts = [float(e.get("ts") or 0.0) for e in evs]
    techniques = sorted({e.get("attack") for e in evs if e.get("attack")})
    targets = sorted({e.get("app") for e in evs if e.get("app")})
    paths = {e.get("path") for e in evs if e.get("path")}
    tenants = {e.get("org_id") for e in evs}
    sev_counts: dict[str, int] = {}
    for e in evs:
        s = e.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1
    max_sev = max((SEV_RANK.get(e.get("severity", "info"), 0) for e in evs), default=0)
    blocked_evts = sum(1 for e in evs if SEV_RANK.get(e.get("severity", "info"), 0) >= 3)
    n = len(evs)

    # ---- explainable scoring (0-100) ----
    score = 0.0
    signals: list[str] = []
    score += min(n, 50) * 0.6                       # volume (<=30)
    if n >= 20:
        signals.append(f"high attack volume ({n} events)")
    score += min(len(techniques), 8) * 4            # breadth of techniques (<=32)
    if len(techniques) >= 3:
        signals.append(f"{len(techniques)} distinct MITRE techniques")
    score += min(len(paths), 20) * 0.8              # reconnaissance surface (<=16)
    if len(paths) >= 8:
        signals.append(f"probed {len(paths)} endpoints")
    score += max_sev * 4                            # worst severity (<=16)
    if max_sev >= 3:
        signals.append("high-severity activity")
    if len(tenants) >= 2:
        score += 12
        signals.append(f"targeted {len(tenants)} tenants")
    if blocked:
        score += 10
        signals.append("currently on the block list")
    score = int(min(round(score), 100))
    if not signals:
        signals.append("low-volume, low-severity activity")

    return {
        "source_ip": ip,
        "reputation": score,
        "verdict": _verdict(score),
        "events": n,
        "techniques": techniques,
        "targets": targets,
        "endpoints": len(paths),
        "tenants": len([t for t in tenants if t is not None]) or (1 if tenants else 0),
        "severity_counts": sev_counts,
        "max_severity": next((k for k, v in SEV_RANK.items() if v == max_sev), "info"),
        "blocked_events": blocked_evts,
        "blocklisted": blocked,
        "first_seen": min(ts) if ts else 0.0,
        "last_seen": max(ts) if ts else 0.0,
        "signals": signals,
    }


def build_reputation(events: list[dict], blocklisted_ips: set[str] | None = None, top: int = 200) -> dict:
    """Aggregate events (as produced by ev_dict) into ranked IP dossiers."""
    blocklisted_ips = blocklisted_ips or set()
    by_ip: dict[str, list[dict]] = {}
    for e in events:
        ip = (e.get("source_ip") or "").strip()
        if ip and ip != "0.0.0.0":
            by_ip.setdefault(ip, []).append(e)
    dossiers = [_dossier(ip, evs, ip in blocklisted_ips) for ip, evs in by_ip.items()]
    dossiers.sort(key=lambda d: (-d["reputation"], -d["events"]))
    counts = {"malicious": 0, "suspicious": 0, "low": 0, "benign": 0}
    for d in dossiers:
        counts[d["verdict"]] += 1
    return {
        "generated_at": int(time.time()),
        "total_sources": len(dossiers),
        "events_analysed": len(events),
        "verdict_counts": counts,
        "dossiers": dossiers[:top],
    }
