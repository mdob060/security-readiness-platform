"""Platform-wide Prometheus metric lines appended to the gateway /metrics output.

Exposes the real security telemetry (posture score, incidents, findings, WAF
blocks, per-gateway health) so a Prometheus + Grafana stack can scrape it.
"""
from __future__ import annotations

from sqlalchemy import func, select

from aegis.db.models import IpBlock

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _g(out: list[str], name: str, value, labels: str = "", *, help_: str = "", typed: bool = True) -> None:
    if help_:
        out.append(f"# HELP {name} {help_}")
    if typed:
        out.append(f"# TYPE {name} gauge")
    out.append(f"{name}{{{labels}}} {value}" if labels else f"{name} {value}")


async def platform_metrics_lines(node, platform) -> str:
    """Build the platform KPI exposition block (newline-terminated)."""
    ov = await platform.overview(None)
    k = ov["kpis"]
    cluster = ov["cluster"]
    async with node.db.sessions() as s:
        active_blocks = await s.scalar(select(func.count(IpBlock.id)))

    out: list[str] = []
    _g(out, "aegis_requests_24h", k["requests_24h"], help_="HTTP requests across all gateways in the last 24h")
    _g(out, "aegis_blocked_24h", k["blocked_24h"], help_="Requests blocked by the WAF in the last 24h")
    _g(out, "aegis_open_incidents", k["open_incidents"], help_="Currently open incidents")
    _g(out, "aegis_open_findings", k["open_findings"], help_="Open vulnerability findings")
    _g(out, "aegis_shielded_findings", k["shielded_findings"], help_="Findings mitigated by a virtual patch")
    _g(out, "aegis_security_posture", k["posture_score"], help_="Composite security-posture score (0-100)")
    _g(out, "aegis_ip_blocks_active", int(active_blocks or 0), help_="Active entries on the WAF block list")
    _g(out, "aegis_gateways_total", cluster["total"], help_="Gateways in the cluster")
    _g(out, "aegis_gateways_healthy", cluster["healthy"], help_="Healthy gateways")

    sev = k.get("findings_by_severity", {})
    out.append("# HELP aegis_findings Open findings by severity")
    out.append("# TYPE aegis_findings gauge")
    for name in SEVERITIES:
        out.append(f'aegis_findings{{severity="{name}"}} {int(sev.get(name, 0))}')

    out.append("# HELP aegis_inventory Managed inventory counts")
    out.append("# TYPE aegis_inventory gauge")
    for kind in ("organizations", "apps", "assets", "networks"):
        out.append(f'aegis_inventory{{kind="{kind}"}} {k.get(kind, 0)}')

    out.append("# HELP aegis_gateway_up Per-gateway health (1=healthy)")
    out.append("# TYPE aegis_gateway_up gauge")
    for n in cluster["nodes"]:
        up = 1 if n["status"] == "healthy" else 0
        out.append(f'aegis_gateway_up{{gateway="{n["name"]}",zone="{n.get("zone", "")}",role="{n["role"]}"}} {up}')
    return "\n".join(out) + "\n"
