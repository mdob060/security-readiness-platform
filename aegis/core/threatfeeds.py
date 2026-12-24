"""External threat-intelligence feeds (AbuseIPDB, AlienVault OTX).

Enriches the platform's own IP-reputation dossiers with third-party intelligence
when an API key is configured. The integration is strictly opt-in: with no key it
is dormant and ``enrich`` returns nothing, so the platform never fabricates
external data it did not actually receive. All network calls are bounded by a
timeout, cached briefly, and fail soft - a provider error or an unreachable host
degrades to "no external data" rather than breaking reputation scoring.

Configure with environment variables:
    AEGIS_ABUSEIPDB_KEY   AbuseIPDB v2 API key   (host api.abuseipdb.com)
    AEGIS_OTX_KEY         AlienVault OTX API key (host otx.alienvault.com)
"""
from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass

import httpx

log = logging.getLogger("aegis.threatfeeds")


@dataclass
class FeedVerdict:
    source: str          # provider id, e.g. "abuseipdb"
    score: int           # normalised malicious-confidence score, 0-100
    detail: str          # short human-readable explanation
    url: str = ""        # provider reference, if any


class AbuseIPDBProvider:
    id = "abuseipdb"
    host = "api.abuseipdb.com"

    def __init__(self, key: str):
        self.key = key

    async def lookup(self, ip: str, client: httpx.AsyncClient) -> FeedVerdict | None:
        try:
            r = await client.get(
                f"https://{self.host}/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": self.key, "Accept": "application/json"},
            )
            if r.status_code != 200:
                return None
            d = r.json().get("data", {})
        except (httpx.HTTPError, ValueError) as exc:
            log.debug("abuseipdb lookup failed for %s: %s", ip, exc)
            return None
        score = int(d.get("abuseConfidenceScore", 0) or 0)
        reports = d.get("totalReports", 0)
        cc = d.get("countryCode") or "?"
        detail = f"{reports} report(s), {score}% abuse confidence ({cc})"
        return FeedVerdict(self.id, max(0, min(100, score)), detail,
                           url=f"https://www.abuseipdb.com/check/{ip}")


class OTXProvider:
    id = "otx"
    host = "otx.alienvault.com"

    def __init__(self, key: str):
        self.key = key

    async def lookup(self, ip: str, client: httpx.AsyncClient) -> FeedVerdict | None:
        try:
            r = await client.get(
                f"https://{self.host}/api/v1/indicators/IPv4/{ip}/general",
                headers={"X-OTX-API-KEY": self.key},
            )
            if r.status_code != 200:
                return None
            d = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.debug("otx lookup failed for %s: %s", ip, exc)
            return None
        pulses = int((d.get("pulse_info") or {}).get("count", 0) or 0)
        score = min(100, pulses * 12)     # many threat pulses -> high confidence
        detail = f"{pulses} OTX threat pulse(s)"
        return FeedVerdict(self.id, score, detail,
                           url=f"https://otx.alienvault.com/indicator/ip/{ip}")


class ThreatIntelAggregator:
    """Holds the configured providers and a short-lived per-IP cache."""

    def __init__(self, abuseipdb_key: str | None = None, otx_key: str | None = None,
                 ttl: float = 3600.0):
        self.providers = []
        if abuseipdb_key:
            self.providers.append(AbuseIPDBProvider(abuseipdb_key))
        if otx_key:
            self.providers.append(OTXProvider(otx_key))
        self.ttl = ttl
        self._cache: dict[str, tuple[float, list[FeedVerdict]]] = {}

    @classmethod
    def from_env(cls) -> "ThreatIntelAggregator":
        return cls(os.environ.get("AEGIS_ABUSEIPDB_KEY"), os.environ.get("AEGIS_OTX_KEY"))

    @property
    def enabled(self) -> bool:
        return bool(self.providers)

    @property
    def sources(self) -> list[str]:
        return [p.id for p in self.providers]

    async def _lookup_one(self, ip: str, client: httpx.AsyncClient) -> list[FeedVerdict]:
        now = time.time()
        hit = self._cache.get(ip)
        if hit and now - hit[0] < self.ttl:
            return hit[1]
        verdicts = []
        for p in self.providers:
            v = await p.lookup(ip, client)
            if v is not None:
                verdicts.append(v)
        if len(self._cache) > 10_000:
            self._cache.clear()
        self._cache[ip] = (now, verdicts)
        return verdicts

    async def enrich(self, ips, client: httpx.AsyncClient | None = None, limit: int = 25) -> dict:
        """Return {ip: {"score": int, "listed": bool, "sources": [...]}} for the
        given IPs. Empty when no provider is configured."""
        if not self.enabled:
            return {}
        own = client is None
        client = client or httpx.AsyncClient(timeout=4.0)
        out: dict[str, dict] = {}
        try:
            for ip in list(dict.fromkeys(ips))[:limit]:
                verdicts = await self._lookup_one(ip, client)
                if not verdicts:
                    continue
                score = max(v.score for v in verdicts)
                out[ip] = {
                    "score": score,
                    "listed": score >= 25,
                    "sources": [{"source": v.source, "score": v.score, "detail": v.detail, "url": v.url}
                                for v in verdicts],
                }
        finally:
            if own:
                await client.aclose()
        return out
