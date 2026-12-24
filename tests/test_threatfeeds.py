"""External threat-intel feeds: real client parsing (controlled transport) + dormancy."""
from __future__ import annotations

import httpx

from aegis.core.threatfeeds import AbuseIPDBProvider, OTXProvider, ThreatIntelAggregator


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_abuseipdb_parses_confidence():
    def handler(request):
        assert request.headers["Key"] == "k-abuse"
        assert request.url.params["ipAddress"] == "203.0.113.9"
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 88, "totalReports": 42,
                                                   "countryCode": "RU"}})
    async with _client(handler) as c:
        v = await AbuseIPDBProvider("k-abuse").lookup("203.0.113.9", c)
    assert v is not None and v.source == "abuseipdb" and v.score == 88
    assert "42 report" in v.detail and "RU" in v.detail


async def test_otx_parses_pulses():
    def handler(request):
        assert request.headers["X-OTX-API-KEY"] == "k-otx"
        return httpx.Response(200, json={"pulse_info": {"count": 6}})
    async with _client(handler) as c:
        v = await OTXProvider("k-otx").lookup("45.83.12.7", c)
    assert v is not None and v.source == "otx" and v.score == 72  # 6 * 12


async def test_provider_fails_soft_on_error():
    def handler(request):
        return httpx.Response(429, json={"errors": ["rate limited"]})
    async with _client(handler) as c:
        assert await AbuseIPDBProvider("k").lookup("1.2.3.4", c) is None


async def test_aggregator_dormant_without_keys():
    agg = ThreatIntelAggregator(abuseipdb_key=None, otx_key=None)
    assert agg.enabled is False
    assert agg.sources == []
    assert await agg.enrich(["203.0.113.9"]) == {}


async def test_aggregator_merges_sources():
    def handler(request):
        if request.url.host == "api.abuseipdb.com":
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90, "totalReports": 10,
                                                      "countryCode": "CN"}})
        return httpx.Response(200, json={"pulse_info": {"count": 3}})
    agg = ThreatIntelAggregator(abuseipdb_key="a", otx_key="b")
    assert agg.enabled is True and set(agg.sources) == {"abuseipdb", "otx"}
    async with _client(handler) as c:
        out = await agg.enrich(["203.0.113.9"], client=c)
    assert "203.0.113.9" in out
    rec = out["203.0.113.9"]
    assert rec["score"] == 90 and rec["listed"] is True
    assert {s["source"] for s in rec["sources"]} == {"abuseipdb", "otx"}
