"""Bot & automation detection: classifier, policy, data-plane enforcement, API."""
from __future__ import annotations

from aegis.core.botdetect import BotPolicy
from tests.topology import lab

BROWSER = {"user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36",
           "accept": "text/html", "accept-language": "en", "accept-encoding": "gzip"}


def test_classifier_categories():
    bp = BotPolicy.from_config({"mode": "block"})
    assert bp.classify(BROWSER).category == "browser"
    assert bp.classify({"user-agent": "curl/8.4.0"}).category == "tool"
    assert bp.classify({"user-agent": "Mozilla/5.0 HeadlessChrome/120"}).category == "headless"
    assert bp.classify({"user-agent": "Googlebot/2.1"}).category == "declared-crawler"
    assert bp.classify({}).category == "suspicious"            # no UA at all


def test_policy_block_decisions():
    bp = BotPolicy.from_config({"mode": "block", "allow_crawlers": True})
    assert bp.should_block(bp.classify({"user-agent": "curl/8.4"})) is True
    assert bp.should_block(bp.classify(BROWSER)) is False
    # a declared crawler is spared while allow_crawlers is on, blocked when off
    assert bp.should_block(bp.classify({"user-agent": "bingbot/2.0"})) is False
    strict = BotPolicy.from_config({"mode": "block", "allow_crawlers": False,
                                    "block_categories": ["declared-crawler", "tool"]})
    assert strict.should_block(strict.classify({"user-agent": "bingbot/2.0"})) is True
    # monitor mode never blocks
    mon = BotPolicy.from_config({"mode": "monitor"})
    assert mon.should_block(mon.classify({"user-agent": "curl/8"})) is False and mon.enabled


async def test_dataplane_blocks_tool_when_policy_block(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        node.bot_policy = BotPolicy.from_config({"mode": "block"})
        c = L.client(0, ip="198.51.100.5")
        try:
            # a browser-looking client passes; a curl client is refused
            good = await c.get("/p/demo-bank/portal", headers=BROWSER)
            assert good.status_code == 200
            bad = await c.get("/p/demo-bank/portal", headers={"user-agent": "curl/8.4.0"})
            assert bad.status_code == 403
        finally:
            await c.aclose()


async def test_bots_endpoint(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            r = await c.get("/api/bots")
            assert r.status_code == 200 and r.json()["config"]["mode"] == "off"
            r2 = await c.patch("/api/bots", json={"mode": "monitor"})
            assert r2.status_code == 200 and r2.json()["config"]["mode"] == "monitor"
            assert r2.json()["config"]["enabled"] is True
        finally:
            await c.aclose()
