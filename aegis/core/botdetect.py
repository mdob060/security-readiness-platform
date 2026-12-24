"""Bot and automation detection.

A heuristic classifier that labels an inbound request as a real browser, a
declared search-engine crawler, a command-line tool, a headless browser, or
suspicious automation - from its User-Agent and the set of request headers a
genuine browser almost always sends (Accept, Accept-Language, Accept-Encoding).

It is deliberately transparent: every verdict carries the exact reasons, and the
policy is three-state (off / monitor / block). In *monitor* mode nothing is
blocked - the data plane only records the verdict - so an operator can measure
false positives before switching to *block*. Declared good crawlers (Googlebot,
Bingbot, ...) are never blocked when ``allow_crawlers`` is on. This is a
behavioural heuristic, not DRM: a determined client can forge any header, so the
engine never claims certainty - it reports a category and a confidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# substrings that *declare* a non-browser client (lower-cased UA match)
TOOL_UA = ("curl/", "wget/", "python-requests", "python-urllib", "go-http-client",
           "libwww-perl", "java/", "okhttp", "httpclient", "axios/", "node-fetch",
           "scrapy", "aiohttp", "postmanruntime", "insomnia")
HEADLESS_UA = ("headlesschrome", "phantomjs", "electron/", "puppeteer", "playwright", "selenium")
# well-known crawlers that honestly identify themselves
CRAWLER_UA = ("googlebot", "bingbot", "slurp", "duckduckbot", "baiduspider",
              "yandexbot", "applebot", "facebookexternalhit", "twitterbot", "linkedinbot")
BROWSER_HINT = re.compile(r"\b(mozilla|chrome|safari|firefox|edg|opera)\b", re.I)
BROWSER_HEADERS = ("accept", "accept-language", "accept-encoding")

MODES = ("off", "monitor", "block")
DEFAULT_BLOCK = ("tool", "headless", "suspicious")


@dataclass
class BotVerdict:
    is_bot: bool
    category: str          # browser | declared-crawler | tool | headless | suspicious | unknown
    score: float           # 0..1 confidence that the client is automation
    reasons: list = field(default_factory=list)


@dataclass
class BotPolicy:
    mode: str = "off"                       # off | monitor | block
    block_categories: tuple = DEFAULT_BLOCK
    allow_crawlers: bool = True

    @classmethod
    def from_config(cls, cfg: dict | None) -> "BotPolicy":
        cfg = cfg or {}
        mode = cfg.get("mode", "off")
        if mode not in MODES:
            mode = "off"
        cats = cfg.get("block_categories")
        block = tuple(c for c in cats if c) if isinstance(cats, list) and cats else DEFAULT_BLOCK
        return cls(mode=mode, block_categories=block, allow_crawlers=bool(cfg.get("allow_crawlers", True)))

    @property
    def enabled(self) -> bool:
        return self.mode in ("monitor", "block")

    def classify(self, headers: dict) -> BotVerdict:
        """Classify from a case-insensitive header mapping."""
        h = {k.lower(): v for k, v in dict(headers).items()}
        ua = (h.get("user-agent") or "").strip()
        ua_l = ua.lower()
        reasons: list[str] = []

        if not ua:
            return BotVerdict(True, "suspicious", 0.9, ["no User-Agent header"])
        if any(t in ua_l for t in HEADLESS_UA):
            return BotVerdict(True, "headless", 0.85, [f"headless/automation User-Agent ({ua[:40]})"])
        if any(t in ua_l for t in TOOL_UA):
            return BotVerdict(True, "tool", 0.95, [f"command-line/library User-Agent ({ua[:40]})"])
        if any(t in ua_l for t in CRAWLER_UA):
            return BotVerdict(True, "declared-crawler", 0.6, [f"declared crawler ({ua[:40]})"])

        missing = [x for x in BROWSER_HEADERS if x not in h]
        if missing:
            reasons.append(f"missing browser header(s): {', '.join(missing)}")
        if not BROWSER_HINT.search(ua_l):
            reasons.append("User-Agent lacks a recognised browser token")
        # a real browser sends all three hinting headers and a Mozilla-family UA
        if len(missing) >= 2 or (missing and "User-Agent lacks a recognised browser token" in reasons):
            return BotVerdict(True, "suspicious", min(0.8, 0.4 + 0.2 * len(missing)), reasons)
        if reasons:
            return BotVerdict(False, "unknown", 0.3, reasons)
        return BotVerdict(False, "browser", 0.05, ["browser-like User-Agent and headers"])

    def should_block(self, v: BotVerdict) -> bool:
        if self.mode != "block" or not v.is_bot:
            return False
        if v.category == "declared-crawler" and self.allow_crawlers:
            return False
        return v.category in self.block_categories
