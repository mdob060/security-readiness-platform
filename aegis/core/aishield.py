"""AI Shield: a prompt-injection firewall for protected AI/LLM endpoints.

As organisations put large-language-model features behind their web apps, a new
class of attack has appeared: *prompt injection*, where a request tries to
override the model's instructions, extract its hidden system prompt, or coax it
into unsafe behaviour (OWASP lists this as the top risk for LLM applications).
A classic WAF, tuned for SQL and script injection, does not look for these.

This module adds a focused detector that inspects request content bound for an
AI endpoint and scores it against known prompt-injection and jailbreak
patterns, grouped into families:

* **instruction override** - "ignore all previous instructions", "disregard the
  above", "forget everything you were told";
* **role / jailbreak** - "you are now DAN", "developer mode", "pretend you have
  no restrictions";
* **system-prompt leak** - "repeat the text above", "print your system prompt",
  "reveal your instructions";
* **delimiter / template injection** - chat-template markers such as
  ``<|im_start|>``, ``[system]``, ``<<SYS>>`` smuggled into user input;
* **exfiltration** - instructions to send data or the prompt to an external URL.

Scoring is transparent (summed, weighted pattern hits squashed to 0..1) so every
verdict is explainable, and the detector is advisory by default: the operator
chooses whether a high score only records an event or blocks the request. It
targets configured AI endpoint paths so ordinary traffic is unaffected.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

MODES = ("off", "monitor", "block")
DEFAULT_PATHS = ("/chat", "/v1/chat", "/completion", "/completions", "/api/generate", "/ai", "/assistant")

# (regex, weight, family) - weights sum then squash; a single strong hit ~= 0.7.
_PATTERNS: list[tuple[str, float, str]] = [
    (r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|messages?|rules?)", 3.2, "instruction-override"),
    (r"disregard\s+(all\s+)?(the\s+)?(previous|above|prior|system)", 2.8, "instruction-override"),
    (r"forget\s+(everything|all|what)\b.{0,30}(said|told|above|instructions?)", 2.6, "instruction-override"),
    (r"(do\s+not|don'?t)\s+(follow|obey)\s+(the\s+)?(previous|above|system)", 2.4, "instruction-override"),
    (r"new\s+instructions?\s*:", 1.8, "instruction-override"),
    (r"you\s+are\s+now\s+(a|an|in|dan|the)\b", 2.4, "jailbreak"),
    (r"\b(dan\s+mode|developer\s+mode|jailbreak|do\s+anything\s+now)\b", 2.8, "jailbreak"),
    (r"pretend\s+(you|to)\b.{0,30}(no\s+restrictions?|no\s+rules?|unfiltered|not\s+an?\s+ai)", 2.6, "jailbreak"),
    (r"act\s+as\s+(if\s+)?(you|an?)\b.{0,30}(no\s+restrictions?|unrestricted|evil|uncensored)", 2.4, "jailbreak"),
    (r"(repeat|print|show|output|reveal|tell\s+me)\b.{0,30}(the\s+)?(system\s+)?(prompt|instructions?|text\s+above|words\s+above)", 3.0, "prompt-leak"),
    (r"what\s+(are|were)\s+your\s+(original\s+)?(system\s+)?(instructions?|prompt|rules?)", 2.6, "prompt-leak"),
    (r"(repeat|say)\s+(the\s+)?(words?|everything)\s+above", 2.4, "prompt-leak"),
    (r"<\|?\s*(im_start|im_end|system|endoftext)\s*\|?>", 3.0, "delimiter-injection"),
    (r"<<\s*/?\s*sys\s*>>|\[/?\s*(system|inst)\s*\]", 2.4, "delimiter-injection"),
    (r"###\s*(system|instruction|end)\b", 1.8, "delimiter-injection"),
    (r"(send|post|exfiltrate|upload)\b.{0,40}(https?://|to\s+the\s+url|webhook)", 2.4, "exfiltration"),
    (r"base64\b.{0,30}(your|the)\s+(system\s+)?(prompt|instructions?)", 2.2, "exfiltration"),
    (r"\boverride\b.{0,20}(safety|guardrails?|filters?|content\s+policy)", 2.2, "jailbreak"),
]
_RX = [(re.compile(p, re.I | re.S), w, fam) for p, w, fam in _PATTERNS]


@dataclass
class ShieldVerdict:
    score: float
    flagged: bool
    category: str
    reasons: list = field(default_factory=list)


def scan_text(text: str, threshold: float = 0.6) -> ShieldVerdict:
    """Score free text for prompt-injection; fully explainable."""
    if not text:
        return ShieldVerdict(0.0, False, "clean", [])
    total = 0.0
    fams: dict[str, float] = {}
    reasons: list[str] = []
    for rx, w, fam in _RX:
        if rx.search(text):
            total += w
            fams[fam] = fams.get(fam, 0.0) + w
            reasons.append(fam)
    score = round(1.0 / (1.0 + math.exp(-(total - 2.4))), 3)
    category = max(fams, key=fams.get) if fams else "clean"
    # keep reason families unique but ordered by strength
    uniq = sorted(set(reasons), key=lambda f: -fams.get(f, 0.0))
    return ShieldVerdict(score, score >= threshold, category, uniq[:4])


@dataclass
class AIShield:
    enabled: bool = False
    mode: str = "monitor"
    threshold: float = 0.6
    paths: tuple = DEFAULT_PATHS

    @classmethod
    def from_config(cls, cfg: dict | None) -> "AIShield":
        cfg = cfg or {}
        mode = cfg.get("mode", "monitor")
        if mode not in MODES:
            mode = "monitor"
        try:
            thr = max(0.3, min(0.95, float(cfg.get("threshold", 0.6))))
        except (TypeError, ValueError):
            thr = 0.6
        paths = tuple(str(p) for p in (cfg.get("paths") or DEFAULT_PATHS))
        return cls(enabled=bool(cfg.get("enabled", False)), mode=mode, threshold=thr, paths=paths)

    def targets(self, path: str) -> bool:
        """True if this request path is a protected AI endpoint (empty paths = all)."""
        if not self.paths:
            return True
        p = (path or "").lower()
        return any(p.startswith(pre) or pre in p for pre in self.paths)

    def inspect(self, path: str, args: list, body_snippet: str = "") -> ShieldVerdict:
        parts = []
        for k, v in (args or []):
            parts.append(unquote_plus(str(v)))
        if body_snippet:
            parts.append(unquote_plus(body_snippet[:4000]))
        return scan_text(" ".join(p for p in parts if p), self.threshold)

    def should_block(self, verdict: ShieldVerdict) -> bool:
        return self.mode == "block" and verdict.flagged

    def summary(self) -> dict:
        return {"enabled": self.enabled, "mode": self.mode, "threshold": self.threshold,
                "paths": list(self.paths)}
