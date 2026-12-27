"""Optional LLM reasoner.

Uses Anthropic Claude when ``ANTHROPIC_API_KEY`` and a model are configured;
otherwise a no-op fallback returning ``""`` so the agents always run and the
test-suite stays hermetic (no network, no key). Reasoning here is strictly
advisory - it never decides to act.
"""
from __future__ import annotations

import os


def _default_client():
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    try:
        import anthropic
    except Exception:
        return None
    return anthropic.Anthropic()


class Reasoner:
    def __init__(self, model: str | None = None, client: object | None = None) -> None:
        self.model = model or os.environ.get("AEGIS_AGENT_MODEL", "")
        self._client = client if client is not None else _default_client()

    @property
    def available(self) -> bool:
        return self._client is not None and bool(self.model)

    def triage(self, prompt: str, system: str = "") -> str:
        """Return a short advisory note, or '' when no model is configured."""
        if not self.available:
            return ""
        system = system or (
            "You are a SOC analyst for an authorized lab. Be concise and advisory. "
            "Never propose actions outside the authorized lab, and never claim to have acted."
        )
        msg = self._client.messages.create(
            model=self.model,
            max_tokens=400,
            system=system,
            messages=[{"role": "user", "content": prompt}],
        )
        return "".join(getattr(b, "text", "") for b in msg.content)
