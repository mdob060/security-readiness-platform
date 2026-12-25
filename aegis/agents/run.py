"""CLI entry point.

    python -m aegis.agents.run --target aegis [--events results/events.jsonl]

By default every proposed action is denied (nothing acts). ``--approve-all`` is
a lab-only convenience that *approves* proposals; even then this tool does not
execute anything against a live system - approval is recorded, and execution
stays on the platform's own vetted path.
"""
from __future__ import annotations

import argparse
import json
import sys

from .guardrails import ScopeError
from .orchestrator import Orchestrator


def _load_events(path: str | None) -> list[dict]:
    if not path:
        return []
    out: list[dict] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AEGIS multi-agent SOC run (red/blue/report/improve)")
    ap.add_argument("--target", default="aegis")
    ap.add_argument("--events", default=None, help="JSONL file of security events for the blue agent")
    ap.add_argument(
        "--approve-all",
        action="store_true",
        help="Lab only: approve every proposed action (still does not execute against a live system).",
    )
    args = ap.parse_args(argv)

    approver = (lambda a: True) if args.approve_all else (lambda a: False)
    try:
        state = Orchestrator(approver=approver).run(args.target, _load_events(args.events))
    except ScopeError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2

    print(json.dumps(state.get("report", {}), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
