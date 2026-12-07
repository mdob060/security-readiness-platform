"""Tiny environment helpers (12-factor configuration)."""
from __future__ import annotations

import os


def env_str(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def env_bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def parse_edges(spec: str) -> list[tuple[str, str]]:
    """``"edge-a=http://edge-a:8000,edge-b=http://edge-b:8000"`` -> [(name, url), ...]."""
    out = []
    for part in filter(None, (p.strip() for p in spec.split(","))):
        name, url = part.split("=", 1)
        out.append((name.strip(), url.strip().rstrip("/")))
    return out
