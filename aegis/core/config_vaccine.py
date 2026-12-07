"""Config Vaccine: a safety pipeline for edge configuration changes.

Stages (each one must pass before the next runs):

1. ``size``     - hard byte limit before parsing anything.
2. ``parse``    - strict JSON, bounded nesting depth, no duplicate keys.
3. ``schema``   - strict typed schema (unknown fields rejected, numeric ranges,
                  bounded list lengths, identifier patterns).
4. ``semantic`` - cross-field rules: duplicate entries, protected headers, ...
5. ``fuzz``     - mutation fuzzing of the loader: hundreds of mutated variants
                  of the candidate must be either rejected cleanly or loaded
                  without an unhandled exception.
6. ``canary``   - (gateway, async) push to one edge, probe through the full
                  verification path, compare error rate to a threshold.
7. ``promote`` / ``rollback``.

Stages 1-5 are pure functions and are property-tested with Hypothesis.
A single historical incident cannot be "proven" to be prevented by this; what
the tests show is that the *class* of failure (oversized / duplicated feature
files, out-of-range values) is rejected before reaching any edge.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

MAX_CONFIG_BYTES = 64 * 1024
MAX_DEPTH = 6
MAX_FEATURES = 200
PROTECTED_HEADERS = {
    "signature", "signature-input", "content-digest", "x-aegis-version",
    "content-type", "content-length", "transfer-encoding",
}


class HeaderRule(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["set", "remove"]
    name: str = Field(pattern=r"^[a-z0-9-]{1,64}$")
    value: str = Field(default="", max_length=512)


class EdgeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: int = Field(ge=1, le=10**9)
    cache_ttl_seconds: int = Field(default=60, ge=0, le=86400)
    upstream_timeout_ms: int = Field(default=3000, ge=50, le=30000)
    max_body_bytes: int = Field(default=5_000_000, ge=64, le=10_000_000)
    features: list[str] = Field(default_factory=list, max_length=MAX_FEATURES)
    header_rules: list[HeaderRule] = Field(default_factory=list, max_length=50)

    @field_validator("features")
    @classmethod
    def _feature_names(cls, v: list[str]) -> list[str]:
        import re
        for name in v:
            if not re.fullmatch(r"[a-z0-9_]{1,64}", name):
                raise ValueError(f"invalid feature name {name!r}")
        return v


DEFAULT_EDGE_CONFIG = EdgeConfig(version=1)


@dataclass
class StageResult:
    stage: str
    ok: bool
    detail: str = ""


@dataclass
class VaccineReport:
    ok: bool
    stages: list[StageResult] = field(default_factory=list)
    config: EdgeConfig | None = None

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "stages": [s.__dict__ for s in self.stages],
            "config": self.config.model_dump() if self.config else None,
        }


class EdgeLoadError(Exception):
    pass


def load_into_runtime(cfg: EdgeConfig) -> dict:
    """The edge's own loader (also used by aegis.edge). Must never crash."""
    features = set(cfg.features)
    if len(features) != len(cfg.features):
        raise EdgeLoadError("duplicate feature entries")
    if len(features) > MAX_FEATURES:
        raise EdgeLoadError("feature table overflow")
    return {
        "cache_ttl": cfg.cache_ttl_seconds,
        "timeout_s": cfg.upstream_timeout_ms / 1000,
        "max_body": cfg.max_body_bytes,
        "features": frozenset(features),
        "set_headers": {r.name: r.value for r in cfg.header_rules if r.action == "set"},
        "remove_headers": {r.name for r in cfg.header_rules if r.action == "remove"},
    }


def _depth(obj, d: int = 0) -> int:
    if isinstance(obj, dict):
        return max([_depth(v, d + 1) for v in obj.values()] or [d + 1])
    if isinstance(obj, list):
        return max([_depth(v, d + 1) for v in obj] or [d + 1])
    return d


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def parse_and_validate(raw: bytes) -> tuple[EdgeConfig | None, list[StageResult]]:
    stages: list[StageResult] = []
    if len(raw) > MAX_CONFIG_BYTES:
        stages.append(StageResult("size", False, f"{len(raw)} bytes > {MAX_CONFIG_BYTES}"))
        return None, stages
    stages.append(StageResult("size", True, f"{len(raw)} bytes"))

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
        if not isinstance(data, dict):
            raise ValueError("top-level must be an object")
        if _depth(data) > MAX_DEPTH:
            raise ValueError(f"nesting deeper than {MAX_DEPTH}")
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        stages.append(StageResult("parse", False, str(exc)[:300]))
        return None, stages
    stages.append(StageResult("parse", True, "strict JSON"))

    try:
        cfg = EdgeConfig.model_validate(data)
    except ValidationError as exc:
        errs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:5])
        stages.append(StageResult("schema", False, errs))
        return None, stages
    stages.append(StageResult("schema", True, "EdgeConfig v1"))

    problems = []
    if len(set(cfg.features)) != len(cfg.features):
        problems.append("duplicate feature entries")
    names = [r.name for r in cfg.header_rules]
    if len(set(names)) != len(names):
        problems.append("duplicate header rules")
    touched = PROTECTED_HEADERS.intersection(names)
    if touched:
        problems.append(f"rules touch protected headers: {sorted(touched)}")
    if problems:
        stages.append(StageResult("semantic", False, "; ".join(problems)))
        return None, stages
    stages.append(StageResult("semantic", True, "no conflicts"))
    return cfg, stages


def _mutate(rng: random.Random, data: dict) -> dict:
    d = json.loads(json.dumps(data))
    choice = rng.randrange(7)
    keys = list(d) or ["version"]
    k = rng.choice(keys)
    if choice == 0:
        d[k] = rng.choice([None, -1, 0, 2**63, "x" * rng.randrange(1, 600), [], {}, True, 1.5])
    elif choice == 1:
        d.pop(k, None)
    elif choice == 2:
        d["unexpected_" + str(rng.randrange(99))] = 1
    elif choice == 3:
        d["features"] = [rng.choice(["a", "b", "bot_score", "A!", ""]) for _ in range(rng.randrange(0, 260))]
    elif choice == 4:
        d["header_rules"] = [{"action": rng.choice(["set", "remove", "drop"]),
                              "name": rng.choice(["x-a", "signature", "BAD NAME", "x-b"]),
                              "value": "v"} for _ in range(rng.randrange(0, 60))]
    elif choice == 5:
        d["max_body_bytes"] = rng.choice([0, 63, 64, 10**7, 10**7 + 1])
    else:
        d["upstream_timeout_ms"] = rng.choice([0, 49, 50, 30000, 30001, "100"])
    return d


def fuzz_loader(cfg: EdgeConfig, iterations: int = 300, seed: int = 1337) -> StageResult:
    rng = random.Random(seed)
    base = cfg.model_dump()
    accepted = rejected = 0
    for _ in range(iterations):
        raw = json.dumps(_mutate(rng, base)).encode()
        try:
            candidate, _ = parse_and_validate(raw)
        except Exception as exc:  # the validator itself must never crash
            return StageResult("fuzz", False, f"validator crashed: {type(exc).__name__}: {exc}")
        if candidate is None:
            rejected += 1
            continue
        try:
            load_into_runtime(candidate)
            accepted += 1
        except EdgeLoadError:
            return StageResult("fuzz", False, "a schema-valid mutation broke the edge loader")
        except Exception as exc:
            return StageResult("fuzz", False, f"loader crashed: {type(exc).__name__}: {exc}")
    try:
        load_into_runtime(cfg)
    except Exception as exc:
        return StageResult("fuzz", False, f"candidate does not load: {exc}")
    return StageResult("fuzz", True, f"{iterations} mutants: {accepted} loaded, {rejected} cleanly rejected")


def vaccinate(raw: bytes, fuzz_iterations: int = 300) -> VaccineReport:
    cfg, stages = parse_and_validate(raw)
    if cfg is None:
        return VaccineReport(False, stages)
    fz = fuzz_loader(cfg, fuzz_iterations)
    stages.append(fz)
    return VaccineReport(fz.ok, stages, cfg if fz.ok else None)


PRESETS = {
    "valid": {
        "version": 2, "cache_ttl_seconds": 30, "upstream_timeout_ms": 2500,
        "max_body_bytes": 2_000_000, "features": ["bot_score", "geo_hint"],
        "header_rules": [{"action": "set", "name": "x-edge-policy", "value": "aegis-lab"}],
    },
    "oversized_feature_file": {
        "version": 3,
        "features": [f"feature_{i % 150}" for i in range(300)],
    },
    "protected_header": {
        "version": 4,
        "header_rules": [{"action": "remove", "name": "signature"}],
    },
    "unknown_field": {"version": 5, "cache_ttl_seconds": 30, "debug_mode": True},
    "canary_breaker": {
        "version": 6, "cache_ttl_seconds": 30, "max_body_bytes": 100,
        "features": ["bot_score"],
    },
}
