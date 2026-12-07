import json

from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.core.config_vaccine import PRESETS, parse_and_validate, vaccinate


def run(obj):
    return vaccinate(json.dumps(obj).encode(), fuzz_iterations=100)


def failed_stage(report):
    return next((s.stage for s in report.stages if not s.ok), None)


def test_valid_preset_passes():
    r = run(PRESETS["valid"])
    assert r.ok and [s.stage for s in r.stages] == ["size", "parse", "schema", "semantic", "fuzz"]


def test_oversized_feature_file_rejected_at_schema():
    assert failed_stage(run(PRESETS["oversized_feature_file"])) == "schema"


def test_protected_header_rejected():
    assert failed_stage(run(PRESETS["protected_header"])) == "semantic"


def test_unknown_field_rejected():
    assert failed_stage(run(PRESETS["unknown_field"])) == "schema"


def test_duplicate_keys_and_depth_and_size():
    assert failed_stage(vaccinate(b'{"version":1,"version":2}')) == "parse"
    deep = {"version": 1, "x": [[[[[[[[1]]]]]]]]}
    assert failed_stage(run(deep)) == "parse"
    assert failed_stage(vaccinate(b" " * 70000)) == "size"


def test_strict_types():
    assert failed_stage(run({"version": "1"})) == "schema"
    assert failed_stage(run({"version": True})) == "schema"


def test_duplicate_features_semantic():
    assert failed_stage(run({"version": 2, "features": ["a", "a"]})) == "semantic"


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=2000))
def test_fuzz_validator_never_crashes_on_bytes(raw):
    cfg, stages = parse_and_validate(raw)
    assert cfg is None or stages[-1].ok


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=5) | st.dictionaries(st.text(max_size=10), c, max_size=5), max_leaves=30)


@settings(max_examples=300, deadline=None)
@given(st.dictionaries(st.sampled_from(["version", "features", "header_rules", "max_body_bytes",
                                        "cache_ttl_seconds", "upstream_timeout_ms", "other"]), json_values))
def test_fuzz_structured(obj):
    cfg, _ = parse_and_validate(json.dumps(obj).encode())
    if cfg is not None:
        assert 1 <= cfg.version and len(cfg.features) <= 200
