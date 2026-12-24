"""MLOps: persisted, versioned anomaly-model registry (train once, serve many)."""
from __future__ import annotations

import pytest

from aegis.core.mlops import HAVE_ML, AnomalyModelRegistry
from tests.topology import lab

pytestmark = pytest.mark.skipif(not HAVE_ML, reason="scikit-learn/joblib not installed")


def _profiles(n: int) -> list[dict]:
    # n ordinary sources plus one clear outlier (many attacks, high burst)
    out = [{"source_ip": f"10.0.0.{i}", "events": 3 + i % 3, "distinct_attacks": 1,
            "distinct_paths": 2, "severity_mean": 1.0, "blocked_ratio": 0.1,
            "burst_rate": 0.5} for i in range(n)]
    out.append({"source_ip": "66.66.66.66", "events": 400, "distinct_attacks": 9,
                "distinct_paths": 40, "severity_mean": 3.8, "blocked_ratio": 0.95, "burst_rate": 25.0})
    return out


def test_train_persist_reload_and_score(tmp_path):
    reg = AnomalyModelRegistry(str(tmp_path / "models"))
    assert reg.available and not reg.ready
    card = reg.train(_profiles(12))
    assert card.algo == "IsolationForest" and card.n_samples == 13 and len(card.sha256) == 64
    assert (tmp_path / "models" / f"model-{card.version}.joblib").exists()
    assert (tmp_path / "models" / "current.json").exists()

    # a brand-new registry on the same dir loads the persisted model without refitting
    reg2 = AnomalyModelRegistry(str(tmp_path / "models"))
    assert reg2.ready and reg2.card.version == card.version
    scored = reg2.score(_profiles(12))
    assert scored and scored[0]["source_ip"] == "66.66.66.66"      # outlier ranked first
    assert scored[0]["anomaly"] is True

    # retraining supersedes the pointer and records history
    card2 = reg2.train(_profiles(14))
    assert card2.version != card.version and card.version in card2.history


def test_train_needs_minimum_samples(tmp_path):
    reg = AnomalyModelRegistry(str(tmp_path / "m"))
    with pytest.raises(ValueError):
        reg.train(_profiles(3))


async def test_ml_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_MODEL_DIR", str(tmp_path / "apimodels"))
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node(0)
        # seed attacker telemetry so training has distinct sources
        for i in range(12):
            await node.emit("waf", "blocked", severity="high", source_ip=f"203.0.113.{i}",
                            app="portal", path=f"/x{i}", rule="r", attack="T1190")
        await node.emit("waf", "blocked", severity="critical", source_ip="66.66.66.66",
                        app="portal", path="/admin", rule="sqli", attack="T1190")
        c = await L.login()
        try:
            m0 = await c.get("/api/ml/model")
            assert m0.status_code == 200 and m0.json()["ready"] in (False, True)
            tr = await c.post("/api/ml/train?window_h=72&limit=5000")
            assert tr.status_code == 200, tr.text
            ver = tr.json()["card"]["version"]
            sc = await c.get("/api/ml/score?window_h=72")
            assert sc.status_code == 200 and sc.json()["ready"] is True
            assert sc.json()["model_version"] == ver and sc.json()["advisory_only"] is True
        finally:
            await c.aclose()
