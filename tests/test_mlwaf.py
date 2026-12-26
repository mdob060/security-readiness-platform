"""AI WAF: supervised payload classifier + advisory data-plane integration."""
from __future__ import annotations

import tempfile
from urllib.parse import quote

import pytest

from aegis.core import mlwaf
from aegis.db.models import Event
from sqlalchemy import select
from tests.topology import lab

# A comment-obfuscated UNION SELECT: it breaks the \bunion\b...select signature
# (so the deterministic WAF misses it) but keeps the malicious character shape.
EVASIVE = "UNI/**/ON/**/SELECT/**/password/**/FROM/**/users"


def test_lexical_fallback_separates_attacks_from_benign():
    """Before any model is trained, the transparent lexical scorer still works."""
    clf = mlwaf.PayloadClassifier(path=tempfile.mkdtemp(), threshold=0.75)
    assert not clf.ready
    mal = clf.assess("q=1' OR '1'='1' UNION SELECT password FROM users--")
    ben = clf.assess("q=network security best practices")
    assert mal["engine"] == "lexical"
    assert mal["score"] > 0.8 and mal["flagged"]
    assert ben["score"] < 0.3 and not ben["flagged"]
    assert mal["indicators"]  # explainable


def test_classifier_trains_with_honest_held_out_metrics():
    if not mlwaf.HAVE_ML:
        pytest.skip("scikit-learn not installed")
    clf = mlwaf.PayloadClassifier(path=tempfile.mkdtemp(), threshold=0.6)
    card = clf.train()
    # deterministic (fixed seed + stratified split): respectable generalisation
    assert card.recall >= 0.8 and card.precision >= 0.75 and card.f1 >= 0.8
    assert card.n_malicious > 0 and card.n_benign > 0
    assert clf.ready and clf.info()["engine"] == "ml"
    # generalises to a signature-evading variant, and does NOT fire on benign
    # text that merely contains attack keywords
    assert clf.assess(EVASIVE)["flagged"]
    assert not clf.assess("q=union station opening hours")["flagged"]
    assert not clf.assess("search=how to select a good password manager")["flagged"]


def test_persisted_model_reloads():
    if not mlwaf.HAVE_ML:
        pytest.skip("scikit-learn not installed")
    d = tempfile.mkdtemp()
    v = mlwaf.PayloadClassifier(path=d).train().version
    again = mlwaf.PayloadClassifier(path=d)  # loads current.json
    assert again.ready and again.card.version == v


async def test_mlwaf_api_train_and_dry_run(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WAF_MODEL_DIR", str(tmp_path / "wafmodels"))
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            if not mlwaf.HAVE_ML:
                pytest.skip("scikit-learn not installed")
            # enable + set block mode with a low threshold, then train via the API
            r = await c.patch("/api/mlwaf", json={"enabled": True, "mode": "block", "threshold": 0.6})
            assert r.status_code == 200, r.text
            r = await c.post("/api/mlwaf/train")
            assert r.status_code == 200 and r.json()["card"]["f1"] >= 0.7, r.text
            assert (await c.get("/api/mlwaf")).json()["ready"]
            # dry-run scorer: evasive flagged, benign not
            a = (await c.post("/api/mlwaf/test", json={"payload": EVASIVE})).json()["assessment"]
            b = (await c.post("/api/mlwaf/test", json={"payload": "q=quarterly sales report"})).json()["assessment"]
            assert a["flagged"] and not b["flagged"]
        finally:
            await c.aclose()


async def test_mlwaf_blocks_signature_evading_payload_in_dataplane(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_WAF_MODEL_DIR", str(tmp_path / "wafmodels2"))
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            if not mlwaf.HAVE_ML:
                pytest.skip("scikit-learn not installed")
            apps = (await c.get("/api/apps")).json()["apps"]
            bank = next(a for a in apps if a["slug"] == "portal")
            await c.patch("/api/mlwaf", json={"enabled": True, "mode": "block", "threshold": 0.6})
            await c.post("/api/mlwaf/train")
            atk = L.client(0, ip="198.51.100.23")
            try:
                r = await atk.get(bank["public_path"] + "?q=" + quote(EVASIVE))
            finally:
                await atk.aclose()
            assert r.status_code == 403 and r.headers.get("x-aegis-waf") == "blocked", r.status_code
            async with L.node(0).db.sessions() as s:
                kinds = (await s.execute(select(Event.kind, Event.rule).where(Event.source_ip == "198.51.100.23"))).all()
            assert any(k == "mlwaf" and rule == "ai-waf" for k, rule in kinds), kinds
        finally:
            await c.aclose()
