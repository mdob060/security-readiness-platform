"""End-to-end scenarios from the engineering guide (sections 10 and 14)."""
import json

import pytest

from aegis.core import e2e
from aegis.core.crypto import b64d
from aegis.core.merkle import verify_inclusion

pytestmark = pytest.mark.asyncio


async def test_normal_response(client):
    r = await client.get("/fetch")
    assert r.status_code == 200
    assert r.headers["x-aegis-verified"] == "true"
    assert r.headers["x-aegis-edge"] == "edge-a"
    assert b"AEGIS" in r.content


@pytest.mark.parametrize("mode,reason", [
    ("body", "digest_mismatch"), ("inject_script", "bad_signature"), ("header", "bad_signature"),
    ("strip_signature", "missing_signature"), ("swap_path", "bad_signature"),
    ("forged_key", "bad_signature"), ("unknown_key", "unknown_key"),
])
async def test_tampering_fails_over_to_b(topo, client, mode, reason):
    await topo.lab.set_edge("edge-a", tamper=mode)
    r = await client.get("/fetch")
    assert r.status_code == 200 and r.headers["x-aegis-edge"] == "edge-b"
    assert r.headers["x-aegis-failover"] == "true"
    ev = (await client.get("/aegis/events")).json()[0]
    assert ev["attempts"][0]["reason"] == reason
    assert b"evil.invalid" not in r.content and b"Forged" not in r.content


async def test_breaker_skips_tampering_edge(topo, client):
    await topo.lab.set_edge("edge-a", tamper="body")
    await client.get("/fetch")
    await client.get("/fetch")
    ev = (await client.get("/aegis/events")).json()[0]
    assert ev["attempts"][0]["outcome"] == "skipped" and ev["edge"] == "edge-b"


@pytest.mark.parametrize("modes", [{"offline": True}, {"blackhole": True}])
async def test_outage_fails_over(topo, client, modes):
    await topo.lab.set_edge("edge-a", **modes)
    r = await client.get("/fetch")
    assert r.status_code == 200 and r.headers["x-aegis-edge"] == "edge-b"


async def test_both_down_fail_closed(topo, client):
    await topo.lab.set_edge("edge-a", offline=True)
    await topo.lab.set_edge("edge-b", tamper="inject_script")
    r = await client.get("/fetch")
    assert r.status_code == 502
    assert r.headers["x-aegis-verified"] == "false"
    assert r.json()["error"] == "no_verified_response"
    assert b"evil.invalid" not in r.content


async def test_replay_dynamic(topo, client):
    assert (await client.get("/api/time?edge=edge-a")).status_code == 200
    await topo.lab.set_edge("edge-a", tamper="replay")
    r = await client.get("/api/time")
    assert r.headers["x-aegis-edge"] == "edge-b"


async def test_client_supplied_challenge_is_bound(client):
    ch = "0123456789abcdef0123456789abcdef"
    r = await client.get("/api/time", headers={"x-aegis-challenge": ch})
    assert f'nonce="{ch}"' in r.headers["signature-input"]


async def test_downgrade_rejected(topo, client):
    await client.get("/fetch")
    await topo.lab.publish_next()
    r = await client.get("/fetch?edge=edge-b")
    assert r.headers["x-aegis-version"] == "2"
    await topo.lab.set_edge("edge-a", tamper="replay")
    r = await client.get("/fetch")
    assert r.headers["x-aegis-version"] == "2" and r.headers["x-aegis-edge"] == "edge-b"


async def test_signed_404_passes_through(client):
    r = await client.get("/c/does-not-exist.html")
    assert r.status_code == 404 and r.headers["x-aegis-verified"] == "true"


async def test_e2e_secure_note(client):
    priv, pub = e2e.new_client_key()
    r = await client.get("/api/secure-note", headers={"x-aegis-client-key": pub})
    assert r.status_code == 200 and b"LAB-0001" not in r.content
    plain = e2e.decrypt(priv, r.json()["sensitive"], b"/api/secure-note")
    assert b"LAB-0001" in plain


async def test_transparency_log_proofs(client):
    for _ in range(5):
        await client.get("/fetch")
    sth = (await client.get("/aegis/log/sth")).json()
    n = sth["tree_size"]
    assert n >= 6  # login audit entry + 5 verifications
    p = (await client.get("/aegis/log/proof/3")).json()
    assert p["tree_size"] == n
    assert verify_inclusion(3, n, b64d(p["leaf_hash"]), [b64d(x) for x in p["audit_path"]], b64d(sth["root_hash"]))
    c = (await client.get("/aegis/log/consistency?first=2")).json()
    assert c["second"] == n


async def test_scenario_suite_all_pass(topo):
    rep = await topo.lab.run_scenarios()
    failed = [s["title"] for s in rep["scenarios"] if not s["passed"]]
    assert not failed, failed


async def test_benchmark_metrics(topo):
    rep = await topo.lab.benchmark(10)
    s = rep["scenarios"]
    assert s["normal"]["false_positive_rate"] == 0.0
    assert s["tamper_body"]["detection_rate"] == 1.0
    assert s["tamper_inject_script"]["detection_rate"] == 1.0
    assert s["outage_503"]["availability"] == 1.0
    assert {"mean", "median", "p95", "n"} <= set(s["normal"]["latency_ms"])


async def test_canary_rollback_and_promote(topo, client):
    from aegis.core.config_vaccine import PRESETS
    bad = await client.post("/aegis/config/deploy", content=json.dumps(PRESETS["canary_breaker"]))
    rep = bad.json()
    assert rep["rolled_back"] and not rep["deployed"]
    assert (await client.get("/fetch")).status_code == 200
    good = (await client.post("/aegis/config/deploy", content=json.dumps(PRESETS["valid"]))).json()
    assert good["deployed"]
    rejected = (await client.post("/aegis/config/deploy", content=json.dumps(PRESETS["oversized_feature_file"]))).json()
    assert not rejected["deployed"] and not rejected["rolled_back"]


async def test_metrics_and_status(client):
    await client.get("/fetch")
    m = await client.get("/metrics")
    assert "aegis_requests_total" in m.text
    s = (await client.get("/aegis/status")).json()
    assert s["log"]["integrity_ok"] and len(s["edges"]) == 2


async def test_lab_endpoints_require_auth_on_edges(topo):
    import httpx
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=topo.edge_a), base_url="http://edge-a") as c:
        r = await c.post("/__edge/control", json={"offline": True})
        assert r.status_code == 401


async def test_dashboard_served_with_csp(client):
    r = await client.get("/")
    assert r.status_code == 200 and "content-security-policy" in r.headers


async def test_origin_versions_survive_restart(tmp_path):
    import httpx

    from aegis.core.crypto import SigningKey
    from aegis.origin.app import create_app
    key = SigningKey.generate("k")
    app = create_app(key, admin_token="t", state_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://o") as c:
        assert (await c.post("/__origin/publish-next", headers={"x-aegis-admin-token": "t"})).json()["version"] == 2
    app2 = create_app(key, admin_token="t", state_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app2), base_url="http://o") as c:
        assert (await c.get("/content/index.html")).headers["x-aegis-version"] == "2"
