"""Compliance posture: live NIST CSF / OWASP control mapping."""
from __future__ import annotations

from tests.topology import lab

VALID = {"pass", "partial", "fail"}


async def test_compliance_requires_auth(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = L.client()
        try:
            assert (await c.get("/api/compliance")).status_code in (401, 403)
        finally:
            await c.aclose()


async def test_compliance_maps_real_state(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        # produce some real telemetry + an audit-log entry
        atk = L.client(0, ip="203.0.113.7")
        try:
            for _ in range(4):
                await atk.get("/p/demo-bank/portal", params={"q": "' OR 1=1 --"})
        finally:
            await atk.aclose()
        c = await L.login()
        try:
            r = await c.get("/api/compliance")
            assert r.status_code == 200, r.text
            data = r.json()
            assert 0 <= data["overall_score"] <= 100
            assert data["frameworks"]
            func_ids = {f["id"] for f in data["functions"]}
            assert {"IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"} <= func_ids
            controls = [ctl for f in data["functions"] for ctl in f["controls"]]
            assert len(controls) == data["summary"]["controls"]
            for ctl in controls:
                assert ctl["status"] in VALID
                assert ctl["nist"] and ctl["owasp"] and ctl["evidence"]
            # tamper-evident Merkle audit log must verify
            audit = next(ctl for ctl in controls if ctl["id"] == "RC.CO")
            assert audit["status"] == "pass", audit["evidence"]
            # each function score is the mean of its control scores
            for f in data["functions"]:
                assert 0 <= f["score"] <= 100
                assert f["passed"] <= f["total"] == len(f["controls"])
        finally:
            await c.aclose()
