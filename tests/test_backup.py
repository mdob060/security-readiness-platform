"""Signed configuration backup & restore (DR): sealing, tamper rejection, round-trip."""
from __future__ import annotations

import json

import pytest

from aegis.core import backup
from tests.topology import lab

SECRET = "backup-unit-secret"


def test_seal_and_verify_roundtrip():
    env = backup.seal({"settings": [{"key": "a", "value": {"x": 1}}]}, SECRET)
    assert env["alg"] == "HS256" and len(env["hmac"]) == 64
    payload = backup.verify(env, SECRET)
    assert payload["tables"]["settings"][0]["key"] == "a"
    assert payload["counts"]["settings"] == 1


def test_verify_rejects_tamper_and_wrong_key():
    env = backup.seal({"settings": [{"key": "a", "value": 1}]}, SECRET)
    with pytest.raises(backup.BackupError):
        backup.verify(env, "other-key")                       # wrong signing key
    tampered = json.loads(json.dumps(env))
    tampered["data"]["tables"]["settings"][0]["value"] = 999   # change content, keep old hmac
    with pytest.raises(backup.BackupError):
        backup.verify(tampered, SECRET)
    with pytest.raises(backup.BackupError):
        backup.verify({"nope": True}, SECRET)                  # not an envelope


async def test_export_restore_end_to_end(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        c = await L.login()
        try:
            # set a distinctive setting, export, change it, then restore it back
            await c.patch("/api/headers", json={"level": "strict"})
            exp = await c.get("/api/backup/export")
            assert exp.status_code == 200 and "attachment" in exp.headers["content-disposition"]
            env = exp.json()
            assert env["alg"] == "HS256" and env["data"]["counts"]["settings"] >= 1

            await c.patch("/api/headers", json={"level": "baseline"})
            cur = (await c.get("/api/headers")).json()["config"]["level"]
            assert cur == "baseline"

            rst = await c.post("/api/backup/restore", json=env)
            assert rst.status_code == 200, rst.text
            assert rst.json()["restored"]["settings"] >= 1
            back = (await c.get("/api/headers")).json()["config"]["level"]
            assert back == "strict"                            # restored from the signed backup

            # a tampered envelope is refused
            env["hmac"] = "0" * 64
            bad = await c.post("/api/backup/restore", json=env)
            assert bad.status_code == 422
        finally:
            await c.aclose()
