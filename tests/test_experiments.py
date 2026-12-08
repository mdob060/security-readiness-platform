"""The ten experiments of the discussion document (section 7) must all pass on the in-process lab."""
import asyncio

from tests.topology import lab


async def test_all_ten_experiments_pass(tmp_path):
    async with lab(tmp_path, n=3, background=True) as L:
        c = await L.login()
        await asyncio.sleep(0.5)
        assert (await c.post("/api/experiments/run?n=6")).json()["status"] == "started"
        for _ in range(600):
            e = (await c.get("/api/experiments")).json()
            if e["last"] and not e["live"]:
                break
            await asyncio.sleep(0.2)
        last = e["last"]
        failed = [(r["id"], r["detail"]) for r in last["results"] if not r["passed"]]
        assert not failed, failed
        assert sorted(r["id"] for r in last["results"]) == sorted(f"E{i}" for i in range(1, 11))
        s = last["summary"]
        assert s["tamper_detection_rate"] == 1.0 and s["invalid_signature_rejection_rate"] == 1.0
        assert s["false_positive_rate"] == 0.0 and s["continuity_cdn_failure"] == 1.0
        await c.aclose()
