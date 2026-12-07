import pytest

from aegis.monitor.app import create_app

pytestmark = pytest.mark.asyncio


async def test_bft_monitor_detects_tampering_edge(topo):
    mon = create_app(edges=[("edge-a", "http://edge-a"), ("edge-b", "http://edge-b")], trust=topo.trust,
                     transport=topo.transport, nodes=7, f=2, byzantine=2, interval=999)
    await topo.lab.set_edge("edge-a", tamper="inject_script")
    snap = await mon.state.run_round()
    assert snap["edges"]["edge-a"]["verdict"] == "tampered"
    assert snap["edges"]["edge-b"]["verdict"] == "healthy"
    assert len(snap["edges"]["edge-a"]["certificate"]) >= 5
