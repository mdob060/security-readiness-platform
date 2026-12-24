"""Real-time event bus: fan-out, bounded back-pressure, and node.emit wiring."""
from __future__ import annotations

import asyncio

import pytest

from aegis.core.eventbus import EventBus
from tests.topology import lab


async def test_bus_fans_out_to_every_subscriber():
    bus = EventBus()
    a, b = bus.subscribe(), bus.subscribe()
    bus.publish({"kind": "waf", "n": 1})
    assert bus.subscribers == 2
    assert (await a.get(timeout=1))["n"] == 1
    assert (await b.get(timeout=1))["n"] == 1
    a.close()
    assert bus.subscribers == 1


async def test_bus_drops_oldest_under_backpressure():
    bus = EventBus()
    sub = bus.subscribe(maxsize=4)
    for i in range(10):  # overflow a size-4 queue
        bus.publish({"n": i})
    assert sub.dropped >= 1
    newest = (await sub.get(timeout=1))["n"]
    # the oldest events were dropped, so the first readable value is not 0
    assert newest > 0


async def test_emit_publishes_to_bus(tmp_path):
    async with lab(tmp_path, n=1, background=False) as L:
        node = L.node()
        sub = node.bus.subscribe()
        await node.emit("waf", "sqli signature matched", severity="high",
                        source_ip="203.0.113.9", attack="T1190", path="/p/demo-bank/portal")
        event = await sub.get(timeout=2)
        assert event is not None
        assert event["kind"] == "waf"
        assert event["severity"] == "high"
        assert event["attack"] == "T1190"
        assert event["source_ip"] == "203.0.113.9"
        sub.close()
