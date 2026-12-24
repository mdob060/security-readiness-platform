"""In-process real-time event bus for the live console stream.

A single :class:`EventBus` per gateway fans every security event out to the
connected WebSocket clients. Publishing is fully non-blocking: each subscriber
owns a bounded queue, and when a slow client cannot keep up the oldest event is
dropped rather than ever stalling the request path that produced it.
"""
from __future__ import annotations

import asyncio
import contextlib
from typing import Any, AsyncIterator


class Subscription:
    """One connected consumer. Iterate it to receive published events."""

    def __init__(self, bus: "EventBus", maxsize: int = 256) -> None:
        self._bus = bus
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0

    def _offer(self, event: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            # Drop the oldest event so a slow client never blocks producers.
            with contextlib.suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
                self.dropped += 1
            with contextlib.suppress(asyncio.QueueFull):
                self._queue.put_nowait(event)

    async def get(self, timeout: float | None = None) -> dict[str, Any] | None:
        try:
            if timeout is None:
                return await self._queue.get()
            return await asyncio.wait_for(self._queue.get(), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            return None

    async def __aiter__(self) -> AsyncIterator[dict[str, Any]]:
        while True:
            yield await self._queue.get()

    def close(self) -> None:
        self._bus._remove(self)


class EventBus:
    """Fan-out hub. ``publish`` is safe to call from any coroutine."""

    def __init__(self) -> None:
        self._subs: set[Subscription] = set()
        self.published = 0

    def subscribe(self, maxsize: int = 256) -> Subscription:
        sub = Subscription(self, maxsize)
        self._subs.add(sub)
        return sub

    def _remove(self, sub: Subscription) -> None:
        self._subs.discard(sub)

    @property
    def subscribers(self) -> int:
        return len(self._subs)

    def publish(self, event: dict[str, Any]) -> None:
        """Offer an event to every subscriber. Never raises, never blocks."""
        if not self._subs:
            return
        self.published += 1
        for sub in list(self._subs):
            sub._offer(event)
