from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest

from fakeredis import FakeRedis, FakeServer, aioredis
from test.testtools import REDIS_PY_VERSION

pytestmark = [pytest.mark.fake]

_PROTOCOLS = [
    2,
    pytest.param(
        3,
        marks=pytest.mark.skipif(REDIS_PY_VERSION.major < 5, reason="redis-py 4.x does not support RESP3"),
    ),
]


def _entry_id(reply: Any, stream: bytes = b"s") -> bytes:
    if isinstance(reply, dict):
        return reply[stream][0][0][0]
    return reply[0][1][0][0]


def _wait_for_pending(r: Any, stream: str, group: str, timeout: float = 2.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pending = r.xpending_range(stream, group, min="-", max="+", count=10)
        if pending:
            return pending
        time.sleep(0.005)
    pytest.fail("the first XREADGROUP never left its delivery pending")


@pytest.mark.parametrize("protocol", _PROTOCOLS)
def test_delayed_xreadgroup_reply_keeps_pending_visible_and_acknowledgeable(protocol: int):
    server = FakeServer()
    first = FakeRedis(server=server, protocol=protocol)
    observer = FakeRedis(server=server, protocol=protocol)
    stream, group, consumer = "s", "g", "consumer1"

    message_id = first.xadd(stream, {"k": "1"})
    first.xgroup_create(stream, group, 0)
    release = threading.Event()
    server.delay_response("XREADGROUP", release, when=lambda _args, reply: bool(reply))

    replies: list[Any] = []

    def read() -> None:
        replies.append(first.xreadgroup(group, consumer, {stream: ">"}))

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    try:
        pending = _wait_for_pending(observer, stream, group)
        assert pending[0]["message_id"] == message_id
        assert pending[0]["consumer"] == consumer.encode()
        assert pending[0]["times_delivered"] == 1

        consumers = observer.xinfo_consumers(stream, group)
        assert consumers == [
            {
                "name": consumer.encode(),
                "pending": 1,
                "idle": consumers[0]["idle"],
                "inactive": consumers[0]["inactive"],
            }
        ]
        assert observer.xpending(stream, group)["pending"] == 1
        # Another consumer sees the claim in the group's state and finds no new entry of its own.
        assert not observer.xreadgroup(group, "consumer2", {stream: ">"})
    finally:
        release.set()
        thread.join(2)
    assert not thread.is_alive()

    assert _entry_id(replies[0]) == message_id
    assert observer.xack(stream, group, message_id) == 1
    assert observer.xpending(stream, group)["pending"] == 0
    assert first.ping() is True
    first.close()
    observer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", _PROTOCOLS)
async def test_delayed_async_xreadgroup_reply_keeps_pending_visible(protocol: int):
    server = FakeServer()
    first = aioredis.FakeRedis(server=server, protocol=protocol)
    observer = aioredis.FakeRedis(server=server, protocol=protocol)
    stream, group, consumer = "s", "g", "consumer1"

    message_id = await first.xadd(stream, {"k": "1"})
    await first.xgroup_create(stream, group, 0)
    release = asyncio.Event()
    server.delay_response("XREADGROUP", release, when=lambda _args, reply: bool(reply))

    task = asyncio.create_task(first.xreadgroup(group, consumer, {stream: ">"}))
    try:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            pending = await observer.xpending_range(stream, group, min="-", max="+", count=10)
            if pending:
                break
            await asyncio.sleep(0.005)
        else:
            pytest.fail("the first async XREADGROUP never left its delivery pending")
        assert pending[0]["message_id"] == message_id
        assert pending[0]["consumer"] == consumer.encode()
    finally:
        release.set()
    reply = await asyncio.wait_for(task, 2)

    assert _entry_id(reply) == message_id
    assert await observer.xack(stream, group, message_id) == 1
    assert (await observer.xpending(stream, group))["pending"] == 0
    assert await first.ping() is True
    if hasattr(first, "aclose"):
        await first.aclose()
        await observer.aclose()
    else:
        await first.close()
        await observer.close()
