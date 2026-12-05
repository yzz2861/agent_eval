"""Async compatibility-window tests for the fixture-only stream group name handover."""

from __future__ import annotations

import asyncio
from typing import Any, Callable

import pytest

from fakeredis._typing import AsyncClientType
from test import testtools

pytestmark = [pytest.mark.fake_only, pytest.mark.asyncio]


STREAM, LEGACY, CURRENT = b"s", b"legacy", b"v2"


def _pending_owners(reply: dict[str, Any]) -> dict[bytes, int]:
    return {entry["name"]: entry["pending"] for entry in reply["consumers"]}


async def test_cancelled_legacy_blocking_read_keeps_claimed_message_owner(
    async_redis: AsyncClientType,
    create_async_connection: Callable[..., AsyncClientType],
    stream_group_alias: Any,
) -> None:
    await async_redis.xadd(STREAM, {"f": 1}, id="1-1")
    await async_redis.xgroup_create(STREAM, LEGACY, id="0")
    await async_redis.xreadgroup(LEGACY, b"worker", {STREAM: b">"})
    stream_group_alias.begin(STREAM, LEGACY, CURRENT, db=0)

    # A second client is still speaking the old name and parks on the group while it is migrated.
    other = create_async_connection(db=0)
    task = asyncio.create_task(other.xreadgroup(LEGACY, b"waiter", {STREAM: b">"}, block=0))
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Waking the abandoned blocking read proves cancellation didn't detach the pending entry it already owned, nor
    # the entry it claims after the cancel reaches the shared group.
    await async_redis.xadd(STREAM, {"f": 2}, id="2-1")
    await asyncio.sleep(0.1)
    owners = _pending_owners(await async_redis.xpending(STREAM, CURRENT))
    assert owners[b"worker"] == 1
    assert owners.get(b"waiter", 0) in (0, 1)
    entries = await async_redis.xpending_range(STREAM, CURRENT, min="-", max="+", count=10)
    by_id = {entry["message_id"]: entry["consumer"] for entry in entries}
    assert by_id[b"1-1"] == b"worker"

    # The migrated name can acknowledge the legacy pending entry; the old name cannot after the window closes.
    assert await async_redis.xack(STREAM, CURRENT, b"1-1") == 1
    assert stream_group_alias.end(STREAM, LEGACY, db=0) is True
    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        await async_redis.xreadgroup(LEGACY, b"worker", {STREAM: b">"})
    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        await async_redis.xpending(STREAM, LEGACY)
    with pytest.raises(testtools.RESPONSE_ERRORS, match="NOGROUP"):
        await async_redis.xack(STREAM, LEGACY, b"2-1")

    assert await async_redis.xack(STREAM, CURRENT, b"2-1") == 1
