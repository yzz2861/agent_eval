import asyncio
import threading

import pytest
import redis.asyncio as redis_async

import fakeredis
from fakeredis import BlockingEventClock
from fakeredis._core import (
    BLOCKING_REASON_CONNECTION_CLOSED,
    BLOCKING_REASON_DATA,
    BLOCKING_REASON_TIMEOUT,
)

pytestmark = [pytest.mark.fake_only]


def _setup_group(server: fakeredis.FakeServer) -> tuple[fakeredis.FakeStrictRedis, str, str]:
    client = fakeredis.FakeStrictRedis(server=server)
    stream, group = "stream", "group"
    client.xgroup_create(stream, group, id="0", mkstream=True)
    return client, stream, group


def test_xreadgroup_data_event_wins_timeout() -> None:
    clock = BlockingEventClock()
    server = fakeredis.FakeServer(event_clock=clock)
    client, stream, group = _setup_group(server)
    clock.schedule_data(0.1, lambda: client.xadd(stream, {"event": "ready"}))

    result_holder = {}

    def read() -> None:
        result_holder["result"] = client.xreadgroup(group, "consumer", {stream: ">"}, block=100)

    thread = threading.Thread(target=read)
    thread.start()
    clock.wait_until_blocked()
    clock.advance(0.1)
    thread.join()

    result = result_holder["result"]
    message_id = result[0][1][0][0]
    assert result == [[b"stream", [(message_id, {b"event": b"ready"})]]]
    race = clock.races[-1]
    assert race.reason == BLOCKING_REASON_DATA
    assert race.selected_reason == BLOCKING_REASON_DATA
    assert race.winning_candidate is not None and race.winning_candidate.reason == BLOCKING_REASON_DATA
    assert [candidate.reason for candidate in race.losing_candidates] == [BLOCKING_REASON_TIMEOUT]
    assert [candidate.reason for candidate in race.candidates] == [
        BLOCKING_REASON_DATA,
        BLOCKING_REASON_TIMEOUT,
    ]


def test_xreadgroup_timeout_event_wins_without_data() -> None:
    clock = BlockingEventClock()
    server = fakeredis.FakeServer(event_clock=clock)
    client, stream, group = _setup_group(server)

    result_holder = {}

    def read() -> None:
        result_holder["result"] = client.xreadgroup(group, "consumer", {stream: ">"}, block=100)

    thread = threading.Thread(target=read)
    thread.start()
    clock.wait_until_blocked()
    clock.advance(0.1)
    thread.join()

    assert result_holder["result"] == []
    race = clock.races[-1]
    assert race.reason == BLOCKING_REASON_TIMEOUT
    assert race.losing_candidates == ()


def test_synchronous_waiter_claims_data_when_async_connection_closes_on_deadline() -> None:
    clock = BlockingEventClock()
    server = fakeredis.FakeServer(event_clock=clock)
    sync_client, stream, group = _setup_group(server)
    async_client = fakeredis.FakeAsyncRedis(server=server)
    result_holder = {}
    error_holder = {}

    async def read_async() -> None:
        try:
            result_holder["value"] = await async_client.xreadgroup(group, "async-consumer", {stream: ">"}, block=100)
        except redis_async.ConnectionError as exc:
            error_holder["error"] = exc

    async def run() -> None:
        task = asyncio.create_task(read_async())
        for _ in range(100):
            await asyncio.sleep(0)
            if clock._waiters:
                break
        clock.wait_until_blocked()
        async_socket = next(iter(clock._waiters.values())).socket

        sync_thread = threading.Thread(
            target=lambda: result_holder.update(
                sync=sync_client.xreadgroup(group, "sync-consumer", {stream: ">"}, block=100)
            )
        )
        sync_thread.start()
        clock.wait_until_waiter_count(2)
        assert len(clock._waiters) == 2

        clock.schedule_data(0.1, lambda: sync_client.xadd(stream, {"event": "tie"}))
        clock.schedule_close(0.1, async_socket)
        clock.advance(0.1)

        await task
        sync_thread.join()
        await async_client.connection_pool.disconnect()

    asyncio.run(run())

    assert isinstance(error_holder["error"], redis_async.ConnectionError)
    assert "sync" in result_holder
    assert "value" not in result_holder
    sync_result = result_holder["sync"]
    message_id = sync_result[0][1][0][0]
    assert sync_result == [[b"stream", [(message_id, {b"event": b"tie"})]]]
    pending = sync_client.xpending_range(stream, group, min="-", max="+", count=10)
    assert [{key: entry[key] for key in ("message_id", "consumer", "times_delivered")} for entry in pending] == [
        {"message_id": message_id, "consumer": b"sync-consumer", "times_delivered": 1}
    ]
    consumers = [
        {"name": consumer["name"], "pending": consumer["pending"]}
        for consumer in sync_client.xinfo_consumers(stream, group)
    ]
    assert {"name": b"sync-consumer", "pending": 1} in consumers
    assert all(consumer["pending"] == 0 for consumer in consumers if consumer["name"] != b"sync-consumer")
    reasons = [race.reason for race in clock.races]
    assert reasons == [BLOCKING_REASON_CONNECTION_CLOSED, BLOCKING_REASON_DATA]
    assert [candidate.reason for candidate in clock.races[1].losing_candidates] == [BLOCKING_REASON_TIMEOUT]
