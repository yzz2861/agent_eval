import asyncio
import threading

import pytest

import fakeredis
from fakeredis._core._scheduling import PHASE_COMPLETED, PHASE_EXECUTING, PHASE_RESPONSE_DELIVERED


def _bid(
    client: fakeredis.FakeStrictRedis,
    read_completed: threading.Event,
    proceed: threading.Event,
) -> tuple[bytes, object]:
    value = client.get("bid")
    read_completed.set()
    proceed.wait()
    try:
        with client.pipeline() as pipe:
            pipe.multi()
            pipe.set("bid", int(value) + 10)
            result = pipe.execute()
        return value, result
    except Exception as exc:
        return value, exc


@pytest.mark.fake
def test_sync_transactions_share_read_then_have_one_legal_serial_order() -> None:
    server = fakeredis.FakeServer()
    probe = server.enable_scheduling_probe()
    first_client = fakeredis.FakeStrictRedis(server=server)
    second_client = fakeredis.FakeStrictRedis(server=server)
    first_client.set("bid", 10)

    first_id = first_client.client_id()
    second_id = second_client.client_id()
    first_get_gate = probe.hold_delivery(first_id, "get")
    second_get_gate = probe.hold_delivery(second_id, "get")
    first_exec_gate = probe.hold_delivery(first_id, "exec")
    second_exec_gate = probe.hold_delivery(second_id, "exec")

    first_read_completed = threading.Event()
    second_read_completed = threading.Event()
    proceed = threading.Event()
    results: dict[str, tuple[bytes, object]] = {}
    threads = [
        threading.Thread(target=lambda: results.setdefault("first", _bid(first_client, first_read_completed, proceed))),
        threading.Thread(
            target=lambda: results.setdefault("second", _bid(second_client, second_read_completed, proceed))
        ),
    ]
    for thread in threads:
        thread.start()

    first_get_gate.wait_until_held()
    second_get_gate.wait_until_held()
    first_get_gate.open()
    second_get_gate.open()
    assert first_read_completed.wait(5)
    assert second_read_completed.wait(5)
    proceed.set()

    first_exec_gate.wait_until_held(5)
    first_exec_gate.open()
    second_exec_gate.wait_until_held(5)
    second_exec_gate.open()

    for thread in threads:
        thread.join(5)
        assert not thread.is_alive()

    assert results["first"][0] == b"10"
    assert results["second"][0] == b"10"
    assert results["first"][1] == [True]
    assert results["second"][1] == [True]
    assert first_client.get("bid") == b"20"
    multi_checkpoints = [
        checkpoint
        for checkpoint in probe.checkpoints(command="multi", phase=PHASE_COMPLETED)
        if checkpoint.client_id in {first_id, second_id}
    ]
    assert len(multi_checkpoints) == 2
    exec_checkpoints = [
        checkpoint for checkpoint in probe.checkpoints(command="exec") if checkpoint.client_id in {first_id, second_id}
    ]
    assert [checkpoint.phase for checkpoint in exec_checkpoints].count(PHASE_EXECUTING) == 2
    assert [checkpoint.phase for checkpoint in exec_checkpoints].count(PHASE_COMPLETED) == 2
    assert [checkpoint.phase for checkpoint in exec_checkpoints].count(PHASE_RESPONSE_DELIVERED) == 2
    assert probe.impossible_requests == []
    server.disable_scheduling_probe()


@pytest.mark.fake
@pytest.mark.asyncio
async def test_async_transactions_share_read_then_have_one_legal_serial_order() -> None:
    server = fakeredis.FakeServer()
    probe = server.enable_scheduling_probe()
    first_client = fakeredis.aioredis.FakeRedis(server=server)
    second_client = fakeredis.aioredis.FakeRedis(server=server)
    await first_client.set("bid", 10)

    first_id = await first_client.client_id()
    second_id = await second_client.client_id()
    first_get_gate = probe.hold_delivery(first_id, "get")
    second_get_gate = probe.hold_delivery(second_id, "get")
    first_read_completed = asyncio.Event()
    second_read_completed = asyncio.Event()
    proceed = asyncio.Event()
    first_exec_gate = probe.hold_delivery(first_id, "exec")
    second_exec_gate = probe.hold_delivery(second_id, "exec")

    async def bid(
        client: fakeredis.aioredis.FakeRedis,
        read_completed: asyncio.Event,
    ) -> tuple[bytes, object]:
        value = await client.get("bid")
        read_completed.set()
        await proceed.wait()
        try:
            async with client.pipeline() as pipe:
                pipe.multi()
                pipe.set("bid", int(value) + 10)
                result = await pipe.execute()
            return value, result
        except Exception as exc:
            return value, exc

    first_task = asyncio.ensure_future(bid(first_client, first_read_completed))
    second_task = asyncio.ensure_future(bid(second_client, second_read_completed))

    await first_get_gate.wait_until_held_async(5)
    await second_get_gate.wait_until_held_async(5)
    first_get_gate.open()
    second_get_gate.open()
    await asyncio.wait_for(first_read_completed.wait(), 5)
    await asyncio.wait_for(second_read_completed.wait(), 5)
    proceed.set()

    await first_exec_gate.wait_until_held_async(5)
    first_exec_gate.open()
    await second_exec_gate.wait_until_held_async(5)
    second_exec_gate.open()

    first_value, first_result = await first_task
    second_value, second_result = await second_task
    assert (first_value, second_value) == (b"10", b"10")
    assert isinstance(first_result, list)
    assert isinstance(second_result, list)
    assert await first_client.get("bid") == b"20"
    multi_checkpoints = [
        checkpoint
        for checkpoint in probe.checkpoints(command="multi", phase=PHASE_COMPLETED)
        if checkpoint.client_id in {first_id, second_id}
    ]
    assert len(multi_checkpoints) == 2
    assert len(probe.checkpoints(command="exec", phase=PHASE_RESPONSE_DELIVERED)) == 2
    assert probe.impossible_requests == []
    server.disable_scheduling_probe()


@pytest.mark.fake
def test_scheduling_probe_records_requests_that_cannot_happen() -> None:
    server = fakeredis.FakeServer()
    probe = server.enable_scheduling_probe()
    client = fakeredis.FakeStrictRedis(server=server)
    client_id = client.client_id()

    client.get("bid")

    with pytest.raises(RuntimeError):
        probe.hold_delivery(client_id, "get")
    with pytest.raises(TimeoutError):
        probe.wait_for_checkpoint(
            client_id,
            "exec",
            PHASE_RESPONSE_DELIVERED,
            timeout=0.01,
        )

    assert len(probe.impossible_requests) == 2
    server.disable_scheduling_probe()


@pytest.mark.fake
def test_disabling_probe_releases_and_records_unobserved_gate() -> None:
    server = fakeredis.FakeServer()
    probe = server.enable_scheduling_probe()
    client = fakeredis.FakeStrictRedis(server=server)
    client_id = client.client_id()
    gate = probe.hold_delivery(client_id, "get")

    server.disable_scheduling_probe()

    gate.wait()
    assert gate.is_open
    assert len(probe.impossible_requests) == 1
    assert probe.impossible_requests[0].command == "get"
