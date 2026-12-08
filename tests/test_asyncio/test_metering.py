import asyncio

import pytest

from redis.asyncio.metering import (
    query_metering_batch,
    recover_metering_batches,
    recover_metering_batches_from_index,
    submit_metering_batch,
    submit_metering_batch_with_recovery,
)
from redis.exceptions import ConnectionError
from redis.metering import (
    MeteringBatchResult,
    MeteringBatchConflictError,
    metering_keys,
)
from tests.mocks import AsyncMeteringFakeRedis

COUNTER_KEY = "usage"


async def test_submit_writes_counter_receipt_and_recovery_index():
    client = AsyncMeteringFakeRedis()

    result = await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)

    counter_key, batch_key, index_key = metering_keys(COUNTER_KEY, "batch-1")
    assert result == MeteringBatchResult("committed", 5, 5, False, None)
    assert client.state[counter_key] == 5
    assert client.state[batch_key] == {b"amount": 5, b"counter": 5}
    assert client.state[index_key] == {b"batch-1"}
    assert len(client.commands) == 1


async def test_explicit_submit_retry_is_idempotent_after_response_loss():
    client = AsyncMeteringFakeRedis()
    client.fail_once_after_commit.add(b"batch-1")

    with pytest.raises(ConnectionError):
        await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)
    status = await query_metering_batch(client, COUNTER_KEY, "batch-1")
    retry = await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)

    assert status == MeteringBatchResult("committed", 5, 5, True, None)
    assert retry == MeteringBatchResult("committed", 5, 5, True, None)
    assert client.state[metering_keys(COUNTER_KEY, "batch-1")[0]] == 5


async def test_same_batch_id_with_different_amount_is_conflict():
    client = AsyncMeteringFakeRedis()
    await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)

    with pytest.raises(MeteringBatchConflictError):
        await submit_metering_batch(client, COUNTER_KEY, "batch-1", 6)

    assert client.state[metering_keys(COUNTER_KEY, "batch-1")[0]] == 5


async def test_later_batches_return_receipt_counter_on_idempotent_retry():
    client = AsyncMeteringFakeRedis()
    await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)
    await submit_metering_batch(client, COUNTER_KEY, "batch-2", 3)

    retry = await submit_metering_batch(client, COUNTER_KEY, "batch-1", 5)

    assert retry.counter_value == 5
    assert client.state[metering_keys(COUNTER_KEY, "batch-1")[0]] == 8


async def test_not_committed_allows_safe_retry_and_unknown_does_not():
    client = AsyncMeteringFakeRedis()

    before = await query_metering_batch(client, COUNTER_KEY, "missing")
    safe_retry = await submit_metering_batch_with_recovery(
        client, COUNTER_KEY, "missing", 3
    )

    assert before.status == "not_committed"
    assert safe_retry == MeteringBatchResult("committed", 3, 3, False, None)

    client.fail_once_after_commit.add(b"uncertain")
    client.fail_query_once.add(b"uncertain")
    unknown = await submit_metering_batch_with_recovery(
        client, COUNTER_KEY, "uncertain", 7
    )

    assert unknown.status == "unknown"
    assert isinstance(unknown.error, ConnectionError)
    uncertain_keys = metering_keys(COUNTER_KEY, "uncertain")
    assert uncertain_keys[1] in client.state
    assert client.state[uncertain_keys[0]] == 10


async def test_recovery_helper_returns_committed_result_after_lost_response():
    client = AsyncMeteringFakeRedis()
    client.fail_once_after_commit.add(b"batch-1")

    result = await submit_metering_batch_with_recovery(
        client, COUNTER_KEY, "batch-1", 4
    )

    assert result == MeteringBatchResult("committed", 4, 4, True, None)
    assert client.state[metering_keys(COUNTER_KEY, "batch-1")[0]] == 4


async def test_recovery_uses_explicit_batch_keys_and_no_keyspace_scan():
    client = AsyncMeteringFakeRedis()
    batch_ids = [f"batch-{index}" for index in range(4)]
    for index, batch_id in enumerate(batch_ids):
        await submit_metering_batch(client, COUNTER_KEY, batch_id, index + 1)

    results = await recover_metering_batches(
        client, COUNTER_KEY, batch_ids + ["missing"]
    )

    assert [result.status for result in results.values()] == [
        "committed",
        "committed",
        "committed",
        "committed",
        "not_committed",
    ]
    assert "SCAN" not in client.commands
    assert "KEYS" not in client.commands


async def test_index_recovery_reads_only_counter_receipt_set():
    client = AsyncMeteringFakeRedis()
    for batch_id in ("batch-1", "batch-2"):
        await submit_metering_batch(client, COUNTER_KEY, batch_id, 2)

    recovered = await recover_metering_batches_from_index(client, COUNTER_KEY)

    assert set(recovered) == {"batch-1", "batch-2"}
    assert all(result.status == "committed" for result in recovered.values())
    assert "SCAN" not in client.commands
    assert "KEYS" not in client.commands


async def test_index_removes_stale_batch_id_when_receipt_is_absent():
    client = AsyncMeteringFakeRedis()
    _, _, index_key = metering_keys(COUNTER_KEY, "batch-1")
    client.state[index_key] = {b"stale"}

    status = await query_metering_batch(client, COUNTER_KEY, "stale")

    assert status.status == "not_committed"
    assert client.state[index_key] == set()


async def test_eight_coroutines_have_one_effect_per_128_batches_after_replay():
    client = AsyncMeteringFakeRedis()
    lost_batches = {
        f"worker-{worker}:batch-{index}"
        for worker in range(8)
        for index in range(128)
        if index % 17 == 0
    }
    client.fail_once_after_commit.update(batch.encode() for batch in lost_batches)
    failures = []

    async def process_worker(worker: int) -> None:
        for index in range(128):
            batch_id = f"worker-{worker}:batch-{index}"
            try:
                await submit_metering_batch(client, COUNTER_KEY, batch_id, 1)
            except ConnectionError:
                failures.append(batch_id)
                status = await query_metering_batch(client, COUNTER_KEY, batch_id)
                assert status.status == "committed"
                await submit_metering_batch(client, COUNTER_KEY, batch_id, 1)

    await asyncio.gather(*(process_worker(worker) for worker in range(8)))

    snapshot = client.snapshot()
    replayed = AsyncMeteringFakeRedis()
    replayed.restore(snapshot)
    indexed_recovery = await recover_metering_batches_from_index(replayed, COUNTER_KEY)
    recovered = await recover_metering_batches(
        replayed,
        COUNTER_KEY,
        [
            f"worker-{worker}:batch-{index}"
            for worker in range(8)
            for index in range(128)
        ],
    )

    assert set(failures) == lost_batches
    assert len(failures) == len(lost_batches)
    assert all(result.status == "committed" for result in recovered.values())
    assert all(result.amount == 1 for result in recovered.values())
    assert all(result.already_committed for result in recovered.values())
    assert indexed_recovery == recovered
    counter_key, _, index_key = metering_keys(COUNTER_KEY, "any-batch")
    assert snapshot[counter_key] == 8 * 128
    assert len(snapshot[index_key]) == 8 * 128
    assert replayed.snapshot() == snapshot
    assert "SCAN" not in replayed.commands
    assert "KEYS" not in replayed.commands
