from typing import Any, Protocol

from redis.exceptions import RedisError
from redis.metering import (
    _QUERY_SCRIPT,
    _SUBMIT_SCRIPT,
    MeteringBatchResult,
    _decode_text,
    _query_result_from_reply,
    _submit_result_from_reply,
    _unknown_result,
    _validate_amount,
    _validate_batch_id,
    metering_keys,
)
from redis.typing import KeyT


class AsyncMeteringClient(Protocol):
    def register_script(self, script: str) -> Any: ...

    async def smembers(self, key: bytes) -> set[KeyT]: ...


async def submit_metering_batch(
    client: AsyncMeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
    amount: int,
) -> MeteringBatchResult:
    """Asynchronously increment a counter and persist a batch receipt."""
    _validate_batch_id(batch_id)
    _validate_amount(amount)
    script = client.register_script(_SUBMIT_SCRIPT)
    keys = metering_keys(counter_key, batch_id)
    reply = await script(keys=keys, args=(amount, batch_id))
    return _submit_result_from_reply(reply)


async def query_metering_batch(
    client: AsyncMeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
) -> MeteringBatchResult:
    """Asynchronously return the committed, not-committed, or unknown state."""
    _validate_batch_id(batch_id)
    script = client.register_script(_QUERY_SCRIPT)
    keys = metering_keys(counter_key, batch_id)
    try:
        reply = await script(keys=keys, args=(batch_id,))
    except RedisError as error:
        return _unknown_result(error)
    return _query_result_from_reply(reply)


async def submit_metering_batch_with_recovery(
    client: AsyncMeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
    amount: int,
) -> MeteringBatchResult:
    """Asynchronously retry only after proving a batch was not committed."""
    try:
        return await submit_metering_batch(client, counter_key, batch_id, amount)
    except RedisError as error:
        status = await query_metering_batch(client, counter_key, batch_id)
        if status.status != "not_committed":
            return status
        try:
            return await submit_metering_batch(client, counter_key, batch_id, amount)
        except RedisError as retry_error:
            return _unknown_result(retry_error if retry_error else error)


async def recover_metering_batches(
    client: AsyncMeteringClient,
    counter_key: KeyT,
    batch_ids: list[KeyT] | tuple[KeyT, ...] | set[KeyT],
) -> dict[str, MeteringBatchResult]:
    """Asynchronously check explicit batch IDs without a keyspace scan."""
    results = {}
    for batch_id in batch_ids:
        results[_decode_text(batch_id)] = await query_metering_batch(
            client, counter_key, batch_id
        )
    return results


async def recover_metering_batches_from_index(
    client: AsyncMeteringClient,
    counter_key: KeyT,
) -> dict[str, MeteringBatchResult]:
    """Asynchronously recover indexed receipts without scanning keys."""
    _, _, index_key = metering_keys(counter_key, b"recovery")
    batch_ids = await client.smembers(index_key)
    results = {}
    for batch_id in batch_ids:
        results[_decode_text(batch_id)] = await query_metering_batch(
            client, counter_key, batch_id
        )
    return results
