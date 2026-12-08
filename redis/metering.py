from dataclasses import dataclass
from typing import Any, Literal, Protocol

from redis.exceptions import RedisError
from redis.typing import KeyT

MeteringBatchStatus = Literal["committed", "not_committed", "unknown"]


class MeteringClient(Protocol):
    def register_script(self, script: str) -> Any: ...

    def smembers(self, key: bytes) -> set[KeyT]: ...


class MeteringBatchConflictError(RedisError):
    """Raised when a batch ID is retried with different transaction data."""


@dataclass(frozen=True, slots=True)
class MeteringBatchResult:
    """The durable conclusion for one metering batch.

    ``status`` is ``committed`` only when Redis contains a batch receipt. It is
    ``not_committed`` only when the deterministic batch key is known to be
    absent. A failed query remains ``unknown`` and never permits a blind retry.

    Durable conclusions require the deployment to persist the Lua effects with
    the required AOF policy before acknowledging the operation.
    """

    status: MeteringBatchStatus
    counter_value: int | None
    amount: int | None
    already_committed: bool
    error: RedisError | None = None


_SUBMIT_SCRIPT = """
local receipt = redis.call('HGETALL', KEYS[2])
if #receipt ~= 0 then
    local stored_amount = tonumber(receipt[2])
    local stored_counter = tonumber(receipt[4])
    if stored_amount ~= tonumber(ARGV[1]) then
        return {0, 'conflict', stored_amount, stored_counter}
    end
    return {1, 'committed', stored_amount, stored_counter}
end

local current = redis.call('INCRBY', KEYS[1], ARGV[1])
redis.call('HSET', KEYS[2], 'amount', ARGV[1], 'counter', current)
redis.call('SADD', KEYS[3], ARGV[2])
return {0, 'committed', tonumber(ARGV[1]), current}
"""

_QUERY_SCRIPT = """
local receipt = redis.call('HGETALL', KEYS[2])
if #receipt == 0 then
    redis.call('SREM', KEYS[3], ARGV[1])
    return {0, 'not_committed', false, nil, nil}
end
return {1, 'committed', true, tonumber(receipt[2]), tonumber(receipt[4])}
"""


def metering_keys(counter_key: KeyT, batch_id: KeyT) -> tuple[bytes, bytes, bytes]:
    """Return counter, receipt and recovery-index keys in one hash slot."""
    counter = _encode_key(counter_key)
    batch = _encode_key(batch_id)
    namespace = b"{redis-py:metering:" + counter + b"}"
    return (
        namespace + b":counter:" + counter,
        namespace + b":batch:" + batch,
        namespace + b":batches",
    )


def _encode_key(key: KeyT) -> bytes:
    if isinstance(key, memoryview):
        return key.tobytes()
    if isinstance(key, bytes):
        return key
    return key.encode()


def _validate_amount(amount: int) -> None:
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        raise ValueError("amount must be a positive integer")


def _validate_batch_id(batch_id: KeyT) -> None:
    if not batch_id:
        raise ValueError("batch_id must not be empty")


def _submit_result_from_reply(reply: list) -> MeteringBatchResult:
    status = _decode_text(reply[1])
    amount = _optional_int(reply[2])
    counter_value = _optional_int(reply[3])
    if status == "conflict":
        raise MeteringBatchConflictError(
            f"batch was already committed with amount {amount}"
        )
    return MeteringBatchResult(status, counter_value, amount, bool(reply[0]), None)


def _query_result_from_reply(reply: list) -> MeteringBatchResult:
    return MeteringBatchResult(
        _decode_text(reply[1]),
        _optional_int(reply[4]),
        _optional_int(reply[3]),
        bool(reply[2]),
        None,
    )


def _unknown_result(error: RedisError) -> MeteringBatchResult:
    return MeteringBatchResult("unknown", None, None, False, error)


def _optional_int(value) -> int | None:
    if value is None or value is False:
        return None
    return int(value)


def _decode_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode()
    return value


def submit_metering_batch(
    client: MeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
    amount: int,
) -> MeteringBatchResult:
    """Atomically increment a counter and persist a batch receipt.

    A successful call uses one Redis round trip. A connection or timeout error
    means the server outcome is unknown; callers should use
    :func:`query_metering_batch` before issuing another write. The atomic
    script restores the counter and receipt together during AOF replay.
    """
    _validate_batch_id(batch_id)
    _validate_amount(amount)
    script = client.register_script(_SUBMIT_SCRIPT)
    keys = metering_keys(counter_key, batch_id)
    reply = script(keys=keys, args=(amount, batch_id))
    return _submit_result_from_reply(reply)


def query_metering_batch(
    client: MeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
) -> MeteringBatchResult:
    """Return the committed, not-committed, or currently unknown state."""
    _validate_batch_id(batch_id)
    script = client.register_script(_QUERY_SCRIPT)
    keys = metering_keys(counter_key, batch_id)
    try:
        reply = script(keys=keys, args=(batch_id,))
    except RedisError as error:
        return _unknown_result(error)
    return _query_result_from_reply(reply)


def submit_metering_batch_with_recovery(
    client: MeteringClient,
    counter_key: KeyT,
    batch_id: KeyT,
    amount: int,
) -> MeteringBatchResult:
    """Submit a batch and safely retry once after an indeterminate response.

    The retry happens only when a direct batch-key query proves the batch was
    not committed. If that query cannot establish either durable state, the
    returned result is ``unknown`` and the counter is not modified again.
    """
    try:
        return submit_metering_batch(client, counter_key, batch_id, amount)
    except RedisError as error:
        status = query_metering_batch(client, counter_key, batch_id)
        if status.status != "not_committed":
            return status
        try:
            return submit_metering_batch(client, counter_key, batch_id, amount)
        except RedisError as retry_error:
            return _unknown_result(retry_error if retry_error else error)


def recover_metering_batches(
    client: MeteringClient,
    counter_key: KeyT,
    batch_ids: list[KeyT] | tuple[KeyT, ...] | set[KeyT],
) -> dict[str, MeteringBatchResult]:
    """Check explicit batch IDs without scanning the Redis keyspace."""
    return {
        _decode_text(batch_id): query_metering_batch(client, counter_key, batch_id)
        for batch_id in batch_ids
    }


def recover_metering_batches_from_index(
    client: MeteringClient,
    counter_key: KeyT,
) -> dict[str, MeteringBatchResult]:
    """Recover all indexed receipts for a counter without scanning keys."""
    _, _, index_key = metering_keys(counter_key, b"recovery")
    batch_ids = client.smembers(index_key)
    return {
        _decode_text(batch_id): query_metering_batch(client, counter_key, batch_id)
        for batch_id in batch_ids
    }
