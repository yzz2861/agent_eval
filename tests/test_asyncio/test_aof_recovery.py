import asyncio

from redis.aof_recovery import encode_aof_transaction_group
from redis.asyncio.aof_recovery import (
    AsyncAofTransactionReconciler,
    inspect_aof_transaction,
    recover_aof_transaction,
    replay_aof_transaction,
)

TRANSACTION_ID = "async-batch-033"
OPERATIONS = [("group-left", "new"), ("group-right", "new")]


class AsyncFakePipeline:
    def __init__(self, client: "AsyncFakeRedis") -> None:
        self.client = client
        self.commands: list[tuple[str, str, str]] = []

    def set(self, key: str, value: str) -> "AsyncFakePipeline":
        self.commands.append(("SET", key, value))
        return self

    async def execute(self) -> list[bool]:
        for _, key, value in self.commands:
            self.client.store[key] = value
        return [True] * len(self.commands)


class AsyncFakeRedis:
    def __init__(self) -> None:
        self.store = {"earlier": "steady"}
        self.pipeline_count = 0

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def mget(self, *keys: str) -> list[str | None]:
        return [self.store.get(key) for key in keys]

    def pipeline(self, transaction: bool = True) -> AsyncFakePipeline:
        assert transaction is True
        self.pipeline_count += 1
        return AsyncFakePipeline(self)


async def test_async_inspect_complete_and_truncated_group(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    payload = encode_aof_transaction_group(TRANSACTION_ID, OPERATIONS)
    aof_path.write_bytes(payload)

    complete = await inspect_aof_transaction(
        aof_path, TRANSACTION_ID, expected_operations=OPERATIONS
    )
    assert complete.status == "committed"
    assert complete.expected_matches is True
    assert complete.group.state() == dict(OPERATIONS)

    aof_path.write_bytes(payload[:-4])
    truncated = await inspect_aof_transaction(aof_path, TRANSACTION_ID)
    assert truncated.status == "not_persisted"
    assert truncated.group.state() == dict(OPERATIONS)
    assert truncated.damage.reason == "truncated_resp_frame"

    reconciler = AsyncAofTransactionReconciler(aof_path, TRANSACTION_ID)
    assert (await reconciler.inspect()).status == "not_persisted"


async def test_async_recover_replays_once_and_retry_is_idempotent(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    payload = encode_aof_transaction_group(TRANSACTION_ID, OPERATIONS)
    aof_path.write_bytes(payload[:-14])
    client = AsyncFakeRedis()

    result = await recover_aof_transaction(client, aof_path, TRANSACTION_ID, OPERATIONS)

    assert result.report.status == "not_persisted"
    assert result.action == "replayed"
    assert result.state == dict(OPERATIONS)
    assert client.store["earlier"] == "steady"
    assert client.pipeline_count == 1

    retry = await replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)
    assert retry.action == "already_committed"
    assert retry.state == dict(OPERATIONS)
    assert client.pipeline_count == 1

    reconciler = AsyncAofTransactionReconciler(aof_path, TRANSACTION_ID)
    second_recovery = await reconciler.recover(client, OPERATIONS)
    assert second_recovery.action == "already_committed"
    assert client.pipeline_count == 1


async def test_async_readers_continue_during_replay():
    client = AsyncFakeRedis()

    async def reader() -> None:
        for _ in range(100):
            values = await client.mget("earlier", "group-left", "group-right")
            assert values[0] == "steady"
            await asyncio.sleep(0)

    readers = [asyncio.create_task(reader()) for _ in range(4)]
    replay = await replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)
    await asyncio.gather(*readers)

    assert replay.state == dict(OPERATIONS)
    assert client.store["earlier"] == "steady"
