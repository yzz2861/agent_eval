from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest
import redis
import redis.asyncio

from fakeredis import FakeAsyncRedis, FakeRedis, FakeServer, ResponseStageFixture, StageBoundary
from fakeredis.testing import ResponseStageFixture as PublicResponseStageFixture

pytestmark = pytest.mark.fake


class SyncPipelineWorker(threading.Thread):
    def __init__(self, client: FakeRedis, transaction: bool, operations: list[tuple[str, tuple[Any, ...]]]) -> None:
        super().__init__(daemon=True)
        self.client = client
        self.transaction = transaction
        self.operations = operations
        self.result: list[Any] | None = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            with self.client.pipeline(transaction=self.transaction) as pipeline:
                for method, arguments in self.operations:
                    getattr(pipeline, method)(*arguments)
                self.result = pipeline.execute()
        except BaseException as exc:  # The test asserts the exact connection failure.
            self.error = exc


def _start_sync_pipeline(
    client: FakeRedis, transaction: bool, operations: list[tuple[str, tuple[Any, ...]]]
) -> SyncPipelineWorker:
    worker = SyncPipelineWorker(client, transaction, operations)
    worker.start()
    return worker


def test_public_stage_fixture_is_exported() -> None:
    assert PublicResponseStageFixture is ResponseStageFixture
    assert StageBoundary.COMMAND.value == "command"
    assert StageBoundary.RESPONSE.value == "response"
    assert StageBoundary.DELIVERED.value == "delivered"


def test_sync_plain_pipeline_pauses_after_partial_execution_and_drops() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeRedis(server=server, protocol=2, stage_fixture=stage)
    reader = FakeRedis(server=server, protocol=2)
    try:
        hold = stage.hold_at(StageBoundary.RESPONSE, command="set", occurrence=2)
        worker = _start_sync_pipeline(
            target,
            False,
            [("set", ("stage:plain:1", "one")), ("set", ("stage:plain:2", "two"))],
        )

        assert hold.wait(5.0), "timed out waiting for the second SET response boundary"
        time.sleep(0.05)

        assert hold.record.command == "set"
        assert hold.record.occurrence == 2
        assert hold.record.delivered is False
        assert stage.server_value(b"stage:plain:1") == b"one"
        assert stage.server_value(b"stage:plain:2") == b"two"
        assert reader.get("stage:plain:1") == b"one"
        assert reader.get("stage:plain:2") == b"two"
        assert any(record.command == "set" and record.delivered for record in stage.delivered_responses)
        assert worker.is_alive()
        assert worker.result is None

        hold.drop()
        worker.join(5.0)

        assert not worker.is_alive()
        assert worker.result is None
        assert isinstance(worker.error, redis.ConnectionError)
        # The committed server facts remain available to an independent connection.
        assert reader.get("stage:plain:1") == b"one"
        assert reader.get("stage:plain:2") == b"two"
    finally:
        target.close()
        reader.close()


def test_sync_transaction_pipeline_pauses_at_exec_and_keeps_committed_state() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeRedis(server=server, protocol=2, stage_fixture=stage)
    reader = FakeRedis(server=server, protocol=2)
    try:
        hold = stage.hold_at(StageBoundary.RESPONSE, command="exec")
        worker = _start_sync_pipeline(
            target,
            True,
            [("set", ("stage:tx", "1")), ("incr", ("stage:tx",))],
        )

        assert hold.wait(5.0), "timed out waiting for the EXEC response boundary"
        time.sleep(0.05)

        assert hold.record.command == "exec"
        assert hold.record.reply == [b"OK", 2]
        assert hold.record.delivered is False
        assert stage.server_value(b"stage:tx") == b"2"
        assert reader.get("stage:tx") == b"2"
        delivered_commands = [record.command for record in stage.delivered_responses]
        assert "multi" in delivered_commands
        assert "set" in delivered_commands
        assert "incrby" in delivered_commands
        exec_records = [record for record in stage.responses if record.command == "exec"]
        assert len(exec_records) == 1
        assert exec_records[0] is hold.record
        assert exec_records[0].delivered is False
        assert worker.result is None

        hold.drop()
        worker.join(5.0)

        assert not worker.is_alive()
        assert isinstance(worker.error, redis.ConnectionError)
        assert reader.get("stage:tx") == b"2"
    finally:
        target.close()
        reader.close()


def test_sync_command_boundary_can_release_and_complete() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeRedis(server=server, protocol=2, stage_fixture=stage)
    try:
        hold = stage.hold_at(StageBoundary.COMMAND, command="set", occurrence=1)
        worker = _start_sync_pipeline(
            target,
            False,
            [("set", ("stage:cmd:1", "a")), ("set", ("stage:cmd:2", "b"))],
        )

        assert hold.wait(5.0)
        assert hold.record.command == "set"
        assert hold.record.occurrence == 1
        assert stage.server_value(b"stage:cmd:1") is None

        hold.release()
        worker.join(5.0)

        assert not worker.is_alive()
        assert worker.error is None
        assert worker.result == [True, True]
        assert target.get("stage:cmd:1") == b"a"
        assert target.get("stage:cmd:2") == b"b"
        assert stage.responses[-1].delivered is True
    finally:
        target.close()


def test_delivered_boundary_pauses_after_queue_delivery_and_resumes() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server, register_server=False)
    target = FakeRedis(server=server, protocol=2)
    stage.bind(target)
    assert target.connection_pool.connection_kwargs["stage_fixture"] is stage

    hold = stage.hold_at(StageBoundary.DELIVERED, command="set", occurrence=1)
    worker = _start_sync_pipeline(
        target,
        False,
        [("set", ("stage:delivered:1", "a")), ("set", ("stage:delivered:2", "b"))],
    )
    try:
        assert hold.wait(5.0)
        time.sleep(0.05)
        assert hold.record.command == "set"
        assert hold.record.delivered is True
        assert any(record is hold.record and record.delivered for record in stage.delivered_responses)
        assert worker.is_alive()

        hold.release()
        worker.join(5.0)

        assert not worker.is_alive()
        assert worker.error is None
        assert worker.result == [True, True]
        assert target.get("stage:delivered:1") == b"a"
        assert target.get("stage:delivered:2") == b"b"
    finally:
        target.close()


@pytest.mark.asyncio
async def test_async_plain_pipeline_stage_drop_allows_other_reader() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeAsyncRedis(server=server, protocol=2, stage_fixture=stage)
    reader = FakeAsyncRedis(server=server, protocol=2)
    try:
        hold = stage.hold_at(StageBoundary.RESPONSE, command="set", occurrence=2)
        pipeline = target.pipeline(transaction=False)
        pipeline.set("async:plain:1", "one")
        pipeline.set("async:plain:2", "two")
        task = asyncio.create_task(pipeline.execute())

        assert await hold.wait_async(5.0)
        assert hold.record.delivered is False
        assert await reader.get("async:plain:1") == b"one"
        assert await reader.get("async:plain:2") == b"two"
        assert not task.done()

        hold.drop()
        with pytest.raises(redis.asyncio.ConnectionError):
            await asyncio.wait_for(task, 5.0)

        assert await reader.get("async:plain:1") == b"one"
        assert await reader.get("async:plain:2") == b"two"
    finally:
        await target.connection_pool.disconnect()
        await reader.connection_pool.disconnect()


@pytest.mark.asyncio
async def test_async_transaction_pipeline_exec_stage_drop() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeAsyncRedis(server=server, protocol=2, stage_fixture=stage)
    reader = FakeAsyncRedis(server=server, protocol=2)
    try:
        hold = stage.hold_at(StageBoundary.RESPONSE, command="exec")
        pipeline = target.pipeline(transaction=True)
        pipeline.set("async:tx", "1")
        pipeline.incr("async:tx")
        task = asyncio.create_task(pipeline.execute())

        assert await hold.wait_async(5.0)
        assert hold.record.reply == [b"OK", 2]
        assert await reader.get("async:tx") == b"2"
        assert not task.done()

        hold.drop()
        with pytest.raises(redis.asyncio.ConnectionError):
            await asyncio.wait_for(task, 5.0)

        assert await reader.get("async:tx") == b"2"
    finally:
        await target.connection_pool.disconnect()
        await reader.connection_pool.disconnect()


@pytest.mark.asyncio
async def test_async_command_boundary_release_completes_pipeline() -> None:
    server = FakeServer()
    stage = ResponseStageFixture(server)
    target = FakeAsyncRedis(server=server, protocol=2, stage_fixture=stage)
    try:
        hold = stage.hold_at(StageBoundary.COMMAND, command="set", occurrence=1)
        pipeline = target.pipeline(transaction=False)
        pipeline.set("async:cmd:1", "a")
        pipeline.set("async:cmd:2", "b")
        task = asyncio.create_task(pipeline.execute())

        assert await hold.wait_async(5.0)
        assert stage.server_value(b"async:cmd:1") is None
        hold.release()

        assert await asyncio.wait_for(task, 5.0) == [True, True]
        assert await target.get("async:cmd:1") == b"a"
        assert await target.get("async:cmd:2") == b"b"
    finally:
        await target.connection_pool.disconnect()
