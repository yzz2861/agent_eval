from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import timedelta
from uuid import UUID

import anyio
import pytest
from anyio import create_task_group, fail_after, sleep

from apscheduler import (
    AsyncScheduler,
    Job,
    JobLookupError,
    JobOutcome,
    JobResult,
    Scheduler,
    Task,
)
from apscheduler.abc import DataStore
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio


async def seed_result(
    store: DataStore,
    *,
    value: str = "converted repo",
    expiration: timedelta = timedelta(minutes=1),
) -> tuple[UUID, JobResult]:
    """Simulate a completed job without starting a scheduler worker loop."""
    await store.add_task(
        Task(id="convert", func="builtins:print", job_executor="async")
    )
    job = Job(
        task_id="convert",
        executor="async",
        result_expiration_time=expiration,
    )
    await store.add_job(job)
    jobs = await store.acquire_jobs("worker", timedelta(seconds=30), 1)
    result = JobResult.from_job(jobs[0], JobOutcome.success, return_value=value)
    await store.release_job("worker", jobs[0], result)
    return job.id, result


@asynccontextmanager
async def started_store(
    store: DataStore, broker: LocalEventBroker
) -> AsyncGenerator[None, None]:
    async with AsyncExitStack() as exit_stack:
        await broker.start(exit_stack, logging.getLogger(__name__))
        await store.start(exit_stack, broker, logging.getLogger(__name__))
        yield


async def test_async_transfer_survives_publisher_shutdown(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(memory_store)
        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="publisher"
        ) as publisher:
            result = await publisher.get_job_result(job_id, transfer_to="reporter")
            assert result is not None
            assert result.return_value == "converted repo"
            assert result.transferred_to == "reporter"

        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = await reporter.confirm_job_result(job_id)
            assert result is not None
            assert result.return_value == "converted repo"

        assert await memory_store.get_job_result(job_id) is None


async def test_async_claim_transfer_and_shutdown_release(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(memory_store)
        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="publisher"
        ) as publisher:
            claimed = await publisher.claim_job_result(job_id)
            assert claimed is not None
            assert claimed.claimed_by == "publisher"

            transferred = await publisher.transfer_job_result(job_id, "reporter")
            assert transferred is not None
            assert transferred.claimed_by == "reporter"

        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = await reporter.get_job_result(job_id, wait=False)
            assert result is not None
            assert result.return_value == "converted repo"

        job_id2, _ = await seed_result(memory_store, value="second result")
        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="publisher"
        ) as publisher:
            claimed = await publisher.claim_job_result(job_id2)
            assert claimed is not None

        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = await reporter.get_job_result(job_id2, wait=False)
            assert result is not None
            assert result.return_value == "second result"


async def test_concurrent_transfers_have_a_single_winner(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(memory_store)
        async with (
            AsyncScheduler(
                data_store=memory_store, event_broker=broker, identity="one"
            ) as one,
            AsyncScheduler(
                data_store=memory_store, event_broker=broker, identity="two"
            ) as two,
        ):
            winners: list[JobResult] = []

            async def transfer(scheduler: AsyncScheduler, recipient: str) -> None:
                result = await scheduler.transfer_job_result(job_id, recipient)
                if result is not None:
                    winners.append(result)

            with fail_after(3):
                async with create_task_group() as task_group:
                    task_group.start_soon(transfer, one, "reporter")
                    task_group.start_soon(transfer, two, "reporter")

            assert len(winners) == 1
            assert winners[0].claimed_by == "reporter"

        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = await reporter.get_job_result(job_id, wait=False)
            assert result is not None
            assert result.return_value == "converted repo"


async def test_already_fetched_result_can_be_handed_off(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(memory_store)
        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="publisher"
        ) as publisher:
            result = await publisher.get_job_result(job_id, wait=False)
            assert result is not None

            transferred = await publisher.transfer_job_result(result, "reporter")
            assert transferred is not None
            assert transferred.claimed_by == "reporter"

        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = await reporter.get_job_result(job_id, wait=False)
            assert result is not None
            assert result.return_value == "converted repo"


async def test_result_can_be_consumed_only_once(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(memory_store)
        async with (
            AsyncScheduler(
                data_store=memory_store, event_broker=broker, identity="consumer1"
            ) as consumer1,
            AsyncScheduler(
                data_store=memory_store, event_broker=broker, identity="consumer2"
            ) as consumer2,
        ):
            results: list[JobResult] = []
            failures = 0

            async def consume(scheduler: AsyncScheduler) -> None:
                nonlocal failures
                try:
                    result = await scheduler.get_job_result(job_id, wait=False)
                except JobLookupError:
                    failures += 1
                else:
                    results.append(result)

            with fail_after(3):
                async with create_task_group() as task_group:
                    task_group.start_soon(consume, consumer1)
                    task_group.start_soon(consume, consumer2)

            assert len(results) == 1
            assert failures == 1
            assert results[0].return_value == "converted repo"


async def test_expired_transferred_result_is_cleaned_up(
    memory_store: MemoryDataStore,
) -> None:
    broker = LocalEventBroker()
    async with started_store(memory_store, broker):
        job_id, _ = await seed_result(
            memory_store, expiration=timedelta(milliseconds=100)
        )
        async with AsyncScheduler(
            data_store=memory_store, event_broker=broker, identity="publisher"
        ) as publisher:
            result = await publisher.transfer_job_result(job_id, "reporter")
            assert result is not None

        await sleep(0.2)
        await memory_store.cleanup()
        assert await memory_store.get_job_result(job_id) is None


def test_sync_transfer_facade(memory_store: MemoryDataStore) -> None:
    """The same handoff must work through the synchronous facade."""
    job_id = anyio.run(lambda: _seed_and_transfer(memory_store))
    assert job_id is not None


async def _seed_and_transfer(store: MemoryDataStore) -> UUID:
    broker = LocalEventBroker()
    async with started_store(store, broker):
        job_id, _ = await seed_result(store, value="sync result")
        with Scheduler(
            data_store=store, event_broker=broker, identity="publisher"
        ) as publisher:
            result = publisher.get_job_result(job_id, transfer_to="reporter")
            assert result is not None
            assert result.transferred_to == "reporter"

        with Scheduler(
            data_store=store, event_broker=broker, identity="reporter"
        ) as reporter:
            result = reporter.confirm_job_result(job_id)
            assert result is not None
            assert result.return_value == "sync result"

        return job_id
