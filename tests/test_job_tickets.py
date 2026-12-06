from __future__ import annotations

import logging
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta

import anyio
import pytest
import time_machine

from apscheduler import AsyncScheduler, JobAcquired, JobReleased, JobReservationExpired
from apscheduler._enums import JobOutcome
from apscheduler._structures import Job, JobResult, Task
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio


def make_job() -> Job:
    return Job(
        task_id="task1",
        executor="async",
        result_expiration_time=timedelta(minutes=1),
    )


async def start_store(store: MemoryDataStore) -> AsyncExitStack:
    exit_stack = AsyncExitStack()
    broker = LocalEventBroker()
    await broker.start(exit_stack, logging.getLogger(__name__))
    await store.start(exit_stack, broker, logging.getLogger(__name__))
    return exit_stack


async def test_expired_reservation_can_be_claimed_by_another_scheduler() -> None:
    store = MemoryDataStore()
    exit_stack = await start_store(store)
    async with exit_stack:
        events: list[object] = []
        broker = store._event_broker
        subscription = broker.subscribe(
            events.append,
            {JobReleased, JobReservationExpired, JobAcquired},
        )
        try:
            with time_machine.travel(
                datetime(2020, 1, 1, tzinfo=UTC), tick=False
            ) as tm:
                await store.add_task(
                    Task(id="task1", func="builtins:print", job_executor="async")
                )
                job = make_job()
                await store.add_job(job)

                # The first scheduler only reads the ticket and does not claim it.
                first_ticket = (
                    await store.read_jobs("scheduler1", timedelta(seconds=30), 1)
                )[0]
                assert first_ticket.acquired_by == "scheduler1"
                assert first_ticket.acquired_at == datetime(2020, 1, 1, tzinfo=UTC)
                assert first_ticket.claimed_at is None
                assert first_ticket.claim_token is not None

                # The reservation expires while nobody claims it.
                tm.shift(31)
                assert not await store.claim_job(
                    "scheduler1", first_ticket, timedelta(seconds=30)
                )

                # A second scheduler reads a fresh ticket and claims it.
                second_ticket = (
                    await store.read_jobs("scheduler2", timedelta(seconds=30), 1)
                )[0]
                assert second_ticket.claim_token != first_ticket.claim_token
                assert await store.claim_job(
                    "scheduler2", second_ticket, timedelta(seconds=30)
                )
                assert second_ticket.claimed_at == datetime(
                    2020, 1, 1, 0, 0, 31, tzinfo=UTC
                )

                # A late result from the old ticket must not remove or overwrite the
                # job now owned by scheduler2.
                stale_result = await store.release_job(
                    "scheduler1",
                    first_ticket,
                    JobResult.from_job(first_ticket, JobOutcome.success),
                )
                assert stale_result is False
                assert len(await store.get_jobs()) == 1
                assert await store.get_job_result(job.id) is None

                # The valid ticket produces the authoritative result.
                started_at = datetime.now(UTC)
                tm.shift(5)
                result = JobResult.from_job(
                    second_ticket,
                    JobOutcome.success,
                    started_at=started_at,
                    finished_at=datetime.now(UTC),
                )
                assert await store.release_job("scheduler2", second_ticket, result)
                assert not await store.get_jobs()

                accepted_result = await store.get_job_result(job.id)
                assert accepted_result is not None
                assert accepted_result.scheduler_id == "scheduler2"
                assert accepted_result.claim_token == second_ticket.claim_token
                assert accepted_result.stale is False
                assert accepted_result.created_at == datetime(2020, 1, 1, tzinfo=UTC)
                assert accepted_result.claimed_at == second_ticket.claimed_at
                assert accepted_result.execution_duration == timedelta(seconds=5)
                assert accepted_result.pending_duration == timedelta(seconds=31)
        finally:
            subscription.unsubscribe()

        # The events clearly attribute both the expired reservation and the stale
        # result to scheduler1, while scheduler2 owns the successful release.
        await anyio.sleep(0.1)
        expired_events = [e for e in events if isinstance(e, JobReservationExpired)]
        released_events = [e for e in events if isinstance(e, JobReleased)]
        assert [e.scheduler_id for e in expired_events] == ["scheduler1"]
        assert [e.scheduler_id for e in released_events] == [
            "scheduler1",
            "scheduler2",
        ]
        assert released_events[0].stale is True
        assert released_events[1].stale is False


async def test_only_scheduler_with_valid_ticket_executes_job() -> None:
    executed: list[str] = []

    async def marker() -> None:
        executed.append("ran")

    store = MemoryDataStore()
    exit_stack = await start_store(store)
    async with exit_stack:
        scheduler1 = AsyncScheduler(data_store=store, identity="scheduler1")
        scheduler2 = AsyncScheduler(data_store=store, identity="scheduler2")
        async with scheduler1:
            await scheduler1.configure_task("task1", func=marker)
            job_id = await scheduler1.add_job(
                "task1", result_expiration_time=timedelta(minutes=1)
            )

            with time_machine.travel(
                datetime(2020, 1, 1, tzinfo=UTC), tick=False
            ) as tm:
                first_ticket = (await scheduler1.read_jobs(1))[0]
                tm.shift(31)
                assert not await scheduler1.claim_job(first_ticket)

                second_ticket = (
                    await store.read_jobs("scheduler2", timedelta(seconds=30), 1)
                )[0]
                assert await store.claim_job("scheduler2", second_ticket)

                # Feeding the old ticket to the old scheduler must not run the task.
                await scheduler1._run_job(first_ticket, marker, "async")
                assert executed == []

                # Only the scheduler holding the valid ticket executes it.
                await scheduler2._run_job(second_ticket, marker, "async")
                assert executed == ["ran"]

            result = await scheduler1.get_job_result(job_id)
            assert result is not None
            assert result.outcome is JobOutcome.success
            assert result.scheduler_id == "scheduler2"


async def test_cleanup_keeps_unclaimed_job_available() -> None:
    store = MemoryDataStore()
    exit_stack = await start_store(store)
    async with exit_stack:
        with time_machine.travel(datetime(2020, 1, 1, tzinfo=UTC), tick=False) as tm:
            await store.add_task(
                Task(id="task1", func="builtins:print", job_executor="async")
            )
            job = make_job()
            await store.add_job(job)

            ticket = (await store.read_jobs("scheduler1", timedelta(seconds=30), 1))[0]
            task = await store.get_task("task1")
            assert task.running_jobs == 1

            tm.shift(31)
            await store.cleanup()

            # The unclaimed reservation expired, but the job was not turned into an
            # abandoned result. It is pending again with no lease left behind.
            jobs = await store.get_jobs()
            assert jobs == [job]
            assert jobs[0].acquired_by is None
            assert jobs[0].acquired_until is None
            assert jobs[0].claim_token is None
            assert await store.get_job_result(job.id) is None
            assert (await store.get_task("task1")).running_jobs == 0

            # A new scheduler can read and claim the job after the expiry.
            fresh_ticket = (
                await store.read_jobs("scheduler2", timedelta(seconds=30), 1)
            )[0]
            assert fresh_ticket.claim_token != ticket.claim_token
            assert await store.claim_job("scheduler2", fresh_ticket)
