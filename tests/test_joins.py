from __future__ import annotations

import logging
from contextlib import AsyncExitStack
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import anyio
import pytest
from anyio import fail_after

from apscheduler import (
    AsyncScheduler,
    JoinDependency,
    JoinFailed,
    JoinReady,
    JoinStatus,
    Scheduler,
    Task,
    current_job,
    task,
)
from apscheduler._enums import JobOutcome
from apscheduler._joins import JOIN_ID_METADATA_KEY
from apscheduler._structures import JobResult
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio

logger = logging.getLogger("apscheduler.tests.joins")


def make_result(
    *,
    success: bool = True,
    value: Any = None,
    job_id: UUID | None = None,
    error: BaseException | None = None,
) -> JobResult:
    finished_at = datetime.now(UTC)
    if success:
        return JobResult(
            job_id=job_id or uuid4(),
            outcome=JobOutcome.success,
            finished_at=finished_at,
            expires_at=finished_at + timedelta(minutes=1),
            return_value=value,
        )

    return JobResult(
        job_id=job_id or uuid4(),
        outcome=JobOutcome.error,
        finished_at=finished_at,
        expires_at=finished_at + timedelta(minutes=1),
        exception=error or RuntimeError("strip processing failed"),
    )


@pytest.fixture
async def join_store() -> MemoryDataStore:
    store = MemoryDataStore()
    broker = LocalEventBroker()
    async with AsyncExitStack() as exit_stack:
        await broker.start(exit_stack, logger)
        await store.start(exit_stack, broker, logger)
        yield store


@task(job_executor="async", max_running_jobs=10)
async def strip_worker(
    strip_id: str,
    *,
    delay: float = 0.01,
    fail: bool = False,
    gate: anyio.Event | None = None,
) -> str:
    if gate is not None:
        await gate.wait()

    await anyio.sleep(delay)
    if fail:
        raise RuntimeError(f"strip {strip_id} failed")

    return f"strip-{strip_id}-result"


STITCH_CALLS: list[str] = []
STITCH_STARTED: anyio.Event | None = None


async def satellite_stitch_task() -> dict[str, Any]:
    job = current_job.get()
    join_id = job.metadata[JOIN_ID_METADATA_KEY]
    STITCH_CALLS.append(join_id)
    if STITCH_STARTED is not None:
        STITCH_STARTED.set()

    await anyio.sleep(0.02)
    return {
        "join_id": join_id,
        "members": job.metadata["_apscheduler_join_member_ids"],
    }


async def test_quorum_three_triggers_once_and_late_fourth_is_archived(
    join_store: MemoryDataStore,
) -> None:
    await join_store.add_task(
        Task(id="stitch", func="builtins:print", job_executor="async")
    )
    join = JoinDependency(
        id="satellite-strip-join",
        threshold=3,
        expected_members=4,
        successor_task_id="stitch",
        successor_args=("scene-001",),
        metadata={"scene": "001"},
    )
    await join_store.add_join_dependency(join)

    parent_job_ids: list[UUID] = []
    for index in range(3):
        job_id = uuid4()
        parent_job_ids.append(job_id)
        state = await join_store.record_join_result(
            join.id,
            f"strip-{index}",
            job_id=job_id,
            result=make_result(value=f"archive-{index}", job_id=job_id),
        )
        assert state.status is JoinStatus.waiting if index < 2 else JoinStatus.triggered

    assert join.successor_job_id is not None
    successor_jobs = await join_store.get_jobs([join.successor_job_id])
    assert len(successor_jobs) == 1
    successor = successor_jobs[0]
    assert successor.task_id == "stitch"
    assert successor.args == ("scene-001",)
    assert successor.metadata[JOIN_ID_METADATA_KEY] == join.id
    assert successor.metadata["_apscheduler_join_member_ids"] == [
        str(job_id) for job_id in parent_job_ids
    ]

    late_job_id = uuid4()
    late_state = await join_store.record_join_result(
        join.id,
        "strip-3",
        job_id=late_job_id,
        result=make_result(value="archive-3", job_id=late_job_id),
    )

    assert late_state.status is JoinStatus.triggered
    assert late_state.successor_job_id == join.successor_job_id
    assert len(late_state.members) == 4
    assert [member.return_value for member in late_state.successful_members] == [
        "archive-0",
        "archive-1",
        "archive-2",
        "archive-3",
    ]
    queued_successors = [
        job
        for job in await join_store.get_jobs()
        if job.metadata.get("_apscheduler_join_successor") is True
    ]
    assert len(queued_successors) == 1
    assert queued_successors[0].id == join.successor_job_id


async def test_failure_count_makes_join_permanently_unreachable(
    join_store: MemoryDataStore,
) -> None:
    await join_store.add_task(
        Task(id="stitch", func="builtins:print", job_executor="async")
    )
    join = JoinDependency(
        id="unreachable-join",
        threshold=3,
        expected_members=4,
        successor_task_id="stitch",
    )
    await join_store.add_join_dependency(join)

    await join_store.record_join_result(
        join.id, "strip-0", result=make_result(value="ok-0")
    )
    await join_store.record_join_result(
        join.id, "strip-1", result=make_result(success=False)
    )
    failed_state = await join_store.record_join_result(
        join.id, "strip-2", result=make_result(success=False)
    )

    assert failed_state.status is JoinStatus.failed
    assert failed_state.failure_count == 2
    assert failed_state.failure_threshold == 2
    assert failed_state.successor_job_id is None
    assert await join_store.get_jobs() == []

    late_success = await join_store.record_join_result(
        join.id, "strip-3", result=make_result(value="late-ok")
    )
    assert late_success.status is JoinStatus.failed
    assert late_success.success_count == 2
    assert len(late_success.members) == 4
    assert late_success.successor_job_id is None


async def test_scheduler_observers_distinguish_quorum_and_failure_and_late_result() -> (
    None
):
    global STITCH_STARTED
    store = MemoryDataStore()
    broker = LocalEventBroker()
    join_events: list[JoinReady | JoinFailed] = []

    async with AsyncScheduler(
        data_store=store,
        event_broker=broker,
        cleanup_interval=None,
        max_concurrent_jobs=10,
    ) as scheduler:
        scheduler.subscribe(
            lambda event: join_events.append(event),
            {JoinReady, JoinFailed},
        )
        await scheduler.start_in_background()

        stitch_started = anyio.Event()
        STITCH_CALLS.clear()
        STITCH_STARTED = stitch_started

        await scheduler.configure_task(
            "satellite-stitch",
            func=satellite_stitch_task,
            job_executor="async",
            max_running_jobs=10,
        )

        good_join = JoinDependency(
            id="good-three-of-four",
            threshold=3,
            expected_members=4,
            successor_task_id="satellite-stitch",
            successor_result_expiration_time=10,
        )
        bad_join = JoinDependency(
            id="bad-never-three",
            threshold=3,
            expected_members=4,
            successor_task_id="satellite-stitch",
            successor_result_expiration_time=10,
        )
        await scheduler.add_join_dependency(good_join)
        await scheduler.add_join_dependency(bad_join)

        late_gate = anyio.Event()
        good_member_ids: list[str] = []
        for index in range(3):
            member_id = f"good-strip-{index}"
            good_member_ids.append(member_id)
            await scheduler.add_job(
                strip_worker,
                args=(member_id,),
                kwargs={"delay": 0.05},
                result_expiration_time=10,
                join_id=good_join.id,
                join_member_id=member_id,
            )

        late_member_id = "good-strip-3"
        late_job_id = await scheduler.add_job(
            strip_worker,
            args=(late_member_id,),
            kwargs={"delay": 0.01, "gate": late_gate},
            result_expiration_time=10,
            join_id=good_join.id,
            join_member_id=late_member_id,
        )

        bad_members = [
            ("bad-strip-0", False),
            ("bad-strip-1", True),
            ("bad-strip-2", True),
            ("bad-strip-3", False),
        ]
        for member_id, should_fail in bad_members:
            await scheduler.add_job(
                strip_worker,
                args=(member_id,),
                kwargs={"delay": 0.02, "fail": should_fail},
                result_expiration_time=10,
                join_id=bad_join.id,
                join_member_id=member_id,
            )

        with fail_after(10):
            good_state = await scheduler.wait_for_join(good_join.id)
        with fail_after(10):
            bad_state = await scheduler.wait_for_join(bad_join.id)

        assert good_state.status is JoinStatus.triggered
        assert good_state.successor_job_id is not None
        assert bad_state.status is JoinStatus.failed
        assert bad_state.failure_count == 2
        assert bad_state.successor_job_id is None

        with fail_after(10):
            await stitch_started.wait()

        await anyio.sleep(0.1)
        assert STITCH_CALLS == [good_join.id]
        ready_events = [event for event in join_events if isinstance(event, JoinReady)]
        failed_events = [
            event for event in join_events if isinstance(event, JoinFailed)
        ]
        assert [event.join_id for event in ready_events] == [good_join.id]
        assert [event.join_id for event in failed_events] == [bad_join.id]

        late_gate.set()
        late_result = await scheduler.get_job_result(late_job_id)
        assert late_result is not None
        assert late_result.outcome is JobOutcome.success
        assert late_result.return_value == f"strip-{late_member_id}-result"

        with fail_after(10):
            late_state = await scheduler.get_join_dependency(good_join.id)
            while len(late_state.members) != 4:  # noqa: ASYNC110
                await anyio.sleep(0.01)

        assert late_state.status is JoinStatus.triggered
        assert late_state.successor_job_id == good_state.successor_job_id
        assert late_state.members[late_member_id].return_value == (
            f"strip-{late_member_id}-result"
        )

        await anyio.sleep(0.2)
        assert STITCH_CALLS == [good_join.id]


def test_synchronous_scheduler_exposes_join_entry() -> None:
    with Scheduler(data_store=MemoryDataStore(), cleanup_interval=None) as scheduler:
        join = scheduler.add_join_dependency(
            "sync-join", threshold=2, expected_members=2
        )
        assert join.status is JoinStatus.waiting

        scheduler.record_join_result("sync-join", "strip-0", success=True, value="a")
        state = scheduler.record_join_result(
            "sync-join", "strip-1", success=True, value="b"
        )

        assert state.status is JoinStatus.ready
        assert (
            scheduler.wait_for_join("sync-join", timeout=1).status is JoinStatus.ready
        )


async def test_scheduler_add_job_accepts_join_alias() -> None:
    async with AsyncScheduler(cleanup_interval=None) as scheduler:
        await scheduler.add_join_dependency(
            JoinDependency(id="alias-join", threshold=1)
        )
        job_id = await scheduler.add_job(
            strip_worker,
            args=("alias-strip",),
            join="alias-join",
            join_member_id="alias-strip",
        )

        job = (await scheduler.data_store.get_jobs([job_id]))[0]
        assert job.metadata[JOIN_ID_METADATA_KEY] == "alias-join"
        assert job.metadata["_apscheduler_join_member_id"] == "alias-strip"

        state = await scheduler.record_join_result(
            "alias-join", "alias-strip", result=make_result(value="ok")
        )
        assert state.status is JoinStatus.ready
        waited = await scheduler.wait_for_join("alias-join", timeout=1)
        assert waited is state
