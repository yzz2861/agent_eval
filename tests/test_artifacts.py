from __future__ import annotations

import anyio
import pytest
from anyio import create_task_group, fail_after, sleep

from apscheduler import (
    ArtifactPublished,
    ArtifactWaitOutcome,
    ArtifactWaitResult,
    AsyncScheduler,
    Scheduler,
    current_async_scheduler,
)
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.eventbrokers.local import LocalEventBroker

pytestmark = pytest.mark.anyio

# The daily report needs the correction computed for this hour
CURRENT_KEY = "2026-12-07T00"
# A backfill job recomputes the correction for a stale hour
STALE_KEY = "2026-12-06T23"


class TideState:
    in_date_started: anyio.Event
    ran_on: dict[str, str]


tide_state = TideState()


async def tide_correction(hour_key: str, correction_no: int, stale: bool) -> int:
    scheduler = current_async_scheduler.get()
    tide_state.ran_on[hour_key] = scheduler.identity
    if stale:
        # Publish the stale correction, then hold the job open so that the
        # in-date job is forced onto the other scheduler
        await scheduler.publish_artifact(hour_key, correction_no)
        await tide_state.in_date_started.wait()
    else:
        tide_state.in_date_started.set()
        await scheduler.publish_artifact(hour_key, correction_no)

    return correction_no


async def test_daily_report_binds_in_date_artifact() -> None:
    """
    Two schedulers share an in-memory data store and interleave the completion of a
    stale (backfill) job and an in-date job. The daily report must bind the artifact
    produced for its own time key, and must not be released by the stale artifact.
    """
    data_store = MemoryDataStore()
    event_broker = LocalEventBroker()
    tide_state.in_date_started = anyio.Event()
    tide_state.ran_on = {}
    stale_published = anyio.Event()
    report_done = anyio.Event()
    report_result: ArtifactWaitResult | None = None

    async def daily_report(scheduler: AsyncScheduler) -> None:
        nonlocal report_result
        report_result = await scheduler.wait_for_artifact(CURRENT_KEY, timeout=30)
        report_done.set()

    def on_artifact_published(event: ArtifactPublished) -> None:
        if event.key == STALE_KEY:
            stale_published.set()

    async with (
        AsyncScheduler(
            data_store=data_store,
            event_broker=event_broker,
            identity="scheduler-a",
            max_concurrent_jobs=1,
        ) as scheduler_a,
        AsyncScheduler(
            data_store=data_store,
            event_broker=event_broker,
            identity="scheduler-b",
            max_concurrent_jobs=1,
        ) as scheduler_b,
    ):
        # Allow both correction jobs to run concurrently (each scheduler still runs
        # only one job at a time due to max_concurrent_jobs=1)
        task = await scheduler_a.configure_task(tide_correction, max_running_jobs=None)
        await scheduler_b.configure_task(tide_correction, max_running_jobs=None)
        await scheduler_a.start_in_background()
        await scheduler_b.start_in_background()
        scheduler_a.subscribe(on_artifact_published, ArtifactPublished)

        async with create_task_group() as task_group:
            # The daily report starts waiting for the current hour's correction
            task_group.start_soon(daily_report, scheduler_a)
            await sleep(0.1)

            # A backfill job completes first, updating a stale hour
            await scheduler_a.add_job(task.id, args=(STALE_KEY, 1, True))
            with fail_after(3):
                await stale_published.wait()

            # The stale artifact must not release the report's wait
            assert not report_done.is_set()
            stale_artifact = await scheduler_a.get_artifact(STALE_KEY)
            assert stale_artifact is not None
            assert stale_artifact.value == 1

            # The in-date job completes on the other scheduler
            in_date_job_id = await scheduler_b.add_job(
                task.id, args=(CURRENT_KEY, 2, False)
            )
            with fail_after(3):
                await report_done.wait()

        # The report must have bound the in-date artifact (correction no. 2)
        assert report_result is not None
        assert report_result.outcome is ArtifactWaitOutcome.acquired
        assert report_result.artifact is not None
        assert report_result.artifact.key == CURRENT_KEY
        assert report_result.value == 2
        assert report_result.artifact.producer_job_id == in_date_job_id

        # The two jobs really ran interleaved on different schedulers
        assert tide_state.ran_on[STALE_KEY] != tide_state.ran_on[CURRENT_KEY]
        assert set(tide_state.ran_on.values()) == {
            "scheduler-a",
            "scheduler-b",
        }

        # The stale artifact was left untouched in the store
        stale_artifact = await scheduler_a.get_artifact(STALE_KEY)
        assert stale_artifact is not None
        assert stale_artifact.value == 1


async def test_wait_for_artifact_already_published() -> None:
    async with AsyncScheduler() as scheduler:
        artifact = await scheduler.publish_artifact("key", 42)
        result = await scheduler.wait_for_artifact("key", timeout=1)
        assert result.outcome is ArtifactWaitOutcome.acquired
        assert result.artifact == artifact
        assert result.value == 42
        assert result
        assert str(result).startswith("acquired artifact 'key'")


async def test_publish_artifact_replaces_previous() -> None:
    async with AsyncScheduler() as scheduler:
        await scheduler.publish_artifact("key", 1)
        await scheduler.publish_artifact("key", 2)
        artifact = await scheduler.get_artifact("key")
        assert artifact is not None
        assert artifact.value == 2


async def test_wait_for_artifact_expired() -> None:
    async with AsyncScheduler() as scheduler:
        result = await scheduler.wait_for_artifact("no-such-key", timeout=0.1)
        assert result.outcome is ArtifactWaitOutcome.expired
        assert result.artifact is None
        assert result.value is None
        assert not result
        assert str(result) == "timed out waiting for artifact 'no-such-key'"


async def test_wait_for_artifact_shutdown() -> None:
    results: list[ArtifactWaitResult] = []

    async def wait_for_report_input(scheduler: AsyncScheduler) -> None:
        results.append(await scheduler.wait_for_artifact("never-published"))

    async with AsyncScheduler() as scheduler:
        await scheduler.start_in_background()
        async with create_task_group() as task_group:
            task_group.start_soon(wait_for_report_input, scheduler)
            await sleep(0.1)
            await scheduler.stop()

        assert len(results) == 1
        assert results[0].outcome is ArtifactWaitOutcome.shutdown
        assert results[0].artifact is None
        assert str(results[0]) == (
            "wait for artifact 'never-published' was aborted due to scheduler shutdown"
        )


async def test_sync_scheduler_wait_for_artifact() -> None:
    with Scheduler() as scheduler:
        artifact = scheduler.publish_artifact("key", 7)
        assert scheduler.get_artifact("key") == artifact

        result = scheduler.wait_for_artifact("key", timeout=1)
        assert result.outcome is ArtifactWaitOutcome.acquired
        assert result.value == 7

        result = scheduler.wait_for_artifact("missing", timeout=0.1)
        assert result.outcome is ArtifactWaitOutcome.expired
