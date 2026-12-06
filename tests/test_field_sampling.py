from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from uuid import uuid4

import anyio
import pytest

from apscheduler import JobOutcome, JobReleased
from apscheduler.field_sampling import (
    PairStatus,
    SamplingPairCoordinator,
    build_sampling_schedulers,
    schedule_sample,
)

pytestmark = pytest.mark.anyio

PRIMARY_TASK = "field.primary_sample"
SECONDARY_TASK = "field.secondary_sample"

PRIMARY_OUTCOMES = {
    date(2026, 12, 7): "on_time",
    date(2026, 12, 8): "late",
    date(2026, 12, 9): "cancelled",
}


def _release_event(
    task_id: str, sample_day: date, outcome: JobOutcome, when: datetime
) -> JobReleased:
    return JobReleased(
        job_id=uuid4(),
        scheduler_id="instrument-primary",
        task_id=task_id,
        schedule_id=f"{task_id}-{sample_day.isoformat()}",
        outcome=outcome,
        scheduled_start=when,
        started_at=when,
        timestamp=when,
    )


def test_pairing_state_machine_rule() -> None:
    coordinator = SamplingPairCoordinator(
        task_ids={"primary": PRIMARY_TASK, "secondary": SECONDARY_TASK}
    )
    day = date(2026, 12, 7)
    noon = datetime(2026, 12, 7, 12, tzinfo=UTC)
    one_pm = datetime(2026, 12, 7, 13, tzinfo=UTC)
    two_pm = datetime(2026, 12, 7, 14, tzinfo=UTC)

    # Fixed secondary trigger fires first: missing pair is recorded.
    coordinator._on_job_released(
        _release_event(SECONDARY_TASK, day, JobOutcome.success, noon)
    )
    missing_pair = coordinator.get_pair(day)
    assert missing_pair.status is PairStatus.missing_pair

    # Primary success on the same day repairs the record exactly once.
    coordinator._on_job_released(
        _release_event(PRIMARY_TASK, day, JobOutcome.success, one_pm)
    )
    assert coordinator.get_pair(day).status is PairStatus.late_pair
    assert coordinator.get_pair(day)._repaired is True

    # A second primary release (e.g. a retried job) cannot flip the record again.
    coordinator._on_job_released(
        _release_event(PRIMARY_TASK, day, JobOutcome.success, two_pm)
    )
    repaired_pair = coordinator.get_pair(day)
    assert repaired_pair.status is PairStatus.late_pair
    assert len(repaired_pair.sources) == 3

    # A cancelled primary on another day can never repair a missing pair.
    cancelled_day = date(2026, 12, 8)
    coordinator._on_job_released(
        _release_event(SECONDARY_TASK, cancelled_day, JobOutcome.success, noon)
    )
    coordinator._on_job_released(
        _release_event(PRIMARY_TASK, cancelled_day, JobOutcome.error, one_pm)
    )
    cancelled_pair = coordinator.get_pair(cancelled_day)
    assert cancelled_pair.status is PairStatus.missing_pair
    assert cancelled_pair.primary is not None
    assert not cancelled_pair.primary.succeeded

    # Primary ready first on another day closes as a direct fixed pair.
    on_time_day = date(2026, 12, 9)
    coordinator._on_job_released(
        _release_event(PRIMARY_TASK, on_time_day, JobOutcome.success, noon)
    )
    coordinator._on_job_released(
        _release_event(SECONDARY_TASK, on_time_day, JobOutcome.success, one_pm)
    )
    assert coordinator.get_pair(on_time_day).status is PairStatus.paired


async def primary_sample(sample_date: date) -> str:
    outcome = PRIMARY_OUTCOMES[sample_date]
    if outcome == "late":
        await anyio.sleep(0.45)
    elif outcome == "cancelled":
        raise RuntimeError(f"primary sampling cancelled on {sample_date}")

    return f"primary-reading-{sample_date.isoformat()}"


async def secondary_sample(sample_date: date) -> str:
    return f"secondary-reading-{sample_date.isoformat()}"


async def _wait_for_pairs(
    coordinator: SamplingPairCoordinator, days: list[date], expected_jobs: int
) -> None:
    deadline = datetime.now(UTC) + timedelta(seconds=10)
    while datetime.now(UTC) < deadline:
        released = sum(len(pair.sources) for pair in coordinator.pairs.values())
        if len(coordinator.pairs) == len(days) and released == expected_jobs:
            return
        await anyio.sleep(0.02)

    raise AssertionError(
        f"timed out waiting for {expected_jobs} job releases, got: "
        f"{coordinator.pairs!r}"
    )


async def test_fixed_pairing_and_one_time_repair() -> None:
    on_time_day = date(2026, 12, 7)
    late_day = date(2026, 12, 8)
    cancelled_day = date(2026, 12, 9)
    days = [on_time_day, late_day, cancelled_day]
    primary_scheduler, secondary_scheduler, coordinator = build_sampling_schedulers()
    released_events: list[JobReleased] = []

    async with primary_scheduler, secondary_scheduler:
        coordinator.attach(primary_scheduler.event_broker)
        primary_scheduler.subscribe(
            lambda event: released_events.append(event), JobReleased
        )

        await primary_scheduler.configure_task(
            "field.primary_sample",
            func=primary_sample,
            misfire_grace_time=timedelta(seconds=10),
        )
        await secondary_scheduler.configure_task(
            "field.secondary_sample",
            func=secondary_sample,
            misfire_grace_time=timedelta(seconds=10),
        )

        now = datetime.now(UTC)
        base = now + timedelta(milliseconds=150)
        secondary_run_at = base + timedelta(milliseconds=250)
        early_primary_run_at = base - timedelta(milliseconds=100)
        late_primary_run_at = base

        # On-time day: the primary finishes before the fixed secondary trigger.
        await schedule_sample(
            primary_scheduler,
            task_id="field.primary_sample",
            sample_date=on_time_day,
            run_at=early_primary_run_at,
        )
        await schedule_sample(
            secondary_scheduler,
            task_id="field.secondary_sample",
            sample_date=on_time_day,
            run_at=secondary_run_at,
        )

        # Late day: the secondary fires first and records a missing pair; the
        # primary succeeds afterwards and repairs the pair once.
        await schedule_sample(
            primary_scheduler,
            task_id="field.primary_sample",
            sample_date=late_day,
            run_at=late_primary_run_at,
        )
        await schedule_sample(
            secondary_scheduler,
            task_id="field.secondary_sample",
            sample_date=late_day,
            run_at=secondary_run_at,
        )

        # Cancelled day: the primary fails and can never repair the missing pair.
        await schedule_sample(
            primary_scheduler,
            task_id="field.primary_sample",
            sample_date=cancelled_day,
            run_at=late_primary_run_at,
        )
        await schedule_sample(
            secondary_scheduler,
            task_id="field.secondary_sample",
            sample_date=cancelled_day,
            run_at=secondary_run_at,
        )

        # The schedules carry per-day scenario data via the primary task kwargs.
        for sample_day in days:
            schedule_id = f"field.primary_sample-{sample_day.isoformat()}"
            schedules = await primary_scheduler.data_store.get_schedules({schedule_id})
            assert schedules[0].kwargs["sample_date"] == sample_day

        await primary_scheduler.start_in_background()
        await secondary_scheduler.start_in_background()
        await _wait_for_pairs(coordinator, days, expected_jobs=6)

    assert len(released_events) == 6
    assert {event.outcome for event in released_events} >= {
        JobOutcome.success,
        JobOutcome.error,
    }
    # Schedule processing and job execution happen on different schedulers
    # sharing the same in-memory data store and event broker.
    assert {event.scheduler_id for event in released_events} == {"instrument-secondary"}

    on_time_pair = coordinator.get_pair(on_time_day)
    late_pair = coordinator.get_pair(late_day)
    cancelled_pair = coordinator.get_pair(cancelled_day)

    # On-time: primary source first, secondary source second, directly paired.
    assert on_time_pair.status is PairStatus.paired
    assert on_time_pair.primary is not None
    assert on_time_pair.secondary is not None
    assert on_time_pair.primary.succeeded
    assert on_time_pair.secondary.succeeded
    assert [event.task_id for event in on_time_pair.sources] == [
        "field.primary_sample",
        "field.secondary_sample",
    ]
    assert on_time_pair.primary.finished_at < on_time_pair.secondary.finished_at

    # Late: secondary source first (missing pair), primary success repairs once.
    assert late_pair.status is PairStatus.late_pair
    assert late_pair.primary is not None
    assert late_pair.secondary is not None
    assert late_pair.primary.succeeded
    assert [event.task_id for event in late_pair.sources] == [
        "field.secondary_sample",
        "field.primary_sample",
    ]
    assert late_pair.secondary.finished_at < late_pair.primary.finished_at
    assert len(late_pair.sources) == 2

    # Cancelled: the secondary recorded the missing pair; the failed primary
    # cannot repair it, and both sources remain auditable.
    assert cancelled_pair.status is PairStatus.missing_pair
    assert cancelled_pair.primary is not None
    assert cancelled_pair.secondary is not None
    assert not cancelled_pair.primary.succeeded
    assert cancelled_pair.primary.outcome is JobOutcome.error
    assert cancelled_pair.secondary.succeeded
    assert [event.task_id for event in cancelled_pair.sources] == [
        "field.secondary_sample",
        "field.primary_sample",
    ]

    # Every relationship carries independently checkable source events.
    for pair in (on_time_pair, late_pair, cancelled_pair):
        summary = pair.describe_sources()
        assert summary["sample_date"] == pair.sample_date.isoformat()
        assert len(summary["source_events"]) == 2
        assert all(item["job_id"] for item in summary["source_events"])
        assert {item["task_id"] for item in summary["source_events"]} == {
            "field.primary_sample",
            "field.secondary_sample",
        }


async def test_repair_consumes_the_primary_success_only_once() -> None:
    primary_scheduler, secondary_scheduler, coordinator = build_sampling_schedulers()
    sample_day = date(2026, 12, 10)

    async with primary_scheduler, secondary_scheduler:
        coordinator.attach(primary_scheduler.event_broker)
        await primary_scheduler.configure_task(
            "field.primary_sample", func=secondary_sample
        )
        await secondary_scheduler.configure_task(
            "field.secondary_sample", func=secondary_sample
        )

        now = datetime.now(UTC)
        secondary_run_at = now + timedelta(milliseconds=120)
        primary_run_at = now + timedelta(milliseconds=300)
        await schedule_sample(
            secondary_scheduler,
            task_id="field.secondary_sample",
            sample_date=sample_day,
            run_at=secondary_run_at,
        )
        await schedule_sample(
            primary_scheduler,
            task_id="field.primary_sample",
            sample_date=sample_day,
            run_at=primary_run_at,
        )

        await primary_scheduler.start_in_background()
        await secondary_scheduler.start_in_background()
        await _wait_for_pairs(coordinator, [sample_day], expected_jobs=2)

    pair = coordinator.get_pair(sample_day)
    assert pair.status is PairStatus.late_pair
    assert pair._repaired is True
    assert len(pair.sources) == 2
