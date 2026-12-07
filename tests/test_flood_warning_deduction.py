from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime, timedelta
from logging import Logger
from pathlib import Path
from uuid import UUID

import anyio
import attrs
import pytest
from sqlalchemy import Column, MetaData, Table, Unicode, Uuid, create_engine

from apscheduler import ConflictPolicy, Job, JobOutcome, JobResult, Schedule, Task
from apscheduler.datastores.sqlalchemy import (
    EmulatedTimestampTZ,
    SQLAlchemyDataStore,
)
from apscheduler.eventbrokers.local import LocalEventBroker
from apscheduler.triggers.interval import IntervalTrigger

pytestmark = pytest.mark.anyio

STATION_ID = "station-01"
INSPECTION_TASK_ID = "flood_inspection"
CALIBRATION_TASK_ID = "device_calibration"
INSPECTION_SCHEDULE_ID = "inspection:" + STATION_ID
CALIBRATION_SCHEDULE_ID = "calibration:" + STATION_ID
COVERAGE_WINDOW = timedelta(minutes=30)


@attrs.define(kw_only=True, frozen=True)
class InspectionDeduction:
    """
    A persisted fact recording that a successful device calibration covered
    (wrote off) one routine inspection of the same station.
    """

    station_id: str
    calibration_job_id: UUID
    inspection_job_id: UUID
    calibration_fire_time: datetime
    inspection_fire_time: datetime
    created_at: datetime


@attrs.define(kw_only=True, eq=False, repr=False)
class FloodWarningDataStore(SQLAlchemyDataStore):
    """
    Data store that persists inspection write-off facts next to the scheduler
    state, so they survive scheduler restarts and are visible to every
    scheduler and worker sharing the store.

    When a calibration job is released with a successful outcome, the most
    recent not-yet-settled inspection job of the same station whose scheduled
    fire time lies within the coverage window is written off: it is removed
    from the pending jobs and an InspectionDeduction record pointing to it is
    stored. Inspection jobs currently claimed by a worker are always kept.
    Failed calibrations never write anything off; their jobs follow the normal
    re-dispatch path.
    """

    inspection_task_id: str = INSPECTION_TASK_ID
    calibration_task_id: str = CALIBRATION_TASK_ID
    coverage_window: timedelta = COVERAGE_WINDOW

    _t_flood_deductions: Table = attrs.field(init=False)

    def __attrs_post_init__(self) -> None:
        super().__attrs_post_init__()
        prefix = self.schema + "." if self.schema else ""
        self._t_flood_deductions = self._metadata.tables[
            prefix + "flood_deductions"
        ]

    def get_table_definitions(self) -> MetaData:
        metadata = super().get_table_definitions()
        Table(
            "flood_deductions",
            metadata,
            Column("calibration_job_id", Uuid, primary_key=True),
            Column("inspection_job_id", Uuid, nullable=False, unique=True),
            Column("station_id", Unicode(500), nullable=False, index=True),
            Column("calibration_fire_time", EmulatedTimestampTZ, nullable=False),
            Column("inspection_fire_time", EmulatedTimestampTZ, nullable=False),
            Column("created_at", EmulatedTimestampTZ, nullable=False),
        )
        return metadata

    async def get_deductions(self) -> list[InspectionDeduction]:
        """Return all persisted write-off facts, oldest first."""
        query = self._t_flood_deductions.select().order_by(
            self._t_flood_deductions.c.created_at
        )
        async for attempt in self._retry():
            with attempt:
                async with self._begin_transaction() as conn:
                    rows = (await self._execute(conn, query)).all()

        return [InspectionDeduction(**row._asdict()) for row in rows]

    async def release_job(
        self, scheduler_id: str, job: Job, result: JobResult
    ) -> None:
        await super().release_job(scheduler_id, job, result)
        if (
            job.task_id == self.calibration_task_id
            and result.outcome is JobOutcome.success
        ):
            await self._write_off_covered_inspection(job)

    async def _write_off_covered_inspection(self, calibration_job: Job) -> None:
        station_id = calibration_job.metadata.get("station_id")
        calibration_fire_time = calibration_job.scheduled_fire_time
        if station_id is None or calibration_fire_time is None:
            return

        now = datetime.now(UTC)
        settled_ids = {
            deduction.inspection_job_id for deduction in await self.get_deductions()
        }
        candidates: list[Job] = []
        for job in await self.get_jobs():
            if job.task_id != self.inspection_task_id:
                continue
            elif job.metadata.get("station_id") != station_id:
                continue
            elif job.id in settled_ids:
                continue
            elif job.scheduled_fire_time is None:
                continue
            elif (
                abs(job.scheduled_fire_time - calibration_fire_time)
                > self.coverage_window
            ):
                continue
            elif (
                job.acquired_by is not None
                and job.acquired_until is not None
                and job.acquired_until > now
            ):
                # Claimed by a worker; keep it
                continue

            candidates.append(job)

        if not candidates:
            return

        # Only the most recent not-yet-settled inspection may be written off
        chosen = max(candidates, key=lambda job: job.scheduled_fire_time)
        deduction = InspectionDeduction(
            station_id=station_id,
            calibration_job_id=calibration_job.id,
            inspection_job_id=chosen.id,
            calibration_fire_time=calibration_fire_time,
            inspection_fire_time=chosen.scheduled_fire_time,
            created_at=now,
        )
        async for attempt in self._retry():
            with attempt:
                async with self._begin_transaction() as conn:
                    insert = self._t_flood_deductions.insert().values(
                        **attrs.asdict(deduction)
                    )
                    await self._execute(conn, insert)
                    delete = self._t_jobs.delete().where(
                        self._t_jobs.c.id == chosen.id
                    )
                    await self._execute(conn, delete)


@asynccontextmanager
async def open_data_store(
    db_path: Path, logger: Logger
) -> AsyncGenerator[FloodWarningDataStore, None]:
    engine = create_engine("sqlite:///" + str(db_path))
    try:
        store = FloodWarningDataStore(engine)
        async with AsyncExitStack() as exit_stack:
            event_broker = LocalEventBroker()
            await event_broker.start(exit_stack, logger)
            await store.start(exit_stack, event_broker, logger)
            yield store
    finally:
        engine.dispose()


def make_inspection_job(
    fire_time: datetime,
    *,
    acquired_by: str | None = None,
    acquired_until: datetime | None = None,
) -> Job:
    return Job(
        task_id=INSPECTION_TASK_ID,
        schedule_id=INSPECTION_SCHEDULE_ID,
        scheduled_fire_time=fire_time,
        executor="threadpool",
        metadata={"station_id": STATION_ID},
        acquired_by=acquired_by,
        acquired_until=acquired_until,
    )


def make_calibration_job(fire_time: datetime) -> Job:
    return Job(
        task_id=CALIBRATION_TASK_ID,
        schedule_id=CALIBRATION_SCHEDULE_ID,
        scheduled_fire_time=fire_time,
        executor="threadpool",
        metadata={"station_id": STATION_ID},
        result_expiration_time=timedelta(minutes=30),
    )


async def add_station_config(store: FloodWarningDataStore, now: datetime) -> None:
    await store.add_task(
        Task(id=INSPECTION_TASK_ID, func=None, job_executor="threadpool")
    )
    await store.add_task(
        Task(id=CALIBRATION_TASK_ID, func=None, job_executor="threadpool")
    )
    await store.add_schedule(
        Schedule(
            id=INSPECTION_SCHEDULE_ID,
            task_id=INSPECTION_TASK_ID,
            trigger=IntervalTrigger(minutes=30, start_time=now),
            job_executor="threadpool",
            metadata={"station_id": STATION_ID},
            next_fire_time=now + timedelta(minutes=30),
        ),
        ConflictPolicy.replace,
    )
    await store.add_schedule(
        Schedule(
            id=CALIBRATION_SCHEDULE_ID,
            task_id=CALIBRATION_TASK_ID,
            trigger=IntervalTrigger(hours=6, start_time=now),
            job_executor="threadpool",
            metadata={"station_id": STATION_ID},
            next_fire_time=now + timedelta(hours=6),
        ),
        ConflictPolicy.replace,
    )


async def release_success(
    store: FloodWarningDataStore, worker_id: str, job: Job
) -> None:
    result = JobResult.from_job(job, JobOutcome.success, return_value="ok")
    await store.release_job(worker_id, job, result)


async def test_restart_keeps_only_actually_deducted_inspection(
    tmp_path: Path, logger: Logger
) -> None:
    """
    The clock is frozen at a moment where one inspection job has been claimed
    by a worker and another one is still waiting in the store. A successful
    calibration result is submitted, then the scheduler is restarted. Only the
    inspection that was actually written off may be missing afterwards.
    """
    db_path = tmp_path / "flood_warning.sqlite"
    async with open_data_store(db_path, logger) as store:
        now = datetime.now(UTC)
        await add_station_config(store, now)

        # One inspection claimed by a worker, another waiting in the store
        claimed = make_inspection_job(
            now - timedelta(minutes=5),
            acquired_by="worker-1",
            acquired_until=now + timedelta(seconds=3),
        )
        waiting = make_inspection_job(now - timedelta(minutes=25))
        calibration = make_calibration_job(now - timedelta(minutes=10))
        for job in (claimed, waiting, calibration):
            await store.add_job(job)

        # Submit the successful calibration result
        await release_success(store, "worker-1", calibration)

        # The calibration result itself was recorded in the store
        calibration_result = await store.get_job_result(calibration.id)
        assert calibration_result is not None
        assert calibration_result.outcome is JobOutcome.success

        # The claimed inspection was kept; the waiting one was written off
        remaining = await store.get_jobs()
        assert {job.id for job in remaining} == {claimed.id}
        deductions = await store.get_deductions()
        assert len(deductions) == 1
        assert deductions[0].station_id == STATION_ID
        assert deductions[0].calibration_job_id == calibration.id
        assert deductions[0].inspection_job_id == waiting.id
        assert deductions[0].inspection_fire_time == waiting.scheduled_fire_time

    # Restart the scheduler against the same database
    async with open_data_store(db_path, logger) as store:
        # The write-off fact is still visible and points to the deducted job
        deductions = await store.get_deductions()
        assert len(deductions) == 1
        assert deductions[0].inspection_job_id == waiting.id
        assert deductions[0].calibration_job_id == calibration.id

        # The two schedules survived the restart
        schedules = await store.get_schedules()
        assert {schedule.id for schedule in schedules} == {
            INSPECTION_SCHEDULE_ID,
            CALIBRATION_SCHEDULE_ID,
        }

        # Exactly one fewer inspection is pending: the deducted one is gone
        pending = await store.get_jobs()
        assert {job.id for job in pending} == {claimed.id}

        # Once the worker lease has expired, only the kept inspection can
        # ever be dispatched; the deducted one is never handed out
        await anyio.sleep(3.5)
        dispatched = await store.acquire_jobs("worker-2", timedelta(minutes=1))
        assert [job.id for job in dispatched] == [claimed.id]


async def test_overlapping_backfill_windows_deduct_most_recent_first(
    tmp_path: Path, logger: Logger
) -> None:
    """
    Backfilled calibrations make the coverage windows overlap. Each successful
    calibration may only write off the most recent not-yet-settled inspection
    in its window, and never one that was already written off.
    """
    db_path = tmp_path / "flood_warning.sqlite"
    async with open_data_store(db_path, logger) as store:
        now = datetime.now(UTC)
        await add_station_config(store, now)

        older = make_inspection_job(now - timedelta(minutes=50))
        newer = make_inspection_job(now - timedelta(minutes=20))
        await store.add_job(older)
        await store.add_job(newer)

        # First backfilled calibration: its window covers both inspections
        calibration_1 = make_calibration_job(now - timedelta(minutes=45))
        await store.add_job(calibration_1)
        await release_success(store, "worker-1", calibration_1)

        # Only the most recent unsettled inspection was written off
        deductions = await store.get_deductions()
        assert [d.inspection_job_id for d in deductions] == [newer.id]
        assert {job.id for job in await store.get_jobs()} == {older.id}

        # Second backfilled calibration: its window overlaps the first one,
        # but the already settled inspection must not be deducted again
        calibration_2 = make_calibration_job(now - timedelta(minutes=25))
        await store.add_job(calibration_2)
        await release_success(store, "worker-1", calibration_2)

        deductions = await store.get_deductions()
        assert [d.inspection_job_id for d in deductions] == [newer.id, older.id]
        assert await store.get_jobs() == []

        # A duplicate backfilled calibration finds nothing left to deduct
        calibration_3 = make_calibration_job(now - timedelta(minutes=25))
        await store.add_job(calibration_3)
        await release_success(store, "worker-1", calibration_3)
        assert len(await store.get_deductions()) == 2


async def test_failed_calibration_deducts_nothing(
    tmp_path: Path, logger: Logger
) -> None:
    """
    A late calibration that fails writes nothing off; the inspections stay
    pending and follow the normal re-dispatch path.
    """
    db_path = tmp_path / "flood_warning.sqlite"
    async with open_data_store(db_path, logger) as store:
        now = datetime.now(UTC)
        await add_station_config(store, now)

        inspection = make_inspection_job(now - timedelta(minutes=5))
        calibration = make_calibration_job(now - timedelta(minutes=10))
        await store.add_job(inspection)
        await store.add_job(calibration)

        result = JobResult.from_job(
            calibration,
            JobOutcome.error,
            exception=RuntimeError("calibration device timeout"),
        )
        await store.release_job("worker-1", calibration, result)

        # The failure was recorded, but nothing was written off
        assert await store.get_deductions() == []
        failure = await store.get_job_result(calibration.id)
        assert failure is not None
        assert failure.outcome is JobOutcome.error

        # The inspection is still dispatched through the normal path
        dispatched = await store.acquire_jobs("worker-2", timedelta(minutes=1))
        assert [job.id for job in dispatched] == [inspection.id]
