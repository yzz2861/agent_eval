"""
Controllable clamp around the datastore schedule-write boundary.

The customer-service console talks to APScheduler through the synchronous
:class:`~apscheduler.Scheduler`, whose ``add_schedule`` call crosses a blocking
portal into the scheduler event loop and ultimately awaits
``DataStore.add_schedule``.  When that boundary is slow (database stall, lock
contention, ...) the client deadline can fire *first* while the write is still
in flight.  :class:`WriteBoundaryClamp` makes that race deterministic: it blocks
the ``add_schedule`` boundary until the test/operator releases it, records how
many writes crossed the boundary, and can inject delay or failure.

:class:`ClampedDataStore` is a transparent :class:`~apscheduler.abc.DataStore`
proxy that only intercepts ``add_schedule`` (the create *and* update write
path, since updates are implemented as ``add_schedule(..., replace)``).
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Sequence
from contextlib import AsyncExitStack
from datetime import timedelta
from logging import Logger
from typing import Any
from uuid import UUID

from apscheduler import ConflictPolicy, Job, JobResult, Schedule, ScheduleResult, Task
from apscheduler.abc import DataStore, EventBroker
from apscheduler.datastores.memory import MemoryDataStore


class WriteBoundaryClamp:
    """Gate that pinches the ``DataStore.add_schedule`` write boundary."""

    def __init__(
        self,
        *,
        hold: bool = True,
        delay: float = 0.0,
        fail: BaseException | None = None,
        hold_timeout: float = 30.0,
    ) -> None:
        self.hold = hold
        self.delay = delay
        self.fail = fail
        self.hold_timeout = hold_timeout
        """Set (from the scheduler thread) once a write has entered the boundary."""
        self.entered = threading.Event()
        """Set by :meth:`release`; the gate itself is a plain threading event so
        the blocking wait can be offloaded from the event loop."""
        self._gate = threading.Event()
        self._count_lock = threading.Lock()
        self._write_count = 0
        self._active = 0

    @property
    def write_count(self) -> int:
        with self._count_lock:
            return self._write_count

    @property
    def active_writes(self) -> int:
        with self._count_lock:
            return self._active

    def release(self) -> None:
        """Open the gate so every clamped write proceeds."""
        self._gate.set()

    def reset(self) -> None:
        """Reset counters and gates (useful between scenarios)."""
        with self._count_lock:
            self._write_count = 0
            self._active = 0
        self.entered.clear()
        self._gate.clear()

    async def before_write(self, schedule: Schedule) -> None:
        """Hook invoked at the very start of ``add_schedule``, before delegation."""
        import anyio

        with self._count_lock:
            self._write_count += 1
            self._active += 1
        try:
            self.entered.set()
            if self.fail is not None:
                raise self.fail
            if self.delay:
                await anyio.sleep(self.delay)
            if self.hold and not self._gate.is_set():
                # Offload the blocking wait so the portal event loop keeps
                # running; the calling synchronous portal call stays pending,
                # which is exactly the "client times out first" condition.
                released = await anyio.to_thread.run_sync(
                    self._gate.wait, self.hold_timeout
                )
                if not released:
                    raise TimeoutError(
                        "WriteBoundaryClamp was not released within "
                        f"{self.hold_timeout}s for schedule {schedule.id!r}"
                    )
        finally:
            with self._count_lock:
                self._active -= 1


class ClampedDataStore(DataStore):
    """DataStore proxy that clamps the schedule write boundary.

    Every other method is forwarded unchanged to the wrapped store (default:
    :class:`~apscheduler.datastores.memory.MemoryDataStore`).
    """

    def __init__(
        self,
        inner: DataStore | None = None,
        clamp: WriteBoundaryClamp | None = None,
    ) -> None:
        self._inner: DataStore = inner or MemoryDataStore()
        self.clamp = clamp or WriteBoundaryClamp()

    @property
    def inner(self) -> DataStore:
        return self._inner

    async def start(
        self, exit_stack: AsyncExitStack, event_broker: EventBroker, logger: Logger
    ) -> None:
        await self._inner.start(exit_stack, event_broker, logger)

    async def add_task(self, task: Task) -> None:
        await self._inner.add_task(task)

    async def remove_task(self, task_id: str) -> None:
        await self._inner.remove_task(task_id)

    async def get_task(self, task_id: str) -> Task:
        return await self._inner.get_task(task_id)

    async def get_tasks(self) -> list[Task]:
        return await self._inner.get_tasks()

    async def get_schedules(self, ids: set[str] | None = None) -> list[Schedule]:
        return await self._inner.get_schedules(ids)

    async def add_schedule(
        self, schedule: Schedule, conflict_policy: ConflictPolicy
    ) -> None:
        await self.clamp.before_write(schedule)
        await self._inner.add_schedule(schedule, conflict_policy)

    async def remove_schedules(self, ids: Iterable[str]) -> None:
        await self._inner.remove_schedules(ids)

    async def acquire_schedules(
        self, scheduler_id: str, lease_duration: timedelta, limit: int
    ) -> list[Schedule]:
        return await self._inner.acquire_schedules(scheduler_id, lease_duration, limit)

    async def release_schedules(
        self, scheduler_id: str, results: Sequence[ScheduleResult]
    ) -> None:
        await self._inner.release_schedules(scheduler_id, results)

    async def get_next_schedule_run_time(self) -> Any:
        return await self._inner.get_next_schedule_run_time()

    async def add_job(self, job: Job) -> None:
        await self._inner.add_job(job)

    async def get_jobs(self, ids: Iterable[UUID] | None = None) -> list[Job]:
        return await self._inner.get_jobs(ids)

    async def acquire_jobs(
        self, scheduler_id: str, lease_duration: timedelta, limit: int | None = None
    ) -> list[Job]:
        return await self._inner.acquire_jobs(scheduler_id, lease_duration, limit)

    async def release_job(self, scheduler_id: str, job: Job, result: JobResult) -> None:
        await self._inner.release_job(scheduler_id, job, result)

    async def get_job_result(self, job_id: UUID) -> JobResult | None:
        return await self._inner.get_job_result(job_id)

    async def extend_acquired_schedule_leases(
        self, scheduler_id: str, schedule_ids: set[str], duration: timedelta
    ) -> None:
        await self._inner.extend_acquired_schedule_leases(
            scheduler_id, schedule_ids, duration
        )

    async def extend_acquired_job_leases(
        self, scheduler_id: str, job_ids: set[UUID], duration: timedelta
    ) -> None:
        await self._inner.extend_acquired_job_leases(scheduler_id, job_ids, duration)

    async def reap_abandoned_jobs(self, scheduler_id: str) -> None:
        await self._inner.reap_abandoned_jobs(scheduler_id)

    async def cleanup(self) -> None:
        await self._inner.cleanup()
