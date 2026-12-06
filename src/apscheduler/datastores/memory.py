from __future__ import annotations

from bisect import bisect_left, bisect_right, insort_right
from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import MAXYEAR, UTC, datetime, timedelta
from functools import partial
from uuid import UUID, uuid4

import attrs

from .. import JobOutcome
from .._enums import ConflictPolicy
from .._events import (
    JobAcquired,
    JobAdded,
    JobReleased,
    JobReservationExpired,
    ScheduleAdded,
    ScheduleRemoved,
    ScheduleUpdated,
    TaskAdded,
    TaskRemoved,
    TaskUpdated,
)
from .._exceptions import ConflictingIdError, TaskLookupError
from .._structures import Job, JobResult, Schedule, ScheduleResult, Task
from .._utils import create_repr
from .base import BaseDataStore

max_datetime = datetime(MAXYEAR, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)


@attrs.define(eq=False, repr=False)
class MemoryDataStore(BaseDataStore):
    """
    Stores scheduler data in memory, without serializing it.

    Can be shared between multiple schedulers within the same event loop.
    """

    _tasks: dict[str, Task] = attrs.Factory(dict)
    _schedules: list[Schedule] = attrs.Factory(list)
    _schedules_by_id: dict[str, Schedule] = attrs.Factory(dict)
    _schedules_by_task_id: dict[str, set[Schedule]] = attrs.Factory(
        partial(defaultdict, set)
    )
    _jobs_by_id: dict[UUID, Job] = attrs.Factory(dict)
    _jobs_by_task_id: dict[str, set[Job]] = attrs.Factory(partial(defaultdict, set))
    _jobs_by_schedule_id: dict[str, set[Job]] = attrs.Factory(partial(defaultdict, set))
    _job_results: dict[UUID, JobResult] = attrs.Factory(dict)

    def __repr__(self) -> str:
        return create_repr(self)

    def _find_schedule_index(self, schedule: Schedule) -> int:
        left_index = bisect_left(self._schedules, schedule)
        right_index = bisect_right(self._schedules, schedule)
        return self._schedules.index(schedule, left_index, right_index + 1)

    async def get_schedules(self, ids: set[str] | None = None) -> list[Schedule]:
        if ids is None:
            return self._schedules.copy()

        return [
            schedule
            for schedule in self._schedules
            if ids is None or schedule.id in ids
        ]

    async def add_task(self, task: Task) -> None:
        if task.id in self._tasks:
            task.running_jobs = self._tasks[task.id].running_jobs
            self._tasks[task.id] = task
            await self._event_broker.publish(TaskUpdated(task_id=task.id))
        else:
            self._tasks[task.id] = task
            await self._event_broker.publish(TaskAdded(task_id=task.id))

    async def remove_task(self, task_id: str) -> None:
        try:
            del self._tasks[task_id]
        except KeyError:
            raise TaskLookupError(task_id) from None

        await self._event_broker.publish(TaskRemoved(task_id=task_id))

    async def get_task(self, task_id: str) -> Task:
        try:
            return self._tasks[task_id]
        except KeyError:
            raise TaskLookupError(task_id) from None

    async def get_tasks(self) -> list[Task]:
        return sorted(self._tasks.values())

    async def add_schedule(
        self, schedule: Schedule, conflict_policy: ConflictPolicy
    ) -> None:
        old_schedule = self._schedules_by_id.get(schedule.id)
        if old_schedule is not None:
            if conflict_policy is ConflictPolicy.do_nothing:
                return
            elif conflict_policy is ConflictPolicy.exception:
                raise ConflictingIdError(schedule.id)

            index = self._find_schedule_index(old_schedule)
            del self._schedules[index]
            self._schedules_by_task_id[old_schedule.task_id].remove(old_schedule)

        self._schedules_by_id[schedule.id] = schedule
        self._schedules_by_task_id[schedule.task_id].add(schedule)
        insort_right(self._schedules, schedule)

        event: ScheduleUpdated | ScheduleAdded
        if old_schedule is not None:
            event = ScheduleUpdated(
                schedule_id=schedule.id,
                task_id=schedule.task_id,
                next_fire_time=schedule.next_fire_time,
            )
        else:
            event = ScheduleAdded(
                schedule_id=schedule.id,
                task_id=schedule.task_id,
                next_fire_time=schedule.next_fire_time,
            )

        await self._event_broker.publish(event)

    async def remove_schedules(
        self, ids: Iterable[str], *, finished: bool = False
    ) -> None:
        for schedule_id in ids:
            schedule = self._schedules_by_id.pop(schedule_id, None)
            if schedule:
                self._schedules.remove(schedule)
                event = ScheduleRemoved(
                    schedule_id=schedule.id,
                    task_id=schedule.task_id,
                    finished=finished,
                )
                await self._event_broker.publish(event)

    async def acquire_schedules(
        self, scheduler_id: str, lease_duration: timedelta, limit: int
    ) -> list[Schedule]:
        now = datetime.now(UTC)
        acquired_until = now + lease_duration
        schedules: list[Schedule] = []
        for schedule in self._schedules:
            if schedule.next_fire_time is None or schedule.next_fire_time > now:
                # The schedule is either exhausted or not yet due. There will be no
                # schedules that are due after this one, so we can stop here.
                break
            elif schedule.paused:
                # The schedule is paused
                continue
            elif schedule.acquired_until is not None:
                if (
                    schedule.acquired_by != scheduler_id
                    and now <= schedule.acquired_until
                ):
                    # The schedule has been acquired by another scheduler and the
                    # timeout has not expired yet
                    continue

            schedules.append(schedule)
            schedule.acquired_by = scheduler_id
            schedule.acquired_until = acquired_until
            if len(schedules) == limit:
                break

        return schedules

    async def release_schedules(
        self, scheduler_id: str, results: Sequence[ScheduleResult]
    ) -> None:
        # Send update events for schedules
        for result in results:
            # Remove the schedule
            schedule = self._schedules_by_id[result.schedule_id]
            index = self._find_schedule_index(schedule)
            del self._schedules[index]

            # Re-add the schedule to its new position
            schedule.last_fire_time = result.last_fire_time
            schedule.next_fire_time = result.next_fire_time
            schedule.acquired_by = None
            schedule.acquired_until = None
            insort_right(self._schedules, schedule)
            event = ScheduleUpdated(
                schedule_id=result.schedule_id,
                task_id=schedule.task_id,
                next_fire_time=result.next_fire_time,
            )
            await self._event_broker.publish(event)

    async def get_next_schedule_run_time(self) -> datetime | None:
        for schedule in self._schedules:
            if schedule.next_fire_time is None:
                # Exhausted schedules sort last, so no eligible schedule can follow
                break
            elif schedule.paused or schedule.acquired_by is not None:
                # Paused and already acquired schedules are not active; they will be
                # announced via an event when they become relevant again
                continue

            return schedule.next_fire_time

        return None

    async def add_job(self, job: Job) -> None:
        self._jobs_by_id[job.id] = job
        self._jobs_by_task_id[job.task_id].add(job)
        if job.schedule_id is not None:
            self._jobs_by_schedule_id[job.schedule_id].add(job)

        event = JobAdded(
            job_id=job.id,
            task_id=job.task_id,
            schedule_id=job.schedule_id,
        )
        await self._event_broker.publish(event)

    async def get_jobs(self, ids: Iterable[UUID] | None = None) -> list[Job]:
        if ids is not None:
            ids = frozenset(ids)

        if ids is None:
            return list(self._jobs_by_id.values())

        return [
            job for job in self._jobs_by_id.values() if ids is None or job.id in ids
        ]

    async def _clear_reservation(
        self, job: Job, *, decrement_running_jobs: bool
    ) -> None:
        if decrement_running_jobs and job.acquired_by is not None:
            task = self._tasks[job.task_id]
            task.running_jobs -= 1

        job.acquired_by = None
        job.acquired_at = None
        job.acquired_until = None
        job.claimed_at = None
        job.claim_token = None

    async def _expire_reservation(self, job: Job) -> None:
        """Make a reserved but unclaimed job available again."""
        scheduler_id = job.acquired_by
        await self._clear_reservation(job, decrement_running_jobs=True)
        if scheduler_id is not None:
            await self._event_broker.publish(
                JobReservationExpired(job_id=job.id, scheduler_id=scheduler_id)
            )

    async def _reserve_jobs(
        self,
        scheduler_id: str,
        lease_duration: timedelta,
        limit: int | None,
        *,
        claim: bool,
    ) -> list[Job]:
        if limit == 0:
            return []

        now = datetime.now(UTC)
        acquired_until = now + lease_duration
        jobs: list[Job] = []
        job_results: dict[Job, JobResult] = {}
        for job in self._jobs_by_id.values():
            task = self._tasks[job.task_id]

            # Skip already acquired jobs (unless the acquisition lock has expired)
            if job.acquired_until is not None:
                if job.acquired_until >= now:
                    continue

                # The previous reservation expired without being claimed. Clear it and
                # let the loop continue so this job can be reserved again.
                if job.claimed_at is None:
                    await self._expire_reservation(job)
                else:
                    # The previous claim may still be running. Free its slot before
                    # issuing a fresh ticket; a result from the old ticket will be
                    # rejected as stale when (or if) it arrives.
                    task.running_jobs -= 1
                    job.acquired_by = None
                    job.acquired_at = None
                    job.acquired_until = None
                    job.claimed_at = None
                    job.claim_token = None

            # Discard the job if its start deadline has passed
            if job.start_deadline and job.start_deadline < now:
                job_results[job] = JobResult.from_job(
                    job, JobOutcome.missed_start_deadline, finished_at=now
                )
                continue

            # Skip the job if no more slots are available
            if (
                task.max_running_jobs is not None
                and task.running_jobs >= task.max_running_jobs
            ):
                self._logger.debug(
                    "Skipping job %s because task %r has the maximum number of %d jobs "
                    "already running",
                    job.id,
                    job.task_id,
                    task.running_jobs,
                )
                continue

            # Mark the job as acquired by this worker
            jobs.append(job)
            job.acquired_by = scheduler_id
            job.acquired_at = now
            job.acquired_until = acquired_until
            job.claim_token = uuid4()
            job.claimed_at = now if claim else None

            # Increment the number of running jobs for this task
            task.running_jobs += 1

            # Exit the loop if enough jobs have been acquired
            if len(jobs) == limit:
                break

        # Publish the appropriate events
        for job in jobs:
            await self._event_broker.publish(
                JobAcquired.from_job(job, scheduler_id=scheduler_id)
            )

        # Discard the jobs that could not start
        for job, result in job_results.items():
            await self.release_job(scheduler_id, job, result)

        # Return snapshots rather than the canonical stored objects. If a reservation
        # expires and another scheduler reacquires the job, the old scheduler must keep
        # the old token so its eventual result is correctly identified as stale.
        return [attrs.evolve(job) for job in jobs]

    async def read_jobs(
        self, scheduler_id: str, lease_duration: timedelta, limit: int | None = None
    ) -> list[Job]:
        """Reserve up to ``limit`` jobs without claiming them for execution."""
        return await self._reserve_jobs(
            scheduler_id, lease_duration, limit, claim=False
        )

    async def acquire_jobs(
        self, scheduler_id: str, lease_duration: timedelta, limit: int | None = None
    ) -> list[Job]:
        """Reserve and immediately claim jobs (the legacy acquisition API)."""
        return await self._reserve_jobs(scheduler_id, lease_duration, limit, claim=True)

    async def claim_job(
        self,
        scheduler_id: str,
        job: Job,
        lease_duration: timedelta | None = None,
    ) -> bool:
        """Atomically claim a previously reserved job ticket.

        The claim succeeds only if the stored reservation still belongs to
        ``scheduler_id``, carries the same claim token and has not expired. On success,
        the job's ``claimed_at`` timestamp is set and both the stored job and the passed
        snapshot are updated.
        """
        stored_job = self._jobs_by_id.get(job.id)
        if stored_job is None:
            return False

        now = datetime.now(UTC)
        token_matches = job.claim_token is None or (
            stored_job.claim_token == job.claim_token
        )
        if (
            stored_job.acquired_by != scheduler_id
            or not token_matches
            or stored_job.acquired_until is None
        ):
            return False

        if stored_job.acquired_until <= now:
            # The ticket expired. If this scheduler still owns the stale reservation,
            # release it so another scheduler can read a fresh ticket.
            if stored_job.claim_token == job.claim_token:
                await self._expire_reservation(stored_job)
            return False

        if stored_job.claimed_at is None:
            stored_job.claimed_at = now
        if lease_duration is not None:
            stored_job.acquired_until = now + lease_duration

        # Keep the caller's snapshot in sync with the authoritative stored state.
        job.acquired_by = stored_job.acquired_by
        job.acquired_at = stored_job.acquired_at
        job.acquired_until = stored_job.acquired_until
        job.claimed_at = stored_job.claimed_at
        job.claim_token = stored_job.claim_token
        return True

    async def release_job(self, scheduler_id: str, job: Job, result: JobResult) -> bool:
        stored_job = self._jobs_by_id.get(result.job_id)
        if stored_job is None:
            await self._event_broker.publish(
                JobReleased.from_result(
                    attrs.evolve(
                        result,
                        scheduler_id=scheduler_id,
                        claim_token=job.claim_token,
                        created_at=result.created_at or job.created_at,
                        acquired_at=result.acquired_at or job.acquired_at,
                        claimed_at=result.claimed_at or job.claimed_at,
                        stale=True,
                    ),
                    scheduler_id,
                    job.task_id,
                    job.schedule_id,
                    job.scheduled_fire_time,
                )
            )
            return False

        # Results from an old instance / expired ticket must not release or overwrite a
        # job that has meanwhile been reserved or claimed by another scheduler.
        current_claim_matches = (
            stored_job.acquired_by == scheduler_id
            and stored_job.claimed_at is not None
            and (job.claim_token is None or stored_job.claim_token == job.claim_token)
        )
        discard_without_claim = (
            stored_job.acquired_by is None and job.acquired_by is None
        )
        if not current_claim_matches and not discard_without_claim:
            await self._event_broker.publish(
                JobReleased.from_result(
                    attrs.evolve(
                        result,
                        scheduler_id=scheduler_id,
                        claim_token=job.claim_token,
                        created_at=result.created_at or job.created_at,
                        acquired_at=result.acquired_at or job.acquired_at,
                        claimed_at=result.claimed_at or job.claimed_at,
                        stale=True,
                    ),
                    scheduler_id,
                    stored_job.task_id,
                    stored_job.schedule_id,
                    stored_job.scheduled_fire_time,
                )
            )
            return False

        attributed_result = attrs.evolve(
            result,
            scheduler_id=scheduler_id,
            claim_token=stored_job.claim_token,
            created_at=result.created_at or stored_job.created_at,
            acquired_at=result.acquired_at or stored_job.acquired_at,
            claimed_at=result.claimed_at or stored_job.claimed_at,
        )

        # Record the job result
        if attributed_result.expires_at > attributed_result.finished_at:
            self._job_results[attributed_result.job_id] = attributed_result

        # Decrement the number of running jobs for this task
        if stored_job.acquired_by:
            self._tasks[job.task_id].running_jobs -= 1

        # Delete the job
        job = self._jobs_by_id.pop(result.job_id)

        # Remove the job from the jobs belonging to its task
        task_jobs = self._jobs_by_task_id[job.task_id]
        task_jobs.remove(job)
        if not task_jobs:
            del self._jobs_by_task_id[job.task_id]

        # If this was a scheduled job, remove the job from the set of jobs belonging to
        # this schedule
        if job.schedule_id:
            schedule_jobs = self._jobs_by_schedule_id[job.schedule_id]
            schedule_jobs.remove(job)
            if not schedule_jobs:
                del self._jobs_by_schedule_id[job.schedule_id]

        # Notify other schedulers
        await self._event_broker.publish(
            JobReleased.from_result(
                attributed_result,
                scheduler_id,
                job.task_id,
                job.schedule_id,
                job.scheduled_fire_time,
            )
        )
        return True

    async def get_job_result(self, job_id: UUID) -> JobResult | None:
        return self._job_results.pop(job_id, None)

    async def extend_acquired_schedule_leases(
        self, scheduler_id: str, schedule_ids: set[str], duration: timedelta
    ) -> None:
        acquired_until = datetime.now(UTC) + duration
        for schedule in self._schedules:
            if schedule.acquired_by == scheduler_id and schedule.id in schedule_ids:
                schedule.acquired_until = acquired_until

    async def extend_acquired_job_leases(
        self, scheduler_id: str, job_ids: set[UUID], duration: timedelta
    ) -> None:
        acquired_until = datetime.now(UTC) + duration
        for job in self._jobs_by_id.values():
            if job.acquired_by == scheduler_id and job.id in job_ids:
                job.acquired_until = acquired_until

    async def reap_abandoned_jobs(self, scheduler_id: str) -> None:
        now = datetime.now(UTC)
        for job in list(self._jobs_by_id.values()):
            if job.acquired_by == scheduler_id:
                if job.claimed_at is None:
                    # A reservation that was never claimed carries no execution result;
                    # simply make it available to other schedulers again.
                    await self._expire_reservation(job)
                    continue

                result = JobResult.from_job(
                    job=job, outcome=JobOutcome.abandoned, finished_at=now
                )
                await self.release_job(job.acquired_by, job, result)

    async def cleanup(self) -> None:
        # Clean up expired job results
        now = datetime.now(UTC)
        expired_job_ids = [
            result.job_id
            for result in self._job_results.values()
            if result.expires_at <= now
        ]
        for job_id in expired_job_ids:
            del self._job_results[job_id]

        # Finish any jobs whose leases have expired
        expired_jobs = [
            job
            for job in self._jobs_by_id.values()
            if job.acquired_until is not None and job.acquired_until < now
        ]
        for job in expired_jobs:
            if job.claimed_at is None:
                # An unclaimed reservation has merely timed out; the job itself is still
                # pending and must remain available for a fresh ticket.
                await self._expire_reservation(job)
                continue

            result = JobResult.from_job(
                job=job, outcome=JobOutcome.abandoned, finished_at=now
            )
            assert job.acquired_by is not None
            await self.release_job(job.acquired_by, job, result)

        # Release any schedules whose leases have expired
        for schedule in self._schedules:
            if schedule.acquired_until is not None and schedule.acquired_until < now:
                schedule.acquired_by = None
                schedule.acquired_until = None
                event = ScheduleUpdated(
                    schedule_id=schedule.id,
                    task_id=schedule.task_id,
                    next_fire_time=schedule.next_fire_time,
                )
                await self._event_broker.publish(event)

        # Clean up finished schedules that have no running jobs
        finished_schedule_ids = [
            schedule_id
            for schedule_id, schedule in self._schedules_by_id.items()
            if schedule.next_fire_time is None
            and schedule_id not in self._jobs_by_schedule_id
        ]
        await self.remove_schedules(finished_schedule_ids, finished=True)
