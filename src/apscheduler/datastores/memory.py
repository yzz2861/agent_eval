from __future__ import annotations

from bisect import bisect_left, bisect_right, insort_right
from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import MAXYEAR, UTC, datetime, timedelta
from functools import partial
from typing import Any
from uuid import UUID, uuid4

import anyio
import attrs

from .. import JobOutcome
from .._converters import as_enum
from .._enums import ConflictPolicy, JoinStatus
from .._events import (
    JobAcquired,
    JobAdded,
    JobReleased,
    JoinAdded,
    JoinFailed,
    JoinMemberRecorded,
    JoinReady,
    JoinRemoved,
    ScheduleAdded,
    ScheduleRemoved,
    ScheduleUpdated,
    TaskAdded,
    TaskRemoved,
    TaskUpdated,
)
from .._exceptions import ConflictingIdError, JoinLookupError, TaskLookupError
from .._joins import (
    JOIN_ID_METADATA_KEY,
    JOIN_MEMBER_ID_METADATA_KEY,
    JOIN_MEMBER_IDS_METADATA_KEY,
    JOIN_SUCCESSOR_METADATA_KEY,
    JoinDependency,
    JoinMember,
)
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
    _join_dependencies: dict[str, JoinDependency] = attrs.Factory(dict)
    _join_member_index: dict[UUID, tuple[str, str]] = attrs.Factory(dict)
    _join_lock: anyio.Lock = attrs.Factory(anyio.Lock)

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

    async def acquire_jobs(
        self, scheduler_id: str, lease_duration: timedelta, limit: int | None = None
    ) -> list[Job]:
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
                else:
                    task.running_jobs -= 1

            # Discard the job if its start deadline has passed
            if job.start_deadline and job.start_deadline < now:
                job_results[job] = JobResult(
                    job_id=job.id,
                    outcome=JobOutcome.missed_start_deadline,
                    finished_at=now,
                    expires_at=now + job.result_expiration_time,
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
            job.acquired_until = acquired_until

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

        return jobs

    async def release_job(self, scheduler_id: str, job: Job, result: JobResult) -> None:
        # Record the job result
        if result.expires_at > result.finished_at:
            self._job_results[result.job_id] = result

        # Decrement the number of running jobs for this task
        if job.acquired_by:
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
                result,
                scheduler_id,
                job.task_id,
                job.schedule_id,
                job.scheduled_fire_time,
            )
        )
        await self._record_released_join(result, job)

    async def get_job_result(self, job_id: UUID) -> JobResult | None:
        return self._job_results.pop(job_id, None)

    async def add_join_dependency(
        self,
        dependency: JoinDependency,
        conflict_policy: ConflictPolicy = ConflictPolicy.exception,
    ) -> JoinDependency:
        """Register a declarative join dependency in this memory store."""
        async with self._join_lock:
            existing = self._join_dependencies.get(dependency.id)
            if existing is not None:
                if conflict_policy is ConflictPolicy.do_nothing:
                    return existing
                if conflict_policy is ConflictPolicy.exception:
                    raise ConflictingIdError(dependency.id)

            self._join_dependencies[dependency.id] = dependency
            await self._event_broker.publish(
                JoinAdded(
                    join_id=dependency.id,
                    threshold=dependency.threshold,
                    expected_members=dependency.expected_members,
                )
            )
            return dependency

    async def get_join_dependency(self, join_id: str) -> JoinDependency:
        """Return a registered join dependency."""
        try:
            return self._join_dependencies[join_id]
        except KeyError:
            raise JoinLookupError(join_id) from None

    async def get_join_dependencies(self) -> list[JoinDependency]:
        """Return all registered join dependencies, sorted by ID."""
        return sorted(self._join_dependencies.values(), key=lambda join: join.id)

    async def wait_for_join(
        self,
        join_id: str,
        *,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> JoinDependency:
        """Wait until a join reaches its threshold or is declared impossible."""
        dependency = await self.get_join_dependency(join_id)
        if dependency.status is not JoinStatus.waiting:
            return dependency

        wakeup_event = anyio.Event()

        def listener(event: JoinReady | JoinFailed) -> None:
            if event.join_id == join_id:
                wakeup_event.set()

        subscription = self._event_broker.subscribe(listener, {JoinReady, JoinFailed})
        try:
            dependency = await self.get_join_dependency(join_id)
            if dependency.status is JoinStatus.waiting:
                if timeout is None:
                    await wakeup_event.wait()
                else:
                    with anyio.fail_after(timeout):
                        await wakeup_event.wait()
        finally:
            subscription.unsubscribe()

        return await self.get_join_dependency(join_id)

    async def remove_join_dependency(self, join_id: str) -> None:
        """Remove a join dependency and its member-job bindings."""
        async with self._join_lock:
            await self.get_join_dependency(join_id)
            del self._join_dependencies[join_id]
            for job_id, binding in list(self._join_member_index.items()):
                if binding[0] == join_id:
                    del self._join_member_index[job_id]

            await self._event_broker.publish(JoinRemoved(join_id=join_id))

    async def bind_join_member(
        self, join_id: str, job_id: UUID, member_id: str | None = None
    ) -> str:
        """Associate a job with a join member identity."""
        async with self._join_lock:
            await self.get_join_dependency(join_id)
            resolved_member_id = (
                str(member_id) if member_id is not None else str(job_id)
            )
            self._join_member_index[job_id] = (join_id, resolved_member_id)
            return resolved_member_id

    async def record_join_result(
        self,
        join_id: str,
        member_id: str | None = None,
        *,
        job_id: UUID | str | None = None,
        result: JobResult | None = None,
        outcome: JobOutcome | str | None = None,
        return_value: Any = None,
        value: Any = None,
        exception: BaseException | None = None,
        success: bool | None = None,
        finished_at: datetime | None = None,
    ) -> JoinDependency:
        """Archive a terminal member result and advance the join state machine."""
        recorded_at = finished_at or datetime.now(UTC)
        if result is None:
            if outcome is not None:
                resolved_outcome = as_enum(JobOutcome)(outcome)
            elif success is True:
                resolved_outcome = JobOutcome.success
            elif success is False:
                resolved_outcome = JobOutcome.error
            else:
                resolved_outcome = JobOutcome.success

            if job_id is None:
                resolved_job_id = uuid4()
            elif isinstance(job_id, UUID):
                resolved_job_id = job_id
            else:
                resolved_job_id = UUID(str(job_id))

            if resolved_outcome is JobOutcome.error and exception is None:
                exception = RuntimeError(
                    f"Join member {member_id or resolved_job_id} failed"
                )

            result = JobResult(
                job_id=resolved_job_id,
                outcome=resolved_outcome,
                finished_at=recorded_at,
                expires_at=recorded_at,
                exception=exception,
                return_value=return_value if return_value is not None else value,
            )
        else:
            resolved_job_id = result.job_id

        resolved_member_id = str(member_id or resolved_job_id)
        member = JoinMember(
            member_id=resolved_member_id,
            job_id=resolved_job_id,
            result=result,
            recorded_at=result.finished_at,
        )

        async with self._join_lock:
            dependency = await self.get_join_dependency(join_id)
            transition = dependency.record(member)

            if transition == "duplicate":
                return dependency

            await self._event_broker.publish(
                JoinMemberRecorded(
                    join_id=join_id,
                    member_id=member.member_id,
                    job_id=member.job_id,
                    outcome=member.outcome,
                    success_count=dependency.success_count,
                    failure_count=dependency.failure_count,
                )
            )

            if transition == "ready":
                successor_job: Job | None = None
                if dependency.successor_task_id is not None:
                    successor_job = self._create_join_successor_job(dependency)
                    await self.add_job(successor_job)
                    dependency.successor_job_id = successor_job.id
                    dependency.status = JoinStatus.triggered
                    dependency.triggered_at = member.recorded_at
                else:
                    dependency.status = JoinStatus.ready
                    dependency.triggered_at = member.recorded_at

                await self._event_broker.publish(
                    JoinReady(
                        join_id=join_id,
                        threshold=dependency.threshold,
                        success_count=dependency.success_count,
                        status=dependency.status,
                        successor_job_id=dependency.successor_job_id,
                    )
                )
            elif transition == "failed":
                await self._event_broker.publish(
                    JoinFailed(
                        join_id=join_id,
                        success_count=dependency.success_count,
                        failure_count=dependency.failure_count,
                        failure_threshold=dependency.failure_threshold,
                        reason=dependency.failure_reason,
                    )
                )

            return dependency

    async def _record_released_join(self, result: JobResult, job: Job) -> None:
        # The successor itself carries join context for its task, but its completion
        # must not be archived as another member of the same join.
        if job.metadata.get(JOIN_SUCCESSOR_METADATA_KEY) is True:
            return

        binding = self._join_member_index.pop(result.job_id, None)
        if binding is not None:
            join_id, member_id = binding
        else:
            join_id = job.metadata.get(JOIN_ID_METADATA_KEY)
            member_id = job.metadata.get(JOIN_MEMBER_ID_METADATA_KEY)

        if join_id is None:
            return

        await self.record_join_result(
            str(join_id),
            str(member_id) if member_id is not None else None,
            result=result,
        )

    def _create_join_successor_job(self, dependency: JoinDependency) -> Job:
        task_id = dependency.successor_task_id
        if task_id is None:
            raise JoinLookupError(dependency.id)

        task = self._tasks.get(task_id)
        if task is None:
            raise TaskLookupError(task_id)

        metadata = dict(dependency.metadata)
        metadata[JOIN_ID_METADATA_KEY] = dependency.id
        metadata[JOIN_SUCCESSOR_METADATA_KEY] = True
        metadata[JOIN_MEMBER_IDS_METADATA_KEY] = [
            str(member.job_id)
            for member in dependency.successful_members
            if member.job_id is not None
        ]
        metadata["join_threshold"] = dependency.threshold

        return Job(
            task_id=task_id,
            args=tuple(dependency.successor_args),
            kwargs=dict(dependency.successor_kwargs),
            executor=dependency.successor_executor or task.job_executor,
            result_expiration_time=dependency.successor_result_expiration_time,
            metadata=metadata,
        )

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
