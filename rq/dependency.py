from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import timezone
from enum import Enum
from typing import TYPE_CHECKING

from redis.client import Pipeline
from redis.exceptions import WatchError

from .defaults import RQ_KEY_PREFIX

if TYPE_CHECKING:
    from redis import Redis

    from .job import Job

from .job_status import JobStatus


class DependencyState(str, Enum):
    PENDING = 'pending'
    READY = 'ready_to_enqueue'
    FINISHED = 'finished'
    FAILED = 'failed'
    STOPPED = 'stopped'
    CANCELED = 'canceled'


class DependencyRecovery:
    recovery_key = f'{RQ_KEY_PREFIX}:dependency-recovery'
    lock_key = f'{RQ_KEY_PREFIX}:dependency-recovery-lock'

    @classmethod
    def mark_canceled(cls, job: Job, pipeline: Pipeline) -> None:
        pipeline.sadd(cls.recovery_key, job.id)

    @classmethod
    def recover(
        cls,
        connection: Redis,
        job_class: type[Job] | None = None,
        serializer=None,
        lock_timeout: int = 300,
    ) -> int:
        if job_class is None:
            from .job import Job

            job_class = Job
        if not connection.set(cls.lock_key, '1', nx=True, ex=lock_timeout):
            return 0

        recovered = 0
        try:
            while True:
                root_ids = connection.srandmember(cls.recovery_key, 1)
                if not root_ids:
                    break

                root_id = root_ids[0].decode()
                root_state = connection.hget(Job.key_for(root_id), 'status')
                if not root_state or root_state.decode() != JobStatus.CANCELED.value:
                    connection.srem(cls.recovery_key, root_id)
                    continue

                frontier = [root_id]
                visited: set[str] = set()
                ready_by_queue: dict[str, list[str]] = {}

                while frontier:
                    next_frontier: list[Job] = []
                    for parent_id in frontier:
                        if parent_id in visited:
                            continue
                        visited.add(parent_id)

                        dependent_ids = {
                            _id.decode() for _id in connection.smembers(Job.dependents_key_for(parent_id))
                        }
                        if not dependent_ids:
                            continue

                        dependents = [
                            job for job in job_class.fetch_many(dependent_ids, connection, serializer) if job
                        ]
                        for dependent in dependents:
                            dependent.backfill_dependency_states()

                        active_dependents = [
                            dependent
                            for dependent in dependents
                            if dependent.get_status(refresh=False) in (JobStatus.DEFERRED, JobStatus.READY_TO_ENQUEUE)
                        ]
                        ready_jobs = [
                            dependent
                            for dependent in active_dependents
                            if dependent.dependencies_are_met(refresh_job_status=False)
                        ]
                        visited.update(dependent.id for dependent in ready_jobs)

                        if ready_jobs:
                            cls._register_ready_jobs(connection, ready_jobs, ready_by_queue)

                        next_frontier.extend(active_dependents)
                    frontier = sorted(next_frontier, key=cls.timestamp)

                if ready_by_queue:
                    from .queue import Queue

                    for queue_name, job_ids in ready_by_queue.items():
                        queue = Queue(
                            name=queue_name, connection=connection, job_class=job_class, serializer=serializer
                        )
                        queue.ready_job_registry.enqueue_jobs(job_ids)

                connection.srem(cls.recovery_key, root_id)
                recovered += 1
        finally:
            connection.delete(cls.lock_key)

        return recovered

    @staticmethod
    def _register_ready_jobs(connection, jobs: Sequence[Job], ready_by_queue: dict[str, list[str]]) -> None:
        from .registry import ReadyJobRegistry

        grouped: dict[str, list[Job]] = {}
        for job in jobs:
            grouped.setdefault(job.origin, []).append(job)

        for queue_name, group in grouped.items():
            group = sorted(group, key=DependencyRecovery.timestamp)
            registry = ReadyJobRegistry(name=queue_name, connection=connection, job_class=type(group[0]))
            registered = True
            with connection.pipeline() as pipe:
                try:
                    pipe.watch(registry.key)
                    for job in group:
                        pipe.watch(job.key)
                        pipe.watch(job.dependency_states_key)
                        job._dependency_state_snapshot = job.get_dependency_states()
                    pipe.multi()
                    registry.register_jobs(group, pipeline=pipe)
                    pipe.execute()
                except WatchError:
                    registered = False
            if registered:
                ready_by_queue.setdefault(queue_name, []).extend(job.id for job in group)

    @staticmethod
    def timestamp(job: Job) -> float:
        created_at = job.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        return created_at.timestamp()


class Dependency:
    @classmethod
    def get_jobs_with_met_dependencies(cls, jobs: Iterable['Job'], pipeline: Pipeline):
        jobs_with_met_dependencies = []
        jobs_with_unmet_dependencies = []
        for job in jobs:
            while True:
                try:
                    pipeline.watch(*[Job.key_for(dependency_id) for dependency_id in job._dependency_ids])
                    dependencies = job.fetch_dependencies()
                    job.register_dependency(pipeline=pipeline, dependencies=dependencies)
                    if job.dependencies_are_met(pipeline=pipeline):
                        jobs_with_met_dependencies.append(job)
                    else:
                        jobs_with_unmet_dependencies.append(job)
                    pipeline.execute()
                except WatchError:
                    continue
                break
        return jobs_with_met_dependencies, jobs_with_unmet_dependencies
