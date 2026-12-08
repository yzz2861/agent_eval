from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from redis import Redis

from rq.job import JobStatus
from rq.utils import now

if TYPE_CHECKING:
    from .job import Job
    from .queue import Queue
    from .worker import BaseWorker


# Atomically hand an unfinished job off back to its queue. The move only happens if the
# job is not owned by a live execution and is still present in the intermediate queue.
# Returns:
#   -1: the job is owned by an execution or no longer QUEUED, and must not be recovered
#    0: the job was no longer in the intermediate queue (another worker handled it)
#    1: the job was moved back to the queue
#    2: the job was already in the queue, so the stale handoff was only removed
RECOVER_HANDOFF_SCRIPT = """
if redis.call('ZCARD', KEYS[3]) > 0 then
    return -1
end

local status = redis.call('HGET', KEYS[4], 'status')
if not status or status ~= 'queued' then
    return -1
end

local removed = redis.call('LREM', KEYS[1], 1, ARGV[1])
if removed == 0 then
    return 0
end

if redis.call('LPOS', KEYS[2], ARGV[1]) == false then
    -- Put the job back at the front: it had already reached the head of the queue
    -- when it was handed off, so recovery preserves its original delivery order.
    redis.call('LPUSH', KEYS[2], ARGV[1])
    return 1
end

return 2
"""


class IntermediateQueue:
    def __init__(self, queue_key: str, connection: Redis):
        self.queue_key = queue_key
        self.key = self.get_intermediate_queue_key(queue_key)
        self.connection = connection

    @classmethod
    def get_intermediate_queue_key(cls, queue_key: str) -> str:
        """Returns the intermediate queue key for a given queue key.

        Args:
            queue_key (str): The queue key

        Returns:
            str: The intermediate queue key
        """
        return f'{queue_key}:intermediate'

    def get_first_seen_key(self, job_id: str) -> str:
        """Returns the first seen key for a given job ID.

        Args:
            job_id (str): The job ID

        Returns:
            str: The first seen key
        """
        return f'{self.key}:first_seen:{job_id}'

    def set_first_seen(self, job_id: str) -> bool:
        """Sets the first seen timestamp for a job.

        Args:
            job_id (str): The job ID
        """
        # TODO: job_id should be changed to execution ID in 2.0
        return bool(self.connection.set(self.get_first_seen_key(job_id), now().timestamp(), nx=True, ex=3600 * 24))

    def get_first_seen(self, job_id: str) -> datetime | None:
        """Returns the first seen timestamp for a job.

        Args:
            job_id (str): The job ID

        Returns:
            Optional[datetime]: The timestamp
        """
        timestamp = self.connection.get(self.get_first_seen_key(job_id))
        if timestamp:
            return datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
        return None

    def should_be_cleaned_up(self, job_id: str) -> bool:
        """Returns whether a job should be cleaned up.
        A job in intermediate queue should be cleaned up if it has been there for more than 1 minute.

        Args:
            job_id (str): The job ID

        Returns:
            bool: Whether the job should be cleaned up
        """
        # TODO: should be changed to execution ID in 2.0
        first_seen = self.get_first_seen(job_id)
        if not first_seen:
            return False
        return now() - first_seen > timedelta(minutes=1)

    def get_job_ids(self) -> list[str]:
        """Returns the job IDs in the intermediate queue.

        Returns:
            List[str]: The job IDs
        """
        return [job_id.decode() for job_id in self.connection.lrange(self.key, 0, -1)]

    def is_owned_by_execution(self, job_id: str) -> bool:
        """Whether a live execution owns this job.

        The per-job execution registry is written atomically with the started-job registry
        entry, so a non-empty registry is the readable, unique indication that the job has
        already been handed off to an execution.
        """
        from .executions import ExecutionRegistry

        registry = ExecutionRegistry(job_id, self.connection)
        # Expired entries from an abandoned attempt must not block recovery forever.
        registry.cleanup()
        return bool(self.connection.zcard(registry.key))

    def recover(self, queue: Queue, job: Job) -> bool:
        """Atomically move an unfinished handoff back onto its source queue.

        The job is only requeued if no execution owns it. If another worker already
        removed or requeued the job, this is a no-op. Returns whether the intermediate
        entry was handled.
        """
        from .executions import ExecutionRegistry

        job_id = job.id
        registry = ExecutionRegistry(job_id, self.connection)
        registry.cleanup()
        execution_key = registry.key
        result = self.connection.eval(RECOVER_HANDOFF_SCRIPT, 4, self.key, queue.key, execution_key, job.key, job_id)
        if result == -1:
            return False
        self.clear_first_seen(job_id)
        return True

    def clear_first_seen(self, job_id: str) -> None:
        """Forget the timestamp used to detect a stale handoff."""
        self.connection.delete(self.get_first_seen_key(job_id))

    def remove(self, job_id: str) -> None:
        """Removes a job from the intermediate queue.

        Args:
            job_id (str): The job ID
        """
        self.connection.lrem(self.key, 1, job_id)

    def cleanup(self, worker: BaseWorker, queue: Queue) -> list[str]:
        """Recover unfinished handoffs and drop stale intermediate entries.

        A job that is still QUEUED, not owned by an execution, and not already back on
        the queue is considered an unfinished handoff. It is requeued after the grace
        period, so a healthy worker has time to register its execution first. Jobs that
        already started, finished, failed or were canceled are never delivered again.
        """
        job_ids = self.get_job_ids()
        recovered: list[str] = []

        for job_id in job_ids:
            # An execution already owns this job (even if the handoff entry is still
            # present while the work horse prepares). Never steal it.
            if self.is_owned_by_execution(job_id):
                continue

            job = queue.fetch_job(job_id)

            if not job:
                # The job no longer exists, so the handoff entry is stale.
                self.remove(job_id)
                self.clear_first_seen(job_id)
                continue

            # Only a job that never left the QUEUED state can be safely redelivered.
            # Anything else (STARTED, FINISHED, FAILED, CANCELED, ...) has already been
            # handed to an execution and must not run twice.
            if job.get_status(refresh=False) != JobStatus.QUEUED:
                self.remove(job_id)
                self.clear_first_seen(job_id)
                continue

            # A retry (or any other requeue) may already have put the job back on the
            # queue while this intermediate entry is still around. Remove the stale
            # marker instead of delivering it twice.
            if self.connection.lpos(queue.key, job_id) is not None:
                self.remove(job_id)
                self.clear_first_seen(job_id)
                continue

            # If this is the first time we've seen this job, do nothing.
            # `set_first_seen` will return `True` if the key was set, `False` if it already existed.
            if self.set_first_seen(job_id):
                continue

            if self.should_be_cleaned_up(job_id) and self.recover(queue, job):
                recovered.append(job_id)

        return recovered
