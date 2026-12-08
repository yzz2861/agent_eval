from __future__ import annotations

import json
from enum import Enum
from typing import TYPE_CHECKING, Any

from .utils import as_text

if TYPE_CHECKING:
    from redis import Redis

    from .job import Job


class BatchStatus(str, Enum):
    """The durable state of a batch submitted through ``Queue.enqueue_many``.

    ``COMMITTED`` means every member's job hash and every dependency link was
    received by Redis.  ``RESOLVED`` additionally means the batch's deferred
    members have been checked against their dependencies and eligible members
    have been moved to the queue.  ``INCOMPLETE`` means Redis holds a receipt
    for a batch whose member job hashes are no longer all present.
    """

    COMMITTED = 'committed'
    RESOLVED = 'resolved'
    INCOMPLETE = 'incomplete'
    FAILED = 'failed'

    def __str__(self) -> str:
        return self.value


class Batch:
    """A receipt for an atomic ``Queue.enqueue_many`` submission.

    The receipt contains only batch-scoped metadata: the member ids, the queue
    that received them and the commit/resolution timestamps.  Verification and
    recovery therefore never need to scan the other jobs in the queue.
    """

    def __init__(
        self,
        batch_id: str,
        queue: str | None = None,
        status: BatchStatus | str = BatchStatus.COMMITTED,
        job_ids: list[str] | None = None,
        result_job_ids: list[str] | None = None,
        created_at: str | None = None,
        committed_at: str | None = None,
        resolved_at: str | None = None,
        missing_job_ids: list[str] | None = None,
        promoted_job_ids: list[str] | None = None,
        has_dependencies: bool = False,
    ):
        self.id = batch_id
        self.batch_id = batch_id
        self.queue = queue
        self.status = BatchStatus(status) if not isinstance(status, BatchStatus) else status
        self.job_ids = list(job_ids or [])
        self.result_job_ids = list(result_job_ids or self.job_ids)
        self.created_at = created_at
        self.committed_at = committed_at
        self.resolved_at = resolved_at
        self.missing_job_ids = list(missing_job_ids or [])
        self.promoted_job_ids = list(promoted_job_ids or [])
        self.has_dependencies = has_dependencies

    def __repr__(self) -> str:
        return f"Batch(id={self.id!r}, queue={self.queue!r}, status={self.status.value!r})"

    @property
    def complete(self) -> bool:
        """True when the whole batch was durably received by Redis."""
        return self.status in (BatchStatus.COMMITTED, BatchStatus.RESOLVED) and not self.missing_job_ids

    @property
    def committed(self) -> bool:
        return self.complete

    @property
    def resolved(self) -> bool:
        return self.status == BatchStatus.RESOLVED

    @property
    def verified(self) -> bool:
        return self.complete

    def get_jobs(self, connection: Redis, serializer=None) -> list[Job]:
        """Fetch exactly this batch's member jobs, in receipt order."""
        from .job import Job

        jobs = Job.fetch_many(self.result_job_ids, connection=connection, serializer=serializer)
        return [job for job in jobs if job is not None]

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'batch_id': self.batch_id,
            'queue': self.queue,
            'status': self.status.value,
            'job_ids': list(self.job_ids),
            'result_job_ids': list(self.result_job_ids),
            'created_at': self.created_at,
            'committed_at': self.committed_at,
            'resolved_at': self.resolved_at,
            'missing_job_ids': list(self.missing_job_ids),
            'promoted_job_ids': list(self.promoted_job_ids),
            'has_dependencies': self.has_dependencies,
        }

    @classmethod
    def from_redis(cls, batch_id: str, raw: Redis, connection: Redis | None = None) -> Batch:
        """Build a receipt from one Redis hash.  No other key is read here."""
        data = {as_text(key): as_text(value) for key, value in raw.items()}

        def _load_list(field: str) -> list[str]:
            value = data.get(field)
            if not value:
                return []
            try:
                loaded = json.loads(value)
            except ValueError:
                return []
            return [str(item) for item in loaded] if isinstance(loaded, list) else []

        return cls(
            batch_id=batch_id,
            queue=data.get('queue'),
            status=data.get('status') or BatchStatus.COMMITTED,
            job_ids=_load_list('job_ids'),
            result_job_ids=_load_list('result_job_ids'),
            created_at=data.get('created_at'),
            committed_at=data.get('committed_at'),
            resolved_at=data.get('resolved_at'),
            missing_job_ids=_load_list('missing_job_ids'),
            promoted_job_ids=_load_list('promoted_job_ids'),
            has_dependencies=data.get('has_dependencies') in ('1', 'True', 'true'),
        )


BatchInfo = Batch
BatchReceipt = Batch
EnqueueBatch = Batch
