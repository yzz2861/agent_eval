from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from .defaults import DEFAULT_JOB_HISTORY_TTL, RQ_KEY_PREFIX
from .job import JobStatus
from .utils import as_text, now, str_to_date, utcformat

if TYPE_CHECKING:
    from redis import Redis
    from redis.client import Pipeline


class JobHistory:
    """Compact, directly addressable record of a job's terminal state."""

    def __init__(
        self,
        job_id: str,
        connection: Redis,
        status: JobStatus | str,
        created_at: datetime | None = None,
        started_at: datetime | None = None,
        ended_at: datetime | None = None,
        worker_name: str = '',
    ):
        self.job_id = job_id
        self.connection = connection
        self.status = status
        self.created_at = created_at or now()
        self.started_at = started_at
        self.ended_at = ended_at
        self.worker_name = worker_name

    @classmethod
    def get_key(cls, job_id: str) -> str:
        return f'{RQ_KEY_PREFIX}:job_history:{job_id}'

    @classmethod
    def record_completion(
        cls,
        job_id: str,
        connection: Redis,
        status: JobStatus | str = JobStatus.FINISHED,
        started_at: datetime | None = None,
        ended_at: datetime | None = None,
        worker_name: str = '',
        pipeline: Pipeline | None = None,
        ttl: int = DEFAULT_JOB_HISTORY_TTL,
    ) -> JobHistory:
        history = cls(
            job_id=job_id,
            connection=pipeline if pipeline is not None else connection,
            status=status,
            started_at=started_at,
            ended_at=ended_at,
            worker_name=worker_name,
        )
        history.save(pipeline=pipeline, ttl=ttl)
        return history

    @classmethod
    def fetch(cls, job_id: str, connection: Redis) -> JobHistory | None:
        payload = connection.hgetall(cls.get_key(job_id))
        if not payload:
            return None

        data = {key.decode() if isinstance(key, bytes) else key: value for key, value in payload.items()}
        return cls(
            job_id=job_id,
            connection=connection,
            status=JobStatus(as_text(data['status'])),
            created_at=str_to_date(as_text(data['created_at'])),
            started_at=str_to_date(as_text(data['started_at'])) if data.get('started_at') else None,
            ended_at=str_to_date(as_text(data['ended_at'])) if data.get('ended_at') else None,
            worker_name=as_text(data.get('worker_name', b'')),
        )

    @classmethod
    def exists(cls, job_id: str, connection: Redis) -> bool:
        return bool(connection.exists(cls.get_key(job_id)))

    def save(self, pipeline: Pipeline | None = None, ttl: int = DEFAULT_JOB_HISTORY_TTL) -> None:
        connection = pipeline if pipeline is not None else self.connection
        status = self.status.value if hasattr(self.status, 'value') else str(self.status)
        mapping: dict[str, Any] = {
            'status': status,
            'created_at': utcformat(self.created_at),
            'worker_name': self.worker_name,
        }
        if self.started_at:
            mapping['started_at'] = utcformat(self.started_at)
        if self.ended_at:
            mapping['ended_at'] = utcformat(self.ended_at)
        connection.hset(self.get_key(self.job_id), mapping=mapping)
        if ttl == 0:
            connection.delete(self.get_key(self.job_id))
        elif ttl == -1:
            connection.persist(self.get_key(self.job_id))
        elif ttl > 0:
            connection.expire(self.get_key(self.job_id), ttl)

    def delete(self, pipeline: Pipeline | None = None) -> None:
        connection = pipeline if pipeline is not None else self.connection
        connection.delete(self.get_key(self.job_id))
