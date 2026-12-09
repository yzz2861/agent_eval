from enum import Enum


class JobStatus(str, Enum):
    """The Status of Job within its lifecycle at any given time."""

    CREATED = 'created'
    QUEUED = 'queued'
    FINISHED = 'finished'
    FAILED = 'failed'
    STARTED = 'started'
    DEFERRED = 'deferred'
    SCHEDULED = 'scheduled'
    STOPPED = 'stopped'
    CANCELED = 'canceled'
    RATE_LIMITED = 'rate_limited'
    READY_TO_ENQUEUE = 'ready_to_enqueue'
