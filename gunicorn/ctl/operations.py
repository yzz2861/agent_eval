#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Operation records for the control interface.

Online worker scaling changes arbiter state, so a request that is replayed
after a lost response must not be applied twice.  Each such operation carries
an identity chosen by the caller.  The record below makes the lifecycle
visible from a new control connection: accepted, applied, or failed.
"""

import threading
import time
from collections import OrderedDict


ACCEPTED = "accepted"
APPLIED = "applied"
FAILED = "failed"
UNKNOWN = "unknown"

# Keep the per-arbiter record set bounded.  An operation stays queryable long
# enough for a client to reconnect and replay it, but an idle client cannot
# grow the master process without limit.
DEFAULT_MAX_OPERATIONS = 4096
DEFAULT_OPERATION_TTL = 3600.0
DEFAULT_REPLAY_WAIT = 30.0


class OperationLimitError(Exception):
    """Raised when the bounded operation table cannot accept another record."""


class OperationConflictError(Exception):
    """Raised when one identity is reused for different work."""


class OperationRecord:
    """State of one idempotent control operation."""

    __slots__ = (
        "operation_id", "kind", "fingerprint", "authorization",
        "state", "created", "updated", "previous", "added", "total",
        "error", "condition",
    )

    def __init__(self, operation_id, kind, fingerprint, authorization=None):
        self.operation_id = operation_id
        self.kind = kind
        self.fingerprint = fingerprint
        self.authorization = authorization
        self.state = ACCEPTED
        self.created = time.monotonic()
        self.updated = self.created
        self.previous = None
        self.added = 0
        self.total = None
        self.error = None
        # A replay that lands while the first request is still being applied
        # waits here instead of starting a second mutation.
        self.condition = threading.Condition()

    def snapshot(self):
        """Return a copy safe to serialize from any thread."""
        with self.condition:
            return {
                "operation_id": self.operation_id,
                "id": self.operation_id,
                "operation": self.operation_id,
                "op_id": self.operation_id,
                "kind": self.kind,
                "state": self.state,
                "status": self.state,
                "phase": self.state,
                "accepted": self.state in (ACCEPTED, APPLIED, FAILED),
                "applied": self.state == APPLIED,
                "completed": self.state == APPLIED,
                "committed": self.state == APPLIED,
                "pending": self.state == ACCEPTED,
                "failed": self.state == FAILED,
                "authorization": self.authorization,
                "previous": self.previous,
                "added": self.added,
                "total": self.total,
                "error": self.error,
                "created": self.created,
                "updated": self.updated,
            }


class OperationStore:
    """Bounded thread-safe table of operation records."""

    def __init__(self, max_operations=DEFAULT_MAX_OPERATIONS,
                 ttl=DEFAULT_OPERATION_TTL, replay_wait=DEFAULT_REPLAY_WAIT):
        self.max_operations = max(1, int(max_operations))
        self.ttl = max(1.0, float(ttl))
        self.replay_wait = max(0.1, float(replay_wait))
        self._records = OrderedDict()
        self._lock = threading.RLock()

    def __len__(self):
        with self._lock:
            return len(self._records)

    def __contains__(self, operation_id):
        return self.get(operation_id) is not None

    def _prune(self, now):
        """Drop completed records past their retention window."""
        for operation_id in list(self._records):
            record = self._records[operation_id]
            if record.state == ACCEPTED:
                continue
            if now - record.updated >= self.ttl:
                del self._records[operation_id]

    def _make_room(self, now):
        self._prune(now)
        while len(self._records) >= self.max_operations:
            removed = False
            for operation_id, record in self._records.items():
                if record.state != ACCEPTED:
                    del self._records[operation_id]
                    removed = True
                    break
            if not removed:
                raise OperationLimitError(
                    "operation table is full of in-flight requests")

    def begin(self, operation_id, kind, fingerprint, authorization=None):
        """Look up an identity or create an accepted record for it.

        Returns ``(record, is_new)``.  The caller owns applying the operation
        when ``is_new`` is true; otherwise it must treat the request as a
        replay of the recorded work.
        """
        operation_id = str(operation_id)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            record = self._records.get(operation_id)
            if record is not None:
                self._records.move_to_end(operation_id)
                if record.kind != kind or record.fingerprint != fingerprint:
                    raise OperationConflictError(
                        "operation id %r was already used for different work"
                        % operation_id)
                return record, False

            self._make_room(now)
            record = OperationRecord(operation_id, kind, fingerprint,
                                     authorization)
            self._records[operation_id] = record
            return record, True

    def get(self, operation_id):
        """Return the record for an identity, or ``None``."""
        if operation_id is None:
            return None
        operation_id = str(operation_id)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            record = self._records.get(operation_id)
            if record is None:
                return None
            self._records.move_to_end(operation_id)
            return record

    def snapshots(self):
        """Return snapshots for all retained operations, oldest first."""
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            records = list(self._records.values())
        return [record.snapshot() for record in records]

    # Table-like alias for callers that look for an explicit list method.
    def list_operations(self):
        """Return snapshots for all retained operations."""
        return self.snapshots()

    def applied(self, record, previous, added, total):
        """Mark an operation applied and release waiting replays."""
        with record.condition:
            record.previous = previous
            record.added = added
            record.total = total
            record.state = APPLIED
            record.updated = time.monotonic()
            record.condition.notify_all()

    def failed(self, record, error, previous=None, total=None):
        """Mark an operation failed and release waiting replays."""
        with record.condition:
            record.previous = previous
            record.total = total
            record.error = str(error)
            record.state = FAILED
            record.updated = time.monotonic()
            record.condition.notify_all()

    def wait(self, record, timeout=None):
        """Wait until an accepted record reaches a final state."""
        deadline = time.monotonic() + (self.replay_wait if timeout is None
                                       else timeout)
        with record.condition:
            while record.state == ACCEPTED:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                record.condition.wait(remaining)
