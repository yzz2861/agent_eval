"""Exception types for the replication interface."""

from __future__ import annotations

from typing import Sequence


class ReplicationError(RuntimeError):
    """Base class for replication failures."""


class SourceOrderError(ReplicationError):
    """The observed source rows are not in the required monotonic order."""


class SourceOrderViolation(SourceOrderError):
    """A concrete ordering violation (reversal, duplicate, or stale seq)."""

    def __init__(self, message: str, *, position: int | None = None, seq: int | None = None):
        super().__init__(message)
        self.position = position
        self.seq = seq


class BatchAborted(ReplicationError):
    """A batch failed before commit; its whole target transaction was rolled back.

    The wrapped original error is available as ``__cause__`` (and
    ``self.cause``).  No modification from the batch is durable and the
    watermark is unchanged, so reopening and replaying the batch is safe.
    """

    def __init__(
        self,
        batch_id: str,
        sequences: Sequence[int],
        cause: BaseException,
    ):
        self.batch_id = batch_id
        self.sequences = tuple(sequences)
        self.cause = cause
        super().__init__(
            f"batch {batch_id} aborted at seq "
            f"{self.sequences[0] if self.sequences else '?'}.."
            f"{self.sequences[-1] if self.sequences else '?'}: {cause!r}"
        )
