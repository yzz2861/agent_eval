"""Data models and caller-supplied protocol types."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Sequence

import aiosqlite


@dataclass(frozen=True, slots=True)
class SourceChange:
    """One ordered source modification.

    ``seq`` is the caller-provided monotonically increasing source sequence
    (strictly increasing along the replication stream).  ``row`` is the
    observed source row, usually a mapping (``dict(aiosqlite.Row)``).
    """

    seq: int
    row: dict[str, Any]


#: Applies one source change to the target inside the batch transaction.
#: The connection already has an open ``BEGIN IMMEDIATE`` transaction.
TargetOperation = Callable[[aiosqlite.Connection, SourceChange], Awaitable[None]]

#: Fetches the next page of source changes with ``seq > after_seq``,
#: ordered by ``seq ASC`` and limited to ``limit`` rows.
FetchBatch = Callable[[int, int], Awaitable[Sequence[SourceChange]]]


@dataclass(frozen=True, slots=True)
class BatchResult:
    """Outcome of one successfully committed batch."""

    batch_id: str
    seq_start: int
    seq_end: int
    count: int
    watermark: int
    sequences: tuple[int, ...]
    committed: bool = True


@dataclass(slots=True)
class CopyStats:
    """Aggregate counters for a :meth:`Replicator.copy_from` run."""

    batches: int = 0
    changes: int = 0
    seq_start: int | None = None
    seq_end: int | None = None

    def add(self, result: BatchResult) -> None:
        self.batches += 1
        self.changes += result.count
        if self.seq_start is None:
            self.seq_start = result.seq_start
        self.seq_end = result.seq_end

    def as_dict(self) -> dict[str, Any]:
        return {
            "batches": self.batches,
            "changes": self.changes,
            "seq_start": self.seq_start,
            "seq_end": self.seq_end,
        }
