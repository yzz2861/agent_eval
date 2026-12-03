"""Validation of the row order observed on the source side.

The replication stream is defined by a strictly monotonic source sequence.
Two checks are provided:

* :func:`check_stream_order` validates each fetched page in memory before
  any target write (used by :class:`~replication.replicator.Replicator`);
* :func:`audit_source_order` re-observes a whole source table through
  SQLite and compares its physical/natural scan order with the canonical
  ``ORDER BY seq`` stream.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

import aiosqlite

from .errors import SourceOrderViolation
from .model import SourceChange

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def quote_ident(name: str) -> str:
    """Quote a SQL identifier after validating it (prevents injection)."""
    if not isinstance(name, str) or not _IDENT_RE.match(name):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return f'"{name}"'


def _is_real_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_stream_order(
    changes: Sequence[SourceChange],
    *,
    after_seq: int = 0,
    ) -> None:
    """Validate that ``changes`` are strictly ordered by ``seq``.

    The first sequence must be strictly greater than ``after_seq`` (the
    durable target watermark), and every following sequence must be strictly
    greater than the previous one.  Raises :class:`SourceOrderViolation` on
    any reversal, duplicate, non-integer sequence, or stale sequence.
    """
    previous = after_seq
    for position, change in enumerate(changes):
        seq = change.seq
        if not _is_real_int(seq):
            raise SourceOrderViolation(
                f"position {position}: seq must be an integer, got {seq!r}",
                position=position,
            )
        if seq <= previous:
            if position == 0:
                detail = (
                    f"first seq {seq} is not strictly after watermark {after_seq}"
                )
            else:
                detail = f"seq {seq} at position {position} is not strictly after {previous}"
            raise SourceOrderViolation(detail, position=position, seq=seq)
        previous = seq


@dataclass(frozen=True, slots=True)
class OrderAuditReport:
    """Result of a source-table order audit."""

    table: str
    seq_column: str
    count: int
    min_seq: int | None
    max_seq: int | None
    natural_order_strict: bool
    ordered_stream_strict: bool
    natural_inversions: tuple[tuple[int, int], ...]

    @property
    def ok(self) -> bool:
        return self.natural_order_strict and self.ordered_stream_strict


def _adjacent_inversions(values: Sequence[int]) -> tuple[tuple[int, int], ...]:
    return tuple(
        (values[index - 1], values[index])
        for index in range(1, len(values))
        if values[index] <= values[index - 1]
    )


async def audit_source_order(
    source: aiosqlite.Connection,
    table: str,
    seq_column: str = "seq",
) -> OrderAuditReport:
    """Re-observe ``table`` from the source and audit its sequence order.

    The natural scan (``SELECT seq FROM table`` without ``ORDER BY``) is the
    order in which SQLite observes the rows physically; the canonical stream
    is ``SELECT seq FROM table ORDER BY seq ASC``.  Both must be strictly
    increasing with unique sequences for the source ordering contract to
    hold.
    """
    table_q = quote_ident(table)
    column_q = quote_ident(seq_column)

    natural_rows = await source.execute_fetchall(
        f"SELECT {column_q} FROM {table_q}"
    )
    natural = [int(row[0]) for row in natural_rows]

    ordered_rows = await source.execute_fetchall(
        f"SELECT {column_q} FROM {table_q} ORDER BY {column_q} ASC"
    )
    ordered = [int(row[0]) for row in ordered_rows]

    natural_inversions = _adjacent_inversions(natural)
    ordered_inversions = _adjacent_inversions(ordered)

    return OrderAuditReport(
        table=table,
        seq_column=seq_column,
        count=len(natural),
        min_seq=min(ordered) if ordered else None,
        max_seq=max(ordered) if ordered else None,
        natural_order_strict=not natural_inversions,
        ordered_stream_strict=not ordered_inversions,
        natural_inversions=natural_inversions,
    )


async def assert_source_order(
    source: aiosqlite.Connection,
    table: str,
    seq_column: str = "seq",
) -> OrderAuditReport:
    """Run :func:`audit_source_order` and raise if the source order is invalid."""
    report = await audit_source_order(source, table, seq_column)
    if not report.ok:
        raise SourceOrderViolation(
            f"source table {report.table!r} order audit failed: "
            f"natural_inversions={report.natural_inversions}, "
            f"ordered_stream_strict={report.ordered_stream_strict}"
        )
    return report
