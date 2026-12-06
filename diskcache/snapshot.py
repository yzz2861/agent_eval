"""Controllable per-shard statistics snapshots for FanoutCache.

The mapping/charting interface selects one minute each day to record hot
objects.  The default FanoutCache.stats aggregates hits and misses across
shards and has no eviction counter, so it cannot tell which shard handled
the evictions that occurred inside a sampling window.

This module provides ShardSnapshotManager, a start/stop/reset session that
reads the per-shard persistent counters maintained by diskcache.Cache
(hits, misses, writes, evictions and expirations).  Every read is a plain
SELECT against the shard Settings table: snapshot reads never enable
statistics, never reset counters, never update access metadata and never
trigger culling.  The ordinary cache access semantics are therefore preserved
while snapshots are taken.

A session distinguishes three window kinds:

* active (sampling start) -- start() records a baseline and opens the first
  segment; reads return live deltas against that baseline.
* reset (zeroing) -- reset() closes the current segment with its final
  per-shard deltas, zeroes the persistent counters and opens a fresh
  zero-baseline segment.
* stopped / stale (closed window) -- stop() closes the session and freezes
  the final snapshot; later reads return the same frozen record flagged
  stale=True.
"""

from __future__ import annotations

import csv
import io
import os
import threading
import time
import uuid
from dataclasses import dataclass, replace
from typing import Any, Dict, Optional, Sequence, Tuple

COUNTER_KEYS: Tuple[str, ...] = (
    'hits',
    'misses',
    'writes',
    'evictions',
    'expirations',
)
GAUGE_KEYS: Tuple[str, ...] = ('count', 'size')
METRIC_KEYS: Tuple[str, ...] = COUNTER_KEYS + GAUGE_KEYS

STATUS_IDLE = 'idle'
STATUS_ACTIVE = 'active'
STATUS_STOPPED = 'stopped'

OPEN_START = 'start'
OPEN_RESET = 'reset'
CLOSE_RESET = 'reset'
CLOSE_STOP = 'stop'


def _clock() -> float:
    return time.time()


@dataclass(frozen=True)
class ShardRow:
    """Counter values and window delta for one shard at a snapshot read."""

    shard: int
    values: Dict[str, int]
    baseline: Dict[str, int]
    delta: Dict[str, int]

    @property
    def hits(self) -> int:
        """Window delta for hits on this shard."""
        return self.delta.get('hits', 0)

    @property
    def misses(self) -> int:
        """Window delta for misses on this shard."""
        return self.delta.get('misses', 0)

    @property
    def writes(self) -> int:
        """Window delta for writes on this shard."""
        return self.delta.get('writes', 0)

    @property
    def evictions(self) -> int:
        """Window delta for size-limit evictions on this shard."""
        return self.delta.get('evictions', 0)

    @property
    def expirations(self) -> int:
        """Window delta for expired-row removals on this shard."""
        return self.delta.get('expirations', 0)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'shard': self.shard,
            'values': dict(self.values),
            'baseline': dict(self.baseline),
            'delta': dict(self.delta),
        }


@dataclass(frozen=True)
class WindowSegment:
    """A contiguous counting segment bounded by start/reset/stop events."""

    index: int
    opened_by: str
    opened_at: float
    baseline: Tuple[Dict[str, int], ...]
    closed_by: Optional[str] = None
    closed_at: Optional[float] = None
    deltas: Optional[Tuple[Dict[str, int], ...]] = None

    @property
    def duration(self) -> Optional[float]:
        """Elapsed seconds between open and close, or None while open."""
        if self.closed_at is None:
            return None
        return self.closed_at - self.opened_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            'index': self.index,
            'opened_by': self.opened_by,
            'opened_at': self.opened_at,
            'closed_by': self.closed_by,
            'closed_at': self.closed_at,
            'duration': self.duration,
            'baseline': [dict(baseline) for baseline in self.baseline],
            'deltas': (
                [dict(delta) for delta in self.deltas]
                if self.deltas is not None
                else None
            ),
        }


@dataclass(frozen=True)
class ShardSnapshot:
    """An immutable per-shard view of a sampling window.

    Active snapshots are freshly built on every read.  Stopped snapshots
    are frozen: reads after stop() return a copy with stale=True carrying
    the same segment and row data.
    """

    session_id: str
    status: str
    stale: bool
    started_at: Optional[float]
    stopped_at: Optional[float]
    reset_count: int
    segments: Tuple[WindowSegment, ...]
    rows: Tuple[ShardRow, ...]

    def shard_row(self, shard: int) -> ShardRow:
        """Return the row for the given shard index."""
        for row in self.rows:
            if row.shard == shard:
                return row
        raise KeyError(shard)

    @property
    def shards(self) -> Tuple[ShardRow, ...]:
        """Per-shard rows in shard index order (alias for rows)."""
        return self.rows

    def totals(self, key: str) -> int:
        """Sum a current-segment delta (counter) or value (gauge) shards."""
        if key in COUNTER_KEYS:
            return sum(row.delta.get(key, 0) for row in self.rows)
        return sum(row.values.get(key, 0) for row in self.rows)

    def segment_deltas(
        self, segment_index: int = 0
    ) -> Tuple[Dict[str, int], ...]:
        """Return per-shard deltas for a closed or live segment."""
        segment = self.segments[segment_index]
        if segment.deltas is not None:
            return segment.deltas
        return tuple(dict(row.delta) for row in self.rows)

    def to_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable representation of the snapshot."""
        return {
            'session_id': self.session_id,
            'status': self.status,
            'stale': self.stale,
            'started_at': self.started_at,
            'stopped_at': self.stopped_at,
            'reset_count': self.reset_count,
            'segments': [segment.to_dict() for segment in self.segments],
            'shards': [row.to_dict() for row in self.rows],
            'totals': {key: self.totals(key) for key in COUNTER_KEYS},
        }

    def to_csv(self) -> str:
        """Render per-segment, per-shard counter deltas as CSV text."""
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                'session_id',
                'status',
                'stale',
                'segment',
                'opened_by',
                'closed_by',
                'shard',
                *COUNTER_KEYS,
            ]
        )
        for segment in self.segments:
            for index, baseline in enumerate(segment.baseline):
                if segment.deltas is not None:
                    delta = segment.deltas[index]
                    shard_id = index
                else:
                    row = self.rows[index]
                    delta = row.delta
                    shard_id = row.shard
                writer.writerow(
                    [
                        self.session_id,
                        self.status,
                        int(self.stale),
                        segment.index,
                        segment.opened_by,
                        segment.closed_by or '',
                        shard_id,
                        *[delta.get(key, 0) for key in COUNTER_KEYS],
                    ]
                )
        return buffer.getvalue()

    def to_markdown(self, title: str = 'Shard statistics snapshot') -> str:
        """Render the snapshot as Markdown tables, one per segment."""
        lines = [
            '# %s' % title,
            '',
            '- session: %s' % self.session_id,
            '- status: %s' % self.status,
            '- stale: %s' % ('yes' if self.stale else 'no'),
            '- resets: %d' % self.reset_count,
        ]
        if self.started_at is not None:
            lines.append('- started_at: %.6f' % self.started_at)
        if self.stopped_at is not None:
            lines.append('- stopped_at: %.6f' % self.stopped_at)
        lines.append('')

        header = '| segment | shard | ' + ' | '.join(COUNTER_KEYS) + ' |'
        separator = '|' + '---|' * (2 + len(COUNTER_KEYS))
        lines.extend([header, separator])
        for segment in self.segments:
            deltas = (
                segment.deltas
                if segment.deltas is not None
                else tuple(row.delta for row in self.rows)
            )
            for index, delta in enumerate(deltas):
                lines.append(
                    '| %d (%s->%s) | %d | %s |'
                    % (
                        segment.index,
                        segment.opened_by,
                        segment.closed_by or 'open',
                        index,
                        ' | '.join(
                            str(delta.get(key, 0)) for key in COUNTER_KEYS
                        ),
                    )
                )
        lines.append('')

        lines.append('Current per-shard readings (gauges included):')
        lines.append('')
        gauge_header = (
            '| shard | '
            + ' | '.join(METRIC_KEYS)
            + ' | window delta (hits/misses/writes/evictions/expirations) |'
        )
        gauge_sep = '|' + '---|' * (1 + len(METRIC_KEYS) + 1)
        lines.extend([gauge_header, gauge_sep])
        for row in self.rows:
            values = ' | '.join(
                str(row.values.get(key, 0)) for key in METRIC_KEYS
            )
            delta = '/'.join(str(row.delta.get(key, 0)) for key in COUNTER_KEYS)
            lines.append('| %d | %s | %s |' % (row.shard, values, delta))
        lines.append('')
        return chr(10).join(lines)


class _Session:
    """Mutable lifecycle state for one active sampling session."""

    __slots__ = ('session_id', 'started_at', 'reset_count', 'segments')

    def __init__(
        self, session_id: str, started_at: float, first: WindowSegment
    ):
        self.session_id = session_id
        self.started_at = started_at
        self.reset_count = 0
        self.segments = [first]


class ShardSnapshotManager:
    """Start/stop/reset per-shard snapshots for a FanoutCache.

    The manager keeps only window boundary state in the process that drives
    sampling.  All counted values live in the per-shard SQLite Settings
    tables, so worker processes (including separate processes sharing the
    cache directory) contribute to the same counters and are attributed to
    their shard by the snapshot reads.
    """

    def __init__(self, fanout: Any):
        self._fanout = fanout
        self._lock = threading.RLock()
        self._session: Optional[_Session] = None
        self._final: Optional[ShardSnapshot] = None
        self._sequence = 0

    @property
    def active(self) -> bool:
        """Whether a sampling window is currently open."""
        return self._session is not None

    @property
    def final_snapshot(self) -> Optional[ShardSnapshot]:
        """The frozen snapshot from the most recent stop(), if any."""
        return self._final

    def _shards(self) -> Sequence[Any]:
        return self._fanout._shards

    def _read_values(self) -> Tuple[Dict[str, int], ...]:
        return tuple(
            {key: int(shard.reset(key)) for key in METRIC_KEYS}
            for shard in self._shards()
        )

    @staticmethod
    def _counter_baseline(
        values: Sequence[Dict[str, int]],
    ) -> Tuple[Dict[str, int], ...]:
        return tuple(
            {key: values[index][key] for key in COUNTER_KEYS}
            for index in range(len(values))
        )

    def _require_session(self) -> _Session:
        if self._session is None:
            raise RuntimeError(
                'no active shard snapshot window; call start() first'
            )
        return self._session

    def _build(self, status: str, stale: bool) -> ShardSnapshot:
        session = self._session
        values = self._read_values()
        shards = self._shards()

        if session is None:
            rows = tuple(
                ShardRow(
                    shard=index,
                    values=dict(values[index]),
                    baseline={},
                    delta={
                        key: values[index].get(key, 0)
                        for key in COUNTER_KEYS
                    },
                )
                for index in range(len(values))
            )
            return ShardSnapshot(
                session_id='idle',
                status=STATUS_IDLE,
                stale=True,
                started_at=None,
                stopped_at=None,
                reset_count=0,
                segments=(),
                rows=rows,
            )

        current = session.segments[-1]
        rows = []
        for index, shard in enumerate(shards):
            baseline = current.baseline[index]
            delta = {
                key: int(values[index].get(key, 0))
                - int(baseline.get(key, 0))
                for key in COUNTER_KEYS
            }
            rows.append(
                ShardRow(
                    shard=index,
                    values=dict(values[index]),
                    baseline=dict(baseline),
                    delta=delta,
                )
            )

        stopped_at = current.closed_at if status == STATUS_STOPPED else None

        return ShardSnapshot(
            session_id=session.session_id,
            status=status,
            stale=stale,
            started_at=session.started_at,
            stopped_at=stopped_at,
            reset_count=session.reset_count,
            segments=tuple(session.segments),
            rows=tuple(rows),
        )

    def start(self, enable_statistics: bool = True) -> ShardSnapshot:
        """Open a sampling window and record the per-shard baseline.

        When enable_statistics is true (the default), hits and misses
        collection is switched on for every shard so the window is counted.
        The returned snapshot is the zero-delta baseline that marks sampling
        start.

        :param bool enable_statistics: enable per-shard hits/misses counting
        :return: the initial active snapshot
        :raises RuntimeError: if a window is already active
        """
        with self._lock:
            if self._session is not None:
                raise RuntimeError(
                    'shard snapshot sampling is already active; '
                    'call stop() before starting another window'
                )

            self._sequence += 1
            session_id = 'shard-snapshot-%d-%s' % (
                os.getpid(),
                uuid.uuid4().hex[:8],
            )
            started_at = _clock()

            if enable_statistics:
                for shard in self._shards():
                    shard.reset('statistics', 1)

            values = self._read_values()
            baseline = self._counter_baseline(values)
            first = WindowSegment(
                index=0,
                opened_by=OPEN_START,
                opened_at=started_at,
                baseline=baseline,
            )
            self._session = _Session(session_id, started_at, first)
            self._final = None
            return self._build(STATUS_ACTIVE, stale=False)

    def read(self) -> ShardSnapshot:
        """Read the current snapshot without mutating any cache state.

        While a window is active this returns a fresh live snapshot with
        deltas against the current segment baseline.  After stop() it
        returns the frozen final snapshot flagged stale=True.  Before any
        start() it returns an idle raw-counter view flagged stale.

        :return: the current or frozen snapshot
        """
        with self._lock:
            if self._session is not None:
                return self._build(STATUS_ACTIVE, stale=False)
            if self._final is not None:
                return replace(self._final, stale=True)
            return self._build(STATUS_IDLE, stale=True)

    # Alias matching the snapshot-read wording.
    snapshot = read

    def reset(self) -> ShardSnapshot:
        """Zero the per-shard counters and begin a fresh segment.

        The segment that ran since start() (or the previous reset()) is
        closed with its final per-shard deltas and retained in the
        snapshot.  The persistent hits/misses/writes/evictions/expirations
        counters are then set to zero and a new segment with an all-zero
        baseline begins.

        :return: the active snapshot for the new zeroed segment
        :raises RuntimeError: if no window is active
        """
        with self._lock:
            session = self._require_session()
            values = self._read_values()
            current = session.segments[-1]

            deltas = tuple(
                {
                    key: int(values[index].get(key, 0))
                    - int(current.baseline[index].get(key, 0))
                    for key in COUNTER_KEYS
                }
                for index in range(len(values))
            )
            closed = replace(
                current,
                closed_by=CLOSE_RESET,
                closed_at=_clock(),
                deltas=deltas,
            )
            session.segments[-1] = closed

            for shard in self._shards():
                for key in COUNTER_KEYS:
                    shard.reset(key, 0)

            zero_baseline = tuple(
                {key: 0 for key in COUNTER_KEYS} for _ in self._shards()
            )
            new_segment = WindowSegment(
                index=len(session.segments),
                opened_by=OPEN_RESET,
                opened_at=_clock(),
                baseline=zero_baseline,
            )
            session.segments.append(new_segment)
            session.reset_count += 1
            return self._build(STATUS_ACTIVE, stale=False)

    def stop(self, disable_statistics: bool = True) -> ShardSnapshot:
        """Close the sampling window and freeze the final snapshot.

        The open segment is closed with its final per-shard deltas.  When
        disable_statistics is true (the default), hits/misses collection is
        switched off for every shard so ordinary reads return to their normal
        fast path.  The returned snapshot is the authoritative final record;
        later read() calls return it flagged stale.

        :param bool disable_statistics: turn off hits/misses counting
        :return: the frozen final snapshot
        :raises RuntimeError: if no window is active
        """
        with self._lock:
            session = self._require_session()
            values = self._read_values()
            current = session.segments[-1]

            deltas = tuple(
                {
                    key: int(values[index].get(key, 0))
                    - int(current.baseline[index].get(key, 0))
                    for key in COUNTER_KEYS
                }
                for index in range(len(values))
            )
            closed = replace(
                current,
                closed_by=CLOSE_STOP,
                closed_at=_clock(),
                deltas=deltas,
            )
            session.segments[-1] = closed

            snapshot = self._build(STATUS_STOPPED, stale=False)
            self._final = snapshot
            self._session = None

            if disable_statistics:
                for shard in self._shards():
                    shard.reset('statistics', 0)

            return snapshot

    def __enter__(self) -> 'ShardSnapshotManager':
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if self._session is not None:
            self.stop()
        return False
