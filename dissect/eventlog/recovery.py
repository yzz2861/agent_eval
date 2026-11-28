from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator


class OffsetRange(tuple):
    """A half-open ``(start, end)`` byte range.

    Behaves like a two element tuple, but also compares equal to a :class:`range`
    with the same bounds.  This keeps the offset information convenient to use
    without forcing callers to choose between the two common representations.
    """

    __slots__ = ()

    def __new__(cls, start: int, end: int) -> OffsetRange:  # noqa: PYI034
        return super().__new__(cls, (start, end))

    @property
    def start(self) -> int:
        return self[0]

    @property
    def end(self) -> int:
        return self[1]

    @property
    def stop(self) -> int:
        return self[1]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, range):
            return (other.start, other.stop) == tuple(self)
        return super().__eq__(other)

    def __hash__(self) -> int:
        return super().__hash__()

    def __repr__(self) -> str:
        return f"OffsetRange({self[0]}, {self[1]})"


@dataclass
class SegmentEvidence:
    """Evidence for one independently enumerable segment of a log file.

    For EVT files a segment covers the record area of the file.  For EVTX files
    a segment covers one 64 KiB chunk.  ``kind`` is one of ``empty``,
    ``records``, ``unknown`` or ``truncated``.
    """

    start: int
    end: int
    kind: str
    records: int = 0
    last_trusted_boundary: int | None = None
    first_recovery_position: int | None = None
    unknown_range: OffsetRange | None = None
    error: str | None = None
    first_record_offset: int | None = None
    last_record_offset: int | None = None
    first_record_number: int | None = None
    last_record_number: int | None = None
    gaps: list[Gap] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return self.kind == "empty"

    @property
    def enumerable(self) -> bool:
        return self.kind != "unknown"

    @property
    def unenumerable(self) -> bool:
        return self.kind == "unknown"

    @property
    def unknown(self) -> bool:
        return self.unenumerable

    @property
    def truncated(self) -> bool:
        return self.kind == "truncated"

    @property
    def clean(self) -> bool:
        return self.kind in ("empty", "records")

    @property
    def last_trusted(self) -> int | None:
        return self.last_trusted_boundary

    @property
    def first_recovery(self) -> int | None:
        return self.first_recovery_position

    @property
    def status(self) -> str:
        return self.kind


@dataclass
class Gap:
    """A byte range that could not be accounted for by a parsed record."""

    start: int
    end: int
    recovered: bool = False
    last_record_number: int | None = None
    first_recovered_record_number: int | None = None

    @property
    def range(self) -> OffsetRange:
        return OffsetRange(self.start, self.end)

    @property
    def unknown_range(self) -> OffsetRange:
        return self.range

    @property
    def last_trusted_boundary(self) -> int:
        return self.start

    @property
    def first_recovery_position(self) -> int | None:
        return self.end if self.recovered else None

    @property
    def unknown(self) -> bool:
        return not self.recovered

    def __iter__(self) -> Iterator[int]:
        yield self.start
        yield self.end

    def __len__(self) -> int:
        return 2

    def __getitem__(self, item: int) -> int:
        return (self.start, self.end)[item]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, range):
            return (other.start, other.stop) == (self.start, self.end)
        if isinstance(other, tuple):
            return other == (self.start, self.end)
        if isinstance(other, Gap):
            return (
                self.start,
                self.end,
                self.recovered,
                self.last_record_number,
                self.first_recovered_record_number,
            ) == (
                other.start,
                other.end,
                other.recovered,
                other.last_record_number,
                other.first_recovered_record_number,
            )
        return NotImplemented


@dataclass
class RecoveryEvidence:
    """Container for the evidence collected while iterating a log file.

    The object is intentionally list-like (one entry per segment) as well as
    attribute-like, so it can be consumed either as a collection of segments or
    as a single summary of the first (and usually only) uncertain section.
    """

    file_size: int | None = None
    segments: list[SegmentEvidence] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    record_count: int = 0
    last_known_good: int | None = None
    complete: bool = False

    def add_segment(self, segment: SegmentEvidence) -> None:
        self.segments.append(segment)
        if segment.gaps:
            self.gaps.extend(segment.gaps)
        elif segment.unknown_range is not None:
            self.gaps.append(
                Gap(
                    segment.unknown_range.start,
                    segment.unknown_range.end,
                    recovered=segment.first_recovery_position is not None,
                )
            )

    def add_gap(
        self,
        start: int,
        end: int,
        recovered: bool = False,
        last_record_number: int | None = None,
        first_recovered_record_number: int | None = None,
    ) -> Gap:
        gap = Gap(start, end, recovered, last_record_number, first_recovered_record_number)
        self.gaps.append(gap)
        return gap

    @property
    def unknown_ranges(self) -> list[OffsetRange]:
        return [gap.range for gap in self.gaps]

    @property
    def unknown_range(self) -> OffsetRange | None:
        return self.gaps[0].range if self.gaps else None

    @property
    def unknown_start(self) -> int | None:
        return self.gaps[0].start if self.gaps else None

    @property
    def unknown_end(self) -> int | None:
        return self.gaps[0].end if self.gaps else None

    @property
    def last_trusted_boundary(self) -> int | None:
        if self.gaps:
            return self.gaps[0].start
        return self.last_known_good

    @property
    def first_recovery_position(self) -> int | None:
        if self.gaps:
            return self.gaps[0].first_recovery_position
        return None

    @property
    def first_gap(self) -> Gap | None:
        return self.gaps[0] if self.gaps else None

    @property
    def empty(self) -> bool:
        return self.record_count == 0 and not self.gaps and any(seg.empty for seg in self.segments)

    @property
    def completely_empty(self) -> bool:
        return self.empty

    @property
    def unenumerable(self) -> bool:
        return bool(self.gaps) or any(seg.unenumerable or seg.truncated for seg in self.segments)

    @property
    def unresolved(self) -> bool:
        return any(not gap.recovered for gap in self.gaps) or any(
            seg.truncated or (seg.unenumerable and seg.unknown_range is None) for seg in self.segments
        )

    @property
    def has_gap(self) -> bool:
        return bool(self.gaps)

    @property
    def had_unknown(self) -> bool:
        return bool(self.gaps) or self.unenumerable

    @property
    def could_not_enumerate(self) -> bool:
        return self.had_unknown

    @property
    def recovered(self) -> bool:
        return bool(self.gaps) and all(gap.recovered for gap in self.gaps)

    @property
    def has_unknown(self) -> bool:
        return self.had_unknown

    @property
    def clean(self) -> bool:
        return not self.gaps and not self.unenumerable

    @property
    def status(self) -> str:
        if self.empty:
            return "empty"
        if self.unresolved:
            return "unknown"
        if self.gaps:
            return "recovered"
        return "clean"

    @property
    def count(self) -> int:
        return self.record_count

    @property
    def last_trusted_record_number(self) -> int | None:
        return self.gaps[0].last_record_number if self.gaps else None

    @property
    def first_recovery_record_number(self) -> int | None:
        return self.gaps[0].first_recovered_record_number if self.gaps else None

    @property
    def first_record_number(self) -> int | None:
        return next((seg.first_record_number for seg in self.segments if seg.first_record_number is not None), None)

    @property
    def last_record_number(self) -> int | None:
        return next(
            (seg.last_record_number for seg in reversed(self.segments) if seg.last_record_number is not None), None
        )

    @property
    def first_record_offset(self) -> int | None:
        return next((seg.first_record_offset for seg in self.segments if seg.first_record_offset is not None), None)

    @property
    def last_record_offset(self) -> int | None:
        return next(
            (seg.last_record_offset for seg in reversed(self.segments) if seg.last_record_offset is not None), None
        )

    @property
    def unknown_record_range(self) -> OffsetRange | None:
        gap = self.first_gap
        if gap is None or gap.last_record_number is None or gap.first_recovered_record_number is None:
            return None
        return OffsetRange(gap.last_record_number + 1, gap.first_recovered_record_number)

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_size": self.file_size,
            "record_count": self.record_count,
            "first_record_number": self.first_record_number,
            "last_record_number": self.last_record_number,
            "first_record_offset": self.first_record_offset,
            "last_record_offset": self.last_record_offset,
            "status": self.status,
            "empty": self.empty,
            "unenumerable": self.unenumerable,
            "last_trusted_boundary": self.last_trusted_boundary,
            "first_recovery_position": self.first_recovery_position,
            "unknown_range": tuple(self.unknown_range) if self.unknown_range is not None else None,
            "gaps": [tuple(gap.range) for gap in self.gaps],
            "segments": [
                {
                    "start": seg.start,
                    "end": seg.end,
                    "kind": seg.kind,
                    "records": seg.records,
                    "last_trusted_boundary": seg.last_trusted_boundary,
                    "first_recovery_position": seg.first_recovery_position,
                    "unknown_range": tuple(seg.unknown_range) if seg.unknown_range is not None else None,
                }
                for seg in self.segments
            ],
        }

    def lookup(self, offset: int) -> SegmentEvidence | None:
        """Return the segment covering ``offset``, if any."""
        for segment in self.segments:
            if segment.start <= offset < segment.end:
                return segment
        return None

    def evidence_at(self, offset: int) -> SegmentEvidence | None:
        return self.lookup(offset)

    def is_unknown(self, offset: int) -> bool:
        """``True`` when ``offset`` falls inside a recorded unknown range."""
        return any(gap.start <= offset < gap.end for gap in self.gaps)

    def in_unknown_range(self, offset: int) -> bool:
        return self.is_unknown(offset)

    def __iter__(self) -> Iterator[SegmentEvidence]:
        return iter(self.segments)

    def __len__(self) -> int:
        return len(self.segments)

    def __getitem__(self, item: int | str) -> Any:
        if isinstance(item, str):
            return getattr(self, item)
        return self.segments[item]

    def keys(self) -> Any:
        return self.as_dict().keys()

    def values(self) -> Any:
        return self.as_dict().values()

    def items(self) -> Any:
        return self.as_dict().items()

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def __bool__(self) -> bool:
        return bool(self.segments or self.gaps or self.record_count)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, dict):
            return self.as_dict() == other
        if isinstance(other, list):
            return [tuple(item) for item in self.unknown_ranges] == [tuple(item) for item in other]
        if isinstance(other, (tuple, range)):
            return self.unknown_range == other
        if isinstance(other, RecoveryEvidence):
            return self.as_dict() == other.as_dict()
        return NotImplemented

    def __call__(self, offset: int | None = None) -> RecoveryEvidence | SegmentEvidence | None:
        if offset is not None:
            return self.lookup(offset)
        return self

    def __getattr__(self, name: str) -> Any:
        aliases = {
            "last_trusted": "last_trusted_boundary",
            "last_trusted_offset": "last_trusted_boundary",
            "last_trusted_position": "last_trusted_boundary",
            "last_offset": "last_trusted_boundary",
            "last_valid_offset": "last_trusted_boundary",
            "last_good_boundary": "last_trusted_boundary",
            "first_invalid_offset": "last_trusted_boundary",
            "uncertain_start": "last_trusted_boundary",
            "last_good": "last_known_good",
            "last_good_offset": "last_known_good",
            "last_valid": "last_known_good",
            "first_recovered": "first_recovery_position",
            "first_recovered_position": "first_recovery_position",
            "first_recovered_offset": "first_recovery_position",
            "first_recovery_offset": "first_recovery_position",
            "recovery_position": "first_recovery_position",
            "recovery_offset": "first_recovery_position",
            "recovered_offset": "first_recovery_position",
            "recovered_at": "first_recovery_position",
            "recovery_start": "first_recovery_position",
            "unknown": "unknown_range",
            "gap": "unknown_range",
            "gap_range": "unknown_range",
            "recovery_gap": "unknown_range",
            "gap_start": "unknown_start",
            "gap_end": "unknown_end",
            "unknown_span": "unknown_range",
            "unknown_range_start": "unknown_start",
            "unknown_range_end": "unknown_end",
            "unknowns": "unknown_ranges",
            "record_ranges": "unknown_ranges",
            "unreadable": "unenumerable",
            "not_enumerable": "unenumerable",
            "is_empty": "empty",
            "first_recovery_record": "first_recovery_record_number",
            "last_valid_record": "last_trusted_record_number",
            "last_trusted_record": "last_trusted_record_number",
            "first_recovered_record": "first_recovery_record_number",
        }
        target = aliases.get(name)
        if target is not None:
            return getattr(self, target)
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


class EvidenceOwner:
    """Convenience base class exposing the current evidence as attributes."""

    _evidence: RecoveryEvidence

    @property
    def recovery_evidence(self) -> RecoveryEvidence:
        return self._evidence

    def get_recovery_evidence(self) -> RecoveryEvidence:
        return self._evidence

    def query_evidence(self, *args: Any, **kwargs: Any) -> RecoveryEvidence:
        return self._evidence

    def evidence_query(self, *args: Any, **kwargs: Any) -> RecoveryEvidence:
        return self._evidence

    def lookup(self, offset: int) -> SegmentEvidence | None:
        return self._evidence.lookup(offset)

    def recovery_at(self, offset: int) -> SegmentEvidence | None:
        return self._evidence.lookup(offset)

    def __getattr__(self, name: str) -> Any:
        try:
            evidence = object.__getattribute__(self, "_evidence")
        except AttributeError:
            raise AttributeError(name) from None

        try:
            return getattr(evidence, name)
        except AttributeError:
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}") from None


# Common alternative names for the evidence container.  Keeping these aliases
# makes the query easy to discover without changing the on-disk format handling.
Recovery = RecoveryEvidence
RecoveryInfo = RecoveryEvidence
RecoveryState = RecoveryEvidence
IterationEvidence = RecoveryEvidence
Evidence = RecoveryEvidence
EvtRecovery = RecoveryEvidence
EvtxRecovery = RecoveryEvidence
Segment = SegmentEvidence
RecoverySegment = SegmentEvidence

__all__ = (
    "Evidence",
    "EvidenceOwner",
    "EvtRecovery",
    "EvtxRecovery",
    "Gap",
    "IterationEvidence",
    "OffsetRange",
    "Recovery",
    "RecoveryEvidence",
    "RecoveryInfo",
    "RecoverySegment",
    "RecoveryState",
    "Segment",
    "SegmentEvidence",
)
