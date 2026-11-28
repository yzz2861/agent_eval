"""Read-coverage vouchers for in-memory evidence samples.

The module records byte ranges consumed by independent review operations on an
in-memory document.  Every logical range keeps the original source position so
auditors can compare the same byte range across operations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Iterable


class SourceTraceError(ValueError):
    """Raised when evidence cannot be tied back to a source byte range."""


@dataclass(frozen=True, slots=True)
class SourceRange:
    source_id: str
    start: int
    end: int

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id:
            raise SourceTraceError("source_id must be a non-empty string")
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise SourceTraceError("source offsets must be integers")
        if self.start < 0 or self.end <= self.start:
            raise SourceTraceError("source range must be a positive, non-empty range")

    def as_dict(self) -> dict[str, object]:
        return {
            "source_id": self.source_id,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True, slots=True)
class ReadRange:
    start: int
    end: int
    source: SourceRange
    label: str

    def __post_init__(self) -> None:
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise SourceTraceError("read offsets must be integers")
        if self.start < 0 or self.end <= self.start:
            raise SourceTraceError("read range must be a positive, non-empty range")
        if not isinstance(self.label, str) or not self.label:
            raise SourceTraceError("read label must be a non-empty string")

    def as_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "end": self.end,
            "length": self.end - self.start,
            "label": self.label,
            "source": self.source.as_dict(),
        }


@dataclass(frozen=True, slots=True)
class ReadRecord:
    operation: str
    stream_position_before: int
    stream_position_after: int
    ranges: tuple[ReadRange, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "operation": self.operation,
            "stream_position_before": self.stream_position_before,
            "stream_position_after": self.stream_position_after,
            "ranges": [item.as_dict() for item in self.ranges],
        }


class MemoryEvidenceSource:
    """A named byte source with explicit, non-overlapping source ranges."""

    def __init__(self, source_id: str, data: bytes, ranges: Iterable[tuple[int, int]]):
        if not isinstance(source_id, str) or not source_id:
            raise SourceTraceError("source_id must be a non-empty string")
        if not isinstance(data, bytes):
            raise SourceTraceError("evidence data must be bytes")
        self.source_id = source_id
        self.data = data
        self.ranges = tuple(SourceRange(source_id, start, end) for start, end in ranges)
        if not self.ranges:
            raise SourceTraceError("at least one source range is required")
        previous_end = 0
        for item in self.ranges:
            if item.start != previous_end:
                raise SourceTraceError("source ranges must be contiguous and ordered")
            if item.end > len(data):
                raise SourceTraceError("source range extends beyond evidence data")
            previous_end = item.end
        if previous_end != len(data):
            raise SourceTraceError("source ranges must cover the complete evidence data")

    def source_for_offset(self, offset: int, length: int) -> SourceRange:
        if not isinstance(offset, int) or not isinstance(length, int):
            raise SourceTraceError("offset and length must be integers")
        if offset < 0 or length <= 0:
            raise SourceTraceError("offset and length must describe a non-empty read")
        end = offset + length
        if end > len(self.data):
            raise SourceTraceError("read extends beyond evidence data")
        for source_range in self.ranges:
            if source_range.start <= offset and end <= source_range.end:
                return source_range
        raise SourceTraceError("source cannot be completed for the requested read")

    def source_ranges_for_offset(self, offset: int, length: int) -> list[tuple[SourceRange, int, int]]:
        if not isinstance(offset, int) or not isinstance(length, int):
            raise SourceTraceError("offset and length must be integers")
        if offset < 0 or length <= 0:
            raise SourceTraceError("offset and length must describe a non-empty read")
        end = offset + length
        if end > len(self.data):
            raise SourceTraceError("read extends beyond evidence data")
        resolved = []
        cursor = offset
        for source_range in self.ranges:
            if cursor >= end:
                break
            if source_range.start <= cursor < source_range.end:
                piece_end = min(end, source_range.end)
                resolved.append((source_range, cursor, piece_end))
                cursor = piece_end
        if cursor != end:
            raise SourceTraceError("source cannot be completed for the requested read")
        return resolved

    def read(self, offset: int, length: int) -> bytes:
        self.source_for_offset(offset, length)
        return self.data[offset : offset + length]

    def digest(self, start: int = 0, end: int | None = None) -> str:
        resolved_end = len(self.data) if end is None else end
        self.source_ranges_for_offset(start, resolved_end - start)
        return hashlib.sha256(self.data[start:resolved_end]).hexdigest()

    def as_dict(self) -> dict[str, object]:
        return {
            "source_id": self.source_id,
            "length": len(self.data),
            "sha256": self.digest(),
            "positions": [item.as_dict() for item in self.ranges],
        }


class ReadWindow:
    """Small read-only view that updates a review stream position."""

    def __init__(self, source: MemoryEvidenceSource, trail: "AuditTrail", operation: str, label: str):
        self.source = source
        self.trail = trail
        self.operation = operation
        self.label = label
        self.position = 0
        self.initial_position = 0
        self.closed = False
        self._has_read = False

    def read(self, length: int) -> bytes:
        if self.closed:
            raise SourceTraceError("read window is already closed")
        if not isinstance(length, int):
            raise SourceTraceError("read length must be an integer")
        if length <= 0:
            raise SourceTraceError("read length must be greater than zero")
        before = self.position
        data = b""
        for source_range, start, end in self.source.source_ranges_for_offset(before, length):
            data += self.source.read(start, end - start)
            self.trail.note_range(
                self.operation,
                ReadRange(start, end, source_range, self.label),
            )
        if not self._has_read:
            self.initial_position = before
            self._has_read = True
        self.position += length
        return data

    def seek(self, position: int) -> None:
        if self.closed:
            raise SourceTraceError("read window is already closed")
        if not isinstance(position, int) or position < 0 or position > len(self.source.data):
            raise SourceTraceError("target stream position is outside the evidence sample")
        self.position = position

    def close(self) -> ReadRecord:
        if self.closed:
            raise SourceTraceError("read window is already closed")
        self.closed = True
        return self.trail.record_operation(
            self.operation,
            self.initial_position,
            self.position,
            self.source.source_id,
        )


class AuditTrail:
    """Collects reads for named structural and content review operations."""

    def __init__(self, sources: Iterable[MemoryEvidenceSource]):
        self.sources: dict[str, MemoryEvidenceSource] = {}
        for source in sources:
            if source.source_id in self.sources:
                raise SourceTraceError("duplicate source_id: {}".format(source.source_id))
            self.sources[source.source_id] = source
        if not self.sources:
            raise SourceTraceError("at least one evidence source is required")
        self.operations: dict[str, list[ReadRange]] = {}
        self.records: dict[str, ReadRecord] = {}

    def register_operation(self, operation: str) -> None:
        if not isinstance(operation, str) or not operation:
            raise SourceTraceError("operation must be a non-empty string")
        self.operations.setdefault(operation, [])

    def open_window(self, operation: str, source_id: str, label: str) -> ReadWindow:
        self.register_operation(operation)
        try:
            source = self.sources[source_id]
        except KeyError as exc:
            raise SourceTraceError("unknown evidence source: {}".format(source_id)) from exc
        return ReadWindow(source, self, operation, label)

    def note_range(self, operation: str, read_range: ReadRange) -> None:
        self.register_operation(operation)
        if read_range.source.source_id not in self.sources:
            raise SourceTraceError("read range references an unknown evidence source")
        if self.operations[operation] and read_range.start < self.operations[operation][-1].start:
            raise SourceTraceError("read ranges for an operation must advance in order")
        self.operations[operation].append(read_range)

    def record_operation(
        self,
        operation: str,
        stream_position_before: int,
        stream_position_after: int,
        source_id: str | None = None,
    ) -> ReadRecord:
        if operation not in self.operations:
            raise SourceTraceError("unknown operation: {}".format(operation))
        ranges = tuple(self.operations[operation])
        if not ranges:
            raise SourceTraceError("operation contains no evidenced reads: {}".format(operation))
        if operation in self.records:
            raise SourceTraceError("operation already has a read record: {}".format(operation))
        if source_id is not None and source_id not in self.sources:
            raise SourceTraceError("unknown evidence source: {}".format(source_id))
        affected_sources = {item.source.source_id for item in ranges}
        if source_id is not None:
            if affected_sources != {source_id}:
                raise SourceTraceError("record source does not match evidenced reads")
            source_length = len(self.sources[source_id].data)
        else:
            if len(affected_sources) != 1:
                raise SourceTraceError("source_id is required when reads span multiple sources")
            source_length = len(self.sources[next(iter(affected_sources))].data)
        for value in (stream_position_before, stream_position_after):
            if not isinstance(value, int) or value < 0 or value > source_length:
                raise SourceTraceError("stream position is outside the evidence sample")
        if stream_position_after < stream_position_before:
            raise SourceTraceError("stream position cannot move backwards in a read record")
        record = ReadRecord(operation, stream_position_before, stream_position_after, ranges)
        self.records[operation] = record
        return record

    def coverage(self, operation: str) -> dict[str, list[tuple[int, int]]]:
        grouped: dict[str, list[tuple[int, int]]] = {}
        for item in self.operations.get(operation, ()):
            grouped.setdefault(item.source.source_id, []).append((item.start, item.end))
        return {source_id: merge_intervals(values) for source_id, values in grouped.items()}

    def uncovered(self, operation: str) -> dict[str, list[tuple[int, int]]]:
        if operation not in self.operations:
            raise SourceTraceError("unknown operation: {}".format(operation))
        result = {}
        covered = self.coverage(operation)
        for source_id, source in self.sources.items():
            result[source_id] = invert_intervals(covered.get(source_id, []), len(source.data))
        return result

    def shared_coverage(self, first_operation: str, second_operation: str) -> dict[str, list[tuple[int, int]]]:
        first = self.coverage(first_operation)
        second = self.coverage(second_operation)
        return {
            source_id: intersect_intervals(first.get(source_id, []), second.get(source_id, []))
            for source_id in self.sources
        }


@dataclass(frozen=True, slots=True)
class ReviewVoucher:
    sample: dict[str, object]
    operations: dict[str, object]
    uncovered_bytes: dict[str, dict[str, list[tuple[int, int]]]]
    cross_review: dict[str, dict[str, list[tuple[int, int]]]]
    records: list[dict[str, object]] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "sample": self.sample,
            "operations": self.operations,
            "uncovered_bytes": self.uncovered_bytes,
            "cross_review": self.cross_review,
            "records": self.records,
        }

    def render_text(self) -> str:
        lines = ["复核凭证", "=" * 8]
        for source in self.sample["sources"]:
            lines.append(
                "样件 {}: {} 字节, SHA-256={}".format(
                    source["source_id"], source["length"], source["sha256"]
                )
            )
        for record in self.records:
            lines.append(
                "{}: 流位置 {} -> {}".format(
                    record["operation"],
                    record["stream_position_before"],
                    record["stream_position_after"],
                )
            )
            for item in record["ranges"]:
                source = item["source"]
                lines.append(
                    "  读取 [{}:{}] {}，原始位置 {}:[{}:{}]".format(
                        item["start"],
                        item["end"],
                        item["label"],
                        source["source_id"],
                        source["start"],
                        source["end"],
                    )
                )
        lines.append("未佐证字节:")
        for operation, sources in self.uncovered_bytes.items():
            for source_id, intervals in sources.items():
                formatted = format_intervals(intervals)
                lines.append("  {} / {}: {}".format(operation, source_id, formatted))
        lines.append("交叉范围:")
        for pair, sources in self.cross_review.items():
            for source_id, intervals in sources.items():
                formatted = format_intervals(intervals)
                lines.append("  {} / {}: {}".format(pair, source_id, formatted))
        return "\n".join(lines)


def build_voucher(trail: AuditTrail) -> ReviewVoucher:
    operations = tuple(trail.operations)
    if len(operations) < 2:
        raise SourceTraceError("at least two operations are required for cross review")
    for operation in operations:
        if operation not in trail.records:
            raise SourceTraceError("missing read record for operation: {}".format(operation))

    operation_details = {}
    uncovered = {}
    for operation in operations:
        coverage = trail.coverage(operation)
        operation_details[operation] = {
            "read_ranges": [item.as_dict() for item in trail.operations[operation]],
            "coverage": {
                source_id: [dict(start=start, end=end, length=end - start)
                            for start, end in intervals]
                for source_id, intervals in coverage.items()
            },
        }
        uncovered[operation] = trail.uncovered(operation)

    cross_review = {}
    for index, first in enumerate(operations):
        for second in operations[index + 1 :]:
            key = "{}|{}".format(first, second)
            cross_review[key] = trail.shared_coverage(first, second)

    return ReviewVoucher(
        sample={"sources": [source.as_dict() for source in trail.sources.values()]},
        operations=operation_details,
        uncovered_bytes=uncovered,
        cross_review=cross_review,
        records=[trail.records[item].as_dict() for item in operations],
    )


def format_intervals(intervals: Iterable[tuple[int, int]]) -> str:
    return ", ".join("[{}:{})".format(start, end) for start, end in intervals) or "无"


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = []
    for start, end in ordered:
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
        else:
            previous_start, _ = merged[-1]
            merged[-1] = (previous_start, max(merged[-1][1], end))
    return merged


def invert_intervals(intervals: Iterable[tuple[int, int]], length: int) -> list[tuple[int, int]]:
    uncovered = []
    cursor = 0
    for start, end in merge_intervals(intervals):
        if start > cursor:
            uncovered.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < length:
        uncovered.append((cursor, length))
    return uncovered


def intersect_intervals(first: Iterable[tuple[int, int]], second: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    left = merge_intervals(first)
    right = merge_intervals(second)
    shared = []
    left_index = 0
    right_index = 0
    while left_index < len(left) and right_index < len(right):
        first_start, first_end = left[left_index]
        second_start, second_end = right[right_index]
        start = max(first_start, second_start)
        end = min(first_end, second_end)
        if start < end:
            shared.append((start, end))
        if first_end < second_end:
            left_index += 1
        else:
            right_index += 1
    return shared
