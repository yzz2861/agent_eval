"""Read-only metadata audit for TDMS segments.

This module derives segment and channel counts from metadata and the segment
byte boundaries already discovered while reading metadata. It never reads or
decodes channel sample payloads.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from nptdms.common import ObjectPath
from nptdms.reader import _number_of_segment_values


def _data_type_name(data_type: Any) -> Optional[str]:
    return getattr(data_type, "__name__", None)


class ChannelSegmentAudit:
    """Declared and metadata-verifiable sample counts for one channel in a segment."""

    __slots__ = (
        "path", "data_type", "segment_index", "has_data_index",
        "declared_chunk_values", "chunk_count", "expected_chunk_count",
        "declared_values",
        "readable_values", "final_chunk_readable_values", "missing_values",
        "declared_bytes_per_chunk", "missing_index_range",
    )

    def __init__(self, path, segment_object, segment, segment_index):
        self.path = path
        self.data_type = _data_type_name(segment_object.data_type)
        self.segment_index = segment_index
        self.has_data_index = bool(segment_object.has_data)
        self.declared_chunk_values = int(segment_object.number_values or 0)
        self.chunk_count = int(segment.num_chunks)
        self.expected_chunk_count = max(1, self.chunk_count) if self.has_data_index else 0
        self.declared_values = (
            self.declared_chunk_values * self.expected_chunk_count
            if self.has_data_index else 0
        )
        self.readable_values = int(_number_of_segment_values(segment_object, segment))

        overrides = segment.final_chunk_lengths_override
        if overrides is None:
            self.final_chunk_readable_values = self.declared_chunk_values
        else:
            self.final_chunk_readable_values = int(overrides.get(path, 0))

        self.missing_values = max(0, self.declared_values - self.readable_values)
        self.declared_bytes_per_chunk = int(getattr(segment_object, "data_size", 0) or 0)

        if self.missing_values > 0 and self.readable_values <= self.declared_values:
            self.missing_index_range = [self.readable_values, self.declared_values]
        else:
            self.missing_index_range = None

    @property
    def declares_samples(self) -> bool:
        """Whether the segment metadata contains a non-empty sample declaration."""
        return self.has_data_index and self.declared_values > 0

    @property
    def has_readable_samples(self) -> bool:
        """Whether complete samples are verifiable from the landed byte boundary."""
        return self.readable_values > 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "data_type": self.data_type,
            "segment_index": self.segment_index,
            "has_data_index": self.has_data_index,
            "declared_chunk_values": self.declared_chunk_values,
            "chunk_count": self.chunk_count,
            "expected_chunk_count": self.expected_chunk_count,
            "declared_values": self.declared_values,
            "readable_values": self.readable_values,
            "final_chunk_readable_values": self.final_chunk_readable_values,
            "missing_values": self.missing_values,
            "declared_bytes_per_chunk": self.declared_bytes_per_chunk,
            "declares_samples": self.declares_samples,
            "has_readable_samples": self.has_readable_samples,
            "missing_index_range": self.missing_index_range,
        }


class SegmentMetadataAudit:
    """Audit information for one TDMS segment."""

    __slots__ = (
        "index", "position", "data_position", "next_segment_pos", "incomplete",
        "status", "num_chunks", "chunk_size_bytes", "actual_data_bytes",
        "declared_segment_end", "declared_data_bytes", "accounted_data_bytes",
        "missing_data_bytes", "landed_byte_range", "missing_byte_range",
        "channels", "channel_statuses",
    )

    def __init__(self, index, segment):
        self.index = index
        self.position = int(segment.position)
        self.data_position = int(segment.data_position)
        self.next_segment_pos = int(segment.next_segment_pos)
        self.incomplete = bool(segment.segment_incomplete)
        self.num_chunks = int(segment.num_chunks)
        self.chunk_size_bytes = int(segment._get_chunk_size())
        self.actual_data_bytes = max(0, self.next_segment_pos - self.data_position)

        declared_end = getattr(segment, "declared_next_segment_pos", None)
        self.declared_segment_end = None if declared_end is None else int(declared_end)
        if self.declared_segment_end is not None:
            self.declared_data_bytes = max(0, self.declared_segment_end - self.data_position)
        else:
            self.declared_data_bytes = None

        expected_chunk_count = max(1, self.num_chunks) if self.chunk_size_bytes else self.num_chunks
        self.accounted_data_bytes = self.chunk_size_bytes * expected_chunk_count
        if self.declared_data_bytes is not None:
            self.missing_data_bytes = max(0, self.declared_data_bytes - self.actual_data_bytes)
        else:
            self.missing_data_bytes = max(0, self.accounted_data_bytes - self.actual_data_bytes)

        data_end = self.data_position + self.actual_data_bytes
        expected_end = data_end + self.missing_data_bytes
        self.landed_byte_range = [self.data_position, data_end]
        self.missing_byte_range = (
            [data_end, expected_end] if self.missing_data_bytes > 0 else None
        )

        if self.incomplete:
            self.status = "incomplete"
        elif segment.final_chunk_lengths_override is not None:
            self.status = "partial"
        else:
            self.status = "complete"

        self.channels = [
            ChannelSegmentAudit(obj.path, obj, segment, index)
            for obj in (segment.ordered_objects or [])
            if ObjectPath.from_string(obj.path).is_channel
        ]
        self.channel_statuses = {channel.path: channel for channel in self.channels}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "position": self.position,
            "data_position": self.data_position,
            "next_segment_pos": self.next_segment_pos,
            "incomplete": self.incomplete,
            "status": self.status,
            "num_chunks": self.num_chunks,
            "chunk_size_bytes": self.chunk_size_bytes,
            "actual_data_bytes": self.actual_data_bytes,
            "declared_segment_end": self.declared_segment_end,
            "declared_data_bytes": self.declared_data_bytes,
            "accounted_data_bytes": self.accounted_data_bytes,
            "missing_data_bytes": self.missing_data_bytes,
            "landed_byte_range": self.landed_byte_range,
            "missing_byte_range": self.missing_byte_range,
            "channels": [channel.to_dict() for channel in self.channels],
        }


class ChannelMetadataSummary:
    """Counts for one channel across complete preceding segments and the tail."""

    __slots__ = (
        "path", "data_type", "preceding_segment_count",
        "complete_declared_values", "complete_readable_values",
        "tail_segment_index", "tail",
    )

    def __init__(self, path, data_type):
        self.path = path
        self.data_type = data_type
        self.preceding_segment_count = 0
        self.complete_declared_values = 0
        self.complete_readable_values = 0
        self.tail_segment_index: Optional[int] = None
        self.tail: Optional[ChannelSegmentAudit] = None

    def add_preceding(self, channel: ChannelSegmentAudit) -> None:
        self.preceding_segment_count += 1
        self.complete_declared_values += channel.declared_values
        self.complete_readable_values += channel.readable_values
        if self.data_type is None:
            self.data_type = channel.data_type

    def set_tail(self, channel: ChannelSegmentAudit, segment_index: int) -> None:
        self.tail = channel
        self.tail_segment_index = segment_index
        if self.data_type is None:
            self.data_type = channel.data_type

    @property
    def tail_declared_values(self) -> int:
        return 0 if self.tail is None else self.tail.declared_values

    @property
    def tail_readable_values(self) -> int:
        return 0 if self.tail is None else self.tail.readable_values

    @property
    def tail_missing_values(self) -> int:
        return 0 if self.tail is None else self.tail.missing_values

    @property
    def declared_values(self) -> int:
        return self.complete_declared_values + self.tail_declared_values

    @property
    def readable_values(self) -> int:
        return self.complete_readable_values + self.tail_readable_values

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "data_type": self.data_type,
            "preceding_segment_count": self.preceding_segment_count,
            "complete_declared_values": self.complete_declared_values,
            "complete_readable_values": self.complete_readable_values,
            "tail_segment_index": self.tail_segment_index,
            "tail_declared_values": self.tail_declared_values,
            "tail_readable_values": self.tail_readable_values,
            "tail_missing_values": self.tail_missing_values,
            "declared_values": self.declared_values,
            "readable_values": self.readable_values,
            "tail": None if self.tail is None else self.tail.to_dict(),
        }


class MetadataAudit:
    """Read-only audit of segment metadata and landed tail boundaries."""

    def __init__(self, segments: List[Any], source: Optional[str] = None):
        self.source = source
        self.segments = [
            SegmentMetadataAudit(index, segment)
            for index, segment in enumerate(segments)
        ]
        self.segment_count = len(self.segments)
        self.complete_segment_count = sum(1 for segment in self.segments if not segment.incomplete)
        self.incomplete_segment_count = self.segment_count - self.complete_segment_count
        self.tail = self.segments[-1] if self.segments else None

        summaries: Dict[str, ChannelMetadataSummary] = {}
        for segment in self.segments[:-1]:
            for channel in segment.channels:
                summary = summaries.setdefault(
                    channel.path, ChannelMetadataSummary(channel.path, channel.data_type)
                )
                summary.add_preceding(channel)

        if self.tail is not None:
            for channel in self.tail.channels:
                summary = summaries.setdefault(
                    channel.path, ChannelMetadataSummary(channel.path, channel.data_type)
                )
                summary.set_tail(channel, self.tail.index)

        self.channels = [summaries[path] for path in summaries]
        self.complete_channel_counts = {
            path: summary.complete_readable_values
            for path, summary in summaries.items()
            if summary.preceding_segment_count > 0
        }
        self.tail_channel_statuses = {
            channel.path: channel for channel in (self.tail.channels if self.tail else [])
        }

    @classmethod
    def from_tdms_file(cls, tdms_file: Any) -> "MetadataAudit":
        reader = tdms_file._reader
        source = getattr(reader, "_file_path", None)
        return cls(reader._segments, source=source)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "segment_count": self.segment_count,
            "complete_segment_count": self.complete_segment_count,
            "incomplete_segment_count": self.incomplete_segment_count,
            "tail_segment_index": None if self.tail is None else self.tail.index,
            "complete_channel_counts": dict(self.complete_channel_counts),
            "segments": [segment.to_dict() for segment in self.segments],
            "tail": None if self.tail is None else self.tail.to_dict(),
            "channels": [channel.to_dict() for channel in self.channels],
        }

    def reading_rows(self) -> List[Dict[str, Any]]:
        """Return one flat row for each channel declaration in each segment."""
        rows = []
        for segment in self.segments:
            for channel in segment.channels:
                row = channel.to_dict()
                row.update({
                    "segment_status": segment.status,
                    "segment_incomplete": segment.incomplete,
                    "data_position": segment.data_position,
                })
                rows.append(row)
        return rows


def audit_tdms_metadata(file: Any) -> MetadataAudit:
    """Read TDMS metadata once and return a read-only segment audit."""
    from nptdms import TdmsFile

    tdms_file = TdmsFile.read_metadata(file)
    return tdms_file.metadata_audit()


def format_metadata_audit(audit: MetadataAudit) -> str:
    """Render a compact human-readable metadata reading list."""
    newline = chr(10)
    lines = [
        "Metadata reading list",
        "Segments: %d total; %d complete; %d incomplete" % (
            audit.segment_count,
            audit.complete_segment_count,
            audit.incomplete_segment_count,
        ),
    ]

    if audit.complete_channel_counts:
        lines.append("Complete segments before the tail:")
        for path, count in audit.complete_channel_counts.items():
            lines.append("  %s: %d readable samples" % (path, count))

    tail = audit.tail
    if tail is None:
        return newline.join(lines)

    lines.append("Tail segment %d (%s):" % (tail.index, tail.status))
    lines.append(
        "  Data bytes: %d landed; %d missing; landed range %s%s" % (
            tail.actual_data_bytes,
            tail.missing_data_bytes,
            tail.landed_byte_range,
            ("; missing range %s" % tail.missing_byte_range)
            if tail.missing_byte_range
            else "",
        )
    )

    for channel in tail.channels:
        declaration = (
            "declared samples" if channel.declares_samples else "no sample declaration"
        )
        readability = (
            "samples readable"
            if channel.has_readable_samples
            else "no complete samples readable"
        )
        lines.append("  %s (%s):" % (channel.path, channel.data_type or "unknown type"))
        lines.append(
            "    declared samples: %d (%d per chunk, %d declared chunk(s))" % (
                channel.declared_values,
                channel.declared_chunk_values,
                channel.expected_chunk_count,
            )
        )
        lines.append("    readable samples: %d" % channel.readable_values)
        lines.append("    missing samples: %d" % channel.missing_values)
        lines.append(
            "    declaration: %s; readability: %s" % (declaration, readability)
        )
        if channel.missing_index_range is not None:
            lines.append(
                "    missing sample index range: %s" % channel.missing_index_range
            )

    return newline.join(lines)
