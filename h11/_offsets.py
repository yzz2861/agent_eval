"""
Optional source-byte offset recording for data parsed by :class:`h11.Connection`.

The protocol-testing use case this module supports is:

* a test service captures (and possibly retains only a few KiB of) a raw
  HTTP response;
* h11 parses that byte stream as usual;
* for every emitted ``Response`` / ``Data`` / ``EndOfMessage`` the service
  wants the half-open ``[start, end)`` interval of source bytes that the
  event corresponds to;
* chunk framing (chunk header line, chunk payload, trailing CRLF, the
  zero-chunk terminator and trailer block) keeps its own attribution even
  when bytes are delivered in arbitrarily small ``receive_data`` chunks;
* when parsing fails, the trace still reports the furthest offset that was
  successfully validated (the last determinable boundary);
* the same raw input fed through two different packetizations yields the same
  canonical intervals, which can be merged with :func:`merge_intervals` /
  :func:`merge_offset_traces`.

Coordinates are absolute offsets into the concatenation of all bytes passed
to ``Connection.receive_data`` for that connection, starting at zero.  They
are therefore independent of how the stream was split into reads.  If the
caller only retains a sliding window of the raw stream, add the window's
base offset when slicing the retained bytes.

The feature is opt-in: construct ``Connection(..., record_offsets=True)``
and read :attr:`Connection.offset_trace`.  With the default
``record_offsets=False`` none of the instrumentation runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Any,
    cast,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from ._abnf import chunk_header as _chunk_header_abnf
from ._events import ConnectionClosed, Data, Event, Request, Response
from ._state import CLIENT

if TYPE_CHECKING:
    from ._connection import Connection
    from ._receivebuffer import ReceiveBuffer

__all__ = [
    "ByteRange",
    "OffsetSegment",
    "EventOffset",
    "ChunkFrame",
    "AttributionReport",
    "OffsetAttributionError",
    "OffsetTrace",
    "OffsetParser",
    "PacketizationReport",
    "parse_response_offsets",
    "merge_intervals",
    "merge_offset_traces",
    "compare_packetizations",
    "verify_attribution",
    "SEG_REQUEST_HEAD",
    "SEG_RESPONSE_HEAD",
    "SEG_BODY",
    "SEG_CHUNK_HEADER",
    "SEG_CHUNK_DATA",
    "SEG_CHUNK_FOOTER",
    "SEG_TRAILER",
    "SEG_CONNECTION_CLOSED",
]

# Semantic kinds for :class:`OffsetSegment`.  These describe *what* a consumed
# byte range is in the HTTP framing, independent of which event (if any) the
# parser call ultimately produced.
SEG_REQUEST_HEAD = "request_head"
SEG_RESPONSE_HEAD = "response_head"
SEG_BODY = "body"
SEG_CHUNK_HEADER = "chunk_header"
SEG_CHUNK_DATA = "chunk_data"
SEG_CHUNK_FOOTER = "chunk_footer"
SEG_TRAILER = "trailer"
SEG_CONNECTION_CLOSED = "connection_closed"

_HEAD_KINDS = (SEG_REQUEST_HEAD, SEG_RESPONSE_HEAD)
_CHUNK_HEADER_RE = re.compile(_chunk_header_abnf.encode("ascii"))


@dataclass(frozen=True, order=True)
class ByteRange:
    """A half-open source byte interval ``[start, end)``."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if not isinstance(self.start, int) or not isinstance(self.end, int):
            raise TypeError("ByteRange offsets must be integers")
        if self.start < 0 or self.end < self.start:
            raise ValueError(f"invalid byte range: [{self.start}, {self.end})")

    @property
    def length(self) -> int:
        return self.end - self.start

    def __len__(self) -> int:
        return self.length

    def __contains__(self, offset: int) -> bool:
        return self.start <= offset < self.end

    def slice(self, raw: bytes) -> bytes:
        """Return ``raw[self.start:self.end]``."""
        return raw[self.start : self.end]

    def union(self, other: "ByteRange") -> "ByteRange":
        return ByteRange(min(self.start, other.start), max(self.end, other.end))

    def touches(self, other: "ByteRange") -> bool:
        """True if the intervals overlap or are directly adjacent."""
        return self.start <= other.end and other.start <= self.end


@dataclass(frozen=True)
class OffsetSegment:
    """One semantically tagged consumption interval.

    Every extraction performed by the readers while a trace is active is
    recorded exactly once, in stream order.  Segments tile the consumed
    prefix of the byte stream without gaps or overlaps.
    """

    kind: str
    range: ByteRange
    meta: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EventOffset:
    """The source interval(s) attributed to one emitted h11 event.

    ``range`` is the event's primary interval -- the header block for
    ``Response``/``Request``, exactly the payload bytes for ``Data``, and the
    closing chunk framing (zero chunk header plus trailer block) for a
    chunked ``EndOfMessage``.  For content-length / close-delimited messages
    ``EndOfMessage`` consumes no bytes itself, so ``range`` is an empty
    interval at the message end boundary.
    """

    event_type: str
    seq: int
    range: ByteRange
    segments: Tuple[OffsetSegment, ...] = ()
    chunk_index: Optional[int] = None


@dataclass
class ChunkFrame:
    """All source intervals belonging to one chunked transfer chunk."""

    index: Optional[int]
    header: Optional[OffsetSegment]
    data: Tuple[OffsetSegment, ...]
    footer: Tuple[OffsetSegment, ...]
    terminator: bool = False

    @property
    def declared_size(self) -> Optional[int]:
        if self.header is None:
            return None
        size = self.header.meta.get("chunk_size")
        return int(size) if size is not None else None

    @property
    def data_range(self) -> Optional[ByteRange]:
        if not self.data:
            return None
        start = min(seg.range.start for seg in self.data)
        end = max(seg.range.end for seg in self.data)
        return ByteRange(start, end)

    @property
    def frame_range(self) -> Optional[ByteRange]:
        ends: List[int] = []
        starts: List[int] = []
        if self.header is not None:
            starts.append(self.header.range.start)
            ends.append(self.header.range.end)
        for seg in self.data + self.footer:
            starts.append(seg.range.start)
            ends.append(seg.range.end)
        if not starts:
            return None
        return ByteRange(min(starts), max(ends))

    def data_bytes(self, raw: bytes) -> bytes:
        return b"".join(seg.range.slice(raw) for seg in self.data)

    def footer_bytes(self, raw: bytes) -> bytes:
        return b"".join(seg.range.slice(raw) for seg in self.footer)


@dataclass(frozen=True)
class AttributionReport:
    """Result of :func:`verify_attribution`."""

    problems: Tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.problems

    def __bool__(self) -> bool:
        return self.ok


class OffsetAttributionError(AssertionError):
    """Raised by strict :func:`verify_attribution` when attribution does not line up."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("; ".join(self.problems))


class OffsetTrace:
    """Accumulates :class:`OffsetSegment` / :class:`EventOffset` records.

    A trace is created by ``Connection(record_offsets=True)`` and exposed as
    ``Connection.offset_trace``.  It doubles as the sink that
    :class:`h11._receivebuffer.ReceiveBuffer` reports extractions to.
    """

    def __init__(self) -> None:
        self.segments: List[OffsetSegment] = []
        self.events: List[EventOffset] = []
        # Highest stream offset that has been fully validated by the parser.
        # This is the "last determinable successful boundary" used when a
        # later parse raises.
        self.last_success_offset: int = 0
        self.error: Optional[BaseException] = None
        self.error_boundary: Optional[int] = None
        self.failed_segments: Tuple[OffsetSegment, ...] = ()
        self._attempt: List[OffsetSegment] = []

    # -- sink API used by ReceiveBuffer / readers ------------------------

    def begin_attempt(self) -> None:
        """Mark the start of one ``Connection.next_event`` call."""
        self._attempt = []

    def record_segment(
        self, kind: str, start: int, end: int, **meta: Any
    ) -> OffsetSegment:
        segment = OffsetSegment(kind, ByteRange(start, end), dict(meta))
        self.segments.append(segment)
        self._attempt.append(segment)
        return segment

    def annotate_last_segment(self, **meta: Any) -> None:
        """Attach parsed metadata (e.g. ``chunk_size``) to the last extraction."""
        if self.segments:
            self.segments[-1].meta.update(meta)

    def commit(self, offset: Optional[int] = None) -> None:
        """Advance the validated high-water mark to ``offset`` (or last segment end)."""
        if offset is None:
            offset = self.segments[-1].range.end if self.segments else 0
        if offset > self.last_success_offset:
            self.last_success_offset = offset

    def note_error(self, exc: BaseException) -> None:
        """Record a parse failure and freeze the last good boundary."""
        if self.error is None:
            self.error = exc
            self.error_boundary = self.last_success_offset
            self.failed_segments = tuple(self._attempt)
        try:
            exc.offset_boundary = self.last_success_offset  # type: ignore[attr-defined]
            exc.offset_trace = self  # type: ignore[attr-defined]
        except Exception:
            pass

    # -- event correlation -------------------------------------------------

    def record_event(self, event: Event, buf: "ReceiveBuffer") -> EventOffset:
        event_type = type(event).__name__
        seq = len(self.events)
        attempt = list(self._attempt)
        head_kind = (
            SEG_RESPONSE_HEAD
            if event_type in ("Response", "InformationalResponse")
            else SEG_REQUEST_HEAD
        )

        primary: ByteRange
        parts: List[OffsetSegment] = []
        chunk_index: Optional[int] = None

        if event_type in ("Response", "InformationalResponse", "Request"):
            head = self._last_segment(attempt, head_kind) or self._last_segment(
                self.segments, head_kind
            )
            if head is not None:
                primary = head.range
                parts = [head]
            else:
                primary = ByteRange(buf.head_offset(), buf.head_offset())
            self.commit(primary.end)

        elif event_type == "Data":
            payload = self._last_segment(attempt, SEG_CHUNK_DATA) or self._last_segment(
                attempt, SEG_BODY
            )
            if payload is None:
                # Should be unreachable: every Data event is produced from a
                # tagged extraction.  Fall back to the event payload length.
                end = buf.head_offset()
                start = end - len(cast(Data, event).data)
                primary = ByteRange(start, end)
            else:
                primary = payload.range
                parts = [payload]
                if payload.kind == SEG_CHUNK_DATA:
                    chunk_index = payload.meta.get("chunk_index")
                    for segment in self.segments:
                        if (
                            segment.kind == SEG_CHUNK_HEADER
                            and segment.meta.get("chunk_index") == chunk_index
                        ):
                            parts.insert(0, segment)
                        elif (
                            segment.kind == SEG_CHUNK_FOOTER
                            and segment.meta.get("chunk_index") == chunk_index
                        ):
                            parts.append(segment)
            self.commit(primary.end)

        elif event_type == "EndOfMessage":
            trailer = self._last_segment(attempt, SEG_TRAILER)
            if trailer is not None:
                anchor = self._message_anchor()
                terminator: Optional[OffsetSegment] = None
                for segment in reversed(self.segments):
                    if (
                        segment.kind == SEG_CHUNK_HEADER
                        and segment.meta.get("chunk_size") == 0
                        and segment.range.start >= anchor
                    ):
                        terminator = segment
                        break
                if terminator is not None:
                    primary = ByteRange(terminator.range.start, trailer.range.end)
                    parts = [terminator, trailer]
                else:
                    primary = trailer.range
                    parts = [trailer]
            else:
                # Content-Length / close-delimited EOM consumes no wire bytes.
                boundary = buf.head_offset()
                primary = ByteRange(boundary, boundary)
            self.commit(primary.end)

        elif isinstance(event, ConnectionClosed):
            boundary = buf.head_offset()
            primary = ByteRange(boundary, boundary)
            closed = self._last_segment(attempt, SEG_CONNECTION_CLOSED)
            if closed is not None:
                parts = [closed]
            self.commit(primary.end)

        else:
            boundary = buf.head_offset()
            primary = ByteRange(boundary, boundary)

        offset_event = EventOffset(
            event_type=event_type,
            seq=seq,
            range=primary,
            segments=tuple(parts),
            chunk_index=chunk_index,
        )
        self.events.append(offset_event)
        return offset_event

    # -- views ------------------------------------------------------------

    @staticmethod
    def _last_segment(
        segments: Iterable[OffsetSegment], kind: str
    ) -> Optional[OffsetSegment]:
        found: Optional[OffsetSegment] = None
        for segment in segments:
            if segment.kind == kind:
                found = segment
        return found

    def _message_anchor(self) -> int:
        """Start offset of the most recent request/response head block."""
        anchor = 0
        for segment in self.segments:
            if segment.kind in _HEAD_KINDS:
                anchor = segment.range.start
        return anchor

    def event_ranges(
        self, event_type: Optional[str] = None
    ) -> List[Tuple[int, str, ByteRange]]:
        """Return ``(seq, event_type, range)`` for recorded events."""
        return [
            (offset_event.seq, offset_event.event_type, offset_event.range)
            for offset_event in self.events
            if event_type is None or offset_event.event_type == event_type
        ]

    def ranges_for_type(self, event_type: str) -> List[ByteRange]:
        return [
            offset_event.range
            for offset_event in self.events
            if offset_event.event_type == event_type
        ]

    def coalesced_segments(self) -> List[OffsetSegment]:
        """Merge adjacent segments that share kind and chunk correlation.

        Packetization can split one logical extraction (a chunk payload or a
        two-byte footer) into several segments; coalescing restores the
        canonical framing intervals that are independent of read boundaries.
        """
        coalesced: List[OffsetSegment] = []
        for segment in self.segments:
            if (
                coalesced
                and coalesced[-1].kind == segment.kind
                and coalesced[-1].range.end == segment.range.start
                and (
                    coalesced[-1].meta.get("chunk_index")
                    == segment.meta.get("chunk_index")
                    and coalesced[-1].meta.get("chunk_size")
                    == segment.meta.get("chunk_size")
                )
            ):
                previous = coalesced[-1]
                coalesced[-1] = OffsetSegment(
                    previous.kind,
                    ByteRange(previous.range.start, segment.range.end),
                    dict(previous.meta),
                )
            else:
                coalesced.append(segment)
        return coalesced

    def chunk_frames(self) -> List[ChunkFrame]:
        """Group chunk header/data/footer segments into :class:`ChunkFrame` objects."""
        headers: Dict[Tuple[int, Any], OffsetSegment] = {}
        data: Dict[Tuple[int, Any], List[OffsetSegment]] = {}
        footers: Dict[Tuple[int, Any], List[OffsetSegment]] = {}
        terminators: List[OffsetSegment] = []
        order: List[Tuple[int, Any]] = []
        message_id = -1

        for segment in self.segments:
            if segment.kind in _HEAD_KINDS:
                message_id += 1
            if segment.kind == SEG_CHUNK_HEADER:
                if segment.meta.get("chunk_size") == 0:
                    key: Tuple[int, Any] = (message_id, "terminator")
                    terminators.append(segment)
                    headers[key] = segment
                    order.append(key)
                else:
                    key = (message_id, segment.meta.get("chunk_index"))
                    headers[key] = segment
                    data.setdefault(key, [])
                    footers.setdefault(key, [])
                    order.append(key)
            elif segment.kind == SEG_CHUNK_DATA:
                key = (message_id, segment.meta.get("chunk_index"))
                data.setdefault(key, []).append(segment)
            elif segment.kind == SEG_CHUNK_FOOTER:
                key = (message_id, segment.meta.get("chunk_index"))
                footers.setdefault(key, []).append(segment)

        frames: List[ChunkFrame] = []
        for key in order:
            if key[1] == "terminator":
                frames.append(
                    ChunkFrame(
                        index=None,
                        header=headers[key],
                        data=(),
                        footer=(),
                        terminator=True,
                    )
                )
            else:
                frames.append(
                    ChunkFrame(
                        index=key[1],
                        header=headers[key],
                        data=tuple(data.get(key, [])),
                        footer=tuple(footers.get(key, [])),
                    )
                )
        frames.sort(
            key=lambda frame: frame.frame_range.start if frame.frame_range else 0
        )
        return frames

    def __repr__(self) -> str:
        return (
            f"<OffsetTrace segments={len(self.segments)} events={len(self.events)} "
            f"last_success_offset={self.last_success_offset}>"
        )


@dataclass(frozen=True)
class PacketizationReport:
    """Result of feeding one raw input through several chunking plans."""

    traces: Tuple[OffsetTrace, ...]
    canonical_segments: Tuple[Tuple[OffsetSegment, ...], ...]
    agree: bool
    merged_ranges: List[ByteRange]


class OffsetParser:
    """Small driver around :class:`h11.Connection` with offset recording enabled.

    Example::

        parser = OffsetParser()
        parser.feed(raw)
        for event in parser.events:
            record = parser.trace.events[parser.events.index(event)]

    The trace records are produced in the same order as the events returned by
    :meth:`Connection.next_event`, so ``parser.events[i]`` corresponds to
    ``parser.trace.events[i]``.
    """

    def __init__(
        self,
        role: Any = CLIENT,
        *,
        max_incomplete_event_size: int = 16 * 1024,
    ) -> None:
        from ._connection import Connection

        self.conn: "Connection" = Connection(
            role,
            max_incomplete_event_size=max_incomplete_event_size,
            record_offsets=True,
        )
        trace = self.conn.offset_trace
        assert trace is not None
        self.trace: OffsetTrace = trace
        self.events: List[Event] = []

    def feed(self, data: bytes) -> List[Event]:
        """Append one received chunk and drain all currently available events."""
        self.conn.receive_data(data)
        return self.drain()

    def feed_chunks(self, raw: bytes, chunk_size: int) -> List[Event]:
        """Feed ``raw`` in fixed-size slices of ``chunk_size`` bytes."""
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        produced: List[Event] = []
        for start in range(0, len(raw), chunk_size):
            produced.extend(self.feed(raw[start : start + chunk_size]))
        return produced

    def drain(self) -> List[Event]:
        """Call ``next_event`` until ``NEED_DATA``/``PAUSED`` or ConnectionClosed."""
        from ._connection import NEED_DATA, PAUSED

        produced: List[Event] = []
        while True:
            event = self.conn.next_event()
            if event in (NEED_DATA, PAUSED):
                break
            produced.append(event)  # type: ignore[arg-type]
            self.events.append(event)  # type: ignore[arg-type]
            if type(event) is ConnectionClosed:
                break
        return produced

    def finish_eof(self) -> List[Event]:
        """Signal end-of-file (``receive_data(b"")``) and drain."""
        self.conn.receive_data(b"")
        return self.drain()


def parse_response_offsets(
    raw: bytes,
    *,
    chunk_size: Optional[int] = None,
    chunks: Optional[Iterable[bytes]] = None,
    eof: bool = False,
    role: Any = CLIENT,
    max_incomplete_event_size: int = 16 * 1024,
) -> OffsetTrace:
    """Parse a complete raw response with offset recording.

    * With neither ``chunk_size`` nor ``chunks``, ``raw`` is fed in one call.
    * With ``chunk_size``, ``raw`` is fed in fixed slices.
    * With ``chunks``, the given iterable of byte chunks is used as the
      packetization.
    * ``eof=True`` additionally signals connection EOF (needed for
      HTTP/1.0 close-delimited bodies).

    Protocol errors propagate from ``next_event``; the failing exception has
    ``offset_boundary`` and ``offset_trace`` attributes, and the returned
    trace (also reachable via ``exc.offset_trace``) retains the last good
    boundary.
    """
    parser = OffsetParser(role, max_incomplete_event_size=max_incomplete_event_size)
    if chunks is not None:
        for chunk in chunks:
            parser.feed(chunk)
    elif chunk_size is not None:
        parser.feed_chunks(raw, chunk_size)
    else:
        parser.feed(raw)
    if eof:
        parser.finish_eof()
    return parser.trace


def merge_intervals(
    intervals: Iterable[Union[ByteRange, Tuple[int, int]]],
    *,
    adjacent: bool = True,
) -> List[ByteRange]:
    """Merge half-open intervals, returning sorted disjoint :class:`ByteRange` objects.

    Overlapping intervals are always merged; when ``adjacent`` is true
    (default), intervals that touch end-to-start (e.g. ``[0, 3)`` and
    ``[3, 5)``) are merged as well.
    """
    normalized: List[ByteRange] = []
    for interval in intervals:
        if isinstance(interval, ByteRange):
            normalized.append(interval)
        else:
            start, end = interval
            normalized.append(ByteRange(start, end))
    normalized.sort()

    merged: List[ByteRange] = []
    for span in normalized:
        if not merged:
            merged.append(span)
            continue
        last = merged[-1]
        should_merge = span.start < last.end or (adjacent and span.start == last.end)
        if should_merge:
            merged[-1] = ByteRange(last.start, max(last.end, span.end))
        else:
            merged.append(span)
    return merged


def merge_offset_traces(
    traces: Iterable[OffsetTrace], *, coalesce: bool = True
) -> List[ByteRange]:
    """Merge the attributed intervals of several packetization runs.

    By default each trace's segments are first coalesced across read-boundary
    fragmentation, then all resulting intervals are unioned.  Because
    offsets are stream-absolute, runs over the same input contribute identical
    canonical coordinates.
    """
    intervals: List[ByteRange] = []
    for trace in traces:
        segments = trace.coalesced_segments() if coalesce else trace.segments
        intervals.extend(segment.range for segment in segments)
    return merge_intervals(intervals)


def compare_packetizations(
    raw: bytes,
    plans: Iterable[Union[int, Iterable[bytes]]],
    *,
    eof: bool = False,
) -> PacketizationReport:
    """Run ``raw`` through each packetization plan and compare canonical maps.

    A plan is either a fixed chunk size (``int``) or an explicit iterable of
    byte chunks.  ``report.agree`` is true when coalesced segment lists (kind,
    correlation key and span) are identical across all plans.
    """
    traces: List[OffsetTrace] = []
    for plan in plans:
        parser = OffsetParser()
        if isinstance(plan, int):
            parser.feed_chunks(raw, plan)
        else:
            for chunk in plan:
                parser.feed(chunk)
        if eof:
            parser.finish_eof()
        traces.append(parser.trace)

    canonical = tuple(trace.coalesced_segments() for trace in traces)
    agree = all(
        _segment_signature(canonical[0]) == _segment_signature(other)
        for other in canonical[1:]
    )
    merged = merge_offset_traces(traces)
    return PacketizationReport(
        traces=tuple(traces),
        canonical_segments=canonical,
        agree=agree,
        merged_ranges=merged,
    )


def _segment_signature(segments: Sequence[OffsetSegment]) -> Tuple[Any, ...]:
    return tuple(
        (
            segment.kind,
            segment.range.start,
            segment.range.end,
            segment.meta.get("chunk_index"),
            segment.meta.get("chunk_size"),
        )
        for segment in segments
    )


def verify_attribution(
    raw: bytes,
    trace: OffsetTrace,
    events: Optional[Sequence[Event]] = None,
    *,
    strict: bool = False,
) -> AttributionReport:
    """Cross-check a trace against the retained raw bytes and parsed events.

    Checks:

    * segments tile ``[0, consumed)`` without gaps or overlaps and stay in
      bounds;
    * every ``Data`` event's primary range slices to exactly ``event.data``;
    * head blocks end at a header terminator;
    * chunk headers match the chunk grammar and their declared size matches
      the concatenated ``chunk_data`` intervals;
    * split ``chunk_footer`` intervals reassemble to ``b"\r\n"``.

    With ``strict=True`` any problem raises :class:`OffsetAttributionError`;
    otherwise an :class:`AttributionReport` is returned.
    """
    problems: List[str] = []

    previous_end = 0
    for segment in trace.segments:
        span = segment.range
        if span.start < 0 or span.end > len(raw):
            problems.append(f"{segment.kind} span {span} outside raw length {len(raw)}")
            continue
        if span.start != previous_end:
            problems.append(
                f"segment {segment.kind} span {span} does not continue at "
                f"offset {previous_end}"
            )
        previous_end = span.end

    if events is not None:
        for offset_event, event in zip(trace.events, events):
            if offset_event.seq >= len(trace.events):
                break
            if isinstance(event, Data):
                actual = offset_event.range.slice(raw)
                expected = bytes(event.data)
                if actual != expected:
                    problems.append(
                        f"Data event seq={offset_event.seq} range {offset_event.range} "
                        f"slices to {actual!r}, expected event.data {expected!r}"
                    )
            elif type(event) in (Response, Request):
                block = offset_event.range.slice(raw)
                if not (block.endswith(b"\r\n\r\n") or block.endswith(b"\n\n")):
                    problems.append(
                        f"{type(event).__name__} seq={offset_event.seq} head range "
                        f"{offset_event.range} does not end at header terminator"
                    )

    for frame in trace.chunk_frames():
        if frame.terminator:
            if frame.header is not None:
                header_bytes = frame.header.range.slice(raw)
                if _CHUNK_HEADER_RE.fullmatch(header_bytes) is None:
                    problems.append(
                        f"terminator chunk header {header_bytes!r} is not valid chunk framing"
                    )
                if frame.declared_size != 0:
                    problems.append("terminator chunk header has non-zero chunk size")
            continue

        if frame.header is None:
            problems.append(f"chunk frame index={frame.index} has no header")
            continue

        header_bytes = frame.header.range.slice(raw)
        if _CHUNK_HEADER_RE.fullmatch(header_bytes) is None:
            problems.append(f"chunk header {header_bytes!r} is not valid chunk framing")
        declared = frame.declared_size
        payload = frame.data_bytes(raw)
        if declared is not None and len(payload) != declared:
            problems.append(
                f"chunk index={frame.index} declares {declared} payload bytes but "
                f"attributed data intervals cover {len(payload)}"
            )
        footer = frame.footer_bytes(raw)
        if footer and footer != b"\r\n":
            problems.append(
                f"chunk index={frame.index} footer intervals reassemble to {footer!r}, "
                f"expected b'\\r\\n'"
            )

    report = AttributionReport(tuple(problems))
    if strict and problems:
        raise OffsetAttributionError(problems)
    return report
