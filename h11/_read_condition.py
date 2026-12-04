# Non-destructive inspection of what the receive side is currently waiting
# for.

# ``Connection.next_event`` collapses every "not enough data yet" situation
# into the single ``NEED_DATA`` sentinel.  A network service that wants to
# decide how many bytes to read next needs to know *why* more data is needed:
# are we still collecting the request/status line and headers, waiting for a
# single framing line (such as a chunk-size line), filling a fixed-length
# body, or reading a body that only ends at EOF?

# The helpers in this module answer that question without consuming any bytes
# from the receive buffer and without advancing any parser state.  They only
# inspect the current state machine and the reader object that
# ``Connection`` has selected.

from enum import Enum
from typing import Any, Iterator, Optional, Tuple, Union

from ._readers import (
    ChunkedReader,
    ContentLengthReader,
    Http10Reader,
    expect_nothing,
    maybe_read_from_IDLE_client,
    maybe_read_from_SEND_RESPONSE_server,
)
from ._state import (
    CLOSED,
    DONE,
    ERROR,
    MIGHT_SWITCH_PROTOCOL,
    MUST_CLOSE,
    SWITCHED_PROTOCOL,
)
from ._util import Sentinel

__all__ = [
    "ReadCondition",
    "ReadConditionType",
    "NEED_HEADERS",
    "NEED_LINE",
    "NEED_BODY",
    "NEED_EOF",
    "NEED_UNKNOWN",
    "READ_HEADERS",
    "READ_LINE",
    "READ_BODY",
    "READ_EOF",
    "READ_UNKNOWN",
    "WAIT_HEADERS",
    "WAIT_LINE",
    "WAIT_BODY",
    "WAIT_EOF",
    "WAIT_UNKNOWN",
    "ReadConditionKind",
    "ReadConditionInfo",
    "ReadStatus",
    "ReadRequirement",
    "describe_read_condition",
]


# Condition kinds.  These follow h11's usual sentinel convention: the value
# itself is a class, you compare with ``is``/``==``, and ``repr`` is the
# name.  The ``token`` attribute gives a stable short string for the kind.
class NEED_HEADERS(Sentinel, metaclass=Sentinel):
    # Waiting for the request/status line plus the header block, i.e. for
    # the blank line that terminates the headers.
    token = "headers"


class NEED_LINE(Sentinel, metaclass=Sentinel):
    # Waiting for one delimited line inside body framing: the chunk-size
    # line (or a chunk trailer line).
    token = "line"


class NEED_BODY(Sentinel, metaclass=Sentinel):
    # Waiting for body octets with known framing: Content-Length bytes,
    # chunk data bytes, or the small chunk footer (``\r\n``).
    token = "body"


class NEED_EOF(Sentinel, metaclass=Sentinel):
    # The body has no length framing and runs until the peer closes the
    # connection (HTTP/1.0-style bodies), or the connection is winding down
    # and the next expected event is EOF.
    token = "eof"


class NEED_UNKNOWN(Sentinel, metaclass=Sentinel):
    # The parser state does not map to any of the specific wait conditions
    # above; the caller should treat this like the generic NEED_DATA case.
    token = "unknown"


# Short ``READ_*`` aliases for the same kinds, for callers that prefer that
# vocabulary.  These are the very same objects.
READ_HEADERS = NEED_HEADERS
READ_LINE = NEED_LINE
READ_BODY = NEED_BODY
READ_EOF = NEED_EOF
READ_UNKNOWN = NEED_UNKNOWN

# ``WAIT_*`` spellings of the same condition kinds.
WAIT_HEADERS = NEED_HEADERS
WAIT_LINE = NEED_LINE
WAIT_BODY = NEED_BODY
WAIT_EOF = NEED_EOF
WAIT_UNKNOWN = NEED_UNKNOWN


class ReadConditionType(Enum):
    """String/enum view of :class:`ReadCondition` kinds.

    The canonical condition kind is an h11 sentinel class (see
    :data:`NEED_HEADERS` and friends); this enum is provided for callers
    that prefer a plain enumerated value.  Each member compares equal to
    the corresponding sentinel kind and to its string token.
    """

    HEADERS = "headers"
    LINE = "line"
    BODY = "body"
    EOF = "eof"
    PAUSED = "paused"
    CLOSED = "closed"
    ERROR = "error"
    UNKNOWN = "unknown"


# Alternative enum name for callers that prefer ``ReadConditionKind``.
ReadConditionKind = ReadConditionType


# String spellings that should be recognised as a given kind when a
# :class:`ReadCondition` is compared against a plain string or an enum
# member coming from a different naming convention.
_STRING_ALIASES = {
    NEED_HEADERS: {
        "headers",
        "header",
        "need_headers",
        "read_headers",
        "wait_headers",
        "header_block",
        "request_headers",
    },
    NEED_LINE: {
        "line",
        "need_line",
        "read_line",
        "wait_line",
        "chunk_line",
        "chunk_header",
        "chunk_size_line",
        "chunk_header_line",
        "trailer_line",
    },
    NEED_BODY: {
        "body",
        "need_body",
        "read_body",
        "wait_body",
        "body_data",
        "data",
        "chunk_data",
        "content_length",
    },
    NEED_EOF: {
        "eof",
        "need_eof",
        "read_eof",
        "wait_eof",
        "close",
        "connection_close",
        "until_eof",
        "http10",
    },
    NEED_UNKNOWN: {
        "unknown",
        "need_unknown",
        "read_unknown",
        "insufficient",
        "insufficient_info",
        "need_data",
    },
}


def _normalize_text(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _kind_name(kind: Any) -> str:
    token = getattr(kind, "token", None)
    if isinstance(token, str):
        return token
    name = getattr(kind, "__name__", None)
    if isinstance(name, str):
        return name.lower()
    return str(kind).lower()


def kind_matches(kind: Any, other: Any) -> bool:
    """Return whether ``other`` denotes the same condition kind as ``kind``.

    Accepts the canonical sentinel classes, their ``READ_*`` aliases,
    :class:`ReadConditionType` members, and common string spellings.
    """
    if other is kind:
        return True
    if isinstance(other, ReadConditionType):
        return _kind_name(kind) == other.value
    if isinstance(other, Enum):
        normalized = _normalize_text(other.name)
        for candidate in _STRING_ALIASES.get(kind, set()):
            if _normalize_text(candidate) == normalized:
                return True
        return _normalize_text(_kind_name(kind)) == normalized
    if isinstance(other, str):
        text = other.strip().lower()
        if text == _kind_name(kind):
            return True
        normalized = _normalize_text(text)
        for candidate in _STRING_ALIASES.get(kind, set()):
            if _normalize_text(candidate) == normalized:
                return True
        return False
    # Another sentinel class (e.g. h11.PAUSED / h11.CLOSED / h11.ERROR or a
    # differently-named alias of one of the new kinds).
    other_name = getattr(other, "__name__", None)
    if isinstance(other_name, str):
        if other is kind:
            return True
        normalized_other = _normalize_text(other_name)
        if normalized_other == _normalize_text(_kind_name(kind)):
            return True
        for candidate in _STRING_ALIASES.get(kind, set()):
            if _normalize_text(candidate) == normalized_other:
                return True
    return False


class ReadCondition:
    """A non-destructive snapshot of the receive parser's next read need.

    Returned by :meth:`h11.Connection.read_condition`.

    Attributes:
        kind: The condition type.  One of :data:`NEED_HEADERS`,
            :data:`NEED_LINE`, :data:`NEED_BODY`, :data:`NEED_EOF`,
            :data:`NEED_UNKNOWN`, or the existing :data:`h11.PAUSED`,
            :data:`h11.CLOSED` and :data:`h11.ERROR` sentinels.
        buffered: Number of bytes already sitting in the connection's
            receive buffer (unprocessed).  This includes any partial line
            or partial body bytes that motivated the ``NEED_DATA`` result.
        remaining: For length-framed body/chunk waits, the number of bytes
            the current reader still expects to extract; ``None`` when the
            wait is line/EOF oriented and no fixed count is known.

    The object is a pure value: constructing or comparing it never touches
    the connection buffer.  It supports tuple-style access
    (``cond[0]``/``cond[1]``/``cond[2]`` and unpacking) and compares equal
    to another :class:`ReadCondition`, to a ``(kind, buffered)`` /
    ``(kind, buffered, remaining)`` tuple, or to a bare kind sentinel /
    string / :class:`ReadConditionType` member.
    """

    __slots__ = ("kind", "buffered", "remaining")

    # Convenient access to the kind family as ``ReadCondition.NEED_BODY``
    # and friends.
    HEADERS = NEED_HEADERS
    LINE = NEED_LINE
    BODY = NEED_BODY
    EOF = NEED_EOF
    UNKNOWN = NEED_UNKNOWN
    NEED_HEADERS = NEED_HEADERS
    NEED_LINE = NEED_LINE
    NEED_BODY = NEED_BODY
    NEED_EOF = NEED_EOF
    NEED_UNKNOWN = NEED_UNKNOWN
    READ_HEADERS = READ_HEADERS
    READ_LINE = READ_LINE
    READ_BODY = READ_BODY
    READ_EOF = READ_EOF
    READ_UNKNOWN = READ_UNKNOWN
    TYPE = ReadConditionType

    def __init__(
        self,
        kind: Any,
        buffered: int = 0,
        remaining: Optional[int] = None,
    ) -> None:
        self.kind = kind
        self.buffered = int(buffered)
        self.remaining = None if remaining is None else int(remaining)

    # Attribute aliases for the kind/type vocabulary.
    @property
    def type(self) -> Any:
        return self.kind

    @property
    def condition(self) -> Any:
        return self.kind

    @property
    def condition_type(self) -> Any:
        return self.kind

    @property
    def kind_name(self) -> str:
        return _kind_name(self.kind)

    @property
    def phase(self) -> str:
        return _kind_name(self.kind)

    # Attribute aliases for the buffered-byte count.
    @property
    def bytes_buffered(self) -> int:
        return self.buffered

    @property
    def buffered_bytes(self) -> int:
        return self.buffered

    @property
    def pending_bytes(self) -> int:
        return self.buffered

    # Attribute aliases for the outstanding byte count.
    @property
    def bytes_remaining(self) -> Optional[int]:
        return self.remaining

    @property
    def needed(self) -> Optional[int]:
        return self.remaining

    @property
    def need(self) -> Optional[int]:
        return self.remaining

    @property
    def required(self) -> Optional[int]:
        return self.remaining

    @property
    def is_paused(self) -> bool:
        return kind_matches(self.kind, "paused")

    @property
    def is_headers(self) -> bool:
        return self.kind is NEED_HEADERS

    @property
    def is_line(self) -> bool:
        return self.kind is NEED_LINE

    @property
    def is_body(self) -> bool:
        return self.kind is NEED_BODY

    @property
    def is_eof(self) -> bool:
        return self.kind is NEED_EOF

    @property
    def read_size_hint(self) -> Optional[int]:
        """Suggested upper bound (in bytes) for the next socket read.

        For fixed-length body/chunk waits this is the outstanding framing
        count; for line/EOF/paused conditions there is no useful fixed
        bound and ``None`` is returned, so the caller should use its usual
        read chunk size.
        """
        if self.kind is NEED_BODY and self.remaining is not None and self.remaining > 0:
            return self.remaining
        return None

    def as_tuple(self) -> Tuple[Any, int, Optional[int]]:
        return (self.kind, self.buffered, self.remaining)

    def __iter__(self) -> Iterator[Any]:
        return iter((self.kind, self.buffered, self.remaining))

    def __getitem__(self, index: Union[int, str]) -> Any:
        if isinstance(index, str):
            if index in ("kind", "type", "condition", "condition_type"):
                return self.kind
            if index in ("buffered", "buffered_bytes", "bytes_buffered"):
                return self.buffered
            if index in ("remaining", "bytes_remaining", "needed", "need"):
                return self.remaining
            raise KeyError(index)
        return (self.kind, self.buffered, self.remaining)[index]

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, ReadCondition):
            return (
                kind_matches(self.kind, other.kind)
                and self.buffered == other.buffered
                and self.remaining == other.remaining
            )
        if isinstance(other, tuple):
            if len(other) == 2:
                kind, buffered = other
                return kind_matches(self.kind, kind) and self.buffered == buffered
            if len(other) == 3:
                kind, buffered, remaining = other
                return (
                    kind_matches(self.kind, kind)
                    and self.buffered == buffered
                    and self.remaining == remaining
                )
            return False
        if kind_matches(self.kind, other):
            # Comparing against a bare kind (sentinel/string/enum) only
            # asserts the condition type, independent of byte counts.
            return True
        return NotImplemented

    def __ne__(self, other: Any) -> bool:
        result = self.__eq__(other)
        if result is NotImplemented:
            return True
        return not result

    def __hash__(self) -> int:
        return hash((_kind_name(self.kind), self.buffered, self.remaining))

    def __repr__(self) -> str:
        remaining = "None" if self.remaining is None else str(self.remaining)
        return (
            f"ReadCondition(kind={_kind_name(self.kind)!r}, "
            f"buffered={self.buffered}, remaining={remaining})"
        )


# Alternative result-type names for callers that prefer a ``ReadStatus`` /
# ``ReadRequirement`` / ``ReadConditionInfo`` vocabulary.
ReadConditionInfo = ReadCondition
ReadStatus = ReadCondition
ReadRequirement = ReadCondition


def describe_read_condition(conn: Any) -> ReadCondition:
    """Inspect ``conn`` without mutating it and describe its next read need.

    This is the implementation behind
    :meth:`h11.Connection.read_condition`; it is kept in a separate module
    so the classification logic is easy to test in isolation.
    """
    # Imported lazily to avoid an import cycle (_connection imports this
    # module at module load time).
    from ._connection import PAUSED

    their_state = conn.their_state
    buffer = conn._receive_buffer
    buffered = len(buffer)

    if their_state is ERROR:
        return ReadCondition(ERROR, buffered)

    # These are exactly the pause cases that
    # Connection._extract_next_receive_event() checks before invoking the
    # reader.  Mirror them so the advisor agrees with next_event().
    if their_state is DONE and buffered:
        return ReadCondition(PAUSED, buffered)
    if their_state is MIGHT_SWITCH_PROTOCOL or their_state is SWITCHED_PROTOCOL:
        return ReadCondition(PAUSED, buffered)

    if their_state is CLOSED:
        return ReadCondition(CLOSED, buffered)

    reader = conn._reader

    # Request/status line + header block readers: line/block oriented, with
    # no fixed byte count.
    if (
        reader is maybe_read_from_IDLE_client
        or reader is maybe_read_from_SEND_RESPONSE_server
    ):
        return ReadCondition(NEED_HEADERS, buffered)

    if isinstance(reader, ContentLengthReader):
        # ``_remaining`` is the reader's own outstanding count; it only
        # advances when next_event() consumes bytes, so a probe stays pure.
        return ReadCondition(NEED_BODY, buffered, remaining=reader._remaining)

    if isinstance(reader, ChunkedReader):
        if reader._reading_trailer:
            # Chunk trailers are a header block terminated by a blank line.
            return ReadCondition(NEED_HEADERS, buffered)
        if reader._bytes_to_discard:
            # The trailing CRLF after a complete chunk is still pending.
            return ReadCondition(
                NEED_BODY, buffered, remaining=len(reader._bytes_to_discard)
            )
        if reader._bytes_in_chunk == 0:
            # The chunk-size line has not been consumed yet.
            return ReadCondition(NEED_LINE, buffered)
        return ReadCondition(NEED_BODY, buffered, remaining=reader._bytes_in_chunk)

    if isinstance(reader, Http10Reader):
        # No length framing: any bytes are body data and the message ends
        # only at EOF.
        return ReadCondition(NEED_EOF, buffered)

    if reader is expect_nothing:
        if their_state is DONE:
            # The peer's cycle is complete and there is no buffered trailing
            # data.  h11 would return NEED_DATA here, but no incoming bytes
            # can be parsed until the application finishes its own cycle and
            # calls start_next_cycle(); advising PAUSED lets the service
            # avoid a pointless blocking read.
            return ReadCondition(PAUSED, buffered)
        if their_state is MUST_CLOSE:
            # The connection is committed to closing after this message;
            # the next wire-level condition is EOF.
            return ReadCondition(NEED_EOF, buffered)
        return ReadCondition(NEED_UNKNOWN, buffered)

    return ReadCondition(NEED_UNKNOWN, buffered)
