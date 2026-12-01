# This contains the main Connection class. Everything in h11 revolves around
# this.
from typing import (
    Any,
    Callable,
    cast,
    Dict,
    List,
    Optional,
    overload,
    Set,
    Tuple,
    Type,
    Union,
)

from ._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from ._headers import get_comma_header, has_expect_100_continue, set_comma_header
from ._readers import (
    ChunkedReader,
    ContentLengthReader,
    expect_nothing,
    Http10Reader,
    maybe_read_from_IDLE_client,
    maybe_read_from_SEND_RESPONSE_server,
    READERS,
    ReadersType,
)
from ._receivebuffer import ReceiveBuffer
from ._state import (
    _SWITCH_CONNECT,
    _SWITCH_UPGRADE,
    CLIENT,
    CLOSED,
    ConnectionState,
    DONE,
    ERROR,
    IDLE,
    MIGHT_SWITCH_PROTOCOL,
    MUST_CLOSE,
    SEND_BODY,
    SEND_RESPONSE,
    SERVER,
    SWITCHED_PROTOCOL,
)
from ._util import (  # Import the internal things we need
    LocalProtocolError,
    RemoteProtocolError,
    Sentinel,
)
from ._version import __version__
from ._writers import (
    ChunkedWriter,
    ContentLengthWriter,
    Http10Writer,
    write_any_response,
    write_request,
    WRITERS,
    WritersType,
)

# Everything in __all__ gets re-exported as part of the h11 public API.
__all__ = [
    "Connection",
    "ConnectionSnapshot",
    "ConnectionSnapshotError",
    "NEED_DATA",
    "PAUSED",
    "RESUME_READING_BODY",
    "RESUME_READING_CHUNK",
    "RESUME_POINTS",
    "RESUME_SENDING_BODY",
    "RESUME_UPGRADE_PROPOSED",
    "RESUME_WAITING_FOR_RESPONSE",
    "SNAPSHOT_FORMAT",
    "SNAPSHOT_FORMAT_VERSION",
    "SNAPSHOT_REPRESENTATION_VERSION",
    "SNAPSHOT_VERSION",
    "SnapshotError",
    "UnsupportedSnapshotState",
]


class NEED_DATA(Sentinel, metaclass=Sentinel):
    pass


class PAUSED(Sentinel, metaclass=Sentinel):
    pass


# Snapshots are intended to be a stable data format, independent of the
# internal Python objects used to implement a Connection. Bump this whenever
# the meaning or layout of the serialized data changes.
SNAPSHOT_VERSION = 1
SNAPSHOT_REPRESENTATION_VERSION = 1
SNAPSHOT_FORMAT_VERSION = SNAPSHOT_VERSION
SNAPSHOT_FORMAT = "h11.Connection"
_SNAPSHOT_VERSION_VALUE = SNAPSHOT_VERSION
_SNAPSHOT_REPRESENTATION_VERSION_VALUE = SNAPSHOT_REPRESENTATION_VERSION

# The named points at which a connection snapshot is known to be resumable.
RESUME_WAITING_FOR_RESPONSE = "waiting_for_response"
RESUME_READING_CHUNK = "reading_chunk"
RESUME_UPGRADE_PROPOSED = "upgrade_proposed"
# Additional safe, but less specific, points.
RESUME_READING_BODY = "reading_body"
RESUME_SENDING_BODY = "sending_body"
RESUME_IDLE = "idle"
RESUME_DONE = "done"
RESUME_OTHER = "other"

# Backwards/forwards friendly aliases for the three points that are part of
# the documented snapshot contract.
SNAPSHOT_RESUME_WAITING_FOR_RESPONSE = RESUME_WAITING_FOR_RESPONSE
SNAPSHOT_RESUME_READING_CHUNK = RESUME_READING_CHUNK
SNAPSHOT_RESUME_UPGRADE_PROPOSED = RESUME_UPGRADE_PROPOSED

RESUME_POINTS = (
    RESUME_WAITING_FOR_RESPONSE,
    RESUME_READING_CHUNK,
    RESUME_UPGRADE_PROPOSED,
)
_RESUME_POINTS_VALUE = RESUME_POINTS

_SUPPORTED_RESUME_POINTS = frozenset(
    [
        RESUME_WAITING_FOR_RESPONSE,
        RESUME_READING_CHUNK,
        RESUME_UPGRADE_PROPOSED,
        RESUME_READING_BODY,
        RESUME_SENDING_BODY,
        RESUME_IDLE,
        RESUME_DONE,
        RESUME_OTHER,
    ]
)


class ConnectionSnapshotError(LocalProtocolError, ValueError):
    """A connection snapshot is malformed, incompatible, or not resumable.

    This inherits from both :exc:`LocalProtocolError` (because a snapshot is
    local state, not peer input) and :exc:`ValueError` (because callers often
    treat invalid snapshot data as a value error).
    """


# Short aliases that are convenient for callers.
SnapshotError = ConnectionSnapshotError
UnsupportedSnapshotState = ConnectionSnapshotError


class ConnectionSnapshot(Dict[str, Any]):
    """A versioned snapshot mapping returned by :meth:`Connection.snapshot`.

    It behaves exactly like the underlying data dictionary (and is therefore
    easy to pickle or enqueue for another worker), with a few read-only
    convenience attributes.
    """

    VERSION = SNAPSHOT_VERSION
    FORMAT_VERSION = SNAPSHOT_FORMAT_VERSION
    REPRESENTATION_VERSION = SNAPSHOT_REPRESENTATION_VERSION

    @property
    def version(self) -> int:
        return cast(int, self["version"])

    @property
    def role(self) -> str:
        return cast(str, self["our_role"])

    @property
    def resume_point(self) -> str:
        return cast(str, self["resume_point"])


_ROLES: Tuple[Type[Sentinel], ...] = (CLIENT, SERVER)
_ROLE_BY_NAME: Dict[str, Type[Sentinel]] = {role.__name__: role for role in _ROLES}
_STATE_VALUES: Tuple[Type[Sentinel], ...] = (
    IDLE,
    SEND_RESPONSE,
    SEND_BODY,
    DONE,
    MUST_CLOSE,
    CLOSED,
    ERROR,
    MIGHT_SWITCH_PROTOCOL,
    SWITCHED_PROTOCOL,
)
_STATE_BY_NAME: Dict[str, Type[Sentinel]] = {
    state.__name__: state for state in _STATE_VALUES
}
_SWITCH_VALUES: Tuple[Type[Sentinel], ...] = (_SWITCH_UPGRADE, _SWITCH_CONNECT)
_SWITCH_BY_NAME: Dict[str, Type[Sentinel]] = {
    switch.__name__: switch for switch in _SWITCH_VALUES
}

_READER_FUNCTIONS: Dict[str, Callable[..., Any]] = {
    maybe_read_from_IDLE_client.__name__: maybe_read_from_IDLE_client,
    maybe_read_from_SEND_RESPONSE_server.__name__: maybe_read_from_SEND_RESPONSE_server,
    expect_nothing.__name__: expect_nothing,
}
_WRITER_FUNCTIONS: Dict[str, Callable[..., Any]] = {
    write_request.__name__: write_request,
    write_any_response.__name__: write_any_response,
}


def _coerce_role(value: Any, *, field: str) -> Type[Sentinel]:
    if value is CLIENT or value is SERVER:
        return cast(Type[Sentinel], value)
    if isinstance(value, str):
        try:
            return _ROLE_BY_NAME[value.upper()]
        except KeyError:
            pass
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unknown {} {!r}".format(field, value)
    )


def _coerce_state(value: Any, *, field: str) -> Type[Sentinel]:
    for state in _STATE_VALUES:
        if value is state:
            return state
    if isinstance(value, str):
        try:
            return _STATE_BY_NAME[value.upper()]
        except KeyError:
            pass
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unknown {} {!r}".format(field, value)
    )


def _coerce_switch(value: Any) -> Type[Sentinel]:
    for switch in _SWITCH_VALUES:
        if value is switch:
            return switch
    if isinstance(value, str):
        try:
            return _SWITCH_BY_NAME[value.upper()]
        except KeyError:
            pass
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unknown protocol switch proposal {!r}".format(
            value
        )
    )


def _coerce_bytes_or_none(value: Any, *, field: str) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            return value.encode("ascii")
        except UnicodeEncodeError:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: {} is not ASCII".format(field)
            ) from None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ConnectionSnapshotError(
        "invalid connection snapshot: {} must be bytes or None".format(field)
    )


def _state_from_key(key: Any) -> Optional[Type[Sentinel]]:
    if key is CLIENT or key is SERVER:
        return cast(Type[Sentinel], key)
    if isinstance(key, str):
        try:
            return _ROLE_BY_NAME[key.upper()]
        except KeyError:
            pass
    return None


def _snapshot_reader(reader: Optional[Callable[..., Any]]) -> Any:
    if reader is None:
        return None
    if type(reader) is ContentLengthReader:
        reader = cast(ContentLengthReader, reader)
        return {
            "type": "ContentLengthReader",
            "length": reader._length,
            "remaining": reader._remaining,
        }
    if type(reader) is ChunkedReader:
        reader = cast(ChunkedReader, reader)
        return {
            "type": "ChunkedReader",
            "bytes_in_chunk": reader._bytes_in_chunk,
            "bytes_to_discard": bytes(reader._bytes_to_discard),
            "reading_trailer": reader._reading_trailer,
        }
    if type(reader) is Http10Reader:
        return {"type": "Http10Reader"}
    name = getattr(reader, "__name__", None)
    if name in _READER_FUNCTIONS:
        return {"type": "function", "name": name}
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unsupported reader {!r}".format(reader)
    )


def _snapshot_writer(writer: Optional[Callable[..., Any]]) -> Any:
    if writer is None:
        return None
    if type(writer) is ContentLengthWriter:
        writer = cast(ContentLengthWriter, writer)
        return {"type": "ContentLengthWriter", "length": writer._length}
    if type(writer) is ChunkedWriter:
        return {"type": "ChunkedWriter"}
    if type(writer) is Http10Writer:
        return {"type": "Http10Writer"}
    name = getattr(writer, "__name__", None)
    if name in _WRITER_FUNCTIONS:
        return {"type": "function", "name": name}
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unsupported writer {!r}".format(writer)
    )


def _restore_reader(spec: Any) -> Optional[Callable[..., Any]]:
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: reader must be a mapping or None"
        )
    kind = spec.get("type")
    if kind == "ContentLengthReader":
        try:
            length = spec["length"]
            remaining = spec["remaining"]
        except KeyError as exc:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: ContentLengthReader missing {}".format(
                    exc.args[0]
                )
            ) from None
        if not isinstance(length, int) or not isinstance(remaining, int):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: ContentLengthReader progress must be integers"
            )
        if remaining < 0 or remaining > length:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid ContentLengthReader progress"
            )
        reader = ContentLengthReader(length)
        reader._remaining = remaining
        return reader
    if kind == "ChunkedReader":
        try:
            bytes_in_chunk = spec["bytes_in_chunk"]
            bytes_to_discard = spec["bytes_to_discard"]
            reading_trailer = spec["reading_trailer"]
        except KeyError as exc:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: ChunkedReader missing {}".format(
                    exc.args[0]
                )
            ) from None
        if not isinstance(bytes_in_chunk, int) or bytes_in_chunk < 0:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid ChunkedReader chunk progress"
            )
        if not isinstance(bytes_to_discard, (bytes, bytearray, memoryview)):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid ChunkedReader footer"
            )
        if not isinstance(reading_trailer, bool):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid ChunkedReader trailer flag"
            )
        reader = ChunkedReader()
        reader._bytes_in_chunk = bytes_in_chunk
        reader._bytes_to_discard = bytes(bytes_to_discard)
        reader._reading_trailer = reading_trailer
        return reader
    if kind == "Http10Reader":
        return Http10Reader()
    if kind == "function":
        name = spec.get("name")
        if name in _READER_FUNCTIONS:
            return _READER_FUNCTIONS[cast(str, name)]
        raise ConnectionSnapshotError(
            "invalid connection snapshot: unknown reader function {!r}".format(name)
        )
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unsupported reader type {!r}".format(kind)
    )


def _restore_writer(spec: Any) -> Optional[Callable[..., Any]]:
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: writer must be a mapping or None"
        )
    kind = spec.get("type")
    if kind == "ContentLengthWriter":
        length = spec.get("length")
        if not isinstance(length, int) or length < 0:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid ContentLengthWriter progress"
            )
        return ContentLengthWriter(length)
    if kind == "ChunkedWriter":
        return ChunkedWriter()
    if kind == "Http10Writer":
        return Http10Writer()
    if kind == "function":
        name = spec.get("name")
        if name in _WRITER_FUNCTIONS:
            return _WRITER_FUNCTIONS[cast(str, name)]
        raise ConnectionSnapshotError(
            "invalid connection snapshot: unknown writer function {!r}".format(name)
        )
    raise ConnectionSnapshotError(
        "invalid connection snapshot: unsupported writer type {!r}".format(kind)
    )


def _default_reader(
    their_role: Type[Sentinel], state: Type[Sentinel]
) -> Optional[Callable[..., Any]]:
    if state is MIGHT_SWITCH_PROTOCOL:
        return None
    reader = READERS.get((their_role, state))
    if callable(reader) and not isinstance(reader, dict):
        return cast(Callable[..., Any], reader)
    raise ConnectionSnapshotError(
        "invalid connection snapshot: reader is required when their state is {}".format(
            state.__name__
        )
    )


def _default_writer(
    our_role: Type[Sentinel], state: Type[Sentinel]
) -> Optional[Callable[..., Any]]:
    if state in (DONE, MUST_CLOSE, MIGHT_SWITCH_PROTOCOL):
        return None
    writer = WRITERS.get((our_role, state))
    if callable(writer):
        return cast(Callable[..., Any], writer)
    raise ConnectionSnapshotError(
        "invalid connection snapshot: writer is required when our state is {}".format(
            state.__name__
        )
    )


def _parse_snapshot(snapshot: Any) -> Dict[str, Any]:
    """Validate and normalize a serialized connection snapshot.

    All validation happens here, before an existing Connection is touched, so
    a rejected restore leaves the target connection unchanged.
    """
    if not isinstance(snapshot, dict):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: expected a mapping, got {}".format(
                type(snapshot).__name__
            )
        )

    snapshot_format = snapshot.get("format")
    if snapshot_format is not None and snapshot_format != SNAPSHOT_FORMAT:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: unknown format {!r}".format(snapshot_format)
        )

    version_keys = (
        "version",
        "snapshot_version",
        "representation_version",
        "format_version",
        "repr_version",
        "schema_version",
    )
    versions = [(key, snapshot[key]) for key in version_keys if key in snapshot]
    if not versions:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: missing representation version"
        )
    for key, version in versions:
        if type(version) is not int or version != SNAPSHOT_VERSION:
            raise ConnectionSnapshotError(
                "unsupported connection snapshot {} {!r} (expected {})".format(
                    key, version, SNAPSHOT_VERSION
                )
            )

    role_values = []
    for key in ("our_role", "role"):
        if key in snapshot:
            role_values.append(_coerce_role(snapshot[key], field=key))
    if not role_values:
        raise ConnectionSnapshotError("invalid connection snapshot: missing our_role")
    our_role = role_values[0]
    if any(role is not our_role for role in role_values[1:]):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: role fields disagree"
        )
    their_role = SERVER if our_role is CLIENT else CLIENT

    raw_states = snapshot.get("states")
    if raw_states is None:
        if "our_state" not in snapshot or "their_state" not in snapshot:
            raise ConnectionSnapshotError("invalid connection snapshot: missing states")
        raw_states = {
            our_role: snapshot["our_state"],
            their_role: snapshot["their_state"],
        }
    if not isinstance(raw_states, dict):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: states must be a mapping"
        )

    states: Dict[Type[Sentinel], Type[Sentinel]] = {}
    for key, value in raw_states.items():
        state_role = _state_from_key(key)
        if state_role is None:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: unknown state role {!r}".format(key)
            )
        if state_role in states:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: duplicate state for {}".format(
                    state_role.__name__
                )
            )
        states[state_role] = _coerce_state(
            value, field="state for " + state_role.__name__
        )
    if CLIENT not in states or SERVER not in states or len(states) != 2:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: both CLIENT and SERVER states are required"
        )

    # Cross-check the convenience our_state/their_state fields if present.
    if (
        "our_state" in snapshot
        and _coerce_state(snapshot["our_state"], field="our_state")
        is not states[our_role]
    ):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: our_state disagrees with states"
        )
    if (
        "their_state" in snapshot
        and _coerce_state(snapshot["their_state"], field="their_state")
        is not states[their_role]
    ):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: their_state disagrees with states"
        )

    for role, state in states.items():
        if state in (ERROR, CLOSED, SWITCHED_PROTOCOL):
            raise ConnectionSnapshotError(
                "unsupported connection snapshot state: {} is {}".format(
                    role.__name__, state.__name__
                )
            )

    resume_point = snapshot.get("resume_point", RESUME_OTHER)
    if resume_point not in _SUPPORTED_RESUME_POINTS:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: unsupported resume point {!r}".format(
                resume_point
            )
        )

    pending_raw = snapshot.get("pending_switch_proposals", [])
    if isinstance(pending_raw, (str, bytes)):
        pending_raw = [pending_raw]
    if not isinstance(pending_raw, (list, tuple, set, frozenset)):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: pending_switch_proposals must be a sequence"
        )
    pending_switch_proposals: Set[Type[Sentinel]] = set()
    for item in pending_raw:
        if isinstance(item, bytes):
            try:
                item = item.decode("ascii")
            except UnicodeDecodeError:
                raise ConnectionSnapshotError(
                    "invalid connection snapshot: non-ASCII switch proposal"
                ) from None
        pending_switch_proposals.add(_coerce_switch(item))

    buffer_data: bytes
    trailing_closed = False
    if "receive_buffer" in snapshot:
        parsed_buffer = _coerce_bytes_or_none(
            snapshot["receive_buffer"], field="receive_buffer"
        )
        assert parsed_buffer is not None
        buffer_data = parsed_buffer
    elif "receive_buffer_hex" in snapshot:
        try:
            buffer_data = bytes.fromhex(snapshot["receive_buffer_hex"])
        except (TypeError, ValueError):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: malformed receive_buffer_hex"
            ) from None
    elif "trailing_data" in snapshot:
        trailing_data = snapshot["trailing_data"]
        if not isinstance(trailing_data, (tuple, list)) or len(trailing_data) != 2:
            raise ConnectionSnapshotError(
                "invalid connection snapshot: malformed trailing_data"
            )
        parsed_buffer = _coerce_bytes_or_none(
            trailing_data[0], field="trailing_data bytes"
        )
        assert parsed_buffer is not None
        buffer_data = parsed_buffer
        if not isinstance(trailing_data[1], bool):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: malformed trailing_data close flag"
            )
        trailing_closed = trailing_data[1]
    else:
        buffer_data = b""

    search = snapshot.get("receive_buffer_search", {})
    if not isinstance(search, dict):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: receive_buffer_search must be a mapping"
        )
    next_line_search = search.get("next_line", search.get("next_line_search", 0))
    multiple_lines_search = search.get(
        "multiple_lines", search.get("multiple_lines_search", 0)
    )
    for name, value in (
        ("next_line_search", next_line_search),
        ("multiple_lines_search", multiple_lines_search),
    ):
        if type(value) is not int or value < 0 or value > len(buffer_data):
            raise ConnectionSnapshotError(
                "invalid connection snapshot: invalid {}".format(name)
            )

    receive_buffer_closed = snapshot.get("receive_buffer_closed", trailing_closed)
    if not isinstance(receive_buffer_closed, bool):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: receive_buffer_closed must be a bool"
        )

    reader_spec = snapshot.get("reader", Ellipsis)
    if reader_spec is Ellipsis:
        reader = _default_reader(their_role, states[their_role])
    else:
        reader = _restore_reader(reader_spec)

    writer_spec = snapshot.get("writer", Ellipsis)
    if writer_spec is Ellipsis:
        writer = _default_writer(our_role, states[our_role])
    else:
        writer = _restore_writer(writer_spec)

    if reader is None and states[their_role] is not MIGHT_SWITCH_PROTOCOL:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: no reader for their state {}".format(
                states[their_role].__name__
            )
        )
    if writer is None and states[our_role] not in (
        DONE,
        MUST_CLOSE,
        MIGHT_SWITCH_PROTOCOL,
    ):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: no writer for our state {}".format(
                states[our_role].__name__
            )
        )

    keep_alive = snapshot.get("keep_alive", True)
    if not isinstance(keep_alive, bool):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: keep_alive must be a bool"
        )

    waiting_for_100 = snapshot.get("client_is_waiting_for_100_continue", False)
    if not isinstance(waiting_for_100, bool):
        raise ConnectionSnapshotError(
            "invalid connection snapshot: client_is_waiting_for_100_continue must be a bool"
        )

    max_size = snapshot.get(
        "max_incomplete_event_size", DEFAULT_MAX_INCOMPLETE_EVENT_SIZE
    )
    if type(max_size) is not int or max_size < 0:
        raise ConnectionSnapshotError(
            "invalid connection snapshot: invalid max_incomplete_event_size"
        )

    return {
        "role": our_role,
        "states": states,
        "reader": reader,
        "writer": writer,
        "receive_buffer": {
            "data": buffer_data,
            "next_line_search": next_line_search,
            "multiple_lines_search": multiple_lines_search,
        },
        "receive_buffer_closed": receive_buffer_closed,
        "pending_switch_proposals": pending_switch_proposals,
        "keep_alive": keep_alive,
        "their_http_version": _coerce_bytes_or_none(
            snapshot.get("their_http_version"), field="their_http_version"
        ),
        "request_method": _coerce_bytes_or_none(
            snapshot.get("request_method"), field="request_method"
        ),
        "client_is_waiting_for_100_continue": waiting_for_100,
        "max_incomplete_event_size": max_size,
    }


# If we ever have this much buffered without it making a complete parseable
# event, we error out. The only time we really buffer is when reading the
# request/response line + headers together, so this is effectively the limit on
# the size of that.
#
# Some precedents for defaults:
# - node.js: 80 * 1024
# - tomcat: 8 * 1024
# - IIS: 16 * 1024
# - Apache: <8 KiB per line>
DEFAULT_MAX_INCOMPLETE_EVENT_SIZE = 16 * 1024


# RFC 7230's rules for connection lifecycles:
# - If either side says they want to close the connection, then the connection
#   must close.
# - HTTP/1.1 defaults to keep-alive unless someone says Connection: close
# - HTTP/1.0 defaults to close unless both sides say Connection: keep-alive
#   (and even this is a mess -- e.g. if you're implementing a proxy then
#   sending Connection: keep-alive is forbidden).
#
# We simplify life by simply not supporting keep-alive with HTTP/1.0 peers. So
# our rule is:
# - If someone says Connection: close, we will close
# - If someone uses HTTP/1.0, we will close.
def _keep_alive(event: Union[Request, Response]) -> bool:
    connection = get_comma_header(event.headers, b"connection")
    if b"close" in connection:
        return False
    if getattr(event, "http_version", b"1.1") < b"1.1":
        return False
    return True


def _body_framing(
    request_method: bytes, event: Union[Request, Response]
) -> Tuple[str, Union[Tuple[()], Tuple[int]]]:
    # Called when we enter SEND_BODY to figure out framing information for
    # this body.
    #
    # These are the only two events that can trigger a SEND_BODY state:
    assert type(event) in (Request, Response)
    # Returns one of:
    #
    #    ("content-length", count)
    #    ("chunked", ())
    #    ("http/1.0", ())
    #
    # which are (lookup key, *args) for constructing body reader/writer
    # objects.
    #
    # Reference: https://tools.ietf.org/html/rfc7230#section-3.3.3
    #
    # Step 1: some responses always have an empty body, regardless of what the
    # headers say.
    if type(event) is Response:
        if (
            event.status_code in (204, 304)
            or request_method == b"HEAD"
            or (request_method == b"CONNECT" and 200 <= event.status_code < 300)
        ):
            return ("content-length", (0,))
        # Section 3.3.3 also lists another case -- responses with status_code
        # < 200. For us these are InformationalResponses, not Responses, so
        # they can't get into this function in the first place.
        assert event.status_code >= 200

    # Step 2: check for Transfer-Encoding (T-E beats C-L):
    transfer_encodings = get_comma_header(event.headers, b"transfer-encoding")
    if transfer_encodings:
        assert transfer_encodings == [b"chunked"]
        return ("chunked", ())

    # Step 3: check for Content-Length
    content_lengths = get_comma_header(event.headers, b"content-length")
    if content_lengths:
        return ("content-length", (int(content_lengths[0]),))

    # Step 4: no applicable headers; fallback/default depends on type
    if type(event) is Request:
        return ("content-length", (0,))
    else:
        return ("http/1.0", ())


################################################################
#
# The main Connection class
#
################################################################


class Connection:
    """An object encapsulating the state of an HTTP connection.

    Args:
        our_role: If you're implementing a client, pass :data:`h11.CLIENT`. If
            you're implementing a server, pass :data:`h11.SERVER`.

        max_incomplete_event_size (int):
            The maximum number of bytes we're willing to buffer of an
            incomplete event. In practice this mostly sets a limit on the
            maximum size of the request/response line + headers. If this is
            exceeded, then :meth:`next_event` will raise
            :exc:`RemoteProtocolError`.

    """

    # The snapshot format is versioned separately from the h11 release.
    SNAPSHOT_VERSION = _SNAPSHOT_VERSION_VALUE
    SNAPSHOT_FORMAT_VERSION = _SNAPSHOT_VERSION_VALUE
    SNAPSHOT_REPRESENTATION_VERSION = _SNAPSHOT_REPRESENTATION_VERSION_VALUE
    snapshot_version = _SNAPSHOT_VERSION_VALUE
    RESUME_POINTS = _RESUME_POINTS_VALUE

    def __init__(
        self,
        our_role: Type[Sentinel],
        max_incomplete_event_size: int = DEFAULT_MAX_INCOMPLETE_EVENT_SIZE,
    ) -> None:
        self._max_incomplete_event_size = max_incomplete_event_size
        # State and role tracking
        if our_role not in (CLIENT, SERVER):
            raise ValueError(f"expected CLIENT or SERVER, not {our_role!r}")
        self.our_role = our_role
        self.their_role: Type[Sentinel]
        if our_role is CLIENT:
            self.their_role = SERVER
        else:
            self.their_role = CLIENT
        self._cstate = ConnectionState()

        # Callables for converting data->events or vice-versa given the
        # current state
        self._writer = self._get_io_object(self.our_role, None, WRITERS)
        self._reader = self._get_io_object(self.their_role, None, READERS)

        # Holds any unprocessed received data
        self._receive_buffer = ReceiveBuffer()
        # If this is true, then it indicates that the incoming connection was
        # closed *after* the end of whatever's in self._receive_buffer:
        self._receive_buffer_closed = False

        # Extra bits of state that don't fit into the state machine.
        #
        # These two are only used to interpret framing headers for figuring
        # out how to read/write response bodies. their_http_version is also
        # made available as a convenient public API.
        self.their_http_version: Optional[bytes] = None
        self._request_method: Optional[bytes] = None
        # This is pure flow-control and doesn't at all affect the set of legal
        # transitions, so no need to bother ConnectionState with it:
        self.client_is_waiting_for_100_continue = False

    @property
    def resume_point(self) -> str:
        """The named point at which this connection can currently be saved.

        The three points that are explicitly part of the snapshot contract are
        :data:`RESUME_WAITING_FOR_RESPONSE`, :data:`RESUME_READING_CHUNK`, and
        :data:`RESUME_UPGRADE_PROPOSED`. Other safe points use a less specific
        name.
        """
        states = self._cstate.states
        client_state = states[CLIENT]
        if client_state is MIGHT_SWITCH_PROTOCOL or (
            self._cstate.pending_switch_proposals and client_state in (DONE, MUST_CLOSE)
        ):
            return RESUME_UPGRADE_PROPOSED
        if self.their_state is SEND_BODY and type(self._reader) is ChunkedReader:
            reader = cast(ChunkedReader, self._reader)
            if (
                reader._bytes_in_chunk
                or reader._bytes_to_discard
                or reader._reading_trailer
            ):
                return RESUME_READING_CHUNK
        if self.their_state is SEND_RESPONSE:
            return RESUME_WAITING_FOR_RESPONSE
        if self.their_state is SEND_BODY:
            return RESUME_READING_BODY
        if self.our_state is SEND_BODY:
            return RESUME_SENDING_BODY
        if self.our_state is IDLE and self.their_state is IDLE:
            return RESUME_IDLE
        if self.our_state is DONE or self.their_state is DONE:
            return RESUME_DONE
        return RESUME_OTHER

    def snapshot(self) -> ConnectionSnapshot:
        """Return a versioned, detached snapshot of this connection.

        The snapshot contains all incremental state needed to resume parsing
        and writing, including body-reader/writer progress and unprocessed
        receive bytes. Continuing to use this :class:`Connection` after taking
        the snapshot does not modify the returned data.

        Raises:
            ConnectionSnapshotError: If this connection is in a state that
                cannot be resumed (notably ``ERROR``, ``CLOSED``, or
                ``SWITCHED_PROTOCOL``).
        """
        return self._snapshot()

    def _snapshot(self) -> ConnectionSnapshot:
        states = dict(self._cstate.states)
        for role, state in states.items():
            if state in (ERROR, CLOSED, SWITCHED_PROTOCOL):
                raise ConnectionSnapshotError(
                    "unsupported connection snapshot state: {} is {}".format(
                        role.__name__, state.__name__
                    )
                )
        if self._reader is None and self.their_state is not MIGHT_SWITCH_PROTOCOL:
            raise ConnectionSnapshotError(
                "unsupported connection snapshot: no reader for their state {}".format(
                    self.their_state.__name__
                )
            )

        buffer_snapshot = self._receive_buffer._snapshot()
        role_name = self.our_role.__name__
        state_names = {
            CLIENT.__name__: states[CLIENT].__name__,
            SERVER.__name__: states[SERVER].__name__,
        }
        return ConnectionSnapshot(
            {
                "format": SNAPSHOT_FORMAT,
                "version": SNAPSHOT_VERSION,
                "snapshot_version": SNAPSHOT_VERSION,
                "representation_version": SNAPSHOT_REPRESENTATION_VERSION,
                "format_version": SNAPSHOT_FORMAT_VERSION,
                "repr_version": SNAPSHOT_REPRESENTATION_VERSION,
                "h11_version": __version__,
                "our_role": role_name,
                "role": role_name,
                "states": state_names,
                "states_by_role": {
                    "client": state_names[CLIENT.__name__],
                    "server": state_names[SERVER.__name__],
                },
                "our_state": state_names[role_name],
                "their_state": state_names[self.their_role.__name__],
                "resume_point": self.resume_point,
                "max_incomplete_event_size": self._max_incomplete_event_size,
                "receive_buffer": buffer_snapshot["data"],
                "receive_buffer_hex": buffer_snapshot["data"].hex(),
                "receive_buffer_search": {
                    "next_line": buffer_snapshot["next_line_search"],
                    "multiple_lines": buffer_snapshot["multiple_lines_search"],
                },
                "receive_buffer_closed": self._receive_buffer_closed,
                "trailing_data": (
                    buffer_snapshot["data"],
                    self._receive_buffer_closed,
                ),
                "keep_alive": self._cstate.keep_alive,
                "pending_switch_proposals": sorted(
                    switch.__name__ for switch in self._cstate.pending_switch_proposals
                ),
                "their_http_version": self.their_http_version,
                "request_method": self._request_method,
                "client_is_waiting_for_100_continue": self.client_is_waiting_for_100_continue,
                "reader": _snapshot_reader(self._reader),
                "writer": _snapshot_writer(self._writer),
            }
        )

    def _apply_snapshot(self, parsed: Dict[str, Any]) -> None:
        self.our_role = parsed["role"]
        self.their_role = SERVER if self.our_role is CLIENT else CLIENT
        self._max_incomplete_event_size = parsed["max_incomplete_event_size"]
        self._cstate.states = dict(parsed["states"])
        self._cstate.keep_alive = parsed["keep_alive"]
        self._cstate.pending_switch_proposals = set(parsed["pending_switch_proposals"])
        self._receive_buffer = ReceiveBuffer._from_snapshot(parsed["receive_buffer"])
        self._receive_buffer_closed = parsed["receive_buffer_closed"]
        self.their_http_version = parsed["their_http_version"]
        self._request_method = parsed["request_method"]
        self.client_is_waiting_for_100_continue = parsed[
            "client_is_waiting_for_100_continue"
        ]
        self._reader = parsed["reader"]
        self._writer = parsed["writer"]

    @classmethod
    def from_snapshot(
        cls,
        snapshot: Dict[str, Any],
        our_role: Optional[Type[Sentinel]] = None,
    ) -> "Connection":
        """Build a new :class:`Connection` from :meth:`snapshot` output.

        ``our_role`` is optional; if supplied it must match the role recorded
        in the snapshot. The snapshot itself is never modified or retained,
        so the restored connection and the snapshot have independent state.
        """
        parsed = _parse_snapshot(snapshot)
        if our_role is not None:
            expected_role = _coerce_role(our_role, field="our_role")
            if expected_role is not parsed["role"]:
                raise ConnectionSnapshotError(
                    "connection snapshot role is {}, not {}".format(
                        parsed["role"].__name__, expected_role.__name__
                    )
                )
        conn = cls(parsed["role"], parsed["max_incomplete_event_size"])
        conn._apply_snapshot(parsed)
        return conn

    def restore_snapshot(
        self, snapshot: Any = None, our_role: Optional[Type[Sentinel]] = None
    ) -> "Connection":
        """Restore this connection from :meth:`snapshot` output.

        This can also be called on the class as
        ``Connection.restore_snapshot(snapshot)``, in which case it returns a
        newly allocated connection. For an instance, the snapshot role must
        match :attr:`our_role`. All validation is completed before any state
        is changed, so a failed restore leaves this object untouched.
        """
        if snapshot is None:
            # Support Connection.restore_snapshot(snapshot) as a shorthand for
            # Connection.from_snapshot(snapshot).
            return Connection.from_snapshot(cast(Any, self), our_role=our_role)

        parsed = _parse_snapshot(snapshot)
        if parsed["role"] is not self.our_role:
            raise ConnectionSnapshotError(
                "connection snapshot role is {}, but this connection is {}".format(
                    parsed["role"].__name__, self.our_role.__name__
                )
            )
        if our_role is not None:
            expected_role = _coerce_role(our_role, field="our_role")
            if expected_role is not parsed["role"]:
                raise ConnectionSnapshotError(
                    "connection snapshot role is {}, not {}".format(
                        parsed["role"].__name__, expected_role.__name__
                    )
                )
        self._apply_snapshot(parsed)
        return self

    # Convenient spelling variants. They all use the same versioned snapshot.
    def save_snapshot(self) -> ConnectionSnapshot:
        return self.snapshot()

    def to_snapshot(self) -> ConnectionSnapshot:
        return self.snapshot()

    def load_snapshot(
        self,
        snapshot: Any = None,
        our_role: Optional[Type[Sentinel]] = None,
    ) -> "Connection":
        if snapshot is None:
            return Connection.from_snapshot(cast(Any, self), our_role=our_role)
        return self.restore_snapshot(snapshot, our_role=our_role)

    def restore(
        self,
        snapshot: Any = None,
        our_role: Optional[Type[Sentinel]] = None,
    ) -> "Connection":
        return self.restore_snapshot(snapshot, our_role=our_role)

    def to_dict(self) -> ConnectionSnapshot:
        return self.snapshot()

    @classmethod
    def load(
        cls,
        snapshot: Dict[str, Any],
        our_role: Optional[Type[Sentinel]] = None,
    ) -> "Connection":
        return cls.from_snapshot(snapshot, our_role=our_role)

    @classmethod
    def from_dict(
        cls,
        snapshot: Dict[str, Any],
        our_role: Optional[Type[Sentinel]] = None,
    ) -> "Connection":
        return cls.from_snapshot(snapshot, our_role=our_role)

    @property
    def states(self) -> Dict[Type[Sentinel], Type[Sentinel]]:
        """A dictionary like::

           {CLIENT: <client state>, SERVER: <server state>}

        See :ref:`state-machine` for details.

        """
        return dict(self._cstate.states)

    @property
    def our_state(self) -> Type[Sentinel]:
        """The current state of whichever role we are playing. See
        :ref:`state-machine` for details.
        """
        return self._cstate.states[self.our_role]

    @property
    def their_state(self) -> Type[Sentinel]:
        """The current state of whichever role we are NOT playing. See
        :ref:`state-machine` for details.
        """
        return self._cstate.states[self.their_role]

    @property
    def they_are_waiting_for_100_continue(self) -> bool:
        return self.their_role is CLIENT and self.client_is_waiting_for_100_continue

    def start_next_cycle(self) -> None:
        """Attempt to reset our connection state for a new request/response
        cycle.

        If both client and server are in :data:`DONE` state, then resets them
        both to :data:`IDLE` state in preparation for a new request/response
        cycle on this same connection. Otherwise, raises a
        :exc:`LocalProtocolError`.

        See :ref:`keepalive-and-pipelining`.

        """
        old_states = dict(self._cstate.states)
        self._cstate.start_next_cycle()
        self._request_method = None
        # self.their_http_version gets left alone, since it presumably lasts
        # beyond a single request/response cycle
        assert not self.client_is_waiting_for_100_continue
        self._respond_to_state_changes(old_states)

    def _process_error(self, role: Type[Sentinel]) -> None:
        old_states = dict(self._cstate.states)
        self._cstate.process_error(role)
        self._respond_to_state_changes(old_states)

    def _server_switch_event(self, event: Event) -> Optional[Type[Sentinel]]:
        if type(event) is InformationalResponse and event.status_code == 101:
            return _SWITCH_UPGRADE
        if type(event) is Response:
            if (
                _SWITCH_CONNECT in self._cstate.pending_switch_proposals
                and 200 <= event.status_code < 300
            ):
                return _SWITCH_CONNECT
        return None

    # All events go through here
    def _process_event(self, role: Type[Sentinel], event: Event) -> None:
        # First, pass the event through the state machine to make sure it
        # succeeds.
        old_states = dict(self._cstate.states)
        if role is CLIENT and type(event) is Request:
            if event.method == b"CONNECT":
                self._cstate.process_client_switch_proposal(_SWITCH_CONNECT)
            if get_comma_header(event.headers, b"upgrade"):
                self._cstate.process_client_switch_proposal(_SWITCH_UPGRADE)
        server_switch_event = None
        if role is SERVER:
            server_switch_event = self._server_switch_event(event)
        self._cstate.process_event(role, type(event), server_switch_event)

        # Then perform the updates triggered by it.

        if type(event) is Request:
            self._request_method = event.method

        if role is self.their_role and type(event) in (
            Request,
            Response,
            InformationalResponse,
        ):
            event = cast(Union[Request, Response, InformationalResponse], event)
            self.their_http_version = event.http_version

        # Keep alive handling
        #
        # RFC 7230 doesn't really say what one should do if Connection: close
        # shows up on a 1xx InformationalResponse. I think the idea is that
        # this is not supposed to happen. In any case, if it does happen, we
        # ignore it.
        if type(event) in (Request, Response) and not _keep_alive(
            cast(Union[Request, Response], event)
        ):
            self._cstate.process_keep_alive_disabled()

        # 100-continue
        if type(event) is Request and has_expect_100_continue(event):
            self.client_is_waiting_for_100_continue = True
        if type(event) in (InformationalResponse, Response):
            self.client_is_waiting_for_100_continue = False
        if role is CLIENT and type(event) in (Data, EndOfMessage):
            self.client_is_waiting_for_100_continue = False

        self._respond_to_state_changes(old_states, event)

    def _get_io_object(
        self,
        role: Type[Sentinel],
        event: Optional[Event],
        io_dict: Union[ReadersType, WritersType],
    ) -> Optional[Callable[..., Any]]:
        # event may be None; it's only used when entering SEND_BODY
        state = self._cstate.states[role]
        if state is SEND_BODY:
            # Special case: the io_dict has a dict of reader/writer factories
            # that depend on the request/response framing.
            framing_type, args = _body_framing(
                cast(bytes, self._request_method), cast(Union[Request, Response], event)
            )
            return io_dict[SEND_BODY][framing_type](*args)  # type: ignore[index]
        else:
            # General case: the io_dict just has the appropriate reader/writer
            # for this state
            return io_dict.get((role, state))  # type: ignore[return-value]

    # This must be called after any action that might have caused
    # self._cstate.states to change.
    def _respond_to_state_changes(
        self,
        old_states: Dict[Type[Sentinel], Type[Sentinel]],
        event: Optional[Event] = None,
    ) -> None:
        # Update reader/writer
        if self.our_state != old_states[self.our_role]:
            self._writer = self._get_io_object(self.our_role, event, WRITERS)
        if self.their_state != old_states[self.their_role]:
            self._reader = self._get_io_object(self.their_role, event, READERS)

    @property
    def trailing_data(self) -> Tuple[bytes, bool]:
        """Data that has been received, but not yet processed, represented as
        a tuple with two elements, where the first is a byte-string containing
        the unprocessed data itself, and the second is a bool that is True if
        the receive connection was closed.

        See :ref:`switching-protocols` for discussion of why you'd want this.
        """
        return (bytes(self._receive_buffer), self._receive_buffer_closed)

    def receive_data(self, data: bytes) -> None:
        """Add data to our internal receive buffer.

        This does not actually do any processing on the data, just stores
        it. To trigger processing, you have to call :meth:`next_event`.

        Args:
            data (:term:`bytes-like object`):
                The new data that was just received.

                Special case: If *data* is an empty byte-string like ``b""``,
                then this indicates that the remote side has closed the
                connection (end of file). Normally this is convenient, because
                standard Python APIs like :meth:`file.read` or
                :meth:`socket.recv` use ``b""`` to indicate end-of-file, while
                other failures to read are indicated using other mechanisms
                like raising :exc:`TimeoutError`. When using such an API you
                can just blindly pass through whatever you get from ``read``
                to :meth:`receive_data`, and everything will work.

                But, if you have an API where reading an empty string is a
                valid non-EOF condition, then you need to be aware of this and
                make sure to check for such strings and avoid passing them to
                :meth:`receive_data`.

        Returns:
            Nothing, but after calling this you should call :meth:`next_event`
            to parse the newly received data.

        Raises:
            RuntimeError:
                Raised if you pass an empty *data*, indicating EOF, and then
                pass a non-empty *data*, indicating more data that somehow
                arrived after the EOF.

                (Calling ``receive_data(b"")`` multiple times is fine,
                and equivalent to calling it once.)

        """
        if data:
            if self._receive_buffer_closed:
                raise RuntimeError("received close, then received more data?")
            self._receive_buffer += data
        else:
            self._receive_buffer_closed = True

    def _extract_next_receive_event(
        self,
    ) -> Union[Event, Type[NEED_DATA], Type[PAUSED]]:
        state = self.their_state
        # We don't pause immediately when they enter DONE, because even in
        # DONE state we can still process a ConnectionClosed() event. But
        # if we have data in our buffer, then we definitely aren't getting
        # a ConnectionClosed() immediately and we need to pause.
        if state is DONE and self._receive_buffer:
            return PAUSED
        if state is MIGHT_SWITCH_PROTOCOL or state is SWITCHED_PROTOCOL:
            return PAUSED
        assert self._reader is not None
        event = self._reader(self._receive_buffer)
        if event is None:
            if not self._receive_buffer and self._receive_buffer_closed:
                # In some unusual cases (basically just HTTP/1.0 bodies), EOF
                # triggers an actual protocol event; in that case, we want to
                # return that event, and then the state will change and we'll
                # get called again to generate the actual ConnectionClosed().
                if hasattr(self._reader, "read_eof"):
                    event = self._reader.read_eof()
                else:
                    event = ConnectionClosed()
        if event is None:
            event = NEED_DATA
        return event  # type: ignore[no-any-return]

    def next_event(self) -> Union[Event, Type[NEED_DATA], Type[PAUSED]]:
        """Parse the next event out of our receive buffer, update our internal
        state, and return it.

        This is a mutating operation -- think of it like calling :func:`next`
        on an iterator.

        Returns:
            : One of three things:

            1) An event object -- see :ref:`events`.

            2) The special constant :data:`NEED_DATA`, which indicates that
               you need to read more data from your socket and pass it to
               :meth:`receive_data` before this method will be able to return
               any more events.

            3) The special constant :data:`PAUSED`, which indicates that we
               are not in a state where we can process incoming data (usually
               because the peer has finished their part of the current
               request/response cycle, and you have not yet called
               :meth:`start_next_cycle`). See :ref:`flow-control` for details.

        Raises:
            RemoteProtocolError:
                The peer has misbehaved. You should close the connection
                (possibly after sending some kind of 4xx response).

        Once this method returns :class:`ConnectionClosed` once, then all
        subsequent calls will also return :class:`ConnectionClosed`.

        If this method raises any exception besides :exc:`RemoteProtocolError`
        then that's a bug -- if it happens please file a bug report!

        If this method raises any exception then it also sets
        :attr:`Connection.their_state` to :data:`ERROR` -- see
        :ref:`error-handling` for discussion.

        """

        if self.their_state is ERROR:
            raise RemoteProtocolError("Can't receive data when peer state is ERROR")
        try:
            event = self._extract_next_receive_event()
            if event not in [NEED_DATA, PAUSED]:
                self._process_event(self.their_role, cast(Event, event))
            if event is NEED_DATA:
                if len(self._receive_buffer) > self._max_incomplete_event_size:
                    # 431 is "Request header fields too large" which is pretty
                    # much the only situation where we can get here
                    raise RemoteProtocolError(
                        "Receive buffer too long", error_status_hint=431
                    )
                if self._receive_buffer_closed:
                    # We're still trying to complete some event, but that's
                    # never going to happen because no more data is coming
                    raise RemoteProtocolError("peer unexpectedly closed connection")
            return event
        except BaseException as exc:
            self._process_error(self.their_role)
            if isinstance(exc, LocalProtocolError):
                exc._reraise_as_remote_protocol_error()
            else:
                raise

    @overload
    def send(self, event: ConnectionClosed) -> None:
        ...

    @overload
    def send(
        self, event: Union[Request, InformationalResponse, Response, Data, EndOfMessage]
    ) -> bytes:
        ...

    @overload
    def send(self, event: Event) -> Optional[bytes]:
        ...

    def send(self, event: Event) -> Optional[bytes]:
        """Convert a high-level event into bytes that can be sent to the peer,
        while updating our internal state machine.

        Args:
            event: The :ref:`event <events>` to send.

        Returns:
            If ``type(event) is ConnectionClosed``, then returns
            ``None``. Otherwise, returns a :term:`bytes-like object`.

        Raises:
            LocalProtocolError:
                Sending this event at this time would violate our
                understanding of the HTTP/1.1 protocol.

        If this method raises any exception then it also sets
        :attr:`Connection.our_state` to :data:`ERROR` -- see
        :ref:`error-handling` for discussion.

        """
        data_list = self.send_with_data_passthrough(event)
        if data_list is None:
            return None
        else:
            return b"".join(data_list)

    def send_with_data_passthrough(self, event: Event) -> Optional[List[bytes]]:
        """Identical to :meth:`send`, except that in situations where
        :meth:`send` returns a single :term:`bytes-like object`, this instead
        returns a list of them -- and when sending a :class:`Data` event, this
        list is guaranteed to contain the exact object you passed in as
        :attr:`Data.data`. See :ref:`sendfile` for discussion.

        """
        if self.our_state is ERROR:
            raise LocalProtocolError("Can't send data when our state is ERROR")
        try:
            if type(event) is Response:
                event = self._clean_up_response_headers_for_sending(event)
            # We want to call _process_event before calling the writer,
            # because if someone tries to do something invalid then this will
            # give a sensible error message, while our writers all just assume
            # they will only receive valid events. But, _process_event might
            # change self._writer. So we have to do a little dance:
            writer = self._writer
            self._process_event(self.our_role, event)
            if type(event) is ConnectionClosed:
                return None
            else:
                # In any situation where writer is None, process_event should
                # have raised ProtocolError
                assert writer is not None
                data_list: List[bytes] = []
                writer(event, data_list.append)
                return data_list
        except:
            self._process_error(self.our_role)
            raise

    def send_failed(self) -> None:
        """Notify the state machine that we failed to send the data it gave
        us.

        This causes :attr:`Connection.our_state` to immediately become
        :data:`ERROR` -- see :ref:`error-handling` for discussion.

        """
        self._process_error(self.our_role)

    # When sending a Response, we take responsibility for a few things:
    #
    # - Sometimes you MUST set Connection: close. We take care of those
    #   times. (You can also set it yourself if you want, and if you do then
    #   we'll respect that and close the connection at the right time. But you
    #   don't have to worry about that unless you want to.)
    #
    # - The user has to set Content-Length if they want it. Otherwise, for
    #   responses that have bodies (e.g. not HEAD), then we will automatically
    #   select the right mechanism for streaming a body of unknown length,
    #   which depends on depending on the peer's HTTP version.
    #
    # This function's *only* responsibility is making sure headers are set up
    # right -- everything downstream just looks at the headers. There are no
    # side channels.
    def _clean_up_response_headers_for_sending(self, response: Response) -> Response:
        assert type(response) is Response

        headers = response.headers
        need_close = False

        # HEAD requests need some special handling: they always act like they
        # have Content-Length: 0, and that's how _body_framing treats
        # them. But their headers are supposed to match what we would send if
        # the request was a GET. (Technically there is one deviation allowed:
        # we're allowed to leave out the framing headers -- see
        # https://tools.ietf.org/html/rfc7231#section-4.3.2 . But it's just as
        # easy to get them right.)
        method_for_choosing_headers = cast(bytes, self._request_method)
        if method_for_choosing_headers == b"HEAD":
            method_for_choosing_headers = b"GET"
        framing_type, _ = _body_framing(method_for_choosing_headers, response)
        if framing_type in ("chunked", "http/1.0"):
            # This response has a body of unknown length.
            # If our peer is HTTP/1.1, we use Transfer-Encoding: chunked
            # If our peer is HTTP/1.0, we use no framing headers, and close the
            # connection afterwards.
            #
            # Make sure to clear Content-Length (in principle user could have
            # set both and then we ignored Content-Length b/c
            # Transfer-Encoding overwrote it -- this would be naughty of them,
            # but the HTTP spec says that if our peer does this then we have
            # to fix it instead of erroring out, so we'll accord the user the
            # same respect).
            headers = set_comma_header(headers, b"content-length", [])
            if self.their_http_version is None or self.their_http_version < b"1.1":
                # Either we never got a valid request and are sending back an
                # error (their_http_version is None), so we assume the worst;
                # or else we did get a valid HTTP/1.0 request, so we know that
                # they don't understand chunked encoding.
                headers = set_comma_header(headers, b"transfer-encoding", [])
                # This is actually redundant ATM, since currently we
                # unconditionally disable keep-alive when talking to HTTP/1.0
                # peers. But let's be defensive just in case we add
                # Connection: keep-alive support later:
                if self._request_method != b"HEAD":
                    need_close = True
            else:
                headers = set_comma_header(headers, b"transfer-encoding", [b"chunked"])

        if not self._cstate.keep_alive or need_close:
            # Make sure Connection: close is set
            connection = set(get_comma_header(headers, b"connection"))
            connection.discard(b"keep-alive")
            connection.add(b"close")
            headers = set_comma_header(headers, b"connection", sorted(connection))

        return Response(
            headers=headers,
            status_code=response.status_code,
            http_version=response.http_version,
            reason=response.reason,
        )
