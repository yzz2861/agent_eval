"""Tests for the non-destructive ``Connection.read_condition()`` probe."""

from .._connection import Connection, NEED_DATA, PAUSED
from .._events import ConnectionClosed, Data, EndOfMessage, Request
from .._read_condition import (
    NEED_BODY,
    NEED_EOF,
    NEED_HEADERS,
    NEED_LINE,
    NEED_UNKNOWN,
    ReadCondition,
    ReadConditionType,
)
from .._state import CLIENT, CLOSED, MUST_CLOSE, SERVER
from .helpers import get_all_events

CHUNKED_REQUEST_HEADERS = (
    b"POST / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
)


def _chunked_server() -> Connection:
    conn = Connection(our_role=SERVER)
    conn.receive_data(CHUNKED_REQUEST_HEADERS)
    assert conn.next_event() == Request(
        method="POST",
        target="/",
        headers=[("Host", "example.com"), ("Transfer-Encoding", "chunked")],
    )
    assert conn.next_event() is NEED_DATA
    return conn


def test_fresh_server_reports_header_condition() -> None:
    conn = Connection(our_role=SERVER)
    condition = conn.read_condition()

    assert isinstance(condition, ReadCondition)
    assert condition.kind is NEED_HEADERS
    assert condition.type is NEED_HEADERS
    assert condition.condition is NEED_HEADERS
    assert condition.buffered == 0
    assert condition.remaining is None
    assert condition.read_size_hint is None

    # The probe is pure: nothing was consumed and no state changed.
    assert conn.trailing_data == (b"", False)
    assert conn.read_condition() == condition


def test_partial_header_line_is_reported_with_buffered_bytes() -> None:
    conn = Connection(our_role=SERVER)
    conn.receive_data(b"POS")

    first = conn.read_condition()
    second = conn.read_condition()

    assert first == second
    assert first.kind is NEED_HEADERS
    assert first.buffered == 3
    assert first.bytes_buffered == 3
    assert conn.trailing_data == (b"POS", False)

    # Probing again after the buffer is unchanged gives the same snapshot.
    assert conn.read_condition().buffered == 3


def test_client_waiting_for_response_headers() -> None:
    conn = Connection(our_role=CLIENT)
    conn.send(Request(method="GET", target="/", headers=[("Host", "x")]))
    # The response status line + headers have not arrived yet.
    condition = conn.read_condition()
    assert condition.kind is NEED_HEADERS
    assert condition.buffered == 0

    conn.receive_data(b"HTTP/1.1 200 OK\r\n")
    condition = conn.read_condition()
    assert condition.kind is NEED_HEADERS
    assert condition.buffered == len(b"HTTP/1.1 200 OK\r\n")


def test_content_length_body_reports_remaining() -> None:
    conn = Connection(our_role=SERVER)
    conn.receive_data(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n")
    assert type(conn.next_event()) is Request
    assert conn.next_event() is NEED_DATA

    condition = conn.read_condition()
    assert condition.kind is NEED_BODY
    assert condition.remaining == 5
    assert condition.read_size_hint == 5
    assert condition.buffered == 0

    # Partial body bytes sitting in the buffer are reported, but the probe
    # does not feed them to the reader.
    conn.receive_data(b"ab")
    first = conn.read_condition()
    second = conn.read_condition()
    assert first == second
    assert first.kind is NEED_BODY
    assert first.buffered == 2
    assert conn.trailing_data == (b"ab", False)

    assert conn.next_event() == Data(data=b"ab")
    condition = conn.read_condition()
    assert condition.kind is NEED_BODY
    assert condition.remaining == 3
    assert condition.buffered == 0

    conn.receive_data(b"cde")
    assert conn.next_event() == Data(data=b"cde")
    assert conn.next_event() == EndOfMessage()


def test_chunked_length_line_segment_is_stable_and_non_destructive() -> None:
    # This mirrors the task's acceptance scenario: feed the chunk length
    # line in segments, probe twice, then complete the bytes and let
    # next_event deliver.
    conn = _chunked_server()

    conn.receive_data(b"4")
    probe_one = conn.read_condition()
    probe_two = conn.read_condition()

    assert probe_one == probe_two
    assert probe_one.kind is NEED_LINE
    assert probe_one.buffered == 1
    assert probe_one.remaining is None
    # Two probes must not consume the partial line.
    assert conn.trailing_data == (b"4", False)

    conn.receive_data(b"\r\n")
    line_probe_one = conn.read_condition()
    line_probe_two = conn.read_condition()
    assert line_probe_one == line_probe_two
    assert line_probe_one.kind is NEED_LINE
    assert line_probe_one.buffered == 3
    assert conn.trailing_data == (b"4\r\n", False)

    # Feed the chunk body in segments too; repeated probes stay equal and
    # leave everything in the buffer.
    conn.receive_data(b"abc")
    body_probe_one = conn.read_condition()
    body_probe_two = conn.read_condition()
    assert body_probe_one == body_probe_two
    assert conn.trailing_data == (b"4\r\nabc", False)

    # Complete the chunk payload and its CRLF footer.
    conn.receive_data(b"d\r\n")
    assert conn.trailing_data == (b"4\r\nabcd\r\n", False)

    event = conn.next_event()
    assert event == Data(data=b"abcd", chunk_start=True, chunk_end=True)

    # The probes never advanced the parser: the next chunk-line wait is
    # reported normally after the chunk footer is consumed.
    assert conn.next_event() is NEED_DATA
    condition = conn.read_condition()
    assert condition.kind is NEED_LINE

    conn.receive_data(b"0\r\n\r\n")
    assert conn.next_event() == EndOfMessage()


def test_chunked_body_segment_with_drained_reader() -> None:
    # The repository's own chunk-boundary flow drains events between feeds;
    # the probe must then describe the outstanding chunk data.
    conn = _chunked_server()

    conn.receive_data(b"5\r\nhel")
    assert conn.next_event() == Data(data=b"hel", chunk_start=True, chunk_end=False)

    first = conn.read_condition()
    second = conn.read_condition()
    assert first == second
    assert first.kind is NEED_BODY
    assert first.remaining == 2
    assert first.buffered == 0

    conn.receive_data(b"l")
    condition = conn.read_condition()
    assert condition.kind is NEED_BODY
    assert condition.remaining == 2
    assert condition.buffered == 1
    assert conn.read_condition() == condition

    # Drain the partial chunk byte, as a normal event loop would.
    assert conn.next_event() == Data(data=b"l", chunk_start=False, chunk_end=False)

    conn.receive_data(b"o\r\n")
    assert conn.next_event() == Data(data=b"o", chunk_start=False, chunk_end=True)

    # The chunk footer CRLF is now the pending fixed-size wait.
    footer = conn.read_condition()
    assert footer.kind is NEED_BODY
    assert footer.remaining == 2

    assert conn.next_event() is NEED_DATA
    assert conn.read_condition().kind is NEED_LINE


def test_http10_body_waits_for_eof() -> None:
    # A client reading an HTTP/1.0 response without framing headers uses
    # Http10Reader: any bytes are body data and the message ends at EOF.
    conn = Connection(our_role=CLIENT)
    conn.send(Request(method="GET", target="/", headers=[("Host", "x")]))
    conn.receive_data(b"HTTP/1.0 200 OK\r\n\r\n")
    response = conn.next_event()
    assert type(response).__name__ == "Response"
    assert conn.next_event() is NEED_DATA

    condition = conn.read_condition()
    assert condition.kind is NEED_EOF
    assert condition.remaining is None

    conn.receive_data(b"hello")
    first = conn.read_condition()
    second = conn.read_condition()
    assert first == second
    assert first.kind is NEED_EOF
    assert first.buffered == 5

    # EOF makes the buffered body deliver, followed by EndOfMessage.
    conn.receive_data(b"")
    events = get_all_events(conn)
    assert Data(data=b"hello") in events
    assert EndOfMessage() in events
    assert ConnectionClosed() in events

    # After ConnectionClosed the probe reports the terminal closed kind.
    closed_condition = conn.read_condition()
    assert closed_condition.kind is CLOSED
    assert closed_condition.buffered == 0


def test_http10_request_must_close_reports_eof() -> None:
    # An HTTP/1.0 request disables keep-alive; once the empty body is
    # complete the peer side is MUST_CLOSE and the next wire condition is
    # EOF rather than a new header block.
    conn = Connection(our_role=SERVER)
    conn.receive_data(b"GET / HTTP/1.0\r\n\r\n")
    assert get_all_events(conn) == [
        Request(method="GET", target="/", headers=[], http_version="1.0"),
        EndOfMessage(),
    ]
    assert conn.their_state is MUST_CLOSE

    first = conn.read_condition()
    second = conn.read_condition()
    assert first == second
    assert first.kind is NEED_EOF


def test_paused_with_buffered_trailing_data() -> None:
    conn = Connection(our_role=SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n")
    assert get_all_events(conn) == [
        Request(method="GET", target="/", headers=[("Host", "a.com")]),
        EndOfMessage(),
    ]

    assert conn.next_event() is NEED_DATA
    conn.receive_data(b"SADF")
    assert conn.next_event() is PAUSED

    first = conn.read_condition()
    second = conn.read_condition()
    assert first == second
    assert first.kind is PAUSED
    assert first.is_paused
    assert first.buffered == 4
    assert conn.trailing_data == (b"SADF", False)

    # EOF while paused is still reported as paused by next_event and the
    # probe keeps agreeing.
    conn.receive_data(b"")
    assert conn.next_event() is PAUSED
    assert conn.read_condition().kind is PAUSED
    assert conn.read_condition().buffered == 4


def test_probe_aliases_and_value_forms() -> None:
    conn = Connection(our_role=SERVER)
    for method_name in (
        "read_condition",
        "get_read_condition",
        "peek_read_condition",
        "probe_read_condition",
        "read_requirement",
        "read_status",
        "get_read_status",
    ):
        condition = getattr(conn, method_name)()
        assert isinstance(condition, ReadCondition)
        assert condition.kind is NEED_HEADERS

    condition = ReadCondition(NEED_BODY, buffered=3, remaining=5)

    # Tuple / indexing / unpacking forms.
    assert condition.as_tuple() == (NEED_BODY, 3, 5)
    assert tuple(condition) == (NEED_BODY, 3, 5)
    assert condition[0] is NEED_BODY
    assert condition[1] == 3
    assert condition[2] == 5
    assert condition["buffered"] == 3
    kind, buffered, remaining = condition
    assert (kind, buffered, remaining) == (NEED_BODY, 3, 5)

    # Equality against tuples and bare kinds / strings / enum members.
    assert condition == (NEED_BODY, 3, 5)
    assert condition == (NEED_BODY, 3)
    assert condition == NEED_BODY
    assert condition == "body"
    assert condition == ReadConditionType.BODY
    assert condition != ReadCondition(NEED_LINE, 3, 5)
    assert condition != ReadCondition(NEED_BODY, 4, 5)
    assert hash(condition) == hash(ReadCondition(NEED_BODY, 3, 5))

    # The kind family is reachable as class attributes.
    assert ReadCondition.NEED_LINE is NEED_LINE
    assert ReadCondition.BODY is NEED_BODY
    assert ReadCondition.TYPE.LINE is ReadConditionType.LINE


def test_unknown_kind_fallback_is_explicit() -> None:
    # The value object always carries an explicit kind; the fallback kind
    # exists for state combinations the classifier cannot refine.
    condition = ReadCondition(NEED_UNKNOWN, buffered=0)
    assert condition.kind is NEED_UNKNOWN
    assert condition == "unknown"
    assert condition.read_size_hint is None


def test_repeated_probes_across_scenarios_never_mutate_buffer() -> None:
    conn = _chunked_server()
    conn.receive_data(b"3\r\nab")

    before = bytes(conn._receive_buffer)
    reader_fields = (
        conn._reader._bytes_in_chunk,
        conn._reader._bytes_to_discard,
        conn._reader._reading_trailer,
    )
    for _ in range(5):
        condition = conn.read_condition()
        assert condition.kind is NEED_LINE
    assert bytes(conn._receive_buffer) == before
    assert (
        conn._reader._bytes_in_chunk,
        conn._reader._bytes_to_discard,
        conn._reader._reading_trailer,
    ) == reader_fields

    # Parsing still works exactly as before the probes.
    conn.receive_data(b"c\r\n")
    assert conn.next_event() == Data(data=b"abc", chunk_start=True, chunk_end=True)
