from typing import List

import pytest

from .._connection import Connection
from .._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    Request,
    Response,
)
from .._state import CLIENT, CLOSED, ERROR, SERVER
from .._stepped import MemoryShortWriter, SteppedSender
from .._util import LocalProtocolError


def send_all_at_once(conn: Connection, events: List[Event]) -> bytes:
    out = b""
    for event in events:
        data = conn.send(event)
        if data is not None:
            out += data
    return out


def send_stepped(
    conn: Connection, events: List[Event], max_write: int
) -> bytes:
    sender = SteppedSender(conn)
    transport = MemoryShortWriter(max_write)
    for event in events:
        sender.prepare(event)
        sender.flush_to(transport.write)
    assert not sender.has_pending
    return transport.received


def make_server_pair() -> List[Connection]:
    # Two server connections that have each received the same request, so
    # they're in SEND_RESPONSE and ready to send a response.
    conns = [Connection(SERVER), Connection(SERVER)]
    for conn in conns:
        conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert type(conn.next_event()) is Request
        assert type(conn.next_event()) is EndOfMessage
    return conns


CLIENT_EVENTS: List[Event] = [
    Request(
        method="POST",
        target="/upload",
        headers=[("Host", "example.com"), ("Content-Length", "11")],
    ),
    Data(data=b"hello "),
    Data(data=b"world"),
    EndOfMessage(),
]

CHUNKED_RESPONSE_EVENTS: List[Event] = [
    Response(status_code=200, headers=[("Transfer-Encoding", "chunked")]),
    Data(data=b"abc"),
    Data(data=b"defgh"),
    EndOfMessage(),
]

HTTP10_RESPONSE_EVENTS: List[Event] = [
    Response(status_code=200, headers=[("Content-Length", "5")]),
    Data(data=b"12345"),
    EndOfMessage(),
]


@pytest.mark.parametrize("max_write", [1, 2, 3, 7, 4096])
def test_client_request_matches_send_byte_for_byte(max_write: int) -> None:
    stepped = send_stepped(Connection(CLIENT), CLIENT_EVENTS, max_write)
    reference = send_all_at_once(Connection(CLIENT), CLIENT_EVENTS)
    assert stepped == reference


@pytest.mark.parametrize("max_write", [1, 5, 4096])
def test_chunked_response_matches_send_byte_for_byte(max_write: int) -> None:
    stepped_conn, reference_conn = make_server_pair()
    stepped = send_stepped(stepped_conn, CHUNKED_RESPONSE_EVENTS, max_write)
    reference = send_all_at_once(reference_conn, CHUNKED_RESPONSE_EVENTS)
    assert stepped == reference
    assert b"3\r\nabc\r\n5\r\ndefgh\r\n0\r\n\r\n" in stepped


def test_content_length_response_matches_send_byte_for_byte() -> None:
    stepped_conn, reference_conn = make_server_pair()
    stepped = send_stepped(stepped_conn, HTTP10_RESPONSE_EVENTS, 2)
    reference = send_all_at_once(reference_conn, HTTP10_RESPONSE_EVENTS)
    assert stepped == reference


def test_short_write_leaves_remainder_pending() -> None:
    sender = SteppedSender(Connection(CLIENT))
    nbytes = sender.prepare(CLIENT_EVENTS[0])
    assert nbytes is not None and nbytes > 3
    assert sender.pending_bytes == nbytes

    transport = MemoryShortWriter(3)
    accepted = sender.write_to(transport.write)
    assert accepted == 3
    assert sender.pending_bytes == nbytes - 3
    # The next attempt continues exactly where the short write stopped.
    assert sender.peek() == sender.peek()
    sender.flush_to(transport.write)
    assert transport.received == send_all_at_once(
        Connection(CLIENT), CLIENT_EVENTS[:1]
    )


def test_peek_max_bytes_and_confirm() -> None:
    sender = SteppedSender(Connection(CLIENT))
    sender.prepare(CLIENT_EVENTS[0])
    head = sender.peek(4)
    assert len(head) == 4
    sender.confirm(4)
    assert sender.peek(4) != head
    with pytest.raises(ValueError):
        sender.confirm(sender.pending_bytes + 1)
    with pytest.raises(ValueError):
        sender.confirm(-1)
    sender.cancel()


def test_next_event_blocked_until_fully_confirmed() -> None:
    sender = SteppedSender(Connection(CLIENT))
    sender.prepare(CLIENT_EVENTS[0])
    # Confirm all but the last byte: the final segment is still unconfirmed,
    # so the next event may not be started yet.
    sender.confirm(sender.pending_bytes - 1)
    assert sender.has_pending
    with pytest.raises(LocalProtocolError):
        sender.prepare(CLIENT_EVENTS[1])
    # Once the last byte is confirmed, the next event can be prepared.
    sender.confirm(1)
    assert not sender.has_pending
    assert sender.prepare(CLIENT_EVENTS[1]) is not None


def test_next_response_blocked_until_fully_confirmed() -> None:
    conn, _ = make_server_pair()
    sender = SteppedSender(conn)
    events = [
        Response(status_code=200, headers=[("Content-Length", "3")]),
        Data(data=b"abc"),
        EndOfMessage(),
    ]
    for event in events:
        sender.prepare(event)
        if sender.pending_bytes:
            sender.confirm(sender.pending_bytes - 1)
            with pytest.raises(LocalProtocolError):
                sender.prepare(event)
            sender.confirm(1)
        assert not sender.has_pending
    # After the final EndOfMessage byte is confirmed, the connection is back
    # to IDLE and a new response cycle can start.
    conn.start_next_cycle()
    conn.receive_data(b"GET /again HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert type(conn.next_event()) is Request
    assert sender.prepare(Response(status_code=404, headers=[])) is not None


def test_cancel_poisons_connection() -> None:
    conn = Connection(CLIENT)
    sender = SteppedSender(conn)
    sender.prepare(CLIENT_EVENTS[0])
    sender.confirm(2)
    sender.cancel()
    assert not sender.has_pending
    assert conn.our_state is ERROR
    with pytest.raises(LocalProtocolError):
        sender.prepare(CLIENT_EVENTS[1])
    # Cancelling with nothing pending is a no-op.
    sender.cancel()


def test_connection_closed_produces_no_bytes() -> None:
    conn = Connection(CLIENT)
    sender = SteppedSender(conn)
    assert sender.prepare(ConnectionClosed()) is None
    assert not sender.has_pending
    assert conn.our_state is CLOSED


def test_zero_length_data_needs_no_confirmation() -> None:
    conn, _ = make_server_pair()
    sender = SteppedSender(conn)
    sender.prepare(
        Response(status_code=200, headers=[("Transfer-Encoding", "chunked")])
    )
    sender.flush_to(MemoryShortWriter(4).write)
    # ChunkedWriter encodes empty Data as nothing at all, so there is nothing
    # to confirm and the next event can be prepared immediately.
    assert sender.prepare(Data(data=b"")) == 0
    assert not sender.has_pending
    assert sender.prepare(Data(data=b"x")) is not None


def test_flush_to_detects_stalled_transport() -> None:
    sender = SteppedSender(Connection(CLIENT))
    sender.prepare(CLIENT_EVENTS[0])
    with pytest.raises(RuntimeError):
        sender.flush_to(lambda data: 0)


def test_memory_short_writer() -> None:
    with pytest.raises(ValueError):
        MemoryShortWriter(0)
    transport = MemoryShortWriter(2)
    assert transport.write(b"abcd") == 2
    assert transport.received == b"ab"
    assert transport.write(b"cde") == 2
    assert transport.received == b"abcd"
