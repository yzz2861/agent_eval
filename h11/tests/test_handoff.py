from typing import List, Tuple

import pytest

from .._connection import Connection, NEED_DATA, PAUSED, ReceiveHandoff
from .._events import (
    Data,
    EndOfMessage,
    Event,
    Request,
    Response,
)
from .._state import CLIENT, DONE, SERVER
from .._util import LocalProtocolError
from .helpers import get_all_events, normalize_data_events


REQ1 = b"GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n"
REQ2 = b"GET /two HTTP/1.1\r\nHost: example.com\r\n\r\n"
REQ3 = b"GET /three HTTP/1.1\r\nHost: example.com\r\n\r\n"
CLOSE_REQ = b"GET /close HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"


def _run_pipelined(
    chunks: List[bytes],
) -> Tuple[List[Event], ReceiveHandoff, List[Event], ReceiveHandoff]:
    conn = Connection(SERVER)
    for chunk in chunks:
        conn.receive_data(chunk)

    first = get_all_events(conn)
    assert conn.their_state is DONE
    assert conn.next_event() is PAUSED
    handoff = conn.handoff()
    assert handoff.generation == 0
    assert handoff.next_generation == 1
    assert handoff.owned == b""
    assert handoff.pending == REQ2
    assert conn.owned_data == b""
    assert conn.pending_data == REQ2
    assert conn.trailing_data == (REQ2, False)

    conn.send(Response(status_code=200, headers=[(b"content-length", b"0")]))
    conn.send(EndOfMessage())
    committed = conn.start_next_cycle()
    assert committed.pending == REQ2
    assert conn.cycle_generation == 1

    second = get_all_events(conn)
    assert conn.trailing_data == (b"", False)
    return first, handoff, second, committed


@pytest.mark.parametrize(
    "chunks",
    [
        [REQ1 + REQ2],
        [REQ1, REQ2],
        [REQ1 + REQ2[:7], REQ2[7:]],
        [REQ1[:11], REQ1[11:] + REQ2],
    ],
)
def test_pipelined_handoff_is_chunking_invariant(chunks: List[bytes]) -> None:
    result = _run_pipelined(chunks)
    first, handoff, second, committed = result
    assert normalize_data_events(first) == [
        Request(method="GET", target="/one", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]
    assert normalize_data_events(second) == [
        Request(method="GET", target="/two", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]
    assert handoff.pending == committed.pending == REQ2


def test_pending_bytes_arriving_after_cycle_end_are_identical() -> None:
    # Same two requests, but the second one arrives only after the first
    # cycle has already reached DONE.
    conn = Connection(SERVER)
    conn.receive_data(REQ1)
    first = get_all_events(conn)
    assert conn.trailing_data == (b"", False)

    conn.receive_data(REQ2)
    assert conn.next_event() is PAUSED
    handoff = conn.handoff()
    assert handoff.owned == b""
    assert handoff.pending == REQ2
    assert conn.trailing_data == (REQ2, False)

    conn.send(Response(status_code=200, headers=[(b"content-length", b"0")]))
    conn.send(EndOfMessage())
    committed = conn.start_next_cycle()
    second = get_all_events(conn)

    assert normalize_data_events(first) == normalize_data_events(
        _run_pipelined([REQ1 + REQ2])[0]
    )
    assert normalize_data_events(second) == normalize_data_events(
        _run_pipelined([REQ1 + REQ2])[2]
    )
    assert committed.pending == handoff.pending == REQ2


def test_explicit_next_cycle_receive_buffer() -> None:
    conn = Connection(SERVER)
    conn.receive_data(REQ1)
    assert get_all_events(conn) == [
        Request(method="GET", target="/one", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]

    # Tell h11 directly that this read belongs to the following cycle. The
    # current reader must not see it.
    conn.receive_data(REQ2, next_cycle=True)
    assert conn.owned_data == b""
    assert conn.pending_data == REQ2
    assert conn.trailing_data == (REQ2, False)
    assert conn.next_event() is PAUSED

    conn.send(Response(status_code=200, headers=[(b"content-length", b"0")]))
    conn.send(EndOfMessage())
    handoff = conn.start_next_cycle()
    assert handoff.pending == REQ2
    assert get_all_events(conn) == [
        Request(method="GET", target="/two", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]


RESP1 = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello"
RESP2 = b"HTTP/1.1 204 No Content\r\n\r\n"


def _start_client_request() -> Connection:
    conn = Connection(CLIENT)
    conn.send(Request(method="GET", target="/one", headers=[("Host", "a")]))
    conn.send(EndOfMessage())
    return conn


def test_close_delimited_body_handoff_is_chunking_invariant() -> None:
    def all_at_once() -> Tuple[List[Event], ReceiveHandoff, List[Event]]:
        conn = _start_client_request()
        conn.receive_data(RESP1 + RESP2)
        handoff = conn.handoff(boundary=len(RESP1))
        assert handoff.owned == RESP1
        assert handoff.pending == RESP2

        events = get_all_events(conn)
        # The pending response cannot leak into the old body.
        assert normalize_data_events(events) == [
            Response(
                status_code=200, reason=b"OK", headers=[(b"connection", b"close")]
            ),
            Data(data=b"hello"),
        ]
        assert conn.next_event() is NEED_DATA

        conn.receive_data(b"")
        assert conn.next_event() == EndOfMessage()
        assert conn.trailing_data == (RESP2, True)

        committed = conn.start_next_cycle(reopen=True)
        assert committed.owned == b""
        assert committed.pending == RESP2
        next_events = get_all_events(conn)
        return events, committed, normalize_data_events(next_events)

    def split_after_body() -> Tuple[List[Event], ReceiveHandoff, List[Event]]:
        conn = _start_client_request()
        conn.receive_data(RESP1)
        handoff1 = conn.handoff(boundary=len(RESP1))
        assert handoff1.pending == b""
        events = get_all_events(conn)

        # Only part of the next response's first line is available now. It
        # must stay pending while the old body is still waiting for EOF.
        conn.receive_data(RESP2[:13])
        handoff2 = conn.handoff(boundary=0)
        assert handoff2.owned == b""
        assert handoff2.pending == RESP2[:13]
        conn.receive_data(RESP2[13:])
        assert conn.pending_data == RESP2

        conn.receive_data(b"")
        assert conn.next_event() == EndOfMessage()
        committed = conn.start_next_cycle(reopen=True)
        next_events = get_all_events(conn)
        return events, committed, normalize_data_events(next_events)

    result_a = all_at_once()
    result_b = split_after_body()

    assert normalize_data_events(result_a[0]) == normalize_data_events(result_b[0])
    assert result_a[1].pending == result_b[1].pending == RESP2
    assert result_a[2] == result_b[2] == [
        Response(status_code=204, reason=b"No Content", headers=[]),
        EndOfMessage(),
    ]


def test_owned_residual_is_returned_by_cycle_change_not_replayed() -> None:
    conn = _start_client_request()
    conn.receive_data(RESP1 + RESP2)

    # Mark all old-response bytes as owned, but abandon the cycle before
    # reading the body.
    handoff = conn.handoff(boundary=len(RESP1))
    assert handoff.owned == RESP1
    assert handoff.pending == RESP2

    assert conn.next_event() == Response(
        status_code=200, reason=b"OK", headers=[(b"connection", b"close")]
    )
    committed = conn.start_next_cycle(reopen=True)
    # Unconsumed old-cycle bytes are handed back rather than turned into
    # events for the new cycle.
    assert committed.owned == b"hello"
    assert committed.pending == RESP2
    assert get_all_events(conn) == [
        Response(status_code=204, reason=b"No Content", headers=[]),
        EndOfMessage(),
    ]


def test_generation_advances_across_multiple_cycles() -> None:
    conn = Connection(SERVER)
    conn.receive_data(REQ1 + REQ2 + REQ3)

    expected_requests = [
        Request(method="GET", target="/one", headers=[("Host", "example.com")]),
        Request(method="GET", target="/two", headers=[("Host", "example.com")]),
        Request(method="GET", target="/three", headers=[("Host", "example.com")]),
    ]

    generations = []
    for index, expected in enumerate(expected_requests):
        events = get_all_events(conn)
        assert events == [expected, EndOfMessage()]
        if index + 1 < len(expected_requests):
            assert conn.next_event() is PAUSED
            handoff = conn.handoff()
            assert handoff.generation == conn.cycle_generation
            assert handoff.pending == [REQ2 + REQ3, REQ3][index]
            generations.append(handoff.generation)

        conn.send(Response(status_code=200, headers=[(b"content-length", b"0")]))
        conn.send(EndOfMessage())
        committed = conn.start_next_cycle()
        assert committed.generation == conn.cycle_generation - 1

    assert generations == [0, 1]
    assert conn.cycle_generation == 3
    assert conn.trailing_data == (b"", False)


def test_handoff_boundary_must_be_inside_the_receive_buffer() -> None:
    conn = Connection(SERVER)
    conn.receive_data(REQ1)
    with pytest.raises(ValueError):
        conn.handoff(boundary=-1)
    with pytest.raises(ValueError):
        conn.handoff(boundary=len(REQ1) + 1)


def test_reopen_refuses_an_unfinished_outgoing_body() -> None:
    conn = Connection(SERVER)
    conn.receive_data(REQ1)
    assert get_all_events(conn) == [
        Request(method="GET", target="/one", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]
    conn.send(Response(status_code=200, headers=[(b"content-length", b"5")]))
    conn.send(Data(data=b"ab"))
    with pytest.raises(LocalProtocolError):
        conn.start_next_cycle(reopen=True)


def test_server_handoff_after_connection_close_is_chunking_invariant() -> None:
    def run(chunks: List[bytes]):
        conn = Connection(SERVER)
        for chunk in chunks:
            conn.receive_data(chunk)

        first = [conn.next_event(), conn.next_event()]
        assert first == [
            Request(
                method="GET",
                target="/close",
                headers=[("Host", "example.com"), ("Connection", "close")],
            ),
            EndOfMessage(),
        ]
        # The next request was already buffered, but the old response still
        # has not reached its final close. Hold those bytes for the next
        # generation before the closed reader treats them as an error.
        handoff = conn.handoff(boundary=0)
        assert handoff.pending == REQ2
        assert conn.next_event() is PAUSED

        conn.send(Response(status_code=200, headers=[(b"content-length", b"0")]))
        conn.send(EndOfMessage())
        committed = conn.start_next_cycle(reopen=True)
        assert committed.pending == REQ2
        second = get_all_events(conn)
        return first, handoff, second, committed

    all_at_once = run([CLOSE_REQ + REQ2])
    split_request = run([CLOSE_REQ, REQ2])

    assert normalize_data_events(all_at_once[0]) == normalize_data_events(
        split_request[0]
    )
    assert all_at_once[1].pending == split_request[1].pending == REQ2
    assert normalize_data_events(all_at_once[2]) == normalize_data_events(
        split_request[2]
    )
    assert all_at_once[2] == [
        Request(method="GET", target="/two", headers=[("Host", "example.com")]),
        EndOfMessage(),
    ]
