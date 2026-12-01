import copy
from typing import List, Tuple, Type, Union

import pytest

from .._connection import (
    Connection,
    ConnectionSnapshot,
    ConnectionSnapshotError,
    NEED_DATA,
    PAUSED,
    RESUME_READING_CHUNK,
    RESUME_UPGRADE_PROPOSED,
    RESUME_WAITING_FOR_RESPONSE,
    SNAPSHOT_VERSION,
)
from .._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from .._state import CLIENT, DONE, IDLE, SEND_RESPONSE, SERVER, SWITCHED_PROTOCOL


def _drain(
    conn: Connection,
) -> Tuple[List[Event], Union[Type[NEED_DATA], Type[PAUSED]]]:
    events: List[Event] = []
    while True:
        event = conn.next_event()
        if event is NEED_DATA or event is PAUSED:
            return events, event
        assert isinstance(event, Event)
        events.append(event)
        if type(event) is ConnectionClosed:
            return events, NEED_DATA


def _assert_events_match(conn: Connection, other: Connection, data: bytes) -> None:
    conn.receive_data(data)
    other.receive_data(data)
    assert _drain(conn) == _drain(other)


def test_snapshot_waiting_for_next_response() -> None:
    conn = Connection(CLIENT)
    conn.send(Request(method="GET", target="/", headers=[("Host", "example.com")]))
    conn.send(EndOfMessage())
    conn.receive_data(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n")
    assert _drain(conn) == ([], NEED_DATA)

    snapshot = conn.snapshot()
    frozen = copy.deepcopy(snapshot)
    assert isinstance(snapshot, ConnectionSnapshot)
    assert snapshot.version == SNAPSHOT_VERSION
    assert snapshot.resume_point == RESUME_WAITING_FOR_RESPONSE

    restored = Connection.from_snapshot(snapshot, our_role=CLIENT)
    _assert_events_match(conn, restored, b"\r\nhello")

    # Continuing the original connection must not have modified the snapshot.
    assert snapshot == frozen

    for both in (conn, restored):
        both.start_next_cycle()
        assert both.states == {CLIENT: IDLE, SERVER: IDLE}
        wire = both.send(
            Request(method="GET", target="/next", headers=[("Host", "example.com")])
        )
        assert wire == b"GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n"


def test_snapshot_mid_chunk() -> None:
    conn = Connection(SERVER)
    conn.receive_data(
        b"POST / HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n"
        b"5\r\nhel"
    )
    events, end = _drain(conn)
    assert end is NEED_DATA
    assert len(events) == 2
    assert type(events[0]) is Request
    assert type(events[1]) is Data

    snapshot = conn.snapshot()
    assert snapshot.resume_point == RESUME_READING_CHUNK
    assert snapshot["reader"]["bytes_in_chunk"] == 2

    restored = Connection.from_snapshot(snapshot)
    _assert_events_match(conn, restored, b"lo\r\n0\r\n\r\n")

    for both in (conn, restored):
        assert both.states == {CLIENT: DONE, SERVER: SEND_RESPONSE}
        both.send(Response(status_code=200, headers=[("Content-Length", "0")]))
        both.send(EndOfMessage())
        both.start_next_cycle()
        both.receive_data(b"GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n")
        next_events, next_end = _drain(both)
        assert next_end is NEED_DATA
        assert [type(event) for event in next_events] == [Request, EndOfMessage]


def test_snapshot_protocol_upgrade_proposed() -> None:
    conn = Connection(CLIENT)
    conn.send(
        Request(
            method="GET",
            target="/",
            headers=[
                ("Host", "example.com"),
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
            ],
        )
    )
    conn.send(EndOfMessage())

    snapshot = conn.snapshot()
    assert snapshot.resume_point == RESUME_UPGRADE_PROPOSED
    assert snapshot["pending_switch_proposals"] == ["_SWITCH_UPGRADE"]

    restored = Connection.from_snapshot(snapshot)
    upgrade_wire = (
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n\r\n"
        b"\x81\x02hi"
    )
    _assert_events_match(conn, restored, upgrade_wire)
    assert conn.states == restored.states
    assert conn.trailing_data == restored.trailing_data
    with pytest.raises(ConnectionSnapshotError):
        conn.snapshot()

    # A restored proposal can also be denied; in that case the connection is
    # reusable for a normal next request.
    denied = Connection.from_snapshot(snapshot)
    _assert_events_match(
        denied,
        Connection.from_snapshot(snapshot),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    )
    assert denied.states == {CLIENT: DONE, SERVER: DONE}
    denied.start_next_cycle()
    denied.send(
        Request(method="GET", target="/next", headers=[("Host", "example.com")])
    )


def test_snapshot_preserves_writer_progress() -> None:
    conn = Connection(SERVER)
    conn.receive_data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    _drain(conn)
    conn.send(Response(status_code=200, headers=[("Content-Length", "5")]))
    assert conn.send(Data(data=b"he")) == b"he"

    snapshot = conn.snapshot()
    assert snapshot["writer"] == {"type": "ContentLengthWriter", "length": 3}
    restored = Connection.from_snapshot(snapshot)
    assert restored.send(Data(data=b"llo")) == b"llo"
    assert restored.send(EndOfMessage()) == b""


def test_snapshot_rejects_bad_version_role_and_state() -> None:
    conn = Connection(CLIENT)
    snapshot = conn.snapshot()

    bad_version = copy.deepcopy(snapshot)
    bad_version["representation_version"] = SNAPSHOT_VERSION + 1
    with pytest.raises(ConnectionSnapshotError):
        Connection.from_snapshot(bad_version)

    with pytest.raises(ConnectionSnapshotError):
        Connection(SERVER).restore_snapshot(snapshot)

    errored = Connection(CLIENT)
    with pytest.raises(Exception):
        errored.send(Response(status_code=200, headers=[]))
    with pytest.raises(ConnectionSnapshotError):
        errored.snapshot()

    closed = Connection(CLIENT)
    closed.send(ConnectionClosed())
    with pytest.raises(ConnectionSnapshotError):
        closed.snapshot()

    switched = Connection(CLIENT)
    switched._cstate.states = {CLIENT: SWITCHED_PROTOCOL, SERVER: SWITCHED_PROTOCOL}
    with pytest.raises(ConnectionSnapshotError):
        switched.snapshot()
