from typing import Callable, List

import pytest

from .._connection import Connection, NEED_DATA, PAUSED
from .._events import (
    ConnectionClosed,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from .._state import CLIENT, DONE, ERROR, SERVER
from .._upload import BodyUpload, UploadAborted, UploadBlocked
from .._util import LocalProtocolError


def manifest_request(*, expect: bool = True) -> Request:
    headers = [("Host", "accounting.example")]
    if expect:
        headers.append(("Expect", "100-continue"))
    headers.append(("Transfer-Encoding", "chunked"))
    return Request(method="POST", target="/manifest", headers=headers)


def body_factory(calls: List[int]) -> Callable[[], List[bytes]]:
    def make_body() -> List[bytes]:
        calls.append(len(calls) + 1)
        return [b"manifest-part-1", b"manifest-part-2"]

    return make_body


def receive_response(connection: Connection, response: bytes) -> List[Event]:
    connection.receive_data(response)
    events: List[Event] = []
    while True:
        event = connection.next_event()
        if event in (NEED_DATA, PAUSED):
            return events
        if type(event) is ConnectionClosed:
            events.append(event)
            return events
        events.append(event)
        if type(event) is EndOfMessage:
            return events


def continue_response() -> bytes:
    return b"HTTP/1.1 100 Continue\r\n\r\n"


def expectation_failed_response() -> bytes:
    return (
        b"HTTP/1.1 417 Expectation Failed\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )


def ok_response() -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"


def drain(upload: BodyUpload) -> List[bytes]:
    chunks: List[bytes] = []
    while not upload.finished:
        data = upload.send_next()
        assert data is not None
        chunks.append(data)
    return chunks


def test_expect_continue_requires_both_gates() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(manifest_request(), body_factory(calls))

    assert upload.wait_for_100_continue
    assert not upload.factory_called
    assert upload.header_bytes

    response_events = receive_response(connection, continue_response())
    assert response_events == [
        InformationalResponse(status_code=100, reason="Continue", headers=[])
    ]
    assert not upload.factory_called

    upload.headers_sent()
    assert upload.factory_called
    assert calls == [1]

    chunks = drain(upload)
    assert connection.our_state is DONE
    assert chunks


def test_no_wait_opens_after_headers_without_100() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=True),
        body_factory(calls),
        wait_for_100_continue=False,
    )

    assert upload.peer_gate_open
    upload.headers_sent()
    assert upload.peer_gate_open
    assert upload.factory_called
    assert calls == [1]

    assert drain(upload)


def test_no_expect_header_uses_eager_path_by_default() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=False), body_factory(calls)
    )

    assert not upload.wait_for_100_continue
    assert not upload.factory_called
    upload.headers_sent()
    assert upload.factory_called


def test_417_during_header_preparation_never_opens_body() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(manifest_request(), body_factory(calls))

    assert not upload.headers_written
    events = receive_response(connection, expectation_failed_response())
    assert events[0] == Response(
        status_code=417,
        reason="Expectation Failed",
        headers=[("content-length", "0")],
    )
    assert upload.final_response_seen
    assert upload.aborted
    assert calls == []
    assert not upload.factory_called
    assert upload.factory_call_count == 0

    with pytest.raises(UploadAborted):
        upload.body_source()

    upload.headers_sent()
    upload.peer_ready()
    assert calls == []


def test_417_after_headers_but_before_100_never_opens_body() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(manifest_request(), body_factory(calls))
    upload.headers_sent()

    assert not upload.factory_called
    receive_response(connection, expectation_failed_response())
    assert upload.aborted
    assert calls == []


def test_directly_constructed_controller_observes_early_response() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    connection.send(manifest_request())
    upload = BodyUpload(connection, body_factory(calls))

    receive_response(connection, expectation_failed_response())
    assert upload.aborted
    assert calls == []


def test_headers_can_be_blocked_and_failed_before_body_opening() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=False),
        body_factory(calls),
        wait_for_100_continue=False,
    )

    with pytest.raises(UploadBlocked):
        upload.body_source()
    upload.headers_failed()
    assert upload.aborted
    assert connection.our_state is ERROR
    assert calls == []


def test_first_body_send_failure_is_terminal() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=False),
        body_factory(calls),
        wait_for_100_continue=False,
    )
    upload.headers_sent()
    assert calls == [1]

    upload.send_failed()
    assert upload.aborted
    assert connection.our_state is ERROR
    assert calls == [1]

    with pytest.raises(UploadAborted):
        upload.next_event()
    with pytest.raises(LocalProtocolError):
        connection.start_next_cycle()


def test_body_source_read_failure_is_terminal() -> None:
    calls: List[int] = []

    class BrokenBody:
        def __iter__(self) -> "BrokenBody":
            return self

        def __next__(self) -> bytes:
            calls.append(1)
            raise OSError("manifest vanished")

    def source_factory() -> BrokenBody:
        return BrokenBody()

    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=False),
        source_factory,
        wait_for_100_continue=False,
    )
    upload.headers_sent()

    with pytest.raises(OSError):
        upload.next_event()
    assert upload.aborted
    assert connection.our_state is ERROR
    assert calls == [1]


def test_cycle_reuse_resets_upload_controller() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)

    first = connection.start_upload(manifest_request(expect=False), body_factory(calls))
    first.headers_sent()
    assert calls == [1]
    drain(first)

    receive_response(connection, ok_response())
    assert connection.states == {CLIENT: DONE, SERVER: DONE}
    connection.start_next_cycle()
    assert connection.our_state is not ERROR

    second = connection.start_upload(
        manifest_request(expect=False), body_factory(calls)
    )
    assert not second.factory_called
    second.headers_sent()
    assert calls == [1, 2]
    drain(second)


def test_body_source_is_opened_only_once() -> None:
    calls: List[int] = []
    connection = Connection(CLIENT)
    upload = connection.start_upload(
        manifest_request(expect=False),
        body_factory(calls),
        wait_for_100_continue=False,
    )
    upload.headers_sent()
    upload.headers_sent()
    upload.peer_ready()

    assert calls == [1]
    assert upload.body_source() is upload.body_source()
