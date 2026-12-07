import pytest

from .. import (
    CLIENT,
    SERVER,
    Connection,
    Data,
    EndOfMessage,
    InformationalResponse,
    RemoteProtocolError,
    Request,
    Response,
    TransactionArchive,
)
from .helpers import receive_and_get


def event_summary(receipt):
    return [(obs.role, type(obs.event)) for obs in receipt.events]


def test_early_final_response_keeps_request_in_same_transaction() -> None:
    # A server that answers 202 Accepted while the client is still
    # streaming its chunked upload: the early final response must not close
    # the transaction -- the rest of the request keeps being recorded.
    archive = TransactionArchive()
    conn = Connection(SERVER, transaction_archive=archive)

    events = receive_and_get(
        conn,
        b"POST /upload HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Expect: 100-continue\r\n\r\n",
    )
    assert [type(e) for e in events] == [Request]

    conn.send(InformationalResponse(status_code=100, headers=[]))

    assert [type(e) for e in receive_and_get(conn, b"5\r\nhello\r\n")] == [Data]
    assert [type(e) for e in receive_and_get(conn, b"5\r\n worl\r\n")] == [Data]

    # The early final response...
    conn.send(Response(status_code=202, headers=[("Content-Length", "0")]))
    receipt = archive.current
    assert receipt is not None
    assert not receipt.sealed
    events_so_far = len(receipt.events)

    # ...does not end the transaction: the client keeps uploading legally,
    # and those events are still booked into the same receipt.
    assert [type(e) for e in receive_and_get(conn, b"1\r\nd\r\n0\r\n\r\n")] == [
        Data,
        EndOfMessage,
    ]
    assert archive.current is receipt
    assert len(receipt.events) > events_so_far
    assert not receipt.sealed  # server side hasn't finished yet

    conn.send(EndOfMessage())

    # Both sides have now finished, so the receipt is sealed, and it shows
    # the order in which the two sides ended their part of the transaction.
    assert archive.current is None
    assert archive.receipts == (receipt,)
    assert receipt.sealed
    assert receipt.complete
    assert not receipt.errored
    assert receipt.finish_order == (CLIENT, SERVER)
    assert event_summary(receipt) == [
        (CLIENT, Request),
        (SERVER, InformationalResponse),
        (CLIENT, Data),
        (CLIENT, Data),
        (SERVER, Response),
        (CLIENT, Data),
        (CLIENT, EndOfMessage),
        (SERVER, EndOfMessage),
    ]


def test_keep_alive_transactions_get_separate_receipts() -> None:
    archive = TransactionArchive()
    conn = Connection(SERVER, transaction_archive=archive)

    for target in (b"/one", b"/two"):
        events = receive_and_get(
            conn,
            b"GET " + target + b" HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        assert [type(e) for e in events] == [Request, EndOfMessage]
        conn.send(Response(status_code=200, headers=[("Content-Length", "0")]))
        conn.send(EndOfMessage())
        conn.start_next_cycle()

    assert len(archive.receipts) == 2
    first, second = archive.receipts
    assert first.index == 0
    assert second.index == 1
    assert first.complete and second.complete
    assert first.finish_order == (CLIENT, SERVER)
    assert second.finish_order == (CLIENT, SERVER)
    assert [
        obs.event.target for obs in first.events if isinstance(obs.event, Request)
    ] == [b"/one"]
    assert [
        obs.event.target for obs in second.events if isinstance(obs.event, Request)
    ] == [b"/two"]


def test_error_seals_transaction_without_absorbing_the_next_one() -> None:
    archive = TransactionArchive()
    conn = Connection(SERVER, transaction_archive=archive)

    # First transaction completes cleanly.
    receive_and_get(conn, b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n")
    conn.send(Response(status_code=200, headers=[("Content-Length", "0")]))
    conn.send(EndOfMessage())
    conn.start_next_cycle()
    assert len(archive.receipts) == 1
    first_events = archive.receipts[0].events

    # Second transaction starts, then the peer sends a malformed chunk.
    receive_and_get(
        conn,
        b"POST /broken HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n",
    )
    conn.receive_data(b"this is not a valid chunk\r\n")
    with pytest.raises(RemoteProtocolError):
        conn.next_event()

    # The error froze the second transaction immediately...
    assert len(archive.receipts) == 2
    good, bad = archive.receipts
    assert good.complete
    # ...and none of the failed transaction's data leaked backwards into
    # the previous transaction's account.
    assert good.events == first_events
    assert all(
        not (isinstance(obs.event, Request) and obs.event.target == b"/broken")
        for obs in good.events
    )
    assert bad.errored
    assert not bad.complete
    assert bad.error_roles == (CLIENT,)
    assert bad.finish_order == (CLIENT,)
    assert event_summary(bad) == [(CLIENT, Request)]
    assert archive.current is None

    # Reporting the failure again doesn't pile up duplicate receipts.
    conn.send_failed()
    assert len(archive.receipts) == 2


def test_error_before_any_event_creates_errored_receipt() -> None:
    archive = TransactionArchive()
    conn = Connection(SERVER, transaction_archive=archive)

    conn.receive_data(b"not even remotely http\r\n\r\n")
    with pytest.raises(RemoteProtocolError):
        conn.next_event()

    (receipt,) = archive.receipts
    assert receipt.errored
    assert receipt.error_roles == (CLIENT,)
    assert receipt.events == ()


def test_connection_without_archive_is_untouched() -> None:
    conn = Connection(SERVER)
    assert conn.transaction_archive is None
    receive_and_get(conn, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
