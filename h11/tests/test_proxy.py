from typing import List, Tuple, Union

import h11
import pytest
from .._events import (
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from .._proxy import HeadToGetAdapter
from .._state import CLIENT, DONE, MUST_CLOSE, SERVER, SEND_BODY, SEND_RESPONSE
from .helpers import ConnectionPair


def make_sessions() -> Tuple[HeadToGetAdapter, ConnectionPair, ConnectionPair]:
    downstream = ConnectionPair()
    upstream = ConnectionPair()
    adapter = HeadToGetAdapter()
    head_request = Request(
        method="HEAD",
        target="/resource",
        headers=[("Host", "example.com")],
    )

    downstream.send(CLIENT, [head_request, EndOfMessage()])
    get_request = adapter.downstream_request(head_request)
    assert get_request.method == b"GET"
    upstream.send(CLIENT, [get_request, EndOfMessage()])
    return adapter, downstream, upstream


def send_downstream_events(
    adapter: HeadToGetAdapter, downstream: ConnectionPair, events: List[Event]
) -> None:
    for event in events:
        adapter.send_downstream(downstream.conn[SERVER], event)


def feed_upstream_events(
    adapter: HeadToGetAdapter,
    upstream: ConnectionPair,
    events: Union[Event, List[Event]],
) -> List[Event]:
    if not isinstance(events, list):
        events = [events]
    data = b""
    for event in events:
        new_data = upstream.conn[SERVER].send(event)
        if new_data is not None:
            data += new_data
    if data:
        upstream.conn[CLIENT].receive_data(data)

    output: List[Event] = []
    while True:
        event = upstream.conn[CLIENT].next_event()
        if event in (h11.NEED_DATA, h11.PAUSED):
            break
        output.extend(adapter.upstream_event(event))
    return output


def test_head_response_promises_no_body_and_drains_upstream_get() -> None:
    adapter, downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(
            status_code=200,
            headers=[("Content-Length", "11"), ("X-Test", "yes")],
        ),
    )
    assert downstream_events == [
        Response(
            status_code=200,
            headers=[("content-length", "11"), ("x-test", "yes")],
        ),
        EndOfMessage(),
    ]
    send_downstream_events(adapter, downstream, downstream_events)

    assert downstream.conn[SERVER].states == {CLIENT: DONE, SERVER: DONE}
    assert adapter.downstream_complete is True
    assert adapter.upstream_body_complete is False
    assert adapter.can_cache_content_length is True
    assert adapter.response_promise.content_length == 11

    assert (
        feed_upstream_events(adapter, upstream, [Data(b"hello "), Data(b"world")])
        == []
    )
    assert feed_upstream_events(adapter, upstream, EndOfMessage()) == []
    assert adapter.upstream_body_complete is True
    assert upstream.conn[CLIENT].states == {CLIENT: DONE, SERVER: DONE}

    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is True
    assert blockers == []
    adapter.start_next_cycle(downstream.conn[SERVER], upstream.conn[CLIENT])
    assert downstream.conn[SERVER].our_state is h11.IDLE
    assert upstream.conn[CLIENT].our_state is h11.IDLE


def test_trailer_receipt_is_cacheable_only_after_upstream_eom() -> None:
    adapter, _downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(
            status_code=200,
            headers=[("Transfer-Encoding", "chunked"), ("Trailer", "ETag")],
        ),
    )
    assert downstream_events == [
        Response(
            status_code=200,
            headers=[
                ("trailer", "ETag"),
                ("transfer-encoding", "chunked"),
            ],
        ),
        EndOfMessage(),
    ]
    assert adapter.response_promise.cache_trailers is True
    assert adapter.can_cache_trailers is False

    assert feed_upstream_events(adapter, upstream, Data(b"abc")) == []
    assert (
        feed_upstream_events(
            adapter, upstream, EndOfMessage(headers=[("ETag", "v1")])
        )
        == []
    )
    assert adapter.can_cache_trailers is True
    assert adapter.upstream_trailers == [(b"etag", b"v1")]
    assert upstream.conn[CLIENT].their_state is DONE


@pytest.mark.parametrize(
    "status_code, headers, expected_headers, cache_length",
    [
        (
            204,
            [("Content-Length", "10"), ("Transfer-Encoding", "chunked")],
            [],
            False,
        ),
        (
            304,
            [("Content-Length", "10"), ("Transfer-Encoding", "chunked")],
            [("content-length", "10")],
            True,
        ),
        (
            304,
            [("Transfer-Encoding", "chunked")],
            [],
            False,
        ),
    ],
)
def test_no_body_statuses_preserve_only_legal_downstream_headers(
    status_code, headers, expected_headers, cache_length
) -> None:
    adapter, downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter, upstream, Response(status_code=status_code, headers=headers)
    )
    assert downstream_events == [
        Response(status_code=status_code, headers=expected_headers),
        EndOfMessage(),
    ]
    send_downstream_events(adapter, downstream, downstream_events)
    assert feed_upstream_events(adapter, upstream, EndOfMessage()) == []
    assert adapter.can_cache_content_length is cache_length
    assert adapter.can_cache_trailers is False
    assert upstream.conn[CLIENT].their_state is DONE


def test_103_early_hints_remove_message_framing_headers() -> None:
    adapter, downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        InformationalResponse(
            status_code=103,
            headers=[
                ("Link", "</style>; rel=preload"),
                ("Content-Length", "10"),
                ("Transfer-Encoding", "chunked"),
            ],
        ),
    )
    assert downstream_events == [
        InformationalResponse(
            status_code=103,
            headers=[("link", "</style>; rel=preload")],
        )
    ]
    send_downstream_events(adapter, downstream, downstream_events)
    assert adapter.response_promise is None
    assert adapter.upstream_body_complete is False


def test_103_then_final_response_keeps_separate_promises() -> None:
    adapter, downstream, upstream = make_sessions()

    early_hints = feed_upstream_events(
        adapter,
        upstream,
        InformationalResponse(
            status_code=103,
            headers=[
                ("Link", "</style>; rel=preload"),
                ("Content-Length", "10"),
            ],
        ),
    )
    assert early_hints == [
        InformationalResponse(
            status_code=103,
            headers=[("link", "</style>; rel=preload")],
        )
    ]
    send_downstream_events(adapter, downstream, early_hints)

    final_response = feed_upstream_events(
        adapter,
        upstream,
        Response(status_code=200, headers=[("Content-Length", "10")]),
    )
    assert final_response == [
        Response(
            status_code=200,
            headers=[("content-length", "10")],
        ),
        EndOfMessage(),
    ]
    send_downstream_events(adapter, downstream, final_response)
    assert adapter.response_promise.status_code == 200
    assert adapter.downstream_complete is True


def test_downstream_disconnect_does_not_claim_upstream_drain() -> None:
    adapter, downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(
            status_code=200,
            headers=[("Transfer-Encoding", "chunked")],
        ),
    )
    send_downstream_events(adapter, downstream, downstream_events)
    adapter.mark_downstream_closed(downstream.conn[SERVER])

    assert adapter.downstream_closed is True
    assert adapter.downstream_complete is True
    assert adapter.upstream_body_complete is False
    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert "upstream GET body has not been drained" in blockers
    assert "downstream connection is not DONE/DONE" in blockers

    assert feed_upstream_events(adapter, upstream, Data(b"still readable")) == []
    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert blockers == [
        "downstream connection is not DONE/DONE",
        "upstream GET body has not been drained",
        "upstream connection is not DONE/DONE",
    ]


def test_upstream_close_is_recorded_without_claiming_a_drained_body() -> None:
    adapter, _downstream, upstream = make_sessions()

    assert adapter.upstream_closed is False
    with pytest.raises(h11.RemoteProtocolError):
        adapter.mark_upstream_closed(upstream.conn[CLIENT])

    assert adapter.upstream_closed is True
    assert adapter.upstream_body_complete is False
    assert upstream.conn[CLIENT].their_state is h11.ERROR
    _reusable, blockers = adapter.can_reuse(
        _downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert "upstream GET body has not been drained" in blockers
    assert "upstream connection is not DONE/DONE" in blockers


def test_upstream_close_after_drain_does_not_add_a_reuse_blocker() -> None:
    adapter, downstream, upstream = make_sessions()

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(status_code=200, headers=[("Content-Length", "2")]),
    )
    send_downstream_events(adapter, downstream, downstream_events)
    assert feed_upstream_events(
        adapter, upstream, [Data(b"ok"), EndOfMessage()]
    ) == []
    adapter.mark_upstream_closed(upstream.conn[CLIENT])

    assert adapter.upstream_closed is True
    assert adapter.upstream_body_complete is True
    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert blockers == ["upstream connection is not DONE/DONE"]


def test_reuse_waits_for_both_sessions_to_reach_done() -> None:
    adapter, downstream, upstream = make_sessions()
    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(status_code=200, headers=[("Content-Length", "3")]),
    )

    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert blockers == [
        "downstream response is not complete",
        "downstream connection is not DONE/DONE",
        "upstream GET body has not been drained",
        "upstream connection is not DONE/DONE",
    ]
    assert downstream.conn[SERVER].our_state is SEND_RESPONSE
    assert upstream.conn[CLIENT].their_state is SEND_BODY

    send_downstream_events(adapter, downstream, downstream_events)
    assert feed_upstream_events(adapter, upstream, Data(b"ab")) == []
    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert blockers == [
        "upstream GET body has not been drained",
        "upstream connection is not DONE/DONE",
    ]
    assert upstream.conn[CLIENT].their_state is SEND_BODY

    assert (
        feed_upstream_events(adapter, upstream, [Data(b"c"), EndOfMessage()]) == []
    )
    reusable, _blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is True


def test_connection_close_on_either_side_blocks_reuse() -> None:
    adapter = HeadToGetAdapter()
    downstream = ConnectionPair()
    upstream = ConnectionPair()
    head_request = Request(
        method="HEAD",
        target="/closing",
        headers=[("Host", "example.com"), ("Connection", "close")],
    )
    get_request = adapter.downstream_request(head_request)
    downstream.send(CLIENT, [head_request, EndOfMessage()])
    upstream.send(CLIENT, [get_request, EndOfMessage()])

    downstream_events = feed_upstream_events(
        adapter,
        upstream,
        Response(status_code=200, headers=[("Content-Length", "2")]),
    )
    send_downstream_events(adapter, downstream, downstream_events)
    assert (
        feed_upstream_events(adapter, upstream, [Data(b"ok"), EndOfMessage()]) == []
    )

    reusable, blockers = adapter.can_reuse(
        downstream.conn[SERVER], upstream.conn[CLIENT]
    )
    assert reusable is False
    assert "downstream connection is not DONE/DONE" in blockers
    assert downstream.conn[SERVER].states[SERVER] is MUST_CLOSE
    assert upstream.conn[CLIENT].states[CLIENT] is MUST_CLOSE

    with pytest.raises(h11.LocalProtocolError):
        adapter.start_next_cycle(downstream.conn[SERVER], upstream.conn[CLIENT])
