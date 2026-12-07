from dataclasses import dataclass
from typing import TYPE_CHECKING, cast, List, Optional, Tuple

from ._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from ._headers import get_comma_header
from ._state import DONE, ERROR
from ._util import LocalProtocolError, RemoteProtocolError

if TYPE_CHECKING:
    from ._connection import Connection

__all__ = [
    "HeadToGetAdapter",
    "ResponsePromise",
]


@dataclass(frozen=True)
class ResponsePromise:
    """The response framing that may be exposed to the HEAD client."""

    status_code: int
    headers: List[Tuple[bytes, bytes]]
    content_length: Optional[int]
    cache_trailers: bool


class HeadToGetAdapter:
    """Adapt one downstream HEAD exchange to one upstream GET exchange.

    The adapter does not own sockets or h11 connections. It converts events
    between the two sessions and records whether either session has actually
    reached the end of its message.
    """

    def __init__(self) -> None:
        self._response_promise: Optional[ResponsePromise] = None
        self._upstream_body_complete = False
        self._downstream_complete = False
        self._upstream_closed = False
        self._downstream_closed = False
        self._upstream_trailers: Optional[List[Tuple[bytes, bytes]]] = None

    @property
    def response_promise(self) -> Optional[ResponsePromise]:
        return self._response_promise

    @property
    def upstream_body_complete(self) -> bool:
        return self._upstream_body_complete

    @property
    def downstream_complete(self) -> bool:
        return self._downstream_complete

    @property
    def upstream_closed(self) -> bool:
        return self._upstream_closed

    @property
    def downstream_closed(self) -> bool:
        return self._downstream_closed

    @property
    def upstream_trailers(self) -> Optional[List[Tuple[bytes, bytes]]]:
        return self._upstream_trailers

    @property
    def can_cache_content_length(self) -> bool:
        return (
            self._response_promise is not None
            and self._response_promise.content_length is not None
            and self._response_promise.status_code != 204
        )

    @property
    def can_cache_trailers(self) -> bool:
        return (
            self._upstream_body_complete
            and self._response_promise is not None
            and self._response_promise.cache_trailers
        )

    def downstream_request(self, request: Request) -> Request:
        if request.method != b"HEAD":
            raise LocalProtocolError("HeadToGetAdapter requires a HEAD request")
        return Request(
            method=b"GET",
            target=request.target,
            headers=list(request.headers),
            http_version=request.http_version,
        )

    def upstream_event(self, event: Event) -> List[Event]:
        if self._upstream_body_complete:
            raise LocalProtocolError("upstream response has already ended")

        if type(event) is InformationalResponse:
            return [self._adapt_informational_response(event)]

        if type(event) is Response:
            return self._adapt_response(event)

        if type(event) is Data:
            if self._response_promise is None:
                raise LocalProtocolError("received upstream Data before Response")
            return []

        if type(event) is EndOfMessage:
            return self._adapt_end_of_message(event)

        raise LocalProtocolError(f"unsupported upstream event: {type(event).__name__}")

    def mark_upstream_closed(self, connection: "Connection") -> None:
        connection.receive_data(b"")
        try:
            event = connection.next_event()
        except RemoteProtocolError:
            if connection.their_state is not ERROR:
                raise
            self._upstream_closed = True
            raise
        else:
            if type(event) is not ConnectionClosed:
                raise LocalProtocolError("expected a ConnectionClosed event")
            event = cast(ConnectionClosed, event)
        self._upstream_closed = True

    def mark_downstream_closed(self, connection: "Connection") -> None:
        connection.send(ConnectionClosed())
        self._downstream_closed = True

    def note_downstream_event_sent(self, event: Event) -> None:
        if type(event) is EndOfMessage:
            self._downstream_complete = True

    def send_downstream(
        self, connection: "Connection", event: Event
    ) -> Optional[bytes]:
        data = connection.send(event)
        self.note_downstream_event_sent(event)
        return data

    def can_reuse(
        self, downstream: "Connection", upstream: "Connection"
    ) -> Tuple[bool, List[str]]:
        blockers = []
        if not self._downstream_complete:
            blockers.append("downstream response is not complete")
        if not all(state is DONE for state in downstream.states.values()):
            blockers.append("downstream connection is not DONE/DONE")
        if not all(state is DONE for state in upstream.states.values()):
            if not self._upstream_body_complete:
                blockers.append("upstream GET body has not been drained")
            blockers.append("upstream connection is not DONE/DONE")
        return (not blockers, blockers)

    def start_next_cycle(
        self, downstream: "Connection", upstream: "Connection"
    ) -> None:
        reusable, blockers = self.can_reuse(downstream, upstream)
        if not reusable:
            raise LocalProtocolError(", ".join(blockers))
        downstream.start_next_cycle()
        upstream.start_next_cycle()
        self._response_promise = None
        self._upstream_body_complete = False
        self._downstream_complete = False
        self._upstream_closed = False
        self._downstream_closed = False
        self._upstream_trailers = None

    def _adapt_informational_response(
        self, event: InformationalResponse
    ) -> InformationalResponse:
        if event.status_code != 103:
            return event
        headers = self._remove_framing_headers(event.headers)
        return InformationalResponse(
            status_code=event.status_code,
            headers=headers,
            http_version=event.http_version,
            reason=event.reason,
        )

    def _adapt_response(self, event: Response) -> List[Event]:
        if self._response_promise is not None:
            raise LocalProtocolError("received a second final response")

        headers = list(event.headers)
        content_length = self._content_length(event)
        has_transfer_encoding = bool(
            get_comma_header(event.headers, b"transfer-encoding")
        )
        cache_trailers = has_transfer_encoding and event.status_code not in (
            204,
            304,
        )

        if event.status_code in (204, 304):
            headers = self._headers_for_no_body(event, headers)

        self._response_promise = ResponsePromise(
            status_code=event.status_code,
            headers=headers,
            content_length=content_length,
            cache_trailers=cache_trailers,
        )
        response = Response(
            status_code=event.status_code,
            headers=headers,
            http_version=event.http_version,
            reason=event.reason,
        )
        return [response, EndOfMessage()]

    def _adapt_end_of_message(self, event: EndOfMessage) -> List[Event]:
        if self._response_promise is None:
            raise LocalProtocolError("received EndOfMessage before Response")
        self._upstream_trailers = list(event.headers)
        self._upstream_body_complete = True
        return []

    def _headers_for_no_body(
        self, event: Response, headers: List[Tuple[bytes, bytes]]
    ) -> List[Tuple[bytes, bytes]]:
        if event.status_code == 204:
            return self._remove_framing_headers(headers)
        return self._remove_header(headers, b"transfer-encoding")

    @staticmethod
    def _content_length(event: Response) -> Optional[int]:
        values = get_comma_header(event.headers, b"content-length")
        if not values:
            return None
        return int(values[0])

    @staticmethod
    def _remove_framing_headers(
        headers: List[Tuple[bytes, bytes]]
    ) -> List[Tuple[bytes, bytes]]:
        return [
            (name, value)
            for name, value in headers
            if name not in (b"content-length", b"transfer-encoding")
        ]

    @staticmethod
    def _remove_header(
        headers: List[Tuple[bytes, bytes]], removed_name: bytes
    ) -> List[Tuple[bytes, bytes]]:
        return [(name, value) for name, value in headers if name != removed_name]
