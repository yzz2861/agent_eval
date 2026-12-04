import contextlib
from typing import Callable, Iterable, Iterator, Optional, TYPE_CHECKING, Union

from ._events import (
    ConnectionClosed,
    Data,
    EndOfMessage,
    Event,
    InformationalResponse,
    Request,
    Response,
)
from ._state import CLIENT, IDLE, SEND_BODY
from ._util import LocalProtocolError

if TYPE_CHECKING:
    from ._connection import Connection


BodyChunk = Union[bytes, bytearray, memoryview, Data, EndOfMessage]
BodyFactory = Callable[[], Union[BodyChunk, Iterable[BodyChunk]]]


class BodyUploadError(Exception):
    """Base exception for errors reported by :class:`BodyUpload`."""


class UploadBlocked(BodyUploadError):
    """The body source is not available until both upload gates are open."""


class UploadAborted(BodyUploadError):
    """The body source can no longer be opened for this request."""


class BodyUpload:
    """Lazily open a request body source after two independent gates open.

    A request body is not safe to produce merely because h11 has accepted a
    :class:`Request` event: the request headers may not have been written yet,
    and the peer may still reject the request.  This controller keeps one
    request/response cycle's body source closed until both of these are true:

    * :meth:`headers_sent` has been called by the transport after it wrote the
      complete request header block; and
    * the peer is ready to receive the body.  For an ``Expect: 100-continue``
      request this means a ``100 Continue`` response was observed.  When
      ``wait_for_100_continue=False`` is passed explicitly, readiness is
      established as soon as the header gate opens.

    A final response (for example a ``417 Expectation Failed``) received before
    the body source is opened permanently aborts it.  The factory is never
    called in that case.  The controller also closes an already-open source
    when an upload write fails, and it is detached when the connection starts a
    new request/response cycle.

    ``body_factory`` is called at most once for a cycle and must return either
    one ``bytes``-like chunk or an iterable of ``bytes``-like chunks and h11
    :class:`Data` / :class:`EndOfMessage` events.  A factory that opens a file
    can therefore safely be used for large manifests: it is only invoked after
    both gates have opened.
    """

    def __init__(
        self,
        connection: "Connection",
        body_factory: BodyFactory,
        *,
        request: Optional[Request] = None,
        wait_for_100_continue: Optional[bool] = None,
        expect_100_continue: Optional[bool] = None,
    ) -> None:
        if connection.our_role is not CLIENT:
            raise LocalProtocolError("BodyUpload requires a CLIENT connection")

        if expect_100_continue is not None:
            if (
                wait_for_100_continue is not None
                and wait_for_100_continue != expect_100_continue
            ):
                raise ValueError(
                    "wait_for_100_continue and expect_100_continue disagree"
                )
            wait_for_100_continue = expect_100_continue

        active = connection._active_upload
        if active is not None and not active.finished:
            raise LocalProtocolError("A request body upload is already active")

        self._connection = connection
        self._body_factory = body_factory
        self._headers_written = False
        self._peer_ready = False
        self._factory_call_count = 0
        self._body_source: Optional[Iterator[BodyChunk]] = None
        self._state = "waiting"
        self._final_response_seen = False

        if request is not None:
            if connection.our_state is not IDLE:
                raise LocalProtocolError(
                    "Cannot start an upload outside the request IDLE state"
                )
            self.header_bytes = connection.send(request)
            if wait_for_100_continue is None:
                wait_for_100_continue = connection.client_is_waiting_for_100_continue
            self._wait_for_100_continue = bool(wait_for_100_continue)
        else:
            if connection.our_state is not SEND_BODY:
                raise LocalProtocolError(
                    "A request must be sent before starting a body upload"
                )
            self.header_bytes = b""
            if wait_for_100_continue is None:
                wait_for_100_continue = connection.client_is_waiting_for_100_continue
            self._wait_for_100_continue = bool(wait_for_100_continue)

        self._peer_ready = not self._wait_for_100_continue

        if active is not None and active is not self:
            active._detach()
        connection._active_upload = self

    @property
    def wait_for_100_continue(self) -> bool:
        """Whether the peer gate waits for a ``100 Continue`` response."""

        return self._wait_for_100_continue

    @property
    def headers(self) -> bytes:
        """The serialized request header bytes produced by h11."""

        return self.header_bytes

    def send_headers(self) -> bytes:
        """Return the request header bytes that must be written to the peer."""

        return self.header_bytes

    @property
    def headers_written(self) -> bool:
        """Whether the transport has reported writing the request headers."""

        return self._headers_written

    @property
    def factory_called(self) -> bool:
        """Whether the body factory has been invoked for this cycle."""

        return self._factory_call_count != 0

    @property
    def factory_call_count(self) -> int:
        """How many times the body factory has been invoked for this cycle."""

        return self._factory_call_count

    @property
    def body_opened(self) -> bool:
        """Whether the body source has been opened."""

        return self._body_source is not None

    @property
    def aborted(self) -> bool:
        """Whether this body upload was abandoned before it completed."""

        return self._state == "aborted"

    @property
    def finished(self) -> bool:
        """Whether this upload completed or was aborted."""

        return self._state in ("complete", "aborted")

    @property
    def final_response_seen(self) -> bool:
        """Whether a final response arrived during this upload."""

        return self._final_response_seen

    def headers_sent(self) -> None:
        """Report that the complete request header block was written.

        This is gate one.  The body factory is not invoked by this call unless
        the peer gate is also open already, which is the normal situation for
        ``wait_for_100_continue=False``.
        """

        if self.finished:
            return
        self._headers_written = True
        self._maybe_open()

    mark_headers_sent = headers_sent
    mark_headers_written = headers_sent

    def peer_ready(self) -> None:
        """Open the peer gate manually (gate two).

        :meth:`Connection.next_event` calls this automatically when it sees a
        ``100 Continue`` response.  It is also useful for transports that
        implement a different readiness signal, and for tests.
        """

        if self.finished:
            return
        self._peer_ready = True
        self._maybe_open()

    mark_peer_ready = peer_ready
    continue_received = peer_ready

    @property
    def peer_gate_open(self) -> bool:
        """Whether the peer gate is open."""

        return self._peer_ready

    def body_source(self) -> Iterator[BodyChunk]:
        """Return the opened body source.

        Raises :class:`UploadBlocked` if either gate is still closed, and
        :class:`UploadAborted` if a final response or send failure has already
        ended this upload.
        """

        if self.aborted:
            raise UploadAborted("request body source was aborted")
        if self._state == "complete":
            raise UploadBlocked("request body source was already exhausted")
        self._maybe_open()
        if self._body_source is None:
            if not self._headers_written:
                raise UploadBlocked("request headers have not been written")
            if not self._peer_ready:
                raise UploadBlocked("peer is not ready to receive the body")
            raise UploadBlocked("request body source is not available")
        return self._body_source

    open_body_source = body_source
    body = body_source

    def next_event(self) -> Optional[Event]:
        """Return the next h11 event produced by the body source.

        ``None`` means either that the gates are still closed or that the body
        has already completed.  Use :attr:`body_opened` / :attr:`finished` to
        distinguish those cases.  After exhaustion this returns a single
        :class:`EndOfMessage` event before returning ``None``.
        """

        if self.aborted:
            raise UploadAborted("request body source was aborted")
        if self._state == "complete":
            return None
        self._maybe_open()
        if self._body_source is None:
            return None

        while True:
            try:
                chunk = next(self._body_source)
            except StopIteration:
                self._finish_source()
                return EndOfMessage()
            except BaseException:
                self.send_failed()
                raise

            if type(chunk) is Data:
                if not chunk.data:
                    continue
                return chunk
            if type(chunk) is EndOfMessage:
                self._finish_source()
                return chunk
            if isinstance(chunk, (bytes, bytearray, memoryview)):
                if not chunk:
                    continue
                return Data(data=bytes(chunk))
            self.send_failed()
            raise TypeError(
                "body factory must yield bytes-like objects, Data, or "
                "EndOfMessage events"
            )

    def send_next(self) -> Optional[bytes]:
        """Send the next body event through h11 and return its wire bytes.

        ``None`` means that the upload is blocked or complete.  The caller
        should write the returned bytes, and call :meth:`send_failed` if that
        write fails.
        """

        event = self.next_event()
        if event is None:
            return None
        try:
            return self._connection.send(event)
        except BaseException:
            self.send_failed()
            raise

    def send_failed(self) -> None:
        """Report that a header or body write failed.

        This aborts the body source and poisons the h11 connection so that it
        cannot accidentally be reused for another cycle.
        """

        self._abort()
        self._connection.send_failed()

    mark_send_failed = send_failed
    headers_failed = send_failed

    def on_event(self, event: Event) -> None:
        """Observe an event received from the connection.

        :meth:`Connection.next_event` calls this automatically while an upload
        is active, so transports normally do not need to call it themselves.
        """

        self._connection_event(event)

    def abort(self) -> None:
        """Abandon the upload without marking the h11 connection as errored."""

        self._abort()

    def close(self) -> None:
        """Close an opened body source and detach from the connection."""

        self._abort()
        self._detach()

    def _maybe_open(self) -> None:
        if self.finished or self._body_source is not None:
            return
        if not self._headers_written or not self._peer_ready:
            return

        self._factory_call_count += 1
        self._state = "open"
        try:
            source = self._body_factory()
            if isinstance(source, (bytes, bytearray, memoryview, Data, EndOfMessage)):
                self._body_source = iter([source])
            else:
                self._body_source = iter(source)
        except BaseException:
            self._abort()
            self._connection.send_failed()
            raise

    def _finish_source(self) -> None:
        self._state = "complete"
        self._close_source()

    def _abort(self) -> None:
        if self._state == "aborted":
            return
        self._state = "aborted"
        self._close_source()

    def _close_source(self) -> None:
        source = self._body_source
        self._body_source = None
        if source is not None:
            close = getattr(source, "close", None)
            if close is not None:
                with contextlib.suppress(Exception):
                    close()

    def _connection_event(self, event: Event) -> None:
        if self.finished:
            return
        if type(event) is InformationalResponse:
            if event.status_code == 100:
                self.peer_ready()
            return
        if type(event) is Response:
            self._final_response_seen = True
            self._abort()
            return
        if type(event) is ConnectionClosed:
            self._abort()

    def _connection_sent_event(self, event: Event) -> None:
        if type(event) is EndOfMessage and not self.finished:
            self._maybe_open()
            self._finish_source()

    def _connection_send_failed(self) -> None:
        self._abort()

    def _cycle_reset(self) -> None:
        self._close_source()
        if not self.finished:
            self._state = "aborted"
        self._detach()

    def _detach(self) -> None:
        if self._connection._active_upload is self:
            self._connection._active_upload = None


__all__ = [
    "BodyFactory",
    "BodyUpload",
    "BodyUploadError",
    "UploadAborted",
    "UploadBlocked",
]
