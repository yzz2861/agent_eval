from __future__ import annotations

from collections.abc import Coroutine
from types import TracebackType
from typing import TYPE_CHECKING, Any, final

from .client_exceptions import ClientError, ServerDisconnectedError
from .client_reqrep import ClientResponse
from .connector import Connection
from .typedefs import StrOrURL

if TYPE_CHECKING:
    from .client import ClientSession
    from .client_reqrep import (
        ClientRequest,
        ClientTimeout,
        ConnectionKey,
    )
    from .tracing import Trace

__all__ = (
    "ConnectionLease",
    "ConnectionLeaseBusyError",
    "ConnectionLeaseClosedError",
    "ConnectionLeaseError",
)


class ConnectionLeaseError(ClientError, RuntimeError):
    """Base class for connection lease usage errors."""


class ConnectionLeaseBusyError(ConnectionLeaseError):
    """Raised when a lease starts another request before its response is consumed."""


class ConnectionLeaseClosedError(ConnectionLeaseError):
    """Raised when a request uses a lease that has been closed or failed."""


class _LeaseRequestContextManager(Coroutine[Any, Any, ClientResponse]):
    __slots__ = ("_coroutine", "_response")

    def __init__(self, coroutine: Coroutine[Any, None, ClientResponse]) -> None:
        self._coroutine = coroutine
        self._response: ClientResponse | None = None

    def send(self, value: Any) -> Any:
        return self._coroutine.send(value)

    def throw(self, *args: Any, **kwargs: Any) -> Any:
        return self._coroutine.throw(*args, **kwargs)

    def close(self) -> None:
        self._coroutine.close()

    def __await__(self) -> Any:
        return self._coroutine.__await__()

    def __iter__(self) -> Any:
        return self.__await__()

    async def __aenter__(self) -> ClientResponse:
        self._response = await self._coroutine
        return await self._response.__aenter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        assert self._response is not None
        await self._response.__aexit__(exc_type, exc_value, traceback)


@final
class ConnectionLease:
    """Pin one connection for a sequential group of client requests.

    The lease is created by :meth:`ClientSession.connection_lease` and used
    as an asynchronous context manager.  Requests made through the lease share
    the connection selected by the first request.  The connection is kept out
    of the ordinary connector pool until the lease exits normally.
    """

    __slots__ = (
        "_session",
        "_key",
        "_connection",
        "_current_response",
        "_response_consumed",
        "_request_in_progress",
        "_closed",
        "_failure",
    )

    def __init__(self, session: ClientSession) -> None:
        self._session = session
        self._key: ConnectionKey | None = None
        self._connection: Connection | None = None
        self._current_response: ClientResponse | None = None
        self._response_consumed = False
        self._request_in_progress = False
        self._closed = False
        self._failure: BaseException | None = None

    @property
    def closed(self) -> bool:
        """Return ``True`` after the lease has been released or failed."""
        return self._closed

    @property
    def failed(self) -> bool:
        """Return ``True`` if the pinned connection or a group request failed."""
        return self._failure is not None

    @property
    def connection(self) -> Connection | None:
        """Return the pinned connection, or ``None`` before the first request."""
        return self._connection

    @property
    def current_response(self) -> ClientResponse | None:
        """Return the response that must be consumed before the next request."""
        return self._current_response

    def request(
        self, method: str, url: StrOrURL, **kwargs: Any
    ) -> _LeaseRequestContextManager:
        """Create a request bound to this lease.

        The returned object is both awaitable and an asynchronous context
        manager, matching :meth:`ClientSession.request`.
        """
        return _LeaseRequestContextManager(self._request(method, url, **kwargs))

    def get(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``GET`` request bound to this lease."""
        return self.request("GET", url, **kwargs)

    def options(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create an ``OPTIONS`` request bound to this lease."""
        return self.request("OPTIONS", url, **kwargs)

    def head(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``HEAD`` request bound to this lease."""
        return self.request("HEAD", url, **kwargs)

    def post(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``POST`` request bound to this lease."""
        return self.request("POST", url, **kwargs)

    def put(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``PUT`` request bound to this lease."""
        return self.request("PUT", url, **kwargs)

    def patch(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``PATCH`` request bound to this lease."""
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: StrOrURL, **kwargs: Any) -> _LeaseRequestContextManager:
        """Create a ``DELETE`` request bound to this lease."""
        return self.request("DELETE", url, **kwargs)

    async def __aenter__(self) -> ConnectionLease:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def close(self) -> None:
        """Return a healthy pinned connection to the connector pool.

        A broken or dirty connection is closed instead.  This method is
        idempotent.
        """
        if self._closed:
            return
        self._closed = True

        response = self._current_response
        if response is not None and not self._is_response_consumed(response):
            response.close()

        connection = self._connection
        self._current_response = None
        self._response_consumed = False
        self._request_in_progress = False

        if connection is None:
            return

        connection._lease = None
        if connection._protocol is None:
            return
        if self._failure is not None or connection.closed:
            connection.close()
        else:
            connection.release()

    def _ensure_can_start(self) -> None:
        if self._closed:
            raise ConnectionLeaseClosedError(
                "Cannot start a request on a closed connection lease"
            ) from self._failure
        if self._failure is not None:
            raise ConnectionLeaseClosedError(
                "Connection lease failed because its pinned connection was lost"
            ) from self._failure
        if self._request_in_progress:
            raise ConnectionLeaseBusyError(
                "A connection lease does not support concurrent requests"
            )

        response = self._current_response
        if response is not None:
            if self._is_response_consumed(response):
                self._current_response = None
                self._response_consumed = False
            else:
                raise ConnectionLeaseBusyError(
                    "The previous leased response has not been fully consumed; "
                    "await response.read() or release the response before the "
                    "next request"
                )

    async def _request(
        self, method: str, url: StrOrURL, **kwargs: Any
    ) -> ClientResponse:
        self._ensure_can_start()
        self._request_in_progress = True
        try:
            kwargs["connection_lease"] = self
            return await self._session._request(method, url, **kwargs)
        finally:
            self._request_in_progress = False

    def _attach_response(self, response: ClientResponse) -> None:
        self._current_response = response
        self._response_consumed = self._is_response_consumed(response)

    def _note_response_consumed(self, response: ClientResponse) -> None:
        if response is self._current_response:
            self._response_consumed = True

    def _note_response_released(self, response: ClientResponse) -> None:
        if response is not self._current_response:
            return
        if self._is_response_consumed(response):
            self._current_response = None
            self._response_consumed = False
            return

        self._fail(
            ConnectionLeaseBusyError(
                "A leased response was released before its payload was consumed"
            )
        )
        connection = self._connection
        if connection is not None and connection._protocol is not None:
            connection.close()

    def _note_response_closed(self, response: ClientResponse) -> None:
        if response is self._current_response:
            self._fail(ConnectionLeaseError("The leased response was closed"))

    def _on_connection_release(self, connection: Connection) -> None:
        # Connection.release() is intercepted by Connection when a lease is
        # attached.  The lease intentionally keeps the protocol acquired.
        return None

    def _on_connection_close(self, connection: Connection) -> None:
        if self._failure is None and not self._closed:
            self._failure = ServerDisconnectedError(
                "The connection pinned by this request group was closed by the server"
            )

    def _fail(self, exc: BaseException) -> None:
        if self._failure is None:
            self._failure = exc

    async def _connect(
        self,
        req: ClientRequest,
        traces: list[Trace],
        timeout: ClientTimeout,
    ) -> Connection:
        if self._closed:
            raise ConnectionLeaseClosedError(
                "Cannot use a closed connection lease"
            ) from self._failure
        if self._failure is not None:
            raise ConnectionLeaseClosedError(
                "Connection lease failed; refusing to use another connection"
            ) from self._failure

        key = req.connection_key
        if self._key is None:
            self._key = key
            connector = self._session._connector
            if connector is None:
                raise RuntimeError("ClientSession is closed")
            try:
                connection = await connector.connect(
                    req, traces=traces, timeout=timeout
                )
            except BaseException as exc:
                self._fail(exc)
                raise
            connection._lease = self
            self._connection = connection
        elif key != self._key:
            raise ConnectionLeaseError(
                "A connection lease is bound to one endpoint and cannot serve "
                f"{key!r} after {self._key!r}"
            )

        connection = self._connection
        assert connection is not None
        if connection._protocol is None or connection.closed:
            error = ServerDisconnectedError(
                "The connection pinned by this request group was closed by the server"
            )
            self._fail(error)
            raise error
        return connection

    @staticmethod
    def _response_is_consumed(response: ClientResponse) -> bool:
        if response._body is not None:
            return True
        content = response.content
        return content is not None and content.at_eof()

    def _is_response_consumed(self, response: ClientResponse) -> bool:
        return self._response_consumed or self._response_is_consumed(response)
