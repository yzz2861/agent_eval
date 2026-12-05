from __future__ import annotations

import asyncio
import threading
from typing import Any, Callable

import redis.asyncio as redis_async

from fakeredis._helpers import NoResponse, SimpleError
from fakeredis._socket._fakesocket import FakeSocket
from fakeredis._typing import async_timeout


class AsyncFakeSocket(FakeSocket):
    _connection_error_class = redis_async.ConnectionError

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._closed_event: asyncio.Event | None = None
        self.responses: asyncio.Queue = asyncio.Queue()  # type:ignore
        # Set whenever a response is enqueued so can_read() can wait on it instead of polling the queue (see can_read).
        self._response_available: asyncio.Event = asyncio.Event()
        self._closed_event = asyncio.Event()
        self._event_loop = asyncio.get_running_loop()
        self._loop_thread_ident = threading.get_ident()

    class _BlockingEvent:
        def __init__(self, event: asyncio.Event) -> None:
            self._event = event
            self._loop = asyncio.get_running_loop()

        def wait_sync(self) -> None:
            self._event.wait()

        def set_from_thread(self) -> None:
            event = self._event
            self._loop.call_soon_threadsafe(event.set)

    def put_response(self, msg: Any) -> None:
        if not self.responses:
            return
        self.responses.put_nowait(msg)
        if threading.get_ident() == self._loop_thread_ident:
            self._response_available.set()
        else:
            # Called from another thread, e.g. a sync client publishing to a channel this socket subscribes to on a
            # shared FakeServer: a plain set() would not wake this socket's sleeping event loop, so the wakeup must be
            # marshalled through it.
            try:
                self._event_loop.call_soon_threadsafe(self._response_available.set)
            except RuntimeError:  # the loop is already closed
                pass

    def close(self) -> None:
        if self._closed:
            return
        super().close()
        if threading.get_ident() == self._loop_thread_ident:
            self._closed_event.set()
            self._response_available.set()
        else:
            try:
                self._event_loop.call_soon_threadsafe(self._set_closed_events)
            except RuntimeError:  # the loop is already closed
                pass

    def _set_closed_events(self) -> None:
        self._closed_event.set()
        self._response_available.set()

    async def wait_closed(self) -> None:
        await self._closed_event.wait()

    async def _async_blocking(
        self,
        timeout: float | None,
        func: Callable[[bool], Any],
        event: asyncio.Event,
        callback: Callable[[], None],
        shape: Callable[[Any], Any] | None = None,
        clock: Any | None = None,
        deadline: float | None = None,
        token: int | None = None,
    ) -> None:
        def empty() -> Any:
            """The reply for an empty outcome -- a timeout, or an unblock with TIMEOUT -- shaped when it happens."""
            return None if shape is None else self._decode_result(shape(None))

        result: Any = None
        server = self._server
        database = self._db
        try:
            if clock is None:
                async with async_timeout(timeout if timeout else None):
                    while True:
                        await event.wait()
                        event.clear()
                        # This is a coroutine outside the normal control flow that locks the server, so we have to take
                        # our own lock.
                        with server.lock:
                            if self._unblock_reason is not None:
                                try:
                                    self._take_unblock_reason()
                                    result = empty()
                                except SimpleError as exc:
                                    result = self._decode_result(exc)
                                break
                            ret = func(False)
                            if ret is not None:
                                result = self._decode_result(ret if shape is None else shape(ret))
                                break
            else:
                while True:
                    if self._closed_by_event_clock:
                        result = self._connection_error_class("Connection closed by server.")
                        break
                    await event.wait()
                    event.clear()
                    if self._closed or server is None:
                        result = self._connection_error_class("Connection closed by server.")
                        break
                    with server.lock:
                        if self._unblock_reason is not None:
                            try:
                                self._take_unblock_reason()
                                result = empty()
                            except SimpleError as exc:
                                result = self._decode_result(exc)
                            break
                        if self._closed:
                            result = self._connection_error_class("Connection closed by server.")
                            break
                        reason, ret = clock.resolve(token)
                        if reason is not None:
                            result = self._decode_result(ret if shape is None else shape(ret))
                            break
        except asyncio.TimeoutError:
            if server is not None:
                with server.lock:
                    result = empty()
            else:
                result = empty()
        finally:
            if server is not None and database is not None:
                with server.lock:
                    if clock is not None and token is not None:
                        clock.unregister_waiter(token)
                    if callback in database._change_callbacks:
                        database.remove_change_callback(callback)
                    self._blocked = False
                    self._unblock_reason = None
            else:
                if clock is not None and token is not None:
                    clock.unregister_waiter(token)
            self.put_response(result)
            if not self._closed:
                self.resume()

    def _blocking(
        self,
        timeout: float | None,
        func: Callable[[bool], None],
        shape: Callable[[Any], Any] | None = None,
    ) -> Any:
        # A command only ever blocks from inside the client's running event loop.
        loop = asyncio.get_running_loop()
        ret = func(True)
        if ret is not None or self._in_transaction:
            return ret if shape is None else shape(ret)
        event = asyncio.Event()
        clock_event = self._BlockingEvent(event)
        clock = self._server.event_clock
        deadline = None
        token = None

        def callback() -> None:
            loop.call_soon_threadsafe(event.set)

        if clock is not None:
            deadline = clock.time + timeout if timeout else None
            token = clock.register_waiter(self, func, deadline, self._db, clock_event)
            self._blocking_token = token
        else:
            self._db.add_change_callback(callback)
        self._blocked = True
        self.pause()
        # `shape` travels with the task: the reply is put on the queue from there, past the point where the command that
        # blocked could still touch it.
        loop.create_task(self._async_blocking(timeout, func, event, callback, shape, clock, deadline, token))
        return NoResponse()
