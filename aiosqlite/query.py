# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
from collections.abc import AsyncIterator, Iterable
from typing import Any, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .core import Connection


class QueryHandle:
    def __init__(
        self,
        conn: "Connection",
        cursor: sqlite3.Cursor,
        step_size: int,
        *,
        owns_cursor: bool = True,
    ) -> None:
        if step_size <= 0:
            raise ValueError("step_size must be greater than zero")

        self._conn = conn
        self._cursor = cursor
        self._step_size = step_size
        self._owns_cursor = owns_cursor
        self._closed = False
        self._signal: Optional[asyncio.Future] = None
        self._signal_exception: Optional[BaseException] = None
        self._active_future: Optional[asyncio.Future] = None

        conn._register_query_handle(self)

    @property
    def step_size(self) -> int:
        return self._step_size

    @property
    def cursor(self) -> sqlite3.Cursor:
        return self._cursor

    def _get_signal(self) -> asyncio.Future:
        if self._signal is None or self._signal.done():
            self._signal = asyncio.get_event_loop().create_future()
            self._signal.add_done_callback(self._consume_signal)
            if self._signal_exception is not None:
                exception = self._signal_exception
                self._signal.set_exception(exception)
        return self._signal

    def _consume_signal(self, signal: asyncio.Future) -> None:
        if not signal.cancelled():
            signal.exception()

    def signal(self, exception: BaseException) -> None:
        self._signal_exception = exception
        signal = self._signal
        if signal is not None and not signal.done():
            signal.set_exception(exception)

    async def _wait(self, future: asyncio.Future) -> Any:
        self._active_future = future
        signal = self._get_signal()
        try:
            await asyncio.wait((future, signal), return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            if signal.done() and signal.exception() is not None:
                raise signal.exception()
            raise

        if signal.done():
            if future.done():
                future.exception()
            else:
                future.add_done_callback(lambda result: result.exception())
            raise signal.exception()
        self._active_future = None
        return future.result()

    async def fetch_batch(self) -> Iterable[sqlite3.Row]:
        if self._closed:
            raise ValueError("query handle closed")
        if self._signal_exception is not None:
            raise self._signal_exception

        rows = await self._wait(
            self._conn._submit(self._cursor.fetchmany, self._step_size)
        )
        await asyncio.sleep(0)
        return rows

    async def batches(self) -> AsyncIterator[Iterable[sqlite3.Row]]:
        while True:
            rows = await self.fetch_batch()
            if not rows:
                return
            yield rows

    async def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        async for rows in self.batches():
            for row in rows:
                yield row

    async def aclose(self) -> None:
        if self._closed:
            return

        self._closed = True
        self._conn._unregister_query_handle(self)
        if self._signal is not None and self._signal.done():
            self._signal.exception()
        if self._active_future is not None:
            future = self._active_future
            self._active_future = None
            if future.done():
                future.exception()
            else:
                future.add_done_callback(lambda result: result.exception())

        if self._owns_cursor:
            try:
                await self._conn._execute(self._cursor.close)
            except (ValueError, sqlite3.ProgrammingError):
                pass

    async def __aenter__(self) -> "QueryHandle":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.aclose()
