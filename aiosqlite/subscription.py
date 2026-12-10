import contextlib
import sqlite3

from collections import deque
from collections.abc import AsyncIterator
from typing import Deque, Optional

from .cursor import Cursor


class Subscription(AsyncIterator[sqlite3.Row]):
    """A read stream bound to one cursor and its committed snapshot."""

    def __init__(self, cursor: Cursor, chunk_size: int) -> None:
        self._cursor = cursor
        self._chunk_size = chunk_size
        self._buffer: Deque[sqlite3.Row] = deque()
        self._closed = False

    @property
    def cursor(self) -> Cursor:
        return self._cursor

    @property
    def closed(self) -> bool:
        return self._closed

    def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        return self

    async def __anext__(self) -> sqlite3.Row:
        if self._closed:
            raise StopAsyncIteration

        if not self._buffer:
            try:
                rows = await self._cursor.fetchmany(self._chunk_size)
            except BaseException:  # noqa: B036
                with contextlib.suppress(Exception):
                    await self.aclose()
                raise

            if not rows:
                await self.aclose()
                raise StopAsyncIteration

            self._buffer.extend(rows)

        return self._buffer.popleft()

    async def fetchone(self) -> Optional[sqlite3.Row]:
        """Fetch the next row, or ``None`` when the snapshot is exhausted."""
        try:
            return await self.__anext__()
        except StopAsyncIteration:
            return None

    async def aclose(self) -> None:
        """Release the cursor and its snapshot pin."""
        if self._closed:
            return

        self._closed = True
        self._buffer.clear()
        await self._cursor.close()

    async def __aenter__(self) -> "Subscription":
        return self

    async def __aexit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[object],
    ) -> None:
        await self.aclose()
