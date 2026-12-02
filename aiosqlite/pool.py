# Copyright Amethyst Reese
# Licensed under the MIT license

"""
A small connection pool with explicit reopen semantics.

Every pooled connection is initialized with the same three ingredients:

- a ``soundex`` SQL function for comparing values by pronunciation,
- :class:`sqlite3.Row` as the row factory,
- ``PRAGMA foreign_keys = ON``.

When the underlying database file is swapped out from under the pool (for
example, replaced by another device or process), call :meth:`Pool.reopen`
to discard the pooled connections and rebuild them against the new file,
restoring all three ingredients. Reopening invalidates every lease and
cursor handed out earlier; further use raises :exc:`StaleCursorError`.

Callers holding open transactions must commit or roll back explicitly
before reopening. The pool never settles transactions on their behalf.
"""

import asyncio
import sqlite3
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional, Union

from .core import connect, Connection
from .cursor import Cursor

__all__ = [
    "Pool",
    "Lease",
    "LeaseCursor",
    "PoolError",
    "PoolClosedError",
    "StaleCursorError",
    "soundex",
]


class PoolError(RuntimeError):
    """Base class for pool related errors."""


class PoolClosedError(PoolError):
    """Raised when acquiring from a pool that is not open."""


class StaleCursorError(PoolError):
    """Raised when using a lease or cursor invalidated by a reopen."""


_SOUNDEX_DIGITS = {
    **dict.fromkeys("BFPV", "1"),
    **dict.fromkeys("CGJKQSXZ", "2"),
    **dict.fromkeys("DT", "3"),
    "L": "4",
    **dict.fromkeys("MN", "5"),
    "R": "6",
}


def soundex(value: Any) -> Optional[str]:
    """Compute the American Soundex code for a value, for SQL registration."""
    if value is None:
        return None

    letters = [char for char in str(value).upper() if char.isalpha()]
    if not letters:
        return ""

    first, rest = letters[0], letters[1:]
    digits = []
    previous = _SOUNDEX_DIGITS.get(first, "")
    for char in rest:
        digit = _SOUNDEX_DIGITS.get(char, "")
        if digit and digit != previous:
            digits.append(digit)
        if char not in "HW":
            previous = digit

    return (first + "".join(digits) + "000")[:4]


class Pool:
    """A fixed-size pool of initialized aiosqlite connections."""

    def __init__(
        self,
        database: Union[str, Path],
        *,
        size: int = 4,
        **connect_kwargs: Any,
    ) -> None:
        if size < 1:
            raise ValueError("pool size must be at least 1")

        self._database = database
        self._size = size
        self._connect_kwargs = connect_kwargs
        self._connections: list[Connection] = []
        self._idle: "asyncio.Queue[Connection]" = asyncio.Queue()
        self._generation = 0
        self._open_error: Optional[BaseException] = None
        self._lock = asyncio.Lock()

    @property
    def generation(self) -> int:
        """Monotonic counter bumped by every reopen, invalidating old leases."""
        return self._generation

    @property
    def size(self) -> int:
        return self._size

    async def _init_connection(self, connection: Connection) -> None:
        await connection.create_function("soundex", 1, soundex)
        connection.row_factory = sqlite3.Row
        await connection.execute("PRAGMA foreign_keys = ON")

    async def _open_locked(self) -> None:
        connections: list[Connection] = []
        try:
            for _ in range(self._size):
                connection = await connect(self._database, **self._connect_kwargs)
                connections.append(connection)
                await self._init_connection(connection)
        except BaseException as error:
            # never leave half-initialized handles behind to be handed out
            for connection in connections:
                await connection.close()
            self._connections = []
            self._idle = asyncio.Queue()
            self._open_error = error
            raise

        self._connections = connections
        self._idle = asyncio.Queue()
        for connection in connections:
            self._idle.put_nowait(connection)
        self._open_error = None

    async def open(self) -> None:
        """Open and initialize all pooled connections."""
        async with self._lock:
            if self._connections:
                raise PoolError("pool is already open; use reopen() instead")
            await self._open_locked()

    async def reopen(self) -> None:
        """
        Close every pooled connection and rebuild them against the database.

        All leases and cursors handed out before this call become stale and
        raise :exc:`StaleCursorError` on further use. Callers with open
        transactions must commit or roll back explicitly before reopening.
        """
        async with self._lock:
            self._generation += 1
            stale, self._connections = self._connections, []
            self._idle = asyncio.Queue()
            for connection in stale:
                await connection.close()
            await self._open_locked()

    async def close(self) -> None:
        """Close all pooled connections and invalidate outstanding leases."""
        async with self._lock:
            self._generation += 1
            connections, self._connections = self._connections, []
            self._idle = asyncio.Queue()
            self._open_error = None
            for connection in connections:
                await connection.close()

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator["Lease"]:
        """
        Borrow a connection from the pool.

        Raises :exc:`PoolClosedError` if the pool is not open, or if the last
        open or reopen failed, so a half-initialized handle is never served.
        """
        if self._open_error is not None:
            raise PoolClosedError("pool failed to open") from self._open_error
        if not self._connections:
            raise PoolClosedError("pool is not open")

        connection = await self._idle.get()
        lease = Lease(self, connection, self._generation)
        try:
            yield lease
        finally:
            lease._release()


class Lease:
    """A checked-out pooled connection, valid only for its pool generation."""

    def __init__(self, pool: Pool, connection: Connection, generation: int) -> None:
        self._pool = pool
        self._connection = connection
        self._generation = generation
        self._released = False

    def _check_live(self) -> None:
        if self._released or self._generation != self._pool._generation:
            raise StaleCursorError(
                "this handle was invalidated by a pool reopen; "
                "acquire a fresh lease from the pool"
            )

    def _release(self) -> None:
        if self._released:
            return
        self._released = True
        pool = self._pool
        if self._generation == pool._generation and self._connection in (
            pool._connections
        ):
            pool._idle.put_nowait(self._connection)

    @property
    def connection(self) -> Connection:
        """The underlying aiosqlite connection, if the lease is still live."""
        self._check_live()
        return self._connection

    @property
    def in_transaction(self) -> bool:
        self._check_live()
        return self._connection.in_transaction

    async def commit(self) -> None:
        self._check_live()
        await self._connection.commit()

    async def rollback(self) -> None:
        self._check_live()
        await self._connection.rollback()

    async def cursor(self) -> "LeaseCursor":
        self._check_live()
        return LeaseCursor(self, await self._connection.cursor())

    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "LeaseCursor":
        cursor = await self.cursor()
        await cursor.execute(sql, parameters)
        return cursor


class LeaseCursor:
    """A cursor proxy that refuses to work once its lease has gone stale."""

    def __init__(self, lease: Lease, cursor: Cursor) -> None:
        self._lease = lease
        self._cursor = cursor

    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> "LeaseCursor":
        self._lease._check_live()
        await self._cursor.execute(sql, parameters)
        return self

    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> "LeaseCursor":
        self._lease._check_live()
        await self._cursor.executemany(sql, parameters)
        return self

    async def fetchone(self) -> Optional[sqlite3.Row]:
        self._lease._check_live()
        return await self._cursor.fetchone()

    async def fetchmany(self, size: Optional[int] = None) -> Iterable[sqlite3.Row]:
        self._lease._check_live()
        return await self._cursor.fetchmany(size)

    async def fetchall(self) -> Iterable[sqlite3.Row]:
        self._lease._check_live()
        return await self._cursor.fetchall()

    async def close(self) -> None:
        self._lease._check_live()
        await self._cursor.close()

    @property
    def rowcount(self) -> int:
        self._lease._check_live()
        return self._cursor.rowcount

    @property
    def lastrowid(self) -> Optional[int]:
        self._lease._check_live()
        return self._cursor.lastrowid

    @property
    def description(self) -> Any:
        self._lease._check_live()
        return self._cursor.description

    async def __aiter__(self) -> AsyncIterator[sqlite3.Row]:
        self._lease._check_live()
        async for row in self._cursor:
            self._lease._check_live()
            yield row

    async def __aenter__(self) -> "LeaseCursor":
        self._lease._check_live()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            await self.close()
        except StaleCursorError:
            pass
