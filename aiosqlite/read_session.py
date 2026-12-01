# Copyright Amethyst Reese
# Licensed under the MIT license

"""Explicit, snapshot-stable read sessions for WAL databases.

Python's :mod:`sqlite3` exposes a connection, not a snapshot handle.  To keep
several requests on one consistent WAL snapshot, all requests must therefore
use the same connection and keep one read transaction open on it.  This module
packages that pattern into an explicit :class:`ReadSession` keyed by an
application supplied ``session_id``.

Reads in one session share a snapshot but are serialized: SQLite connections
are not safe for concurrent use, and the ``sqlite3`` module does not expose
``sqlite3_snapshot``.  Requests that genuinely need to run SQL at the same
time must use different session ids (and therefore different connections),
which may observe different commits.  Asking for parallel reads on one
snapshot raises :class:`ReadSessionUnsupportedError`.
"""

from __future__ import annotations

import asyncio
import os
import urllib.parse
from collections import deque
from collections.abc import AsyncIterator, Hashable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from sqlite3 import Error, NotSupportedError, Row
from typing import Any, Optional, Union

from .context import contextmanager
from .core import Connection, connect
from .cursor import Cursor

__all__ = [
    "ReadSession",
    "ReadSessionPool",
    "ReadSessionError",
    "ReadSessionClosedError",
    "ReadSessionCapacityError",
    "ReadSessionUnsupportedError",
]


class ReadSessionError(Error):
    """Base class for errors raised by explicit read sessions."""


class ReadSessionClosedError(ReadSessionError):
    """Raised when a released or closed read session is used again."""


class ReadSessionCapacityError(ReadSessionError):
    """Raised when no read connection becomes free before the wait expires."""

    def __init__(
        self, session_id: Hashable, capacity: int, timeout: Optional[float]
    ) -> None:
        self.session_id = session_id
        self.capacity = capacity
        self.timeout = timeout
        message = (
            f"read session {session_id!r} could not acquire a connection: "
            f"all {capacity} read connection(s) are leased to other sessions"
        )
        if timeout is None:
            message += " (waited indefinitely)"
        else:
            message += f" (waited {timeout:.3f}s)"
        super().__init__(message)


class ReadSessionUnsupportedError(ReadSessionError, NotSupportedError):
    """Raised when SQLite cannot provide the requested snapshot behavior."""


def _database_uri(database: Union[str, bytes, Path], read_only: bool) -> str:
    if isinstance(database, bytes):
        location = database.decode("utf-8")
    else:
        location = os.fspath(database)
    if isinstance(location, bytes):
        location = location.decode("utf-8")

    if location == ":memory:" or location.startswith("file::memory:"):
        raise ReadSessionUnsupportedError(
            "read sessions need a file-backed WAL database; separate "
            ":memory: connections do not share a WAL snapshot"
        )

    if location.startswith("file:"):
        if read_only and "mode=" not in location:
            separator = "&" if "?" in location else "?"
            location = f"{location}{separator}mode=ro"
        return location

    quoted = urllib.parse.quote(location, safe="/:\\")
    mode = "?mode=ro" if read_only else ""
    return f"file:{quoted}{mode}"


@dataclass(eq=False)
class _SessionCore:
    """State shared by every lease that uses the same snapshot."""

    session_id: Hashable
    connection: Connection
    snapshot_id: int
    data_version: int
    opened_at: float
    leases: int = 0
    closed: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class ReadSession:
    """A lease on one stable WAL snapshot, identified by ``session_id``.

    Instances are produced by :meth:`ReadSessionPool.acquire` or
    :meth:`ReadSessionPool.session`.  Several leases with the same
    ``session_id`` share one underlying connection, one read transaction and
    therefore one snapshot.  Their SQL is serialized on the connection's worker
    thread; it is *not* executed in parallel.

    ``await session.close()`` releases this lease and returns ``None``.  It is
    idempotent per lease.  The underlying snapshot ends only when the last
    lease for that ``session_id`` is released.  After that the pooled connection
    may be handed to a different session, which starts a new read transaction
    and a new snapshot.
    """

    __slots__ = ("_core", "_pool", "_released", "_release_task")

    def __init__(self, pool: "ReadSessionPool", core: _SessionCore) -> None:
        self._pool = pool
        self._core = core
        self._released = False
        self._release_task: Optional[asyncio.Future[None]] = None

    def __repr__(self) -> str:
        state = "released" if self._released else "open"
        return (
            f"ReadSession(session_id={self._core.session_id!r}, "
            f"snapshot_id={self._core.snapshot_id}, "
            f"leases={self._core.leases}, state={state})"
        )

    @property
    def session_id(self) -> Hashable:
        """Application supplied identity shared by leases of one snapshot."""
        return self._core.session_id

    @property
    def snapshot_id(self) -> int:
        """Monotonic id assigned by the pool when this snapshot was pinned."""
        return self._core.snapshot_id

    @property
    def data_version(self) -> int:
        """Connection-local ``PRAGMA data_version`` at snapshot time.

        This is diagnostic only.  SQLite does not expose a portable snapshot
        token, so the actual application-visible version is whatever the session's
        rows contain.
        """
        return self._core.data_version

    @property
    def opened_at(self) -> float:
        """Event-loop clock time when the snapshot was pinned."""
        return self._core.opened_at

    @property
    def lease_count(self) -> int:
        """Number of outstanding leases currently sharing this snapshot."""
        return self._core.leases

    @property
    def closed(self) -> bool:
        """True once this lease has been released or the pool closed it."""
        return self._released or self._core.closed

    @property
    def connection(self) -> Connection:
        """Underlying read-only aiosqlite connection.

        This is an escape hatch.  Operations performed directly on it bypass
        the session's serialization lock, though aiosqlite still serializes
        them on the connection's worker thread.  Do not close this connection.
        """
        return self._core.connection

    def _ensure_open(self) -> None:
        if self._released:
            raise ReadSessionClosedError(
                f"read session {self._core.session_id!r} lease has been released"
            )
        if self._core.closed:
            raise ReadSessionClosedError(
                f"read session {self._core.session_id!r} has been closed"
            )

    @contextmanager
    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Cursor:
        """Execute a read statement inside this snapshot and return a cursor.

        The cursor is tied to this lease.  Consume and close it before closing
        the lease; use :meth:`fetchall` when the whole result is needed.
        """
        self._ensure_open()
        async with self._core.lock:
            self._ensure_open()
            return await self._core.connection.execute(sql, parameters)

    @contextmanager
    async def cursor(self) -> Cursor:
        """Create a cursor on the session's shared connection."""
        self._ensure_open()
        async with self._core.lock:
            self._ensure_open()
            return await self._core.connection.cursor()

    async def fetchall(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Iterable[Row]:
        """Run one read and return all rows without leaking a cursor."""
        self._ensure_open()
        async with self._core.lock:
            self._ensure_open()
            cursor = await self._core.connection.execute(sql, parameters)
            try:
                return await cursor.fetchall()
            finally:
                await cursor.close()

    async def fetchone(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Optional[Row]:
        """Run one read and return its first row (or ``None``)."""
        self._ensure_open()
        async with self._core.lock:
            self._ensure_open()
            cursor = await self._core.connection.execute(sql, parameters)
            try:
                return await cursor.fetchone()
            finally:
                await cursor.close()

    async def execute_fetchall(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Iterable[Row]:
        """Alias for :meth:`fetchall` matching :meth:`Connection.execute_fetchall`."""
        return await self.fetchall(sql, parameters)

    async def close(self) -> None:
        """Release this lease; return ``None`` once the release is complete.

        Closing is idempotent and safe to call from ``finally`` blocks.  If the
        task is cancelled while closing, the release still runs to completion
        through a shielded task, and :class:`asyncio.CancelledError` is then
        re-raised.  Only the last lease for a session ends the snapshot.
        """
        if self._released:
            if self._release_task is not None:
                await asyncio.shield(self._release_task)
            return None

        self._released = True
        release = asyncio.ensure_future(self._pool._release(self._core))
        self._release_task = release
        try:
            await asyncio.shield(release)
        except asyncio.CancelledError:
            try:
                await release
            except Exception:
                pass
            raise
        return None

    async def __aenter__(self) -> "ReadSession":
        self._ensure_open()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()


class ReadSessionPool:
    """Own a bounded set of read-only connections and hand out snapshots.

    All connections are opened from ``database`` in SQLite WAL mode.  A
    ``session_id`` identifies one snapshot: leases with that id share the same
    connection and read transaction.  Different ids never share a snapshot.

    A connection is leased until every lease for its session has closed.  A
    free connection can then be reused by another session; the old read
    transaction is rolled back first and the next session's ``BEGIN`` pins a
    fresh snapshot.  If all connections are leased, :meth:`acquire` waits for
    one to become free.  With a timeout it raises
    :class:`ReadSessionCapacityError`; :meth:`try_acquire` returns ``None``
    instead.  Cancelling an ``acquire`` waiting task raises
    :class:`asyncio.CancelledError`, removes the waiter, and leaks no lease.

    The pool is bound to the event loop that first uses it.
    """

    def __init__(
        self,
        database: Union[str, bytes, Path],
        *,
        max_connections: int = 1,
        busy_timeout: float = 5.0,
        acquire_timeout: Optional[float] = None,
        read_only: bool = True,
        require_wal: bool = True,
        reuse_connections: bool = True,
        parallel_reads: bool = False,
    ) -> None:
        if max_connections < 1:
            raise ValueError("max_connections must be at least 1")
        if acquire_timeout is not None and acquire_timeout < 0:
            raise ValueError("acquire_timeout must be non-negative")
        if parallel_reads:
            raise ReadSessionUnsupportedError(
                "SQLite cannot provide parallel reads over one WAL snapshot: "
                "python's sqlite3 exposes connections, not snapshot handles. "
                "Acquire distinct session ids to read on distinct connections; "
                "those sessions may see different commits."
            )

        self._database = database
        self._uri = _database_uri(database, read_only)
        self._max_connections = max_connections
        self._busy_timeout = busy_timeout
        self._acquire_timeout = acquire_timeout
        self._require_wal = require_wal
        self._reuse_connections = reuse_connections
        self._idle: deque[Connection] = deque()
        self._sessions: dict[Hashable, _SessionCore] = {}
        self._connection_count = 0
        self._next_snapshot_id = 0
        self._closed = False
        self._condition: Optional[asyncio.Condition] = None

    @property
    def database(self) -> Union[str, bytes, Path]:
        return self._database

    @property
    def capacity(self) -> int:
        """Maximum number of read connections the pool may hold."""
        return self._max_connections

    @property
    def active_sessions(self) -> int:
        """Number of distinct session ids currently holding a snapshot."""
        return len(self._sessions)

    @property
    def idle_connections(self) -> int:
        """Number of open connections not currently leased to a session."""
        return len(self._idle)

    @property
    def connection_count(self) -> int:
        """Number of open connections, idle or leased."""
        return self._connection_count

    @property
    def closed(self) -> bool:
        return self._closed

    def _get_condition(self) -> asyncio.Condition:
        if self._condition is None:
            self._condition = asyncio.Condition()
        return self._condition

    async def _open_connection(self) -> Connection:
        connection = await connect(
            self._uri,
            uri=True,
            isolation_level=None,
            timeout=self._busy_timeout,
        )
        try:
            if self._require_wal:
                rows = list(await connection.execute_fetchall("PRAGMA journal_mode"))
                mode = str(rows[0][0]).lower() if rows else ""
                if mode != "wal":
                    raise ReadSessionUnsupportedError(
                        "read sessions require a WAL database, but journal_mode "
                        f"is {mode!r}. Open a writer connection and run "
                        "PRAGMA journal_mode=WAL first; SQLite cannot provide a "
                        "cross-connection snapshot in this journal mode."
                    )
            await connection.execute_fetchall("PRAGMA query_only = ON")
        except BaseException:
            await _close_quietly(connection)
            raise
        return connection

    async def _pin_snapshot(
        self, session_id: Hashable, connection: Connection
    ) -> _SessionCore:
        await connection.execute_fetchall("BEGIN")
        try:
            await connection.execute_fetchall("SELECT count(*) FROM sqlite_master")
            rows = list(await connection.execute_fetchall("PRAGMA data_version"))
            data_version = int(rows[0][0]) if rows else 0
        except BaseException:
            await _rollback_quietly(connection)
            raise

        self._next_snapshot_id += 1
        return _SessionCore(
            session_id=session_id,
            connection=connection,
            snapshot_id=self._next_snapshot_id,
            data_version=data_version,
            opened_at=asyncio.get_running_loop().time(),
        )

    async def acquire(
        self,
        session_id: Hashable,
        *,
        timeout: Optional[float] = None,
        parallel: bool = False,
    ) -> ReadSession:
        """Acquire a lease on ``session_id``'s snapshot.

        If a snapshot with this id is already active, another lease sharing it
        is returned immediately.  Otherwise a free connection is used, or the
        call waits for one.  ``timeout=None`` uses the pool's
        ``acquire_timeout`` (which may itself be ``None`` for no limit).  On
        expiry :class:`ReadSessionCapacityError` is raised.  Cancelling the
        awaiting task propagates :class:`asyncio.CancelledError` and removes
        the waiter without taking a lease.
        """
        if parallel:
            raise ReadSessionUnsupportedError(
                "SQLite cannot provide parallel reads over one WAL snapshot; "
                "use separate session ids for separate connections"
            )
        if session_id is None:
            raise TypeError("session_id must not be None")
        try:
            hash(session_id)
        except TypeError as error:
            raise TypeError("session_id must be hashable") from error

        wait_timeout = self._acquire_timeout if timeout is None else timeout
        loop = asyncio.get_running_loop()
        deadline = None if wait_timeout is None else loop.time() + wait_timeout

        condition = self._get_condition()
        async with condition:
            while True:
                if self._closed:
                    raise ReadSessionClosedError("read session pool is closed")

                core = self._sessions.get(session_id)
                if core is not None and not core.closed:
                    core.leases += 1
                    return ReadSession(self, core)

                connection: Optional[Connection] = None
                if self._idle:
                    connection = self._idle.popleft()
                elif self._connection_count < self._max_connections:
                    self._connection_count += 1
                    try:
                        connection = await self._open_connection()
                    except BaseException:
                        self._connection_count -= 1
                        raise

                if connection is not None:
                    try:
                        core = await self._pin_snapshot(session_id, connection)
                    except BaseException:
                        await _close_quietly(connection)
                        self._connection_count -= 1
                        raise
                    core.leases = 1
                    self._sessions[session_id] = core
                    return ReadSession(self, core)

                if deadline is not None:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise ReadSessionCapacityError(
                            session_id, self._max_connections, wait_timeout
                        )
                    try:
                        await asyncio.wait_for(condition.wait(), remaining)
                    except asyncio.TimeoutError:
                        raise ReadSessionCapacityError(
                            session_id, self._max_connections, wait_timeout
                        ) from None
                else:
                    await condition.wait()

    async def try_acquire(
        self, session_id: Hashable, *, parallel: bool = False
    ) -> Optional[ReadSession]:
        """Acquire without waiting; return ``None`` when all connections are leased."""
        try:
            return await self.acquire(session_id, timeout=0, parallel=parallel)
        except ReadSessionCapacityError:
            return None

    @asynccontextmanager
    async def session(
        self, session_id: Hashable, *, timeout: Optional[float] = None
    ) -> AsyncIterator[ReadSession]:
        """Async context manager that acquires and always releases one lease."""
        lease = await self.acquire(session_id, timeout=timeout)
        try:
            yield lease
        finally:
            await lease.close()

    async def _release(self, core: _SessionCore) -> None:
        condition = self._get_condition()
        async with condition:
            core.leases -= 1
            if core.leases > 0:
                return

            core.closed = True
            if self._sessions.get(core.session_id) is core:
                del self._sessions[core.session_id]

            # Wake capacity waiters only after the connection has actually
            # been rolled back, reused or closed below.

        # Wait for any read that already passed its closed check.  Ending the
        # read transaction before that read finishes could make a concurrent
        # cursor fetch fail or observe a different snapshot.
        disposed = True
        async with core.lock:
            if self._closed or not self._reuse_connections:
                await _close_quietly(core.connection)
                disposed = True
            elif await _rollback_quietly(core.connection):
                disposed = False
            else:
                await _close_quietly(core.connection)
                disposed = True

        close_after = False
        async with condition:
            if disposed:
                self._connection_count -= 1
            elif self._closed:
                self._connection_count -= 1
                close_after = True
            else:
                self._idle.append(core.connection)
            condition.notify_all()

        if close_after:
            await _close_quietly(core.connection)

    async def close(self) -> None:
        """Stop issuing sessions, close idle connections, and return ``None``.

        Acquires already waiting are woken and raise
        :class:`ReadSessionClosedError`.  Sessions that are still leased are
        allowed to finish; their connections are closed when their last lease
        is released.  Calling ``close()`` again returns ``None``.
        """
        condition = self._get_condition()
        async with condition:
            if self._closed:
                return None
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
            self._connection_count -= len(idle)
            condition.notify_all()

        if not idle:
            return None

        closing = asyncio.ensure_future(_close_connections(idle))
        try:
            await asyncio.shield(closing)
        except asyncio.CancelledError:
            try:
                await closing
            except Exception:
                pass
            raise
        return None

    async def __aenter__(self) -> "ReadSessionPool":
        if self._closed:
            raise ReadSessionClosedError("read session pool is closed")
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()


async def _rollback_quietly(connection: Connection) -> bool:
    try:
        await connection.rollback()
        return True
    except Exception:
        return False


async def _close_quietly(connection: Connection) -> None:
    try:
        await connection.close()
    except Exception:
        pass


async def _close_connections(connections: Iterable[Connection]) -> None:
    for connection in connections:
        await _close_quietly(connection)
