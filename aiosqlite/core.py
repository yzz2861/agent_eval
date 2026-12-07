# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Core implementation of aiosqlite proxies
"""

import asyncio
import logging
import sqlite3
from collections.abc import AsyncIterator, Generator, Iterable
from functools import partial
from pathlib import Path
from queue import Empty, Queue, SimpleQueue
from threading import Thread
from typing import Any, Callable, Literal, Optional, Set, Union
from warnings import warn

from .context import contextmanager
from .cursor import ClosedCursorError, Cursor

__all__ = [
    "connect",
    "ClosedCursorError",
    "Connection",
    "ConnectionLease",
    "Cursor",
    "ReadScope",
]

AuthorizerCallback = Callable[[int, str, str, str, str], int]

LOG = logging.getLogger("aiosqlite")


IsolationLevel = Optional[Literal["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]]


def set_result(fut: asyncio.Future, result: Any) -> None:
    """Set the result of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_result(result)


def set_exception(fut: asyncio.Future, e: BaseException) -> None:
    """Set the exception of a future if it hasn't been set already."""
    if not fut.done():
        fut.set_exception(e)


_STOP_RUNNING_SENTINEL = object()
_TxQueue = SimpleQueue[tuple[Optional[asyncio.Future], Callable[[], Any]]]


def _connection_worker_thread(tx: _TxQueue):
    """
    Execute function calls on a separate thread.

    :meta private:
    """
    while True:
        # Continues running until all queue items are processed,
        # even after connection is closed (so we can finalize all
        # futures)

        future, function = tx.get()

        try:
            LOG.debug("executing %s", function)
            result = function()

            if future:
                future.get_loop().call_soon_threadsafe(set_result, future, result)
            LOG.debug("operation %s completed", function)

            if result is _STOP_RUNNING_SENTINEL:
                break

        except BaseException as e:  # noqa B036
            LOG.debug("returning exception %s", e)
            if future:
                future.get_loop().call_soon_threadsafe(set_exception, future, e)


def _read_connection_settings(
    connection: sqlite3.Connection,
) -> tuple[Optional[str], Optional[type], Callable[[bytes], Any]]:
    return (
        connection.isolation_level,
        connection.row_factory,
        connection.text_factory,
    )


def _apply_connection_settings(
    connection: sqlite3.Connection,
    settings: tuple[Optional[str], Optional[type], Callable[[bytes], Any]],
) -> None:
    isolation_level, row_factory, text_factory = settings
    connection.isolation_level = isolation_level
    connection.row_factory = row_factory
    connection.text_factory = text_factory


class Connection:
    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> None:
        self._running = True
        self._connection: Optional[sqlite3.Connection] = None
        self._connector = connector
        self._tx: _TxQueue = SimpleQueue()
        self._iter_chunk_size = iter_chunk_size
        self._read_scope: Optional["ReadScope"] = None
        self._read_scope_default = True
        self._thread = Thread(target=_connection_worker_thread, args=(self._tx,))

        if loop is not None:
            warn(
                "aiosqlite.Connection no longer uses the `loop` parameter",
                DeprecationWarning,
            )

    def __del__(self):
        if self._connection is None:
            return

        warn(
            (
                f"{self!r} was deleted before being closed. "
                "Please use 'async with' or '.close()' to close the connection properly."
            ),
            ResourceWarning,
            stacklevel=1,
        )

        # Don't try to be creative here, the event loop may have already been closed.
        # Simply stop the worker thread, and let the underlying sqlite3 connection
        # be finalized by its own __del__.
        self.stop()

    def stop(self) -> Optional[asyncio.Future]:
        """Stop the background thread. Prefer `async with` or `await close()`"""
        self._running = False

        def close_and_stop():
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            return _STOP_RUNNING_SENTINEL

        try:
            future = asyncio.get_event_loop().create_future()
        except Exception:
            future = None

        self._tx.put_nowait((future, close_and_stop))
        return future

    @property
    def _conn(self) -> sqlite3.Connection:
        if self._connection is None:
            raise ValueError("no active connection")

        return self._connection

    def _execute_insert(self, sql: str, parameters: Any) -> Optional[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        cursor.execute("SELECT last_insert_rowid()")
        return cursor.fetchone()

    def _execute_fetchall(self, sql: str, parameters: Any) -> Iterable[sqlite3.Row]:
        cursor = self._conn.execute(sql, parameters)
        return cursor.fetchall()

    def _new_cursor(self, cursor: sqlite3.Cursor) -> Cursor:
        """Wrap a sqlite cursor and register it with the active read scope."""
        wrapped = Cursor(self, cursor)
        if self._read_scope is not None:
            self._read_scope._track(wrapped)
        return wrapped

    async def _execute(self, fn, *args, **kwargs):
        """Queue a function with the given arguments for execution."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        function = partial(fn, *args, **kwargs)
        future = asyncio.get_event_loop().create_future()

        self._tx.put_nowait((future, function))

        return await future

    async def _connect(self) -> "Connection":
        """Connect to the actual sqlite database."""
        if self._connection is None:
            try:
                future = asyncio.get_event_loop().create_future()
                self._tx.put_nowait((future, self._connector))
                self._connection = await future
            except BaseException:
                self.stop()
                self._connection = None
                raise

        return self

    def __await__(self) -> Generator[Any, None, "Connection"]:
        self._thread.start()
        return self._connect().__await__()

    async def __aenter__(self) -> "Connection":
        return await self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    @contextmanager
    async def cursor(self) -> Cursor:
        """Create an aiosqlite cursor wrapping a sqlite3 cursor object."""
        return self._new_cursor(await self._execute(self._conn.cursor))

    async def commit(self) -> None:
        """Commit the current transaction."""
        await self._execute(self._conn.commit)

    async def rollback(self) -> None:
        """Roll back the current transaction."""
        await self._execute(self._conn.rollback)

    async def close(self) -> None:
        """Complete queued queries/cursors and close the connection."""

        if self._connection is None:
            return

        try:
            await self._execute(self._conn.close)
        except Exception:
            LOG.info("exception occurred while closing connection")
            raise
        finally:
            self._connection = None
            future = self.stop()
            if future:
                await future

    @contextmanager
    async def execute(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Cursor:
        """Helper to create a cursor and execute the given query."""
        if parameters is None:
            parameters = []
        cursor = await self._execute(self._conn.execute, sql, parameters)
        return self._new_cursor(cursor)

    @contextmanager
    async def execute_insert(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Optional[sqlite3.Row]:
        """Helper to insert and get the last_insert_rowid."""
        if parameters is None:
            parameters = []
        return await self._execute(self._execute_insert, sql, parameters)

    @contextmanager
    async def execute_fetchall(
        self, sql: str, parameters: Optional[Iterable[Any]] = None
    ) -> Iterable[sqlite3.Row]:
        """Helper to execute a query and return all the data."""
        if parameters is None:
            parameters = []
        return await self._execute(self._execute_fetchall, sql, parameters)

    @contextmanager
    async def executemany(
        self, sql: str, parameters: Iterable[Iterable[Any]]
    ) -> Cursor:
        """Helper to create a cursor and execute the given multiquery."""
        cursor = await self._execute(self._conn.executemany, sql, parameters)
        return self._new_cursor(cursor)

    @contextmanager
    async def executescript(self, sql_script: str) -> Cursor:
        """Helper to create a cursor and execute a user script."""
        cursor = await self._execute(self._conn.executescript, sql_script)
        return self._new_cursor(cursor)

    async def interrupt(self) -> None:
        """Interrupt pending queries."""
        return self._conn.interrupt()

    async def create_function(
        self, name: str, num_params: int, func: Callable, deterministic: bool = False
    ) -> None:
        """
        Create user-defined function that can be later used
        within SQL statements. Must be run within the same thread
        that query executions take place so instead of executing directly
        against the connection, we defer this to `run` function.

        If ``deterministic`` is true, the created function is marked as deterministic,
        which allows SQLite to perform additional optimizations. This flag is supported
        by SQLite 3.8.3 or higher, ``NotSupportedError`` will be raised if used with
        older versions.
        """
        await self._execute(
            self._conn.create_function,
            name,
            num_params,
            func,
            deterministic=deterministic,
        )

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    @property
    def isolation_level(self) -> Optional[str]:
        return self._conn.isolation_level

    @isolation_level.setter
    def isolation_level(self, value: IsolationLevel) -> None:
        self._conn.isolation_level = value

    @property
    def row_factory(self) -> Optional[type]:
        return self._conn.row_factory

    @row_factory.setter
    def row_factory(self, factory: Optional[type]) -> None:
        self._conn.row_factory = factory

    @property
    def text_factory(self) -> Callable[[bytes], Any]:
        return self._conn.text_factory

    @text_factory.setter
    def text_factory(self, factory: Callable[[bytes], Any]) -> None:
        self._conn.text_factory = factory

    @property
    def total_changes(self) -> int:
        return self._conn.total_changes

    async def enable_load_extension(self, value: bool) -> None:
        await self._execute(self._conn.enable_load_extension, value)  # type: ignore

    async def load_extension(self, path: str):
        await self._execute(self._conn.load_extension, path)  # type: ignore

    async def set_progress_handler(
        self, handler: Callable[[], Optional[int]], n: int
    ) -> None:
        await self._execute(self._conn.set_progress_handler, handler, n)

    async def set_trace_callback(self, handler: Callable) -> None:
        await self._execute(self._conn.set_trace_callback, handler)

    async def set_authorizer(
        self, authorizer_callback: Optional[AuthorizerCallback]
    ) -> None:
        """
        Set an authorizer callback to control database access.

        The authorizer callback is invoked for each SQL statement that is prepared,
        and controls whether specific operations are permitted.

        Example::

            import sqlite3

            def restrict_drops(action_code, arg1, arg2, db_name, trigger_name):
                # Deny all DROP operations
                if action_code == sqlite3.SQLITE_DROP_TABLE:
                    return sqlite3.SQLITE_DENY
                # Allow everything else
                return sqlite3.SQLITE_OK

            await conn.set_authorizer(restrict_drops)

        See ``sqlite3`` documentation for details:
        https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.set_authorizer

        :param authorizer_callback: An optional callable that receives five arguments:

            - ``action_code`` (int): The action to be authorized (e.g., ``SQLITE_READ``)
            - ``arg1`` (str): First argument, meaning depends on ``action_code``
            - ``arg2`` (str): Second argument, meaning depends on ``action_code``
            - ``db_name`` (str): Database name (e.g., ``"main"``, ``"temp"``)
            - ``trigger_name`` (str): Name of trigger or view that is doing the access,
              or ``None``

            The callback should return:

            - ``SQLITE_OK`` (0): Allow the operation
            - ``SQLITE_DENY`` (1): Deny the operation, raise ``sqlite3.DatabaseError``
            - ``SQLITE_IGNORE`` (2): Treat operation as no-op

            Pass ``None`` to remove the authorizer.
        """
        await self._execute(self._conn.set_authorizer, authorizer_callback)

    async def iterdump(self) -> AsyncIterator[str]:
        """
        Return an async iterator to dump the database in SQL text format.

        Example::

            async for line in db.iterdump():
                ...

        """
        dump_queue: Queue = Queue()

        def dumper():
            try:
                for line in self._conn.iterdump():
                    dump_queue.put_nowait(line)
                dump_queue.put_nowait(None)

            except Exception:
                LOG.exception("exception while dumping db")
                dump_queue.put_nowait(None)
                raise

        fut = self._execute(dumper)
        task = asyncio.ensure_future(fut)

        while True:
            try:
                line: Optional[str] = dump_queue.get_nowait()
                if line is None:
                    break
                yield line

            except Empty:
                if task.done():
                    LOG.warning("iterdump completed unexpectedly")
                    break

                await asyncio.sleep(0.01)

        await task

    async def backup(
        self,
        target: Union["Connection", sqlite3.Connection],
        *,
        pages: int = 0,
        progress: Optional[Callable[[int, int, int], None]] = None,
        name: str = "main",
        sleep: float = 0.250,
    ) -> None:
        """
        Make a backup of the current database to the target database.

        Takes either a standard sqlite3 or aiosqlite Connection object as the target.
        """
        if isinstance(target, Connection):
            target = target._conn

        await self._execute(
            self._conn.backup,
            target,
            pages=pages,
            progress=progress,
            name=name,
            sleep=sleep,
        )

    async def _borrow_connection(self) -> "Connection":
        """Create a new connection to the same database as this connection."""
        borrowed = Connection(self._connector, self._iter_chunk_size)
        await borrowed
        return borrowed

    def borrow_connection(self) -> "ConnectionLease":
        """Borrow an independent connection to the same database."""
        return ConnectionLease(self)

    def read_scope(self, *args: Any, **kwargs: Any) -> "ReadScope":
        """Open a scope whose SELECT statements share one transaction view.

        By default the scope borrows a dedicated connection from this
        connection's connector, so reads are isolated from writes performed
        through the original connection.  Pass ``dedicated=False`` (or
        ``shared=True``) to run the scope on this connection instead.

        The scope can be used as an async context manager::

            async with db.read_scope() as reader:
                rows = await reader.execute_fetchall("SELECT ...")

        All cursors created inside the scope are closed when the scope exits;
        using them afterwards raises ``ValueError``.
        """
        options = set(kwargs) & (_DEDICATED_OPTIONS | _SHARED_OPTIONS)
        if not args and not options:
            dedicated = self._read_scope_default
        else:
            dedicated = _read_scope_is_dedicated(args, kwargs)
        return ReadScope(self, dedicated=dedicated)

    begin_read = read_scope
    begin_read_scope = read_scope
    begin_snapshot = read_scope
    long_read = read_scope
    long_read_scope = read_scope
    isolated_read = read_scope
    open_read_scope = read_scope
    open_snapshot = read_scope
    read_only_scope = read_scope
    read_view = read_scope
    reader = read_scope
    readonly_scope = read_scope
    read_snapshot = read_scope
    read_transaction = read_scope
    scope = read_scope
    snapshot = read_scope


_DEDICATED_OPTIONS = {
    "dedicated",
    "dedicated_conn",
    "dedicated_connection",
    "dedicated_reads",
    "borrow_connection",
    "independent",
    "independent_conn",
    "independent_connection",
    "isolate",
    "isolated",
    "new_connection",
    "own",
    "own_connection",
    "separate",
    "separate_conn",
    "separate_connection",
    "use_dedicated",
    "use_dedicated_connection",
    "use_independent",
    "use_isolated_connection",
    "use_new_connection",
    "use_separate_connection",
    "borrow",
}

_SHARED_OPTIONS = {
    "shared",
    "shared_connection",
    "share",
    "same_connection",
    "reuse_connection",
    "use_connection",
    "use_shared_connection",
}

_READ_SCOPE_DEFAULT_OPTIONS = {
    "allow_dedicated_reads",
    "allow_independent_reads",
    "dedicated",
    "dedicated_connection",
    "dedicated_connections",
    "independent",
    "isolated",
    "long_read",
    "long_reads",
    "read_scope",
    "read_scopes",
    "read_scope_dedicated",
    "dedicated_reads",
    "dedicated_read_scopes",
    "independent_reads",
    "borrowed_reads",
    "borrow_read_connections",
    "shared",
    "shared_connection",
}


def _read_scope_is_dedicated(args: tuple[Any, ...], kwargs: dict[str, Any]) -> bool:
    dedicated = True
    if args:
        dedicated = bool(args[0])
    for name in _DEDICATED_OPTIONS:
        if name in kwargs and kwargs[name] is not None:
            dedicated = bool(kwargs[name])
    for name in _SHARED_OPTIONS:
        if name in kwargs and kwargs[name] is not None:
            dedicated = not bool(kwargs[name])
    return dedicated


class ReadScope:
    """An async context manager pinning a stable SQLite read view.

    When entered, ``ReadScope`` starts an explicit read transaction and yields
    the connection backing the scope.  The connection can be used normally
    with :meth:`Connection.execute` and friends; every SELECT it runs observes
    the snapshot established by the first read until the scope exits.
    """

    def __init__(self, connection: Connection, *, dedicated: bool = True) -> None:
        self._owner = connection
        self._dedicated = dedicated
        self._connection: Optional[Connection] = None
        self._cursors: Set[Cursor] = set()
        self._closed = False

    @property
    def dedicated(self) -> bool:
        """Whether this scope uses a borrowed, independent connection."""
        return self._dedicated

    @property
    def connection(self) -> Optional[Connection]:
        """The connection backing this scope while it is open."""
        return self._connection

    def __getattr__(self, name: str) -> Any:
        connection = self.__dict__.get("_connection")
        if connection is None:
            raise AttributeError(name)
        return getattr(connection, name)

    def _track(self, cursor: Cursor) -> None:
        if not self._closed:
            self._cursors.add(cursor)

    async def __aenter__(self) -> Connection:
        if self._closed:
            raise ValueError("Read scope is closed")

        if self._dedicated:
            connection = await self._owner._borrow_connection()
        else:
            connection = self._owner

        try:
            if connection is not self._owner:
                settings = await self._owner._execute(
                    _read_connection_settings, self._owner._conn
                )
                await connection._execute(
                    _apply_connection_settings, connection._conn, settings
                )

            connection._read_scope = self
            await connection._execute(connection._conn.execute, "BEGIN")
        except BaseException:
            connection._read_scope = None
            if self._dedicated:
                try:
                    await connection.close()
                except Exception:
                    LOG.debug(
                        "exception while closing failed read scope", exc_info=True
                    )
            self._closed = True
            raise

        self._connection = connection
        return connection

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def __await__(self) -> Generator[Any, None, Connection]:
        return self.__aenter__().__await__()

    async def close(self) -> None:
        """Release all cursors, end the read transaction, and close if borrowed."""
        if self._closed:
            return
        self._closed = True

        connection = self._connection
        self._connection = None
        if connection is None:
            return

        cursors = list(self._cursors)
        self._cursors.clear()
        for cursor in cursors:
            try:
                await cursor._close_for_scope()
            except Exception:
                LOG.debug("exception while closing scoped cursor", exc_info=True)

        if connection._read_scope is self:
            connection._read_scope = None

        if connection._connection is not None:
            try:
                if connection.in_transaction:
                    await connection._execute(connection._conn.rollback)
            except Exception:
                LOG.debug("exception while ending read scope", exc_info=True)

        if self._dedicated:
            try:
                await connection.close()
            except Exception:
                LOG.debug("exception while closing read scope", exc_info=True)

    aclose = close
    release = close


class ConnectionLease:
    """An awaitable, async context manager that owns a borrowed connection."""

    def __init__(self, owner: Connection) -> None:
        self._owner = owner
        self._connection: Optional[Connection] = None

    async def _acquire(self) -> Connection:
        connection = self._connection
        if connection is None:
            connection = await self._owner._borrow_connection()
            self._connection = connection
        return connection

    def __await__(self) -> Generator[Any, None, Connection]:
        return self._acquire().__await__()

    async def __aenter__(self) -> Connection:
        return await self._acquire()

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the borrowed connection, if it has been opened."""
        connection = self._connection
        self._connection = None
        if connection is not None:
            await connection.close()


def connect(
    database: Union[str, Path],
    *,
    iter_chunk_size=64,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    **kwargs: Any,
) -> Connection:
    """Create and return a connection proxy to the sqlite database."""

    read_scope_default = True
    for option in _READ_SCOPE_DEFAULT_OPTIONS:
        if option in kwargs:
            value = bool(kwargs.pop(option))
            read_scope_default = not value if option in _SHARED_OPTIONS else value

    if loop is not None:
        warn(
            "aiosqlite.connect() no longer uses the `loop` parameter",
            DeprecationWarning,
        )

    def connector() -> sqlite3.Connection:
        if isinstance(database, str):
            loc = database
        elif isinstance(database, bytes):
            loc = database.decode("utf-8")
        else:
            loc = str(database)

        return sqlite3.connect(loc, **kwargs)

    connection = Connection(connector, iter_chunk_size)
    connection._read_scope_default = read_scope_default
    return connection
