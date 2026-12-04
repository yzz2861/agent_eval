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
from typing import Any, Callable, Literal, Optional, Union
from warnings import warn

from .context import contextmanager
from .cursor import Cursor
from .functions import FunctionHandle, FunctionInvocationError, FunctionRegistry

__all__ = ["connect", "Connection", "Cursor"]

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


class Connection:
    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        functions: Optional[Iterable[Any]] = None,
    ) -> None:
        self._running = True
        self._connection: Optional[sqlite3.Connection] = None
        self._connector = connector
        self._tx: _TxQueue = SimpleQueue()
        self._iter_chunk_size = iter_chunk_size
        self._thread = Thread(target=_connection_worker_thread, args=(self._tx,))
        self._functions = FunctionRegistry(self)
        self._declared_functions = list(functions) if functions is not None else []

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

    async def _execute(self, fn, *args, **kwargs):
        """Queue a function with the given arguments for execution."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")

        function = partial(fn, *args, **kwargs)
        function = self._guard_worker_job(function)
        future = asyncio.get_event_loop().create_future()

        self._tx.put_nowait((future, function))

        return await future

    def _guard_worker_job(self, job: Callable[[], Any]) -> Callable[[], Any]:
        """Coordinate function swaps and annotate callback failures.

        Every queued job runs on the single worker thread.  Pending
        function replacements are retried at each job boundary so that a
        swap deferred while an open cursor statement is active is applied
        as soon as that statement reaches a safe boundary, before the
        next queued query is prepared.  Callback failures recorded by the
        function wrappers are converted into name-bearing errors here.
        """

        registry = self._functions

        def guarded() -> Any:
            registry.clear_failure()
            registry.flush_pending()
            try:
                result = job()
            except sqlite3.Error:
                failure = registry.take_failure()
                if failure is not None:
                    raise FunctionInvocationError(
                        failure.name,
                        failure.kind,
                        failure.method,
                        failure.error,
                    ) from failure.error
                raise
            else:
                registry.flush_pending()
                return result

        return guarded

    async def _connect(self) -> "Connection":
        """Connect to the actual sqlite database."""
        if self._connection is None:
            try:
                future = asyncio.get_event_loop().create_future()
                self._tx.put_nowait((future, self._connector))
                self._connection = await future
                if self._declared_functions:
                    await self._functions.declare(self._declared_functions)
            except BaseException:
                self.stop()
                self._connection = None
                raise

        return self

    @property
    def functions(self) -> FunctionRegistry:
        """Versioned registry of declared aggregate/window functions."""
        return self._functions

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
        return Cursor(self, await self._execute(self._conn.cursor))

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
        return Cursor(self, cursor)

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
        return Cursor(self, cursor)

    @contextmanager
    async def executescript(self, sql_script: str) -> Cursor:
        """Helper to create a cursor and execute a user script."""
        cursor = await self._execute(self._conn.executescript, sql_script)
        return Cursor(self, cursor)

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
            self._functions.wrap_plain_callback(name, func),
            deterministic=deterministic,
        )

    async def create_aggregate(
        self,
        name: str,
        num_params: int,
        aggregate_class: Optional[type],
        *,
        deterministic: bool = False,
    ) -> None:
        """
        Create a user-defined aggregate function usable in SQL.

        ``aggregate_class`` must implement the sqlite3 aggregate protocol
        (``step`` and ``finalize``).  The registration is queued onto the
        connection's worker thread, where the underlying sqlite3 connection
        lives; the caller never touches the thread-bound ``sqlite3``
        object directly.

        Re-registering an existing name while an already-open cursor is
        still reading batches is coordinated automatically: the open
        cursor keeps evaluating the previous version until its statement
        finishes, and the new definition is installed before subsequent
        cursors are prepared.  Pass ``None`` to remove the function.

        Unlike the stdlib ``sqlite3`` method, exceptions raised by the
        aggregate class are reported with ``name`` in the error message.
        """
        if aggregate_class is None:
            await self._functions.unregister(name, "aggregate")
            return
        await self._functions.register_aggregate(
            name,
            num_params,
            aggregate_class,
            deterministic=deterministic,
        )

    async def create_window_function(
        self,
        name: str,
        num_params: int,
        window_class: Optional[type],
        *,
        deterministic: bool = False,
    ) -> None:
        """
        Create a user-defined window function usable in SQL.

        ``window_class`` must implement the sqlite3 window protocol
        (``step``, ``value``, ``inverse`` and ``finalize``).  As with
        :meth:`create_aggregate`, registration and all callback object
        construction/destruction happen on the connection's worker
        thread, and replacement between batched reads pins the old
        version for the open cursor while new cursors use the new one.
        Pass ``None`` to remove the window function.
        """
        if window_class is None:
            await self._functions.unregister(name, "window")
            return
        await self._functions.register_window_function(
            name,
            num_params,
            window_class,
            deterministic=deterministic,
        )

    async def register_aggregate(
        self,
        name: str,
        num_params: int,
        aggregate_class: type,
        *,
        deterministic: bool = False,
    ) -> FunctionHandle:
        """
        Declare an aggregate function and return a versioned
        :class:`~aiosqlite.FunctionHandle` supporting ``replace`` and
        ``unregister`` for explicit lifecycle coordination.
        """
        return await self._functions.register_aggregate(
            name,
            num_params,
            aggregate_class,
            deterministic=deterministic,
        )

    async def register_window_function(
        self,
        name: str,
        num_params: int,
        window_class: type,
        *,
        deterministic: bool = False,
    ) -> FunctionHandle:
        """
        Declare a window function and return a versioned
        :class:`~aiosqlite.FunctionHandle` supporting ``replace`` and
        ``unregister`` for explicit lifecycle coordination.
        """
        return await self._functions.register_window_function(
            name,
            num_params,
            window_class,
            deterministic=deterministic,
        )

    def aggregate(
        self,
        name: str,
        num_params: Optional[int] = None,
        implementation: Optional[Any] = None,
        *,
        deterministic: bool = False,
    ) -> Any:
        """Declare an aggregate function via await or decorator.

        Await style: await db.aggregate("total", 1, TotalAggregate).
        Decorator style: @db.aggregate("total", 1) on a class with step
        and finalize methods.  Decorator declarations are queued on the
        worker thread ahead of subsequent queries.
        """
        if implementation is not None:
            if num_params is None:
                raise TypeError("num_params is required when registering")
            return self.register_aggregate(
                name,
                num_params,
                implementation,
                deterministic=deterministic,
            )

        def decorate(aggregate_class: type) -> type:
            if num_params is None:
                raise TypeError("num_params is required for the decorator")
            self._functions.enqueue_registration(
                "aggregate", name, num_params, aggregate_class, deterministic
            )
            return aggregate_class

        return decorate

    def window_function(
        self,
        name: str,
        num_params: Optional[int] = None,
        implementation: Optional[Any] = None,
        *,
        deterministic: bool = False,
    ) -> Any:
        """Declare a window function via await or decorator.

        Await style: await db.window_function("running", 1, RunningWindow).
        Decorator style: @db.window_function("running", 1) on a class
        implementing step, value, inverse and finalize.  Replacement
        coordination matches create_window_function.
        """
        if implementation is not None:
            if num_params is None:
                raise TypeError("num_params is required when registering")
            return self.register_window_function(
                name,
                num_params,
                implementation,
                deterministic=deterministic,
            )

        def decorate(window_class: type) -> type:
            if num_params is None:
                raise TypeError("num_params is required for the decorator")
            self._functions.enqueue_registration(
                "window", name, num_params, window_class, deterministic
            )
            return window_class

        return decorate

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


def connect(
    database: Union[str, Path],
    *,
    iter_chunk_size=64,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    functions: Optional[Iterable[Any]] = None,
    **kwargs: Any,
) -> Connection:
    """Create and return a connection proxy to the sqlite database.

    The optional functions argument accepts an iterable of
    aiosqlite.FunctionSpec declarations, or
    (kind, name, num_params, implementation) tuples, which are registered
    on the worker thread as soon as the connection is open.
    """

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

    return Connection(connector, iter_chunk_size, functions=functions)
