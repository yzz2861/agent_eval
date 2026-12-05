# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Core implementation of aiosqlite proxies
"""

import asyncio
import logging
import sqlite3
from collections import deque
from collections.abc import AsyncIterator, Generator, Iterable
from functools import partial
from pathlib import Path
from queue import Empty, Queue, SimpleQueue
from threading import Thread
from typing import Any, Callable, Literal, Optional, Union
from warnings import warn

from .context import contextmanager
from .cursor import Cursor
from .maintenance import (
    DEFAULT_MAINTENANCE_POLL,
    HISTORY_LIMIT,
    MaintenanceBusy,
    MaintenanceError,
    MaintenanceRequest,
    MaintenanceTimeout,
    MaintenanceTimeoutError,
    MaintenanceWindow,
)

__all__ = [
    "connect",
    "Connection",
    "Cursor",
    "MaintenanceError",
    "MaintenanceTimeout",
    "MaintenanceTimeoutError",
    "MaintenanceBusy",
    "MaintenanceRequest",
    "MaintenanceWindow",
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


def _coerce_maintenance_timeout(
    timeout: Optional[float], kwargs: dict[str, Any]
) -> Optional[float]:
    """Accept timeout positionally or under common keyword aliases."""
    if timeout is not None:
        return timeout
    for key in (
        "deadline",
        "wait_timeout",
        "wait",
        "max_wait",
        "timeout_seconds",
        "timeout_s",
    ):
        value = kwargs.get(key)
        if value is not None:
            return value
    return None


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
        self._thread = Thread(target=_connection_worker_thread, args=(self._tx,))

        # Explicit maintenance-window support.  All of this state is touched
        # only from the event-loop thread that drives the async API.
        self._maintenance_waiters: dict[int, MaintenanceRequest] = {}
        self._maintenance_window: Optional[MaintenanceWindow] = None
        self._maintenance_history: deque[MaintenanceRequest] = deque(
            maxlen=HISTORY_LIMIT
        )
        self._maintenance_last_reason: Optional[str] = None
        self._maintenance_last_error: Optional[MaintenanceError] = None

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

        # While a maintenance window is held, every statement that does not
        # belong to the owner task parks here instead of reaching the worker
        # queue, so independent coroutines cannot interleave with maintenance.
        await self._maintenance_gate()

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

        await self._maintenance_close()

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

    # ------------------------------------------------------------------
    # Explicit maintenance windows
    # ------------------------------------------------------------------

    def maintenance(
        self,
        timeout: Optional[float] = None,
        *,
        name: Optional[str] = None,
        poll: float = DEFAULT_MAINTENANCE_POLL,
        **kwargs: Any,
    ) -> MaintenanceWindow:
        """
        Create an explicitly requestable maintenance window handle.

        The returned object is both an awaitable and an async context
        manager::

            async with conn.maintenance(timeout=1.0, name="table-check") as mw:
                async with conn.execute("PRAGMA integrity_check") as cursor:
                    ...

        Entering the window waits for transactions that were already active
        to exit completely, then grants exclusive access: statements issued
        by tasks other than the owner wait until the window is released.
        If ``timeout`` elapses before the grant, :class:`MaintenanceTimeout`
        is raised carrying an inspectable ``reason``; the same reason is
        recorded on :attr:`last_maintenance_reason` and the request history.
        """
        timeout = _coerce_maintenance_timeout(timeout, kwargs)
        label = name if name is not None else kwargs.get("label")
        return MaintenanceWindow(self, timeout=timeout, name=label, poll=poll)

    async def acquire_maintenance(
        self,
        timeout: Optional[float] = None,
        *,
        name: Optional[str] = None,
        poll: float = DEFAULT_MAINTENANCE_POLL,
        **kwargs: Any,
    ) -> MaintenanceWindow:
        """Apply for a maintenance window and return the granted lease.

        This is the task-friendly form: the returned coroutine can be
        wrapped in ``asyncio.create_task`` and cancelled to withdraw the
        application; cancellation removes all pending waiter state.
        """
        window = self.maintenance(timeout, name=name, poll=poll, **kwargs)
        return await window

    async def release_maintenance(self, window: MaintenanceWindow) -> None:
        """Release a previously granted maintenance window."""
        await window.release()

    maintenance_window = maintenance
    maintenance_slot = maintenance
    exclusive_maintenance = maintenance
    acquire_maintenance_window = acquire_maintenance
    request_maintenance = acquire_maintenance
    request_maintenance_window = acquire_maintenance
    begin_maintenance = acquire_maintenance
    begin_maintenance_window = acquire_maintenance
    enter_maintenance = acquire_maintenance

    @property
    def maintenance_active(self) -> bool:
        """Whether a maintenance window is currently held."""
        window = self._maintenance_window
        return window is not None and window.active

    @property
    def in_maintenance(self) -> bool:
        """Alias for :attr:`maintenance_active`."""
        return self.maintenance_active

    @property
    def current_maintenance_window(self) -> Optional[MaintenanceWindow]:
        """The currently granted window, or ``None``."""
        return self._maintenance_window

    @property
    def maintenance_waiters(self) -> list[MaintenanceRequest]:
        """Snapshot of the maintenance applications still waiting."""
        return list(self._maintenance_waiters.values())

    @property
    def maintenance_waiter_count(self) -> int:
        """Number of maintenance applications waiting for a grant."""
        return len(self._maintenance_waiters)

    @property
    def maintenance_pending(self) -> int:
        """Alias for :attr:`maintenance_waiter_count`."""
        return self.maintenance_waiter_count

    @property
    def maintenance_pending_count(self) -> int:
        """Alias for :attr:`maintenance_waiter_count`."""
        return self.maintenance_waiter_count

    @property
    def pending_maintenance_waiters(self) -> int:
        """Alias for :attr:`maintenance_waiter_count`."""
        return self.maintenance_waiter_count

    @property
    def last_maintenance_reason(self) -> Optional[str]:
        """Reason for the most recent denied or failed application."""
        return self._maintenance_last_reason

    @property
    def maintenance_reason(self) -> Optional[str]:
        """Alias for :attr:`last_maintenance_reason`."""
        return self._maintenance_last_reason

    @property
    def last_maintenance_error(self) -> Optional[MaintenanceError]:
        """The exception raised by the most recent failed application."""
        return self._maintenance_last_error

    @property
    def maintenance_history(self) -> tuple[MaintenanceRequest, ...]:
        """Settled maintenance requests (granted, denied or cancelled)."""
        return tuple(self._maintenance_history)

    def maintenance_status(self) -> dict[str, Any]:
        """Return an inspectable snapshot of maintenance-window state."""
        return {
            "active": self.maintenance_active,
            "window": self.current_maintenance_window,
            "waiter_count": self.maintenance_waiter_count,
            "waiters": [request.snapshot() for request in self.maintenance_waiters],
            "last_reason": self._maintenance_last_reason,
        }

    maintenance_info = maintenance_status

    async def _maintenance_gate(self) -> None:
        """Park non-owner statements while a maintenance window is held."""
        while True:
            window = self._maintenance_window
            if window is None or window.is_owner():
                return
            event = window.released_event
            if event is None:
                return
            await event.wait()

    def _maint_probe_in_transaction(self) -> bool:
        """Worker-thread probe of the underlying connection transaction state."""
        connection = self._connection
        if connection is None:
            raise ValueError("Connection closed")
        return bool(connection.in_transaction)

    def _maint_barrier_in_transaction(self) -> bool:
        """FIFO barrier; every earlier queued call has completed by now."""
        return self._maint_probe_in_transaction()

    def _maintenance_deadline_reason(self, request: MaintenanceRequest) -> str:
        """Build the stable, inspectable reason for a missed deadline."""
        if request.timeout is None:
            return (
                f"maintenance application {request.name!r} could not enter "
                "the maintenance window: an already-started transaction is "
                "still active and did not exit"
            )
        return (
            f"maintenance application {request.name!r} was not granted within "
            f"{request.timeout:g}s: an already-started transaction is still "
            "active and did not fully exit before the deadline"
        )

    def _maint_detach_window(self, window: MaintenanceWindow) -> None:
        """Remove a claim from the active slot and wake its gate waiters."""
        if self._maintenance_window is window:
            self._maintenance_window = None
        window.wake_gate()

    async def _maintenance_close(self) -> None:
        """Settle maintenance state before closing the underlying connection."""
        reason = "connection closed before the maintenance window was granted"
        for request in list(self._maintenance_waiters.values()):
            failure = MaintenanceError(reason, timeout=request.timeout)
            if request.finished_at is None:
                request.deny(reason)
                self._maintenance_history.append(request)
            self._maintenance_waiters.pop(request.id, None)
            self._maintenance_last_reason = reason
            self._maintenance_last_error = failure

        window = self._maintenance_window
        if window is not None:
            self._maintenance_window = None
            window.detach_for_close()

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


def connect(
    database: Union[str, Path],
    *,
    iter_chunk_size=64,
    loop: Optional[asyncio.AbstractEventLoop] = None,
    **kwargs: Any,
) -> Connection:
    """Create and return a connection proxy to the sqlite database."""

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

    return Connection(connector, iter_chunk_size)
