# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Core implementation of aiosqlite proxies
"""

import asyncio
import enum
import logging
import sqlite3
import threading
import weakref
from collections.abc import AsyncIterator, Coroutine, Generator, Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from queue import Empty, Queue, SimpleQueue
from threading import Thread
from typing import Any, Callable, Literal, Optional, Union
from warnings import warn

from .context import contextmanager
from .cursor import Cursor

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


class WorkStatus(str, enum.Enum):
    """The terminal status of a queued connection work item."""

    EXECUTED = "executed"
    BLOCKED = "blocked"
    FAILED = "failed"

    def __str__(self) -> str:
        return self.value


class WorkItemBlocked(RuntimeError):
    """Raised when a queued work item was fenced off before it could run."""


def _describe(function: Callable[[], Any]) -> str:
    """A small, stable label for a queued callable."""
    inner = getattr(function, "func", function)
    name = (
        getattr(inner, "__qualname__", None)
        or getattr(inner, "__name__", None)
        or type(inner).__name__
    )
    args = getattr(function, "args", ())
    if args and isinstance(args[0], str) and args[0].strip():
        sql = " ".join(args[0].split())
        if len(sql) > 60:
            sql = sql[:57] + "..."
        return f"{name}: {sql}"
    return name


@dataclass(frozen=True)
class WorkItemReport:
    """Terminal report for a single queued work item.

    The live callable and execution result are intentionally not retained;
    ``error`` carries the exception for failed items.
    """

    sequence: int
    batch: int
    status: WorkStatus
    description: Optional[str] = None
    function: Optional[Callable[[], Any]] = None
    result: Any = None
    error: Optional[BaseException] = None

    @property
    def id(self) -> int:
        """Alias for :attr:`sequence`."""
        return self.sequence

    @property
    def executed(self) -> bool:
        return self.status is WorkStatus.EXECUTED

    @property
    def blocked(self) -> bool:
        return self.status is WorkStatus.BLOCKED

    @property
    def failed(self) -> bool:
        return self.status is WorkStatus.FAILED

    @property
    def exception(self) -> Optional[BaseException]:
        """Alias for :attr:`error`."""
        return self.error


@dataclass(frozen=True)
class FenceResult:
    """Outcome of a queue fence, grouped by terminal status."""

    batch: int
    reports: tuple[WorkItemReport, ...]

    @property
    def executed(self) -> tuple[WorkItemReport, ...]:
        return tuple(r for r in self.reports if r.status is WorkStatus.EXECUTED)

    @property
    def blocked(self) -> tuple[WorkItemReport, ...]:
        return tuple(r for r in self.reports if r.status is WorkStatus.BLOCKED)

    @property
    def failed(self) -> tuple[WorkItemReport, ...]:
        return tuple(r for r in self.reports if r.status is WorkStatus.FAILED)

    @property
    def items(self) -> tuple[WorkItemReport, ...]:
        """All reports, in the order the work items were enqueued."""
        return self.reports

    @property
    def errors(self) -> tuple[BaseException, ...]:
        """Errors raised by failed work items, in enqueue order."""
        return tuple(r.error for r in self.failed if r.error is not None)

    @property
    def ok(self) -> bool:
        """True when every work item in the batch executed successfully."""
        return not self.blocked and not self.failed

    @property
    def executed_ids(self) -> tuple[int, ...]:
        return tuple(r.sequence for r in self.executed)

    @property
    def blocked_ids(self) -> tuple[int, ...]:
        return tuple(r.sequence for r in self.blocked)

    @property
    def failed_ids(self) -> tuple[int, ...]:
        return tuple(r.sequence for r in self.failed)

    def __iter__(self):
        return iter((self.executed, self.blocked, self.failed))

    def __len__(self) -> int:
        return 3

    def __getitem__(self, key: Union[str, WorkStatus, int]) -> Any:
        if isinstance(key, int):
            return (self.executed, self.blocked, self.failed)[key]
        name = key.value if isinstance(key, WorkStatus) else str(key)
        if name in {"executed", "blocked", "failed", "items", "errors", "ok"}:
            return getattr(self, name)
        raise KeyError(key)


class _WorkItem:
    """A single function invocation waiting in the connection queue."""

    __slots__ = (
        "sequence",
        "batch",
        "future",
        "function",
        "description",
        "loop",
        "status",
        "result",
        "error",
        "stop",
    )

    def __init__(
        self,
        sequence: int,
        batch: Optional["_Batch"],
        future: Optional[asyncio.Future],
        function: Callable[[], Any],
        loop: Optional[asyncio.AbstractEventLoop],
        stop: bool = False,
    ) -> None:
        self.sequence = sequence
        self.batch = batch
        self.future = future
        self.function = function
        self.description = _describe(function)
        self.loop = loop
        self.status: Optional[WorkStatus] = None
        self.result: Any = None
        self.error: Optional[BaseException] = None
        self.stop = stop

    def settle(
        self,
        status: WorkStatus,
        result: Any = None,
        error: Optional[BaseException] = None,
    ) -> None:
        """Record the terminal state, even if the awaiting future was cancelled."""
        if self.status is not None:
            return

        self.status = status
        self.result = result
        self.error = error

        if self.batch is not None:
            self.batch.item_done(self)

        try:
            fut = self.future
            if fut is None:
                return

            loop = self.loop
            if loop is None:
                try:
                    loop = fut.get_loop()
                except Exception:
                    loop = None
            if loop is None or fut.done():
                return

            try:
                if status is WorkStatus.EXECUTED:
                    loop.call_soon_threadsafe(set_result, fut, result)
                else:
                    exc = error
                    if exc is None:
                        exc = WorkItemBlocked(
                            "work item was fenced off before it could execute"
                        )
                    loop.call_soon_threadsafe(set_exception, fut, exc)
            except RuntimeError:
                # The event loop was closed while the worker was finishing.
                pass
        finally:
            # Reports only need the category (and any failure), not the live
            # result. Keeping cursors or large payloads alive can leak locks.
            self.function = None
            self.result = None
            self.future = None
            self.batch = None
            self.loop = None


class _Batch:
    """A fixed set of work items sealed off by a queue fence."""

    __slots__ = (
        "id",
        "connection",
        "items",
        "pending",
        "sealed",
        "loop",
        "done",
        "result",
        "_lock",
        "_event",
    )

    def __init__(self, batch_id: int, connection: Optional["Connection"] = None):
        self.id = batch_id
        self.connection = weakref.ref(connection) if connection is not None else None
        self.items: list[_WorkItem] = []
        self.pending = 0
        self.sealed = False
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.done = False
        self.result: Optional[FenceResult] = None
        self._lock = threading.Lock()
        self._event: Optional[asyncio.Event] = None

    def add(self, item: _WorkItem) -> None:
        with self._lock:
            self.items.append(item)
            self.pending += 1
            if self.loop is None and item.loop is not None:
                self.loop = item.loop

    def seal(self) -> None:
        with self._lock:
            self.sealed = True
            complete = self.pending == 0 and not self.done
        if complete:
            self._schedule_finalize()

    def item_done(self, item: _WorkItem) -> None:
        with self._lock:
            if self.done:
                return
            self.pending -= 1
            complete = self.pending == 0 and self.sealed
        if complete:
            self._schedule_finalize()

    def _schedule_finalize(self) -> None:
        loop = self.loop
        if loop is not None:
            try:
                if loop.is_running():
                    loop.call_soon_threadsafe(self._finalize)
                    return
            except Exception:
                pass
        self._finalize()

    def _finalize(self) -> None:
        with self._lock:
            if self.done:
                return
            self.done = True
            reports = tuple(
                WorkItemReport(
                    sequence=item.sequence,
                    batch=self.id,
                    status=item.status or WorkStatus.BLOCKED,
                    description=item.description,
                    error=item.error,
                )
                for item in self.items
            )
            self.result = FenceResult(batch=self.id, reports=reports)
            connection = self.connection() if self.connection is not None else None

        event = self._event
        if event is not None:
            event_loop = getattr(event, "_loop", None)
            if event_loop is not None and event_loop.is_running():
                try:
                    event_loop.call_soon_threadsafe(event.set)
                except RuntimeError:
                    event.set()
            else:
                event.set()

        if connection is not None:
            connection._fence_finalized(self)

    async def wait(self) -> FenceResult:
        if self.done:
            return self.result  # type: ignore[return-value]
        if self._event is None:
            self._event = asyncio.Event()
        await self._event.wait()
        return self.result  # type: ignore[return-value]


class Fence(Coroutine[Any, Any, FenceResult]):
    """Awaitable handle returned by :meth:`Connection.fence`.

    A fence may be awaited by several independent coroutines. Cancelling one
    waiter does not cancel the underlying batch; a fresh coroutine can call
    :meth:`wait` (or await the same handle again) to obtain the result.
    """

    def __init__(self, batch: _Batch) -> None:
        self._batch = batch
        self._coro: Optional[Coroutine[Any, Any, FenceResult]] = None

    @property
    def batch(self) -> int:
        return self._batch.id

    @property
    def result(self) -> Optional[FenceResult]:
        return self._batch.result

    @property
    def done(self) -> bool:
        return self._batch.done

    def wait(self) -> Coroutine[Any, Any, FenceResult]:
        """Return a fresh coroutine that waits for this fence."""
        return self._batch.wait()

    def __await__(self):
        # Use a fresh waiter so the same handle can be awaited repeatedly.
        return self._batch.wait().__await__()

    def _ensure_coro(self) -> Coroutine[Any, Any, FenceResult]:
        if self._coro is None:
            self._coro = self._batch.wait()
        return self._coro

    def send(self, value):
        return self._ensure_coro().send(value)

    def throw(self, typ, val=None, tb=None):
        coro = self._ensure_coro()
        if val is None:
            return coro.throw(typ)
        if tb is None:
            return coro.throw(typ, val)
        return coro.throw(typ, val, tb)

    def close(self) -> None:
        if self._coro is not None:
            self._coro.close()


_TxQueue = SimpleQueue[_WorkItem]


def _drain_blocked(tx: _TxQueue) -> None:
    """Mark everything left in the queue as blocked by a stopped worker."""
    while True:
        try:
            item = tx.get_nowait()
        except Empty:
            return

        item.settle(
            WorkStatus.BLOCKED,
            None,
            WorkItemBlocked("connection stopped before work item could start"),
        )


def _connection_worker_thread(tx: _TxQueue):
    """
    Execute function calls on a separate thread.

    :meta private:
    """
    while True:
        # Continues running until all queue items are processed,
        # even after connection is closed (so we can finalize all
        # futures)

        item = tx.get()
        try:
            if item.stop:
                result = item.function()
                item.settle(WorkStatus.EXECUTED, result, None)
                _drain_blocked(tx)
                break

            if (
                item.batch is not None
                and item.batch.sealed
                and item.future is not None
                and item.future.cancelled()
            ):
                # The caller gave up before this item reached the head of the
                # queue. A fence sealed the batch, so skip the write entirely.
                item.settle(
                    WorkStatus.BLOCKED,
                    None,
                    WorkItemBlocked(
                        "work item was fenced off before it could execute"
                    ),
                )
                continue

            LOG.debug("executing %s", item.function)
            result = item.function()
            item.settle(WorkStatus.EXECUTED, result, None)

            LOG.debug("operation %s completed", item.function)

            if result is _STOP_RUNNING_SENTINEL:
                _drain_blocked(tx)
                break

        except BaseException as e:  # noqa B036
            LOG.debug("returning exception %s", e)
            item.settle(WorkStatus.FAILED, None, e)
            if item.stop:
                _drain_blocked(tx)
                break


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

        self._submit_lock = threading.Lock()
        self._next_sequence = 0
        self._next_batch_id = 0
        self._batch = _Batch(self._next_batch_id, self)
        self._next_batch_id += 1
        self._pending_fence: Optional[_Batch] = None
        self._last_fence_batch: Optional[_Batch] = None
        self._last_fence_result: Optional[FenceResult] = None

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
            loop = asyncio.get_event_loop()
            future = loop.create_future()
        except Exception:
            loop = None
            future = None

        with self._submit_lock:
            item = _WorkItem(
                sequence=self._next_sequence,
                batch=None,
                future=future,
                function=close_and_stop,
                loop=loop,
                stop=True,
            )
            self._next_sequence += 1
            self._tx.put_nowait(item)
        return future

    def fence(self) -> Fence:
        """Seal the current queue batch and return an awaitable fence.

        All work items already enqueued at the moment this method is called
        belong to the sealed batch; work submitted afterwards goes into a new
        batch. Awaiting the fence waits until every item in the sealed batch
        has reached a terminal state.

        If a fence for the current batch is already pending, this returns another
        independent handle for the same fence instead of creating a second
        boundary. This makes it possible to cancel one waiter and resume waiting
        from a fresh coroutine.
        """
        with self._submit_lock:
            pending = self._pending_fence
            if pending is not None:
                return Fence(pending)

            last = self._last_fence_batch
            if not self._batch.items and last is not None and last.done:
                # Nothing new was submitted since the previous fence. Let a
                # fresh coroutine retrieve that result even after completion.
                return Fence(last)

            batch = self._batch
            self._batch = _Batch(self._next_batch_id, self)
            self._next_batch_id += 1
            self._pending_fence = batch

        batch.seal()
        return Fence(batch)

    queue_fence = fence

    def _fence_finalized(self, batch: _Batch) -> None:
        if self._pending_fence is batch:
            self._pending_fence = None
        self._last_fence_batch = batch
        if batch.result is not None:
            self._last_fence_result = batch.result

    @property
    def current_batch(self) -> int:
        """Batch id that newly submitted work items will join."""
        return self._batch.id

    @property
    def last_fence_result(self) -> Optional[FenceResult]:
        """The most recently completed fence, if any."""
        return self._last_fence_result

    def _submit(
        self,
        function: Callable[[], Any],
        *,
        require_connection: bool = True,
    ) -> asyncio.Future:
        """Assign a work item to the current batch and enqueue it."""
        loop = asyncio.get_running_loop()
        future = loop.create_future()

        with self._submit_lock:
            if not self._running:
                raise ValueError("Connection closed")
            if require_connection and not self._connection:
                raise ValueError("Connection closed")

            item = _WorkItem(
                sequence=self._next_sequence,
                batch=self._batch,
                future=future,
                function=function,
                loop=loop,
            )
            self._next_sequence += 1
            self._batch.add(item)
            self._tx.put_nowait(item)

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
        function = partial(fn, *args, **kwargs)
        future = self._submit(function)
        return await future

    async def _connect(self) -> "Connection":
        """Connect to the actual sqlite database."""
        if self._connection is None:
            try:
                future = self._submit(self._connector, require_connection=False)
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
