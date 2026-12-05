# Copyright Amethyst Reese
# Licensed under the MIT license

"""Savepoint-aware retry execution for aiosqlite transactions.

The executor separates work that may be replayed from work that must only be
retried:

* prepare runs inside a savepoint and may be called again after a savepoint
  rollback, a failed BEGIN IMMEDIATE, or a connection reopen.
* COMMIT receiving SQLITE_BUSY is retried as the same commit. The prepare
  callback and any expensive content generation are not invoked again.

Every run exposes a TransactionHandle with a queryable snapshot and a terminal
asyncio.Event.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from enum import Enum
from typing import (
    Awaitable,
    Callable,
    Generic,
    Optional,
    Protocol,
    Tuple,
    TypeVar,
    Union,
)

from .core import Connection, connect

LOG = logging.getLogger("aiosqlite.transactions")

T = TypeVar("T")
PrepareAction = Callable[["SavepointContext"], Awaitable[T]]
ConnectionFactory = Callable[[], Union[Connection, Awaitable[Connection]]]
ClockSleepHook = Callable[[int, float], Union[None, Awaitable[None]]]
SQLITE_BUSY = getattr(sqlite3, "SQLITE_BUSY", 5)


class Clock(Protocol):
    def now(self) -> float:
        """Return the current logical or monotonic time."""

    def sleep(self, delay: float) -> Awaitable[None]:
        """Wait for delay seconds, using either real or virtual time."""


class SystemClock:
    """Clock backed by monotonic time and asyncio.sleep."""

    def now(self) -> float:
        return time.monotonic()

    async def sleep(self, delay: float) -> None:
        await asyncio.sleep(delay)


class VirtualClock:
    """Deterministic clock that advances without waiting for wall time."""

    def __init__(
        self,
        start: float = 0.0,
        hook: Optional[ClockSleepHook] = None,
    ) -> None:
        self._now = float(start)
        self.hook = hook
        self.sleep_delays: list[float] = []
        self.sleep_count = 0

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("clock cannot move backwards")
        self._now += seconds

    async def sleep(self, delay: float) -> None:
        if delay < 0:
            raise ValueError("retry delay cannot be negative")

        self.sleep_delays.append(delay)
        self.sleep_count += 1
        self.advance(delay)

        if self.hook is not None:
            result = self.hook(self.sleep_count, delay)
            if inspect.isawaitable(result):
                await result

        # Yield once so lock-holder tasks and other callbacks can observe the
        # deterministic retry boundary.
        await asyncio.sleep(0)


class RunStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Stage(str, Enum):
    QUEUED = "queued"
    OPENING_CONNECTION = "opening_connection"
    BEGIN_IMMEDIATE = "begin_immediate"
    SAVEPOINT = "savepoint"
    PREPARE = "prepare"
    RELEASE_SAVEPOINT = "release_savepoint"
    COMMIT = "commit"
    ROLLBACK = "rollback"
    RETRY_WAIT = "retry_wait"
    RECONNECT = "reconnect"
    CLEANUP = "cleanup"


class ConnectionStatus(str, Enum):
    OPENING = "opening"
    OPEN = "open"
    REOPENING = "reopening"
    REOPENED = "reopened"
    CLOSED = "closed"
    FAILED = "failed"


@dataclass(frozen=True)
class ErrorInfo:
    type_name: str
    message: str
    stage: Stage
    retryable: bool
    sqlite_code: Optional[int] = None

    @classmethod
    def from_exception(
        cls,
        exc: BaseException,
        stage: Stage,
        retryable: bool,
    ) -> "ErrorInfo":
        code = getattr(exc, "sqlite_errorcode", None)
        return cls(
            type(exc).__name__,
            str(exc),
            stage,
            retryable,
            code if isinstance(code, int) else None,
        )


@dataclass(frozen=True)
class RetryEvent:
    sequence: int
    stage: Stage
    attempt: int
    delay: float
    reason: str
    error: ErrorInfo
    clock_time: float


@dataclass(frozen=True)
class ConnectionEvent:
    generation: int
    status: ConnectionStatus
    at: float
    detail: str = ""


@dataclass(frozen=True)
class TransactionSnapshot(Generic[T]):
    run_id: str
    status: RunStatus
    stage: Stage
    transaction_attempts: int
    prepare_calls: int
    commit_attempts: int
    lock_conflicts: int
    connection_generations: int
    savepoint: Optional[str]
    value: Optional[T]
    error: Optional[ErrorInfo]
    retries: Tuple[RetryEvent, ...]
    connection_events: Tuple[ConnectionEvent, ...]
    clock_time: float


@dataclass
class TransactionOutcome(Generic[T]):
    snapshot: TransactionSnapshot[T]
    value: Optional[T]
    error: Optional[BaseException] = None

    @property
    def succeeded(self) -> bool:
        return self.snapshot.status is RunStatus.SUCCEEDED

    @property
    def cancelled(self) -> bool:
        return self.snapshot.status is RunStatus.CANCELLED


@dataclass(frozen=True)
class RetryPolicy:
    max_begin_retries: int = 3
    max_prepare_retries: int = 3
    max_commit_retries: int = 5
    max_reconnects: int = 1
    initial_delay: float = 0.01
    max_delay: float = 1.0
    backoff_factor: float = 2.0

    def delay(self, retry_number: int) -> float:
        if retry_number < 1:
            raise ValueError("retry_number is one-based")
        exponent = retry_number - 1
        return min(
            self.max_delay,
            self.initial_delay * (self.backoff_factor**exponent),
        )


def quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _configure_explicit_transactions(connection: Connection) -> None:
    # sqlite3 connection objects are bound to the aiosqlite worker thread.
    connection._conn.isolation_level = None


def is_lock_conflict(exc: BaseException) -> bool:
    """Return true for SQLite busy/locked errors at any transaction stage."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False

    code = getattr(exc, "sqlite_errorcode", None)
    if code == SQLITE_BUSY:
        return True

    message = str(exc).lower()
    return "database is locked" in message or "database table is locked" in message


_CONNECTION_FAILURE_PHRASES = (
    "connection closed",
    "no active connection",
    "closed database",
    "database connection is closed",
    "cannot operate on a closed database",
)


def is_connection_failure(exc: BaseException) -> bool:
    """Return true when the physical connection is unusable."""
    if not isinstance(
        exc, (sqlite3.ProgrammingError, sqlite3.OperationalError, ValueError)
    ):
        return False
    message = str(exc).lower()
    return any(phrase in message for phrase in _CONNECTION_FAILURE_PHRASES)


def aiosqlite_connection_factory(
    database: Union[str, os.PathLike[str]],
    *,
    timeout: float = 5.0,
    **kwargs: object,
) -> ConnectionFactory:
    """Create a factory for explicit BEGIN IMMEDIATE transactions."""

    def factory() -> Connection:
        options = dict(kwargs)
        options.setdefault("isolation_level", None)
        options.setdefault("timeout", timeout)
        return connect(database, **options)  # type: ignore[arg-type]

    return factory


class SavepointContext:
    """Small SQL execution surface bound to one savepoint name."""

    __slots__ = ("_connection", "_name")

    def __init__(self, connection: Connection, name: str) -> None:
        self._connection = connection
        self._name = name

    @property
    def connection(self) -> Connection:
        return self._connection

    @property
    def name(self) -> str:
        return self._name

    async def execute(
        self,
        sql: str,
        parameters: Optional[object] = None,
    ):
        if parameters is None:
            return await self._connection.execute(sql)
        return await self._connection.execute(sql, parameters)

    async def executemany(self, sql: str, parameters: object):
        return await self._connection.executemany(sql, parameters)

    async def cursor(self):
        return await self._connection.cursor()


@asynccontextmanager
async def savepoint(connection: Connection, name: str):
    """Open a savepoint, roll it back on error, and release on success."""
    quoted_name = quote_identifier(name)
    await connection.execute(f"SAVEPOINT {quoted_name}")

    try:
        yield
    except BaseException:
        try:
            await connection.execute(f"ROLLBACK TO SAVEPOINT {quoted_name}")
            await connection.execute(f"RELEASE SAVEPOINT {quoted_name}")
        except BaseException:
            LOG.debug("savepoint %s rollback failed", name, exc_info=True)
        raise
    else:
        await connection.execute(f"RELEASE SAVEPOINT {quoted_name}")


class TransactionHandle(Generic[T]):
    """Observable handle for one transaction execution."""

    def __init__(self, run_id: str, clock: Clock) -> None:
        self._run_id = run_id
        self._clock = clock
        self._status = RunStatus.PENDING
        self._stage = Stage.QUEUED
        self._transaction_attempts = 0
        self._prepare_calls = 0
        self._commit_attempts = 0
        self._lock_conflicts = 0
        self._connection_generations = 0
        self._savepoint: Optional[str] = None
        self._value: Optional[T] = None
        self._error: Optional[BaseException] = None
        self._error_info: Optional[ErrorInfo] = None
        self._retries: list[RetryEvent] = []
        self._connection_events: list[ConnectionEvent] = []
        self._terminal = asyncio.Event()
        self._task: Optional[asyncio.Task[None]] = None

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def status(self) -> RunStatus:
        return self._status

    @property
    def stage(self) -> Stage:
        return self._stage

    @property
    def terminal(self) -> bool:
        return self._terminal.is_set()

    @property
    def task(self) -> Optional[asyncio.Task[None]]:
        return self._task

    @property
    def connection_generations(self) -> int:
        return self._connection_generations

    @property
    def transaction_attempts(self) -> int:
        return self._transaction_attempts

    @property
    def prepare_calls(self) -> int:
        return self._prepare_calls

    @property
    def commit_attempts(self) -> int:
        return self._commit_attempts

    @property
    def retries(self) -> Tuple[RetryEvent, ...]:
        return tuple(self._retries)

    def _bind_task(self, task: asyncio.Task[None]) -> None:
        self._task = task

    def mark_running(self) -> None:
        self._status = RunStatus.RUNNING

    def set_stage(
        self,
        stage: Stage,
        savepoint: Optional[str] = None,
    ) -> None:
        self._stage = stage
        if savepoint is not None:
            self._savepoint = savepoint

    def record_begin_attempt(self) -> None:
        self._transaction_attempts += 1

    def record_prepare_call(self) -> None:
        self._prepare_calls += 1

    def record_commit_attempt(self) -> None:
        self._commit_attempts += 1

    def record_lock_conflict(self) -> None:
        self._lock_conflicts += 1

    def add_retry(self, event: RetryEvent) -> None:
        self._retries.append(event)

    def add_connection_event(self, event: ConnectionEvent) -> None:
        self._connection_events.append(event)
        self._connection_generations = max(
            self._connection_generations,
            event.generation,
        )

    def snapshot(self) -> TransactionSnapshot[T]:
        return TransactionSnapshot(
            run_id=self._run_id,
            status=self._status,
            stage=self._stage,
            transaction_attempts=self._transaction_attempts,
            prepare_calls=self._prepare_calls,
            commit_attempts=self._commit_attempts,
            lock_conflicts=self._lock_conflicts,
            connection_generations=self._connection_generations,
            savepoint=self._savepoint,
            value=self._value,
            error=self._error_info,
            retries=tuple(self._retries),
            connection_events=tuple(self._connection_events),
            clock_time=self._clock.now(),
        )

    def cancel(self) -> bool:
        if self._terminal.is_set() or self._task is None:
            return False
        self._task.cancel()
        return True

    async def wait(
        self,
        timeout: Optional[float] = None,
    ) -> TransactionOutcome[T]:
        if timeout is None:
            await self._terminal.wait()
        else:
            await asyncio.wait_for(self._terminal.wait(), timeout)

        return TransactionOutcome(
            snapshot=self.snapshot(),
            value=self._value,
            error=self._error,
        )

    async def join(self) -> None:
        if self._task is not None:
            await self._task

    def complete_success(self, value: T) -> None:
        self._status = RunStatus.SUCCEEDED
        self._value = value
        self._error = None
        self._error_info = None
        self._terminal.set()

    def complete_failure(self, exc: BaseException) -> None:
        self._status = RunStatus.FAILED
        self._error = exc
        self._error_info = ErrorInfo.from_exception(
            exc,
            self._stage,
            retryable=False,
        )
        self._terminal.set()

    def complete_cancelled(self, exc: asyncio.CancelledError) -> None:
        self._status = RunStatus.CANCELLED
        self._error = exc
        self._error_info = ErrorInfo.from_exception(
            exc,
            self._stage,
            retryable=False,
        )
        self._terminal.set()


class TransactionExecutor:
    """Execute a re-preparable action and retry only the final commit."""

    def __init__(
        self,
        *,
        connection_factory: Optional[ConnectionFactory] = None,
        database: Optional[Union[str, os.PathLike[str]]] = None,
        clock: Optional[Clock] = None,
        policy: Optional[RetryPolicy] = None,
        name: str = "publish",
    ) -> None:
        if connection_factory is None:
            if database is None:
                raise ValueError("connection_factory or database must be provided")
            connection_factory = aiosqlite_connection_factory(database)

        self._connection_factory = connection_factory
        self._clock: Clock = clock or SystemClock()
        self._policy = policy or RetryPolicy()
        self._name = name

    def submit(self, action: PrepareAction[T]) -> TransactionHandle[T]:
        run_id = f"{self._name}-{uuid.uuid4().hex[:12]}"
        handle = TransactionHandle[T](run_id, self._clock)
        task = asyncio.create_task(self._run(handle, action))
        handle._bind_task(task)
        return handle

    async def run(self, action: PrepareAction[T]) -> T:
        handle = self.submit(action)
        outcome = await handle.wait()
        with suppress(asyncio.CancelledError):
            await handle.join()

        if outcome.succeeded:
            return outcome.value  # type: ignore[return-value]
        if outcome.error is not None:
            raise outcome.error
        raise RuntimeError(
            f"transaction {handle.run_id} ended with {outcome.snapshot.status}"
        )

    async def _run(
        self,
        handle: TransactionHandle[T],
        action: PrepareAction[T],
    ) -> None:
        handle.mark_running()
        connection: Optional[Connection] = None

        try:
            connection = await self._open_connection(handle, 1)
            value, connection = await self._execute_with_recovery(
                handle,
                action,
                connection,
            )
        except asyncio.CancelledError as exc:
            handle.complete_cancelled(exc)
            await self._rollback_and_close(handle, connection)
            raise
        except BaseException as exc:  # noqa: B036
            handle.complete_failure(exc)
            await self._rollback_and_close(handle, connection)
        else:
            handle.complete_success(value)
            await self._close_connection(handle, connection)

    async def _open_connection(
        self,
        handle: TransactionHandle[T],
        generation: int,
    ) -> Connection:
        handle.set_stage(Stage.OPENING_CONNECTION)
        handle.add_connection_event(
            ConnectionEvent(
                generation,
                ConnectionStatus.OPENING,
                self._clock.now(),
                "opening aiosqlite connection",
            )
        )

        created = self._connection_factory()
        if inspect.isawaitable(created):
            connection = await created
        else:
            connection = created

        if not isinstance(connection, Connection):
            raise TypeError("connection factory must return an aiosqlite.Connection")

        # This executor owns explicit BEGIN/SAVEPOINT/COMMIT SQL.  Set the
        # legacy sqlite3 isolation mode on the worker thread that owns the
        # underlying connection.
        await connection._execute(_configure_explicit_transactions, connection)

        handle.add_connection_event(
            ConnectionEvent(
                generation,
                ConnectionStatus.OPEN,
                self._clock.now(),
                "connection ready with explicit transaction control",
            )
        )
        return connection

    async def _close_connection(
        self,
        handle: TransactionHandle[T],
        connection: Optional[Connection],
    ) -> None:
        if connection is None:
            return

        generation = handle.connection_generations
        handle.set_stage(Stage.CLEANUP)
        try:
            await connection.close()
        except Exception as exc:  # noqa: BLE001
            LOG.debug(
                "closing connection generation %s failed",
                generation,
                exc_info=True,
            )
            handle.add_connection_event(
                ConnectionEvent(
                    generation,
                    ConnectionStatus.FAILED,
                    self._clock.now(),
                    f"close failed: {type(exc).__name__}: {exc}",
                )
            )
        else:
            handle.add_connection_event(
                ConnectionEvent(
                    generation,
                    ConnectionStatus.CLOSED,
                    self._clock.now(),
                    "connection closed",
                )
            )

    async def _rollback_and_close(
        self,
        handle: TransactionHandle[T],
        connection: Optional[Connection],
    ) -> None:
        if connection is not None:
            try:
                if connection.in_transaction:
                    handle.set_stage(Stage.ROLLBACK)
                    await connection.rollback()
            except Exception:  # noqa: BLE001
                LOG.debug("transaction rollback failed", exc_info=True)

        await self._close_connection(handle, connection)

    async def _execute_with_recovery(
        self,
        handle: TransactionHandle[T],
        action: PrepareAction[T],
        connection: Connection,
    ) -> Tuple[T, Connection]:
        reconnects = 0

        while True:
            try:
                value = await self._execute_transaction(handle, action, connection)
                return value, connection
            except asyncio.CancelledError:
                raise
            except BaseException as exc:  # noqa: B036
                if (
                    not is_connection_failure(exc)
                    or reconnects >= self._policy.max_reconnects
                ):
                    raise

                reconnects += 1
                old_generation = handle.connection_generations
                handle.set_stage(Stage.RECONNECT)
                handle.add_connection_event(
                    ConnectionEvent(
                        old_generation,
                        ConnectionStatus.REOPENING,
                        self._clock.now(),
                        f"connection failure: {type(exc).__name__}: {exc}",
                    )
                )

                await self._close_connection(handle, connection)
                new_generation = old_generation + 1
                connection = await self._open_connection(handle, new_generation)
                handle.add_connection_event(
                    ConnectionEvent(
                        new_generation,
                        ConnectionStatus.REOPENED,
                        self._clock.now(),
                        "connection reopened; replay the re-preparable action",
                    )
                )

    async def _wait_retry(
        self,
        handle: TransactionHandle[T],
        stage: Stage,
        retry_number: int,
        exc: BaseException,
    ) -> None:
        delay = self._policy.delay(retry_number)
        event = RetryEvent(
            sequence=len(handle.retries) + 1,
            stage=stage,
            attempt=retry_number,
            delay=delay,
            reason="SQLITE_BUSY",
            error=ErrorInfo.from_exception(exc, stage, retryable=True),
            clock_time=self._clock.now(),
        )
        handle.add_retry(event)
        handle.set_stage(Stage.RETRY_WAIT)
        LOG.info(
            "retrying %s attempt %s after %.3fs: %s",
            stage.value,
            retry_number,
            delay,
            exc,
        )
        await self._clock.sleep(delay)

    async def _execute_transaction(
        self,
        handle: TransactionHandle[T],
        action: PrepareAction[T],
        connection: Connection,
    ) -> T:
        begin_retries = 0
        while True:
            handle.set_stage(Stage.BEGIN_IMMEDIATE)
            handle.record_begin_attempt()
            try:
                await connection.execute("BEGIN IMMEDIATE")
                break
            except asyncio.CancelledError:
                raise
            except BaseException as exc:  # noqa: B036
                if (
                    is_lock_conflict(exc)
                    and begin_retries < self._policy.max_begin_retries
                ):
                    begin_retries += 1
                    handle.record_lock_conflict()
                    await self._wait_retry(
                        handle,
                        Stage.BEGIN_IMMEDIATE,
                        begin_retries,
                        exc,
                    )
                    continue
                raise

        prepare_retries = 0
        while True:
            savepoint_name = (
                f"tx_{handle.run_id.replace('-', '_')}_"
                f"{handle.transaction_attempts}_{prepare_retries + 1}"
            )
            context = SavepointContext(connection, savepoint_name)
            handle.set_stage(Stage.SAVEPOINT, savepoint_name)

            try:
                async with savepoint(connection, savepoint_name):
                    handle.set_stage(Stage.PREPARE, savepoint_name)
                    handle.record_prepare_call()
                    value = await action(context)
                    handle.set_stage(Stage.RELEASE_SAVEPOINT, savepoint_name)
                break
            except asyncio.CancelledError:
                raise
            except BaseException as exc:  # noqa: B036
                if (
                    is_lock_conflict(exc)
                    and prepare_retries < self._policy.max_prepare_retries
                ):
                    prepare_retries += 1
                    handle.record_lock_conflict()
                    await self._wait_retry(
                        handle,
                        Stage.PREPARE,
                        prepare_retries,
                        exc,
                    )
                    continue
                raise

        commit_retries = 0
        while True:
            handle.set_stage(Stage.COMMIT)
            handle.record_commit_attempt()
            try:
                await connection.commit()
                return value
            except asyncio.CancelledError:
                raise
            except BaseException as exc:  # noqa: B036
                if (
                    is_lock_conflict(exc)
                    and commit_retries < self._policy.max_commit_retries
                ):
                    commit_retries += 1
                    handle.record_lock_conflict()
                    await self._wait_retry(
                        handle,
                        Stage.COMMIT,
                        commit_retries,
                        exc,
                    )
                    continue
                raise
