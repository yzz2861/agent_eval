# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Explicit, exclusive maintenance windows for :mod:`aiosqlite`.

A verification service that mixes many short writes with long whole-table
checks on a single :class:`~aiosqlite.Connection` cannot rely on the worker
queue alone: queue serialization isolates individual statements, but a
multi-statement check can still be interleaved with unrelated coroutines and
can never claim the connection while a transaction is open.

A maintenance window is an explicitly requested lease with the following
contract:

1. The application is registered as a visible, cancellable waiter.
2. While waiting, ordinary traffic keeps flowing: high-frequency short reads
   and the follow-up statements of an already-started transaction are never
   blocked, so that transaction can always finish and exit.
3. The waiter probes the worker thread through FIFO barriers until SQLite
   reports that no transaction is active.
4. The claim is published atomically on the event loop before a final drain
   barrier is queued.  Every other coroutine's statements park at the
   maintenance gate until the window is released; the owner task bypasses it.
5. If the deadline expires first, the application leaves the waiter registry,
   a human-checkable reason is recorded on the request and connection, and
   :class:`MaintenanceTimeout` (a :class:`TimeoutError`) is raised.
6. Cancellation removes the pending application cleanly; a later request can
   still be granted; after ``close()`` the waiter registry is empty.
"""

from __future__ import annotations

import asyncio
import itertools
from typing import TYPE_CHECKING, Any, Deque, Dict, Optional

if TYPE_CHECKING:
    from .core import Connection

__all__ = [
    "DEFAULT_MAINTENANCE_POLL",
    "HISTORY_LIMIT",
    "MaintenanceError",
    "MaintenanceTimeout",
    "MaintenanceTimeoutError",
    "MaintenanceWindowTimeout",
    "MaintenanceAcquireTimeout",
    "MaintenanceBusy",
    "MaintenanceRequest",
    "MaintenanceWindow",
    "MaintenanceLock",
]

#: Default interval between transaction-state probes while waiting.
DEFAULT_MAINTENANCE_POLL = 0.01

#: Maximum settled maintenance requests retained for inspection.
HISTORY_LIMIT = 128

_REQUEST_IDS = itertools.count(1)


class MaintenanceError(Exception):
    """Base class for failures while applying for a maintenance window."""

    def __init__(self, reason: str, *, timeout: Optional[float] = None) -> None:
        self.reason: str = reason
        self.timeout: Optional[float] = timeout
        if timeout is None:
            message = reason
        else:
            message = f"{reason} (deadline={timeout:g}s)"
        self.message: str = message
        super().__init__(message)


class MaintenanceTimeout(MaintenanceError, TimeoutError):
    """A maintenance window was not granted before its deadline expired."""


#: Alias for callers that prefer the ``*TimeoutError`` naming convention.
MaintenanceTimeoutError = MaintenanceTimeout

#: Additional naming aliases for the deadline failure.
MaintenanceWindowTimeout = MaintenanceTimeout
MaintenanceAcquireTimeout = MaintenanceTimeout


class MaintenanceBusy(MaintenanceError):
    """A maintenance window cannot be granted because the connection is busy."""


class MaintenanceRequest:
    """A single application for a maintenance window.

    Pending requests are listed by :attr:`Connection.maintenance_waiters`;
    settled requests (granted, denied or cancelled) are retained in
    :attr:`Connection.maintenance_history` so the reason for a missed grant
    stays inspectable.
    """

    __slots__ = (
        "id",
        "name",
        "timeout",
        "poll",
        "created_at",
        "deadline",
        "state",
        "reason",
        "cancelled",
        "denied",
        "granted",
        "window",
        "finished_at",
    )

    def __init__(
        self,
        connection: "Connection",
        *,
        name: Optional[str],
        timeout: Optional[float],
        poll: float,
    ) -> None:
        loop = asyncio.get_running_loop()
        self.id: int = next(_REQUEST_IDS)
        self.name: str = name or f"maintenance-{self.id}"
        self.timeout: Optional[float] = timeout
        self.poll: float = poll
        self.created_at: float = loop.time()
        self.deadline: Optional[float] = (
            self.created_at + timeout if timeout is not None else None
        )
        self.state: str = "waiting"
        self.reason: Optional[str] = None
        self.cancelled: bool = False
        self.denied: bool = False
        self.granted: bool = False
        self.window: Optional["MaintenanceWindow"] = None
        self.finished_at: Optional[float] = None

    def deny(self, reason: str) -> None:
        self.state = "denied"
        self.denied = True
        self.reason = reason
        self.finished_at = asyncio.get_running_loop().time()

    def cancel(self, reason: str = "maintenance application cancelled") -> None:
        self.state = "cancelled"
        self.cancelled = True
        self.reason = reason
        self.finished_at = asyncio.get_running_loop().time()

    def grant(self, window: "MaintenanceWindow") -> None:
        self.state = "granted"
        self.granted = True
        self.window = window

    def finish(self, state: str) -> None:
        self.state = state
        self.finished_at = asyncio.get_running_loop().time()

    def snapshot(self) -> Dict[str, Any]:
        """Return a JSON-friendly view of this request's state."""
        return {
            "id": self.id,
            "name": self.name,
            "state": self.state,
            "timeout": self.timeout,
            "reason": self.reason,
            "created_at": self.created_at,
            "deadline": self.deadline,
            "finished_at": self.finished_at,
        }

    def __repr__(self) -> str:
        return (
            f"<MaintenanceRequest id={self.id} name={self.name!r} "
            f"state={self.state} reason={self.reason!r}>"
        )


class MaintenanceWindow:
    """Exclusive lease on a :class:`~aiosqlite.Connection` for maintenance.

    Obtain a lease with ``await connection.acquire_maintenance(...)`` or use
    the factory as an async context manager::

        async with connection.maintenance(timeout=1.0) as window:
            async with connection.execute("PRAGMA integrity_check") as cursor:
                ...

    The task that enters the window is the owner: its own statements bypass
    the maintenance gate.  Statements issued by any other coroutine wait
    until the window is released, so independent coroutines cannot interleave
    with the maintenance operation.

    The object is simultaneously an awaitable (``await connection.maintenance()``
    grants and returns the window) and an async context manager.
    """

    __slots__ = (
        "_conn",
        "_timeout",
        "_name",
        "_poll",
        "_request",
        "_event",
        "_owner_task",
        "_granted",
        "_released",
        "_coro",
    )

    def __init__(
        self,
        connection: "Connection",
        timeout: Optional[float] = None,
        *,
        name: Optional[str] = None,
        poll: float = DEFAULT_MAINTENANCE_POLL,
    ) -> None:
        self._conn = connection
        self._timeout = timeout
        self._name = name
        self._poll = poll
        self._request: Optional[MaintenanceRequest] = None
        self._event: Optional[asyncio.Event] = None
        self._owner_task: Optional[asyncio.Task[Any]] = None
        self._granted = False
        self._released = False
        self._coro: Optional[Any] = None

    # -- awaitable / async-context-manager protocol -----------------------

    def _acquire_coroutine(self) -> Any:
        if self._coro is None:
            self._coro = self._run_acquire()
        return self._coro

    def __await__(self):
        return self._acquire_coroutine().__await__()

    def send(self, value: Any) -> Any:
        return self._acquire_coroutine().send(value)

    def throw(self, typ: Any, val: Any = None, tb: Any = None) -> Any:
        coroutine = self._acquire_coroutine()
        if val is None:
            return coroutine.throw(typ)
        if tb is None:
            return coroutine.throw(typ, val)
        return coroutine.throw(typ, val, tb)

    def close(self) -> None:
        if self._coro is not None:
            self._coro.close()

    async def __aenter__(self) -> "MaintenanceWindow":
        if self._granted:
            return self
        return await self._acquire_coroutine()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.release()

    # -- inspection --------------------------------------------------------

    @property
    def request(self) -> Optional[MaintenanceRequest]:
        """The application record backing this window."""
        return self._request

    @property
    def name(self) -> str:
        """Human-readable name of the maintenance application."""
        if self._request is not None:
            return self._request.name
        return self._name or "maintenance"

    @property
    def granted(self) -> bool:
        """Whether the lease has been granted."""
        return self._granted

    @property
    def active(self) -> bool:
        """Whether the lease is currently held."""
        return self._granted and not self._released

    @property
    def released(self) -> bool:
        """Whether the lease has been released."""
        return self._released

    @property
    def released_event(self) -> Optional[asyncio.Event]:
        """Event set when gate waiters may proceed."""
        return self._event

    @property
    def owner_task(self) -> Optional[asyncio.Task[Any]]:
        """Task that is allowed to issue statements through this window."""
        return self._owner_task

    def is_owner(self) -> bool:
        """Return whether the current task owns this window."""
        return (
            self._owner_task is not None and asyncio.current_task() is self._owner_task
        )

    async def release(self) -> None:
        """Release the window and unblock every coroutine parked at the gate."""
        if self._released:
            return
        self._released = True
        event = self._event
        connection = self._conn
        if connection._maintenance_window is self:
            connection._maintenance_window = None
        if event is not None:
            event.set()
        request = self._request
        if request is not None and request.granted and request.window is self:
            request.finish("released")

    def wake_gate(self) -> None:
        """Wake coroutines waiting on this window's gate event."""
        if self._event is not None:
            self._event.set()

    def detach_for_close(self) -> None:
        """Detach the window during connection close and wake its gate."""
        self._released = True
        if self._conn._maintenance_window is self:
            self._conn._maintenance_window = None
        self.wake_gate()

    # -- acquisition protocol ----------------------------------------------

    async def _run_acquire(self) -> "MaintenanceWindow":
        connection = self._conn
        loop = asyncio.get_running_loop()
        request = MaintenanceRequest(
            connection,
            name=self._name,
            timeout=self._timeout,
            poll=self._poll,
        )
        self._request = request
        self._event = asyncio.Event()

        waiters: Dict[int, MaintenanceRequest] = connection._maintenance_waiters
        history: Deque[MaintenanceRequest] = connection._maintenance_history
        waiters[request.id] = request

        def record_denial(
            reason: str, *, error: Optional[MaintenanceError] = None
        ) -> MaintenanceError:
            failure = error or MaintenanceError(reason, timeout=request.timeout)
            if request.finished_at is None:
                request.deny(reason)
                if request not in history:
                    history.append(request)
            waiters.pop(request.id, None)
            connection._maintenance_last_reason = reason
            connection._maintenance_last_error = failure
            return failure

        try:
            while True:
                current = connection._maintenance_window
                if current is not None and current is not self:
                    event = current.released_event
                    if event is None:
                        continue
                    if request.deadline is None:
                        await event.wait()
                    else:
                        remaining = request.deadline - loop.time()
                        if remaining <= 0:
                            reason = connection._maintenance_deadline_reason(request)
                            raise record_denial(
                                reason,
                                error=MaintenanceTimeout(
                                    reason, timeout=request.timeout
                                ),
                            )
                        try:
                            await asyncio.wait_for(event.wait(), timeout=remaining)
                        except asyncio.TimeoutError:
                            reason = connection._maintenance_deadline_reason(request)
                            raise record_denial(
                                reason,
                                error=MaintenanceTimeout(
                                    reason, timeout=request.timeout
                                ),
                            ) from None
                    continue

                if request.deadline is not None and loop.time() >= request.deadline:
                    reason = connection._maintenance_deadline_reason(request)
                    raise record_denial(
                        reason,
                        error=MaintenanceTimeout(reason, timeout=request.timeout),
                    )

                try:
                    transaction_active = await connection._execute(
                        connection._maint_probe_in_transaction
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    reason = (
                        f"maintenance application {request.name!r} "
                        f"failed while probing the connection: {exc}"
                    )
                    raise record_denial(reason) from exc

                if transaction_active:
                    remaining: Optional[float] = None
                    if request.deadline is not None:
                        remaining = request.deadline - loop.time()
                        if remaining <= 0:
                            reason = connection._maintenance_deadline_reason(request)
                            raise record_denial(
                                reason,
                                error=MaintenanceTimeout(
                                    reason, timeout=request.timeout
                                ),
                            )
                    delay = (
                        request.poll
                        if remaining is None
                        else min(request.poll, remaining)
                    )
                    await asyncio.sleep(max(delay, 0.0))
                    continue

                # Drain point reached.  Publish the claim in one synchronous
                # critical section, then queue a FIFO barrier: every operation
                # submitted before the claim is ahead of the barrier and has
                # completed when the barrier runs on the worker thread.
                if (
                    connection._maintenance_window is not None
                    and connection._maintenance_window is not self
                ):
                    continue

                self._owner_task = asyncio.current_task()
                connection._maintenance_window = self
                try:
                    barrier_active = await connection._execute(
                        connection._maint_barrier_in_transaction
                    )
                except BaseException:  # noqa: B036
                    connection._maint_detach_window(self)
                    raise

                if barrier_active:
                    # An operation queued just before the claim opened a
                    # transaction; withdraw and let its owner finish it.
                    connection._maint_detach_window(self)
                    self._event = asyncio.Event()
                    await asyncio.sleep(request.poll)
                    continue

                self._granted = True
                request.grant(self)
                # A granted application is no longer a pending waiter; the
                # active lease is tracked via Connection._maintenance_window.
                waiters.pop(request.id, None)
                if request not in history:
                    history.append(request)
                return self

        except asyncio.CancelledError:
            request.cancel()
            waiters.pop(request.id, None)
            if request not in history:
                history.append(request)
            if connection._maintenance_window is self:
                connection._maint_detach_window(self)
            raise
        except MaintenanceError:
            # Denial bookkeeping was already recorded by record_denial().
            raise
        except BaseException:  # noqa: B036
            waiters.pop(request.id, None)
            if request not in history:
                history.append(request)
            raise

    def __repr__(self) -> str:
        state = "granted" if self._granted else "pending"
        return f"<MaintenanceWindow {self.name!r} {state}>"


#: Alias for callers that think of the lease as an exclusive maintenance lock.
MaintenanceLock = MaintenanceWindow
