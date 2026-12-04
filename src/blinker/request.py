from __future__ import annotations

import asyncio
import collections.abc as c
import itertools
import threading
import time
import typing as t
from dataclasses import dataclass
from dataclasses import field
from enum import Enum

from ._utilities import make_id

_request_counter = t.cast(c.Iterator[int], itertools.count(1))


class ReplyStatus(str, Enum):
    """The state of a receiver's reply to a request."""

    PENDING = "pending"
    RECEIVED = "received"
    LATE = "late"
    UNANSWERED = "unanswered"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class Request:
    """A request emitted through a :class:`~blinker.Signal`.

    Receivers identify themselves when replying by passing the same callable
    that was connected to the signal.
    """

    id: int
    signal: t.Any
    sender: t.Any | None
    deadline: float | None = None

    _response: Response | None = field(default=None, repr=False, compare=False)

    @property
    def cancelled(self) -> bool:
        return t.cast(Response, self._response)._cancelled

    @property
    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    @property
    def remaining(self) -> float | None:
        if self.deadline is None:
            return None

        return max(0.0, self.deadline - time.monotonic())

    def cancel(self) -> bool:
        """Cancel the request and mark pending receivers as cancelled."""
        return t.cast(Response, self._response)._cancel()

    def reply(self, receiver: c.Callable[..., t.Any], value: t.Any = None) -> bool:
        """Record a reply from ``receiver``.

        The first reply for each receiver is retained. Replies after the
        request deadline are marked late and do not replace an earlier reply.
        Replies to a cancelled request are rejected.
        """
        return t.cast(Response, self._response)._reply(receiver, value)


@dataclass(frozen=True)
class Reply:
    """A receiver's reply state."""

    receiver: c.Callable[..., t.Any]
    status: ReplyStatus
    value: t.Any = None


class Response:
    """The reply states for all receivers that received a request."""

    def __init__(
        self, request: Request, receivers: list[c.Callable[..., t.Any]]
    ) -> None:
        self._request = request
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._async_event: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._cancelled = False
        self._tasks: list[asyncio.Task[t.Any]] = []
        self._replies = {
            make_id(receiver): Reply(receiver, ReplyStatus.PENDING)
            for receiver in receivers
        }

        if not self._replies:
            self._event.set()

    @property
    def request(self) -> Request:
        return self._request

    @property
    def replies(self) -> list[Reply]:
        self._expire_if_needed()

        with self._lock:
            return list(self._replies.values())

    @property
    def received(self) -> list[Reply]:
        self._expire_if_needed()
        return self._with_status(ReplyStatus.RECEIVED)

    @property
    def late(self) -> list[Reply]:
        self._expire_if_needed()
        return self._with_status(ReplyStatus.LATE)

    @property
    def unanswered(self) -> list[Reply]:
        self._expire_if_needed()
        return self._with_status(ReplyStatus.UNANSWERED)

    @property
    def cancelled(self) -> list[Reply]:
        self._expire_if_needed()
        return self._with_status(ReplyStatus.CANCELLED)

    @property
    def pending(self) -> list[Reply]:
        self._expire_if_needed()
        return self._with_status(ReplyStatus.PENDING)

    @property
    def is_complete(self) -> bool:
        self._expire_if_needed()

        with self._lock:
            return not any(
                reply.status is ReplyStatus.PENDING
                for reply in self._replies.values()
            )

    def for_receiver(self, receiver: c.Callable[..., t.Any]) -> Reply:
        """Return the reply state for a connected receiver callable."""
        self._expire_if_needed()

        with self._lock:
            return self._replies[make_id(receiver)]

    def wait(self, timeout: float | None = None) -> bool:
        """Wait until every receiver has reached a final state.

        Without an explicit timeout, wait until the request deadline. Return
        ``True`` if all receivers replied before waiting ended, otherwise mark
        pending receivers unanswered and return ``False``.
        """
        if timeout is None:
            timeout = self._request.remaining

        timed_out = not self._event.wait(timeout)

        if timed_out:
            self._expire()
            self._raise_task_exception()
            return False

        self._expire_if_needed()

        with self._lock:
            complete = not self._with_status_locked(ReplyStatus.PENDING)

        self._raise_task_exception()
        return complete

    async def wait_async(self, timeout: float | None = None) -> bool:
        """Asynchronously wait and report whether the wait timed out."""

        with self._lock:
            if self._async_event is None:
                self._async_event = asyncio.Event()
                self._loop = asyncio.get_running_loop()
                self._expire_locked()

                if not self._with_status_locked(ReplyStatus.PENDING):
                    self._async_event.set()

        if timeout is None:
            timeout = self._request.remaining

        if timeout is None:
            await self._async_event.wait()
        else:
            waiter = asyncio.create_task(self._async_event.wait())
            timed_out = False

            try:
                await asyncio.wait({waiter}, timeout=timeout)
                timed_out = not waiter.done()
            finally:
                if not waiter.done():
                    waiter.cancel()
                    try:
                        await waiter
                    except asyncio.CancelledError:
                        pass

            if timed_out:
                self._expire()
                self._raise_task_exception()
                return False

        if not self.is_complete and self._async_event.is_set():
            self._expire()

        self._raise_task_exception()

        with self._lock:
            return not self._with_status_locked(ReplyStatus.PENDING)

    def _with_status(self, status: ReplyStatus) -> list[Reply]:
        with self._lock:
            return self._with_status_locked(status)

    def _with_status_locked(self, status: ReplyStatus) -> list[Reply]:
        return [
            reply for reply in self._replies.values() if reply.status is status
        ]

    def _reply(self, receiver: c.Callable[..., t.Any], value: t.Any) -> bool:
        receiver_id = make_id(receiver)

        with self._lock:
            reply = self._replies.get(receiver_id)

            if reply is None or reply.status in (
                ReplyStatus.RECEIVED,
                ReplyStatus.LATE,
                ReplyStatus.CANCELLED,
            ):
                return False

            if reply.status is ReplyStatus.UNANSWERED:
                status = ReplyStatus.LATE
            elif self._cancelled or self._request.expired:
                status = ReplyStatus.LATE
            else:
                status = ReplyStatus.RECEIVED

            self._replies[receiver_id] = Reply(receiver, status, value)

            if not self._with_status_locked(ReplyStatus.PENDING):
                self._set_done_locked()

        return True

    def _cancel(self) -> bool:
        with self._lock:
            if self._cancelled:
                return False

            self._cancelled = True
            changed = False

            for receiver_id, reply in list(self._replies.items()):
                if reply.status is ReplyStatus.PENDING:
                    self._replies[receiver_id] = Reply(
                        reply.receiver, ReplyStatus.CANCELLED
                    )
                    changed = True

            if changed and not self._with_status_locked(ReplyStatus.PENDING):
                self._set_done_locked()

        return True

    def _expire_if_needed(self) -> None:
        with self._lock:
            self._expire_locked()

    def _expire(self) -> None:
        with self._lock:
            self._expire_locked()

    def _expire_locked(self) -> None:
        if not self._request.expired:
            return

        changed = False

        for receiver_id, reply in list(self._replies.items()):
            if reply.status is ReplyStatus.PENDING:
                self._replies[receiver_id] = Reply(
                    reply.receiver, ReplyStatus.UNANSWERED
                )
                changed = True

        if changed and not self._with_status_locked(ReplyStatus.PENDING):
            self._set_done_locked()

    def _set_done(self) -> None:
        with self._lock:
            self._set_done_locked()

    def _set_done_locked(self) -> None:
        self._event.set()

        if self._async_event is not None:
            if self._loop is not None and self._loop.is_running():
                self._loop.call_soon_threadsafe(self._async_event.set)
            else:
                self._async_event.set()

    def _raise_task_exception(self) -> None:
        for task in self._tasks:
            if (
                task.done()
                and not task.cancelled()
                and task.exception() is not None
            ):
                raise task.exception()


def make_response(
    signal: t.Any,
    sender: t.Any | None,
    receivers: list[c.Callable[..., t.Any]],
    timeout: float | None,
) -> Response:
    deadline = None if timeout is None else time.monotonic() + timeout
    request_id = next(_request_counter)
    response = Response(t.cast(Request, None), receivers)
    request = Request(request_id, signal, sender, deadline, response)
    response._request = request
    return response
