from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from heapq import heappop, heappush
from typing import Any, Callable, Dict, List, Optional, Tuple

BLOCKING_REASON_DATA = "data"
BLOCKING_REASON_TIMEOUT = "timeout"
BLOCKING_REASON_CONNECTION_CLOSED = "connection_closed"
BLOCKING_REASON_ENTRY = BLOCKING_REASON_DATA
BLOCKING_REASON_SERVER_CLOSED = BLOCKING_REASON_CONNECTION_CLOSED


@dataclass(frozen=True)
class BlockingCandidate:
    reason: str
    scheduled_at: float
    target: Any = None


@dataclass(frozen=True)
class BlockingRace:
    reason: str
    candidates: Tuple[BlockingCandidate, ...]

    @property
    def losing_candidates(self) -> Tuple[BlockingCandidate, ...]:
        return tuple(candidate for candidate in self.candidates if candidate.reason != self.reason)

    @property
    def selected_reason(self) -> str:
        return self.reason

    @property
    def winning_candidate(self) -> Optional[BlockingCandidate]:
        return next((candidate for candidate in self.candidates if candidate.reason == self.reason), None)


@dataclass
class _ScheduledEvent:
    scheduled_at: float
    sequence: int
    reason: str
    action: Optional[Callable[[], Any]]
    target: Any

    def __lt__(self, other: _ScheduledEvent) -> bool:
        return (self.scheduled_at, self.sequence) < (other.scheduled_at, other.sequence)


@dataclass
class _BlockingWaiter:
    token: int
    socket: Any
    func: Callable[[bool], Any]
    deadline: Optional[float]
    database: Any
    event: Any
    pending_candidates: List[BlockingCandidate] = field(default_factory=list)


class BlockingEventClock:
    """A manually advanced clock for deterministic blocking-command tests."""

    BLOCKING_REASON_DATA = BLOCKING_REASON_DATA
    BLOCKING_REASON_TIMEOUT = BLOCKING_REASON_TIMEOUT
    BLOCKING_REASON_CONNECTION_CLOSED = BLOCKING_REASON_CONNECTION_CLOSED
    BlockingCandidate = BlockingCandidate

    REASON_DATA = BLOCKING_REASON_DATA
    REASON_TIMEOUT = BLOCKING_REASON_TIMEOUT
    REASON_CONNECTION_CLOSED = BLOCKING_REASON_CONNECTION_CLOSED
    REASON_ENTRY = BLOCKING_REASON_ENTRY
    REASON_SERVER_CLOSED = BLOCKING_REASON_SERVER_CLOSED

    def __init__(self, start_time: float = 0.0) -> None:
        self.time = start_time
        self.races: List[BlockingRace] = []
        self._condition = threading.Condition(threading.RLock())
        self._events: List[Tuple[float, int, _ScheduledEvent]] = []
        self.scheduled_events: List[_ScheduledEvent] = []
        self._waiters: Dict[int, _BlockingWaiter] = {}
        self._next_sequence = 0
        self._next_token = 0

    def push_event(
        self,
        scheduled_at: float,
        reason: str,
        action: Optional[Callable[[], Any]] = None,
        target: Any = None,
    ) -> None:
        if scheduled_at < self.time:
            raise ValueError("cannot schedule an event in the clock's past")
        with self._condition:
            priority = {
                BLOCKING_REASON_CONNECTION_CLOSED: 0,
                BLOCKING_REASON_DATA: 1,
                BLOCKING_REASON_TIMEOUT: 2,
            }.get(reason, 3)
            event = _ScheduledEvent(scheduled_at, self._next_sequence, reason, action, target)
            self._next_sequence += 1
            heappush(self._events, (scheduled_at, priority, event))
            self.scheduled_events.append(event)

    @property
    def events(self) -> Tuple[_ScheduledEvent, ...]:
        return tuple(self.scheduled_events)

    def schedule_data(self, scheduled_at: float, action: Callable[[], Any], target: Any = None) -> None:
        self.push_event(scheduled_at, BLOCKING_REASON_DATA, action, target)

    def schedule_timeout(self, scheduled_at: float, target: Any = None) -> None:
        self.push_event(scheduled_at, BLOCKING_REASON_TIMEOUT, None, target)

    def schedule_close(self, scheduled_at: float, connection: Any) -> None:
        self.push_event(scheduled_at, BLOCKING_REASON_CONNECTION_CLOSED, None, connection)

    def push_data(self, scheduled_at: float, action: Callable[[], Any], target: Any = None) -> None:
        self.schedule_data(scheduled_at, action, target)

    def push_close(self, scheduled_at: float, connection: Any) -> None:
        self.schedule_close(scheduled_at, connection)

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("cannot advance the clock backwards")
        self.advance_to(self.time + seconds)

    def tick(self, seconds: float) -> None:
        self.advance(seconds)

    def advance_to(self, target_time: float) -> None:
        if target_time < self.time:
            raise ValueError("cannot advance the clock backwards")
        while True:
            with self._condition:
                if not self._events or self._events[0][0] > target_time:
                    self.time = target_time
                    self._wake_waiters()
                    return
                _, _, event = heappop(self._events)
                self.time = event.scheduled_at
                action = event.action
                target = self._resolve_close_target(event.target)

            if event.reason == BLOCKING_REASON_CONNECTION_CLOSED:
                target.close()
            elif action is not None:
                action()

            with self._condition:
                self._deliver_event(event, target)
                self._remove_closed_waiters()
                self._wake_waiters()

    def register_waiter(
        self,
        socket: Any,
        func: Callable[[bool], Any],
        deadline: Optional[float],
        database: Any,
        event: Any = None,
    ) -> int:
        with self._condition:
            token = self._next_token
            self._next_token += 1
            self._waiters[token] = _BlockingWaiter(token, socket, func, deadline, database, event)
            return token

    def unregister_waiter(self, token: int) -> None:
        with self._condition:
            self._waiters.pop(token, None)

    def remove_waiter(self, token: int) -> None:
        self.unregister_waiter(token)

    def wait_until_blocked(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        with self._condition:
            while not self._waiters:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._condition.wait(remaining):
                    raise TimeoutError("blocking command did not register before the wait expired")

    def wait_for_waiter(self, timeout: float = 5.0) -> None:
        self.wait_until_blocked(timeout)

    def wait_until_waiter_count(self, count: int, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        with self._condition:
            while len(self._waiters) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self._condition.wait(remaining):
                    raise TimeoutError("blocking commands did not register before the wait expired")

    def wait(self, waiter: _BlockingWaiter) -> None:
        if waiter.event is None:
            waiter.database.condition.wait(timeout=0.05)
            return
        waiter.event.wait_sync()

    def resolve(self, token: int) -> Tuple[Optional[str], Any]:
        with self._condition:
            waiter = self._waiters.get(token)
            if waiter is None:
                return BLOCKING_REASON_CONNECTION_CLOSED, None

            candidates = list(waiter.pending_candidates)
            waiter.pending_candidates.clear()
            self._add_timeout_candidate(waiter, candidates)
            if waiter.socket._closed:
                self._add_candidate(
                    candidates,
                    BlockingCandidate(BLOCKING_REASON_CONNECTION_CLOSED, self.time, waiter.socket),
                )

            close_candidate = self._find_candidate(candidates, BLOCKING_REASON_CONNECTION_CLOSED)
            if close_candidate is not None:
                self._record_race(BLOCKING_REASON_CONNECTION_CLOSED, candidates)
                return BLOCKING_REASON_CONNECTION_CLOSED, None

            data_candidate = self._find_candidate(candidates, BLOCKING_REASON_DATA)
            if data_candidate is not None:
                result = waiter.func(False)
                if result is not None:
                    self._record_race(BLOCKING_REASON_DATA, candidates)
                    return BLOCKING_REASON_DATA, result

            if self._find_candidate(candidates, BLOCKING_REASON_TIMEOUT) is not None:
                self._record_race(BLOCKING_REASON_TIMEOUT, candidates)
                return BLOCKING_REASON_TIMEOUT, None
            return None, None

    def _deliver_event(self, event: _ScheduledEvent, target: Any) -> None:
        for waiter in self._waiters.values():
            if event.reason == BLOCKING_REASON_CONNECTION_CLOSED and waiter.socket is not target:
                continue
            waiter.pending_candidates.append(BlockingCandidate(event.reason, event.scheduled_at, target))

    def _remove_closed_waiters(self) -> None:
        for token in list(self._waiters):
            waiter = self._waiters[token]
            if waiter.socket._closed and waiter.socket._closed_by_event_clock:
                del self._waiters[token]

    def _wake_waiters(self) -> None:
        for waiter in self._waiters.values():
            if waiter.event is None:
                with waiter.database.condition:
                    waiter.database.condition.notify_all()
            else:
                waiter.event.set_from_thread()

    def _add_timeout_candidate(self, waiter: _BlockingWaiter, candidates: List[BlockingCandidate]) -> None:
        if waiter.deadline is not None and waiter.deadline <= self.time:
            self._add_candidate(candidates, BlockingCandidate(BLOCKING_REASON_TIMEOUT, waiter.deadline))

    @staticmethod
    def _add_candidate(candidates: List[BlockingCandidate], candidate: BlockingCandidate) -> None:
        if all(existing.reason != candidate.reason for existing in candidates):
            candidates.append(candidate)

    @staticmethod
    def _find_candidate(candidates: List[BlockingCandidate], reason: str) -> Optional[BlockingCandidate]:
        return next((candidate for candidate in candidates if candidate.reason == reason), None)

    def _record_race(self, reason: str, candidates: List[BlockingCandidate]) -> None:
        priority = {
            BLOCKING_REASON_CONNECTION_CLOSED: 0,
            BLOCKING_REASON_DATA: 1,
            BLOCKING_REASON_TIMEOUT: 2,
        }
        ordered = tuple(sorted(candidates, key=lambda candidate: (candidate.scheduled_at, priority[candidate.reason])))
        self.races.append(BlockingRace(reason, ordered))

    @staticmethod
    def _resolve_close_target(target: Any) -> Any:
        socket = getattr(target, "_sock", None)
        if socket is not None:
            return socket
        get_socket = getattr(target, "get_socket", None)
        if get_socket is not None:
            return get_socket()
        return target


EventClock = BlockingEventClock
