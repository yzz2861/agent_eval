"""
The actual "buzz" action invoked by APScheduler when a buzz plan fires.

The task function is module-level on purpose: APScheduler resolves scheduled
tasks through their qualified reference (``apscheduler.buzz.dispatch:
dispatch_buzz``), so lambdas or closures cannot be used as schedule targets.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Any

import attrs

from .model import utcnow


@attrs.frozen
class BuzzDispatchRecord:
    """One observed buzz firing (useful for verification and tests)."""

    plan_id: str
    target: str
    message: str
    sound: str
    priority: str
    fired_at: datetime = attrs.Factory(utcnow)


class BuzzDispatcher:
    """Thread-safe sink for buzz firings.

    The production console would push the buzz to an agent notification channel;
    here we keep an in-process audit log so the end-to-end behaviour is
    observable and testable without external services.
    """

    def __init__(self) -> None:
        self._records: list[BuzzDispatchRecord] = []
        # RLock so wait_for() can call records()/count() while holding the
        # condition lock (the condition wraps this same lock).
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)

    def record(
        self,
        *,
        plan_id: str,
        target: str,
        message: str = "",
        sound: str = "default",
        priority: str = "normal",
    ) -> BuzzDispatchRecord:
        entry = BuzzDispatchRecord(
            plan_id=plan_id,
            target=target,
            message=message,
            sound=sound,
            priority=priority,
        )
        with self._condition:
            self._records.append(entry)
            self._condition.notify_all()
        return entry

    def records(self, plan_id: str | None = None) -> list[BuzzDispatchRecord]:
        with self._lock:
            if plan_id is None:
                return list(self._records)
            return [record for record in self._records if record.plan_id == plan_id]

    def count(self, plan_id: str | None = None) -> int:
        return len(self.records(plan_id))

    def wait_for(
        self, plan_id: str | None = None, *, count: int = 1, timeout: float = 5.0
    ) -> bool:
        deadline = datetime.now().timestamp() + timeout
        with self._condition:
            while self.count(plan_id) < count:
                remaining = deadline - datetime.now().timestamp()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=remaining)
            return True

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


_DEFAULT_DISPATCHER = BuzzDispatcher()
_DISPATCHER_LOCK = threading.Lock()
_active_dispatcher: BuzzDispatcher = _DEFAULT_DISPATCHER


def get_default_dispatcher() -> BuzzDispatcher:
    return _active_dispatcher


def set_default_dispatcher(dispatcher: BuzzDispatcher) -> BuzzDispatcher:
    """Install the process-wide dispatcher used by :func:`dispatch_buzz`.

    Returns the previously active dispatcher so callers can restore it.
    """
    global _active_dispatcher
    with _DISPATCHER_LOCK:
        previous = _active_dispatcher
        _active_dispatcher = dispatcher
        return previous


def dispatch_buzz(
    plan_id: str,
    target: str,
    message: str = "",
    sound: str = "default",
    priority: str = "normal",
    **_extra: Any,
) -> BuzzDispatchRecord:
    """APScheduler task entry point for every buzz plan firing."""
    return get_default_dispatcher().record(
        plan_id=plan_id,
        target=target,
        message=message,
        sound=sound,
        priority=priority,
    )
