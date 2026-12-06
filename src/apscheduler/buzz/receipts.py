"""
Thread-safe queryable store for :class:`~apscheduler.buzz.model.SubmissionReceipt`.

The in-memory implementation is the default for the console backend and tests;
the interface is intentionally small so a persistent (database backed) receipt
store can be added behind the same methods without changing the service.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable

from .model import ReceiptTransition, SubmissionReceipt, SubmissionStatus, utcnow


class ReceiptStore:
    """Maps submission ids to their latest receipt, with condition notifications."""

    def __init__(self) -> None:
        self._receipts: dict[str, SubmissionReceipt] = {}
        self._condition = threading.Condition(threading.RLock())

    def put(self, receipt: SubmissionReceipt) -> None:
        with self._condition:
            self._receipts[receipt.submission_id] = receipt
            self._condition.notify_all()

    def get(self, submission_id: str) -> SubmissionReceipt | None:
        with self._condition:
            return self._receipts.get(submission_id)

    def get_or_none(self, submission_id: str) -> SubmissionReceipt | None:
        return self.get(submission_id)

    def all(self) -> list[SubmissionReceipt]:
        with self._condition:
            return list(self._receipts.values())

    def ids(self) -> list[str]:
        with self._condition:
            return list(self._receipts)

    def wait_for_terminal(
        self, submission_id: str, timeout: float | None = None
    ) -> SubmissionReceipt | None:
        """Wait until the receipt reaches a terminal status or ``timeout`` elapses.

        Returns the current receipt (still ``QUEUED`` on timeout), or ``None``
        if no such submission exists.
        """
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None
            if not receipt.status.is_terminal:
                self._condition.wait_for(
                    lambda: receipt.status.is_terminal, timeout=timeout
                )
            return self._receipts[submission_id]

    def wait_for_status(
        self,
        submission_id: str,
        statuses: Iterable[SubmissionStatus],
        timeout: float | None = None,
    ) -> SubmissionReceipt | None:
        wanted = frozenset(statuses)
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None
            if receipt.status not in wanted:
                self._condition.wait_for(
                    lambda: receipt.status in wanted, timeout=timeout
                )
            return self._receipts[submission_id]

    def notify(self) -> None:
        with self._condition:
            self._condition.notify_all()

    def transition(
        self,
        submission_id: str,
        status: SubmissionStatus,
        *,
        note: str | None = None,
        **changes: object,
    ) -> SubmissionReceipt | None:
        """Apply a status transition under the store lock and wake waiters."""
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None
            receipt.transition(status, note=note, **changes)
            self._condition.notify_all()
            return receipt

    def transition_from(
        self,
        submission_id: str,
        allowed: Iterable[SubmissionStatus],
        status: SubmissionStatus,
        *,
        note: str | None = None,
        **changes: object,
    ) -> tuple[SubmissionReceipt | None, bool]:
        """Compare-and-transition; returns the receipt and whether it moved."""
        allowed_set = frozenset(allowed)
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None, False
            if receipt.status not in allowed_set:
                return receipt, False
            receipt.transition(status, note=note, **changes)
            self._condition.notify_all()
            return receipt, True

    def update_fields(
        self, submission_id: str, **changes: object
    ) -> SubmissionReceipt | None:
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None
            for key, value in changes.items():
                setattr(receipt, key, value)
            receipt.updated_at = utcnow()
            self._condition.notify_all()
            return receipt

    def note_replay(self, submission_id: str) -> SubmissionReceipt | None:
        with self._condition:
            receipt = self._receipts.get(submission_id)
            if receipt is None:
                return None
            receipt.replays += 1
            receipt.updated_at = utcnow()
            receipt.history.append(
                ReceiptTransition(
                    at=receipt.updated_at,
                    from_status=receipt.status,
                    to_status=receipt.status,
                    note="idempotent replay of the same intent",
                )
            )
            self._condition.notify_all()
            return receipt
