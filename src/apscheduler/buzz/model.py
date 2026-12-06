"""
Domain model for the customer-service "buzz plan" (蜂鸣计划) console.

A buzz plan is a scheduled reminder that rings/agents a customer-service target
(an agent, a skill group or the console itself) at the times described by a
:class:`ScheduleIntent`.  Each create/modify intent is attached to a queryable
:class:`SubmissionReceipt` so that a client which timed out while talking to the
synchronous APScheduler API can reconcile the outcome instead of blindly
re-submitting and potentially creating duplicate schedules.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Literal

import attrs


class SubmissionStatus(StrEnum):
    """Lifecycle state of a buzz-plan submission credential.

    The four states mirror what the console can observe after a timed-out
    synchronous call:

    .. attribute:: QUEUED

        The credential has been recorded and the intent is sitting in the
        asynchronous processing queue (or is currently inside the datastore
        write boundary).  The schedule is not guaranteed to exist yet.

    .. attribute:: ACCEPTED

        The datastore write boundary returned successfully and the schedule is
        stored (the receipt carries the schedule id and the caller can verify it
        through the scheduler).

    .. attribute:: REJECTED

        The intent failed a business rule (unknown plan on update, malformed
        schedule specification, duplicate business identity, ...).  Nothing was
        written to the datastore.

    .. attribute:: CONFLICT

        A resend collided with a different intent for the same submission
        credential or with an incompatible schedule already stored under the
        same plan id.  The caller must reconcile rather than retry blindly.
    """

    QUEUED = "queued"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    CONFLICT = "conflict"

    @property
    def chinese_label(self) -> str:
        """Human-readable Chinese label used by the console UI."""
        return _CHINESE_LABELS[self]

    @property
    def is_terminal(self) -> bool:
        return self in _TERMINAL_STATUSES


_CHINESE_LABELS: dict[SubmissionStatus, str] = {
    SubmissionStatus.QUEUED: "还在异步队列",
    SubmissionStatus.ACCEPTED: "存储已受理",
    SubmissionStatus.REJECTED: "业务拒绝",
    SubmissionStatus.CONFLICT: "重发冲突",
}

_TERMINAL_STATUSES = frozenset(
    {SubmissionStatus.ACCEPTED, SubmissionStatus.REJECTED, SubmissionStatus.CONFLICT}
)

Operation = Literal["create", "update"]


class BuzzPlanError(Exception):
    """Base class for buzz-plan console errors."""


class BuzzPlanValidationError(BuzzPlanError):
    """Raised when a request is structurally invalid (a client programming error)."""


class SubmissionConflictError(BuzzPlanError):
    """Raised when an idempotency key is reused with a different intent."""

    def __init__(self, message: str, receipt: SubmissionReceipt) -> None:
        super().__init__(message)
        self.receipt = receipt


def utcnow() -> datetime:
    return datetime.now(UTC)


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a payload into a stable, order-independent JSON string."""
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=_json_default,
    )


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Object of type {type(value).__name__!r} is not JSON serializable")


def intent_fingerprint(operation: str, request: BuzzPlanRequest, plan_id: str) -> str:
    """Return the stable SHA-256 fingerprint of an exact submission intent."""
    payload = {
        "operation": operation,
        "plan_id": plan_id,
        "request": request.to_json_dict(),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


@attrs.frozen
class ScheduleIntent:
    """Declarative description of when a buzz plan should ring.

    Use one of the :meth:`interval`, :meth:`cron` or :meth:`at` factories.
    The object is JSON-safe and is embedded in the schedule metadata so the
    stored schedule can be reconstructed and reconciled.
    """

    kind: Literal["interval", "cron", "at"]
    interval_seconds: float | None = None
    cron_expression: str | None = None
    run_at: datetime | None = None
    timezone: str | None = None

    @classmethod
    def interval(
        cls,
        *,
        seconds: float = 0,
        minutes: float = 0,
        hours: float = 0,
        days: float = 0,
    ) -> ScheduleIntent:
        total = float(seconds) + 60.0 * minutes + 3600.0 * hours + 86400.0 * days
        if total <= 0:
            raise BuzzPlanValidationError(
                "interval schedule must have a positive duration"
            )
        return cls(kind="interval", interval_seconds=total)

    @classmethod
    def cron(cls, expression: str, *, timezone: str | None = None) -> ScheduleIntent:
        if not isinstance(expression, str) or not expression.strip():
            raise BuzzPlanValidationError("cron expression must be a non-empty string")
        fields = expression.split()
        if len(fields) != 5:
            raise BuzzPlanValidationError(
                f"cron expression must have 5 fields, got {len(fields)}: {expression!r}"
            )
        return cls(
            kind="cron",
            cron_expression=" ".join(fields),
            timezone=timezone,
        )

    @classmethod
    def at(cls, run_at: datetime, *, timezone: str | None = None) -> ScheduleIntent:
        if not isinstance(run_at, datetime):
            raise BuzzPlanValidationError("run_at must be a datetime")
        if run_at.tzinfo is None:
            raise BuzzPlanValidationError("run_at must be timezone-aware")
        return cls(kind="at", run_at=run_at, timezone=timezone)

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "interval_seconds": self.interval_seconds,
            "cron_expression": self.cron_expression,
            "run_at": self.run_at.isoformat() if self.run_at is not None else None,
            "timezone": self.timezone,
        }


@attrs.frozen
class BuzzPlanRequest:
    """The console's create/modify intent for one buzz plan."""

    name: str
    target: str
    schedule: ScheduleIntent
    plan_id: str | None = None
    message: str = ""
    sound: str = "default"
    priority: Literal["low", "normal", "high", "urgent"] = "normal"
    enabled: bool = True
    timezone: str | None = None
    business_key: str | None = None
    metadata: dict[str, Any] = attrs.Factory(dict)

    def validate_structure(self, *, operation: Operation) -> None:
        """Validate the parts that are the caller's responsibility.

        Business rules that depend on stored state (e.g. updating a missing
        plan) are evaluated by the worker and produce ``REJECTED`` receipts.
        """
        if not isinstance(self.name, str) or not self.name.strip():
            raise BuzzPlanValidationError("buzz plan name must be a non-empty string")
        if len(self.name) > 100:
            raise BuzzPlanValidationError("buzz plan name must be at most 100 chars")
        if not isinstance(self.target, str) or not self.target.strip():
            raise BuzzPlanValidationError("buzz target must be a non-empty string")
        if self.priority not in ("low", "normal", "high", "urgent"):
            raise BuzzPlanValidationError(f"unknown priority: {self.priority!r}")
        if self.plan_id is not None and (
            not isinstance(self.plan_id, str) or not self.plan_id.strip()
        ):
            raise BuzzPlanValidationError("plan_id must be a non-empty string")
        if operation == "update" and not self.plan_id:
            raise BuzzPlanValidationError("update requires an explicit plan_id")
        if not isinstance(self.schedule, ScheduleIntent):
            raise BuzzPlanValidationError("schedule must be a ScheduleIntent")
        for key, value in self.metadata.items():
            if not isinstance(key, str):
                raise BuzzPlanValidationError("metadata keys must be strings")
            if value is not None and not isinstance(
                value, (str, int, float, bool, list, dict)
            ):
                raise BuzzPlanValidationError(
                    f"metadata value for {key!r} must be JSON compatible"
                )

    def resolved_plan_id(self) -> str:
        if self.plan_id:
            return self.plan_id
        if self.business_key:
            digest = hashlib.sha256(self.business_key.encode("utf-8")).hexdigest()[:16]
            return f"buzz-{digest}"
        return f"buzz-{uuid_hex()}"

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "target": self.target,
            "schedule": self.schedule.to_json_dict(),
            "plan_id": self.plan_id,
            "message": self.message,
            "sound": self.sound,
            "priority": self.priority,
            "enabled": self.enabled,
            "timezone": self.timezone,
            "business_key": self.business_key,
            "metadata": self.metadata,
        }


def uuid_hex() -> str:
    from uuid import uuid4

    return uuid4().hex


@attrs.frozen
class ReceiptTransition:
    """One entry in a receipt's audit history."""

    at: datetime
    from_status: SubmissionStatus | None
    to_status: SubmissionStatus
    note: str | None = None


@attrs.define
class SubmissionReceipt:
    """Queryable submission credential (提交凭证) for one plan intent.

    The same object is mutated by the processing worker and can be read from
    any thread.  ``done`` is set once the receipt reaches a terminal status so
    callers can wait for the synchronous outcome with a client-side timeout.
    """

    submission_id: str
    operation: Operation
    plan_id: str
    intent_fingerprint: str
    status: SubmissionStatus = SubmissionStatus.QUEUED
    schedule_id: str | None = None
    reject_code: str | None = None
    reject_reason: str | None = None
    conflict_code: str | None = None
    conflict_expected_fingerprint: str | None = None
    conflict_actual_fingerprint: str | None = None
    reconciled: bool = False
    attempts: int = 0
    replays: int = 0
    in_flight: bool = False
    last_error: str | None = None
    created_at: datetime = attrs.Factory(utcnow)
    updated_at: datetime = attrs.Factory(utcnow)
    accepted_at: datetime | None = None
    history: list[ReceiptTransition] = attrs.Factory(list)
    done: threading.Event = attrs.field(
        factory=threading.Event, repr=False, eq=False, order=False
    )

    def transition(
        self,
        status: SubmissionStatus,
        *,
        note: str | None = None,
        **changes: Any,
    ) -> None:
        previous = self.status
        self.status = status
        self.updated_at = utcnow()
        for key, value in changes.items():
            setattr(self, key, value)
        self.history.append(
            ReceiptTransition(
                at=self.updated_at,
                from_status=previous if previous is not status else None,
                to_status=status,
                note=note,
            )
        )
        if status.is_terminal:
            self.done.set()

    def snapshot(self) -> dict[str, Any]:
        """JSON-safe view of the receipt for API responses / logs."""
        return {
            "submission_id": self.submission_id,
            "operation": self.operation,
            "status": self.status.value,
            "status_label": self.status.chinese_label,
            "plan_id": self.plan_id,
            "schedule_id": self.schedule_id,
            "intent_fingerprint": self.intent_fingerprint,
            "reject_code": self.reject_code,
            "reject_reason": self.reject_reason,
            "conflict_code": self.conflict_code,
            "reconciled": self.reconciled,
            "attempts": self.attempts,
            "replays": self.replays,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "accepted_at": self.accepted_at.isoformat()
            if self.accepted_at is not None
            else None,
        }


@attrs.frozen
class BuzzPlanView:
    """Read model of a buzz plan as stored in the APScheduler datastore."""

    plan_id: str
    schedule_id: str
    name: str
    target: str
    message: str
    sound: str
    priority: str
    enabled: bool
    trigger_description: str
    next_fire_time: datetime | None
    intent_fingerprint: str | None
    business_key: str | None
    metadata: dict[str, Any]


@attrs.frozen
class ReconciliationReport:
    """Result of cross-checking a receipt against the live schedule store."""

    submission_id: str
    receipt_status: SubmissionStatus | None
    plan_id: str | None
    schedule_present: bool
    schedule_id: str | None
    receipt_schedule_id: str | None
    fingerprint_match: bool
    matching_schedule_count: int
    duplicate_count: int
    consistent: bool
    notes: tuple[str, ...] = ()
