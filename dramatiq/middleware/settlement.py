"""Readable job-settlement aspect for graceful worker shutdown.

The scanner use case behind this module is simple: when a local scanning
service is asked to stop, its operator needs the final number of materials
that have already received a processing result *at shutdown time*.  That
number must not depend on every worker thread having exited, and the report
must keep the boundary between three moments explicit:

1. a material is still being executed (``before_process_message``);
2. its result has been written and the job is settled
   (``after_process_message``);
3. a late cleanup callback has not run yet / has finished.

:class:`SettlementLedger` is the thread-safe, human-readable book of record.
:class:`SettlementMiddleware` is the Dramatiq aspect that feeds it from the
real middleware hooks (so it runs unchanged against ``StubBroker`` and its
real consumer/worker threads).  A :class:`ResultQuerier` may be supplied to
``close`` (or to the middleware) so the shutdown path waits for an external
result store -- for example a Dramatiq result backend -- to confirm that the
books can be closed.  The middleware's shutdown wait and the caller's own
orchestration deadline are independent timeouts.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable, Optional, Protocol, runtime_checkable

from ..logging import get_logger
from .middleware import Middleware

if TYPE_CHECKING:
    from ..broker import Broker, MessageProxy
    from ..results.backend import ResultBackend

#: Default bound (seconds) for the result-querier wait performed inside the
#: middleware's ``before_worker_shutdown`` hook.  The caller may pass its own
#: (possibly different) timeout to :meth:`SettlementLedger.close`.
DEFAULT_CLOSE_TIMEOUT = 10.0

#: Default polling interval (seconds) used by :class:`BackendResultQuerier`.
DEFAULT_QUERY_INTERVAL = 0.02


class SettlementOutcome(str, Enum):
    """Terminal outcome of a processed material/job."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


class CleanupState(str, Enum):
    """State of the optional cleanup phase that follows settlement."""

    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    DONE = "done"


@dataclass
class SettlementRecord:
    """A single material's settlement snapshot.

    Attributes:
        material_id: Business identifier of the material (extracted from the
            message or supplied via ``material_id_fn``).
        message_id: Dramatiq message id.
        actor_name: Name of the actor that processed the material.
        queue_name: Queue the message was consumed from.
        outcome: Terminal outcome (``succeeded``/``failed``/``skipped``).
        result: The actor's return value, when it succeeded.
        error_type/error_message: Failure details, when the actor raised.
        attempts: Number of settlement observations for this material.
        started_at/settled_at/cleanup_started_at/cleaned_up_at/confirmed_at:
            Monotonic timestamps marking the lifecycle boundaries.
        cleanup_state: One of :class:`CleanupState`.
        confirmed: Whether a result querier has confirmed the output.
        extra: Arbitrary metadata attached by the caller.
    """

    material_id: str
    message_id: str = ""
    actor_name: str = ""
    queue_name: str = ""
    outcome: str = SettlementOutcome.SUCCEEDED.value
    result: Any = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    attempts: int = 0
    started_at: Optional[float] = None
    settled_at: Optional[float] = None
    cleanup_state: str = CleanupState.NOT_REQUIRED.value
    cleanup_started_at: Optional[float] = None
    cleaned_up_at: Optional[float] = None
    confirmed: bool = False
    confirmed_at: Optional[float] = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def is_produced(self) -> bool:
        """True when the material reached a successful settlement (an output exists)."""
        return self.outcome == SettlementOutcome.SUCCEEDED.value

    @property
    def is_settled(self) -> bool:
        """True once a terminal outcome has been recorded."""
        return self.settled_at is not None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly-ish snapshot (the result value is kept as-is)."""
        return {
            "material_id": self.material_id,
            "message_id": self.message_id,
            "actor_name": self.actor_name,
            "queue_name": self.queue_name,
            "outcome": self.outcome,
            "result": self.result,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "attempts": self.attempts,
            "started_at": self.started_at,
            "settled_at": self.settled_at,
            "cleanup_state": self.cleanup_state,
            "cleanup_started_at": self.cleanup_started_at,
            "cleaned_up_at": self.cleaned_up_at,
            "confirmed": self.confirmed,
            "confirmed_at": self.confirmed_at,
            "extra": dict(self.extra),
        }


@dataclass
class Confirmation:
    """Result of a result-querier confirmation pass."""

    confirmed: bool
    checked: int = 0
    confirmed_material_ids: list[str] = field(default_factory=list)
    missing_material_ids: list[str] = field(default_factory=list)
    waited_seconds: float = 0.0
    timed_out: bool = False
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmed": self.confirmed,
            "checked": self.checked,
            "confirmed_material_ids": list(self.confirmed_material_ids),
            "missing_material_ids": list(self.missing_material_ids),
            "waited_seconds": round(self.waited_seconds, 6),
            "timed_out": self.timed_out,
            "error": self.error,
        }


@dataclass
class SettlementReport:
    """Readable shutdown report for a :class:`SettlementLedger`."""

    name: str
    generated_at: float
    closing: bool
    closed: bool
    tracked: int
    in_flight: int
    settled: int
    produced: int
    failed: int
    skipped: int
    cleanup_pending: int
    cleaned_up: int
    confirmed: int
    materials: list[dict[str, Any]]
    confirmation: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "generated_at": self.generated_at,
            "closing": self.closing,
            "closed": self.closed,
            "tracked": self.tracked,
            "in_flight": self.in_flight,
            "settled": self.settled,
            "produced": self.produced,
            "failed": self.failed,
            "skipped": self.skipped,
            "cleanup_pending": self.cleanup_pending,
            "cleaned_up": self.cleaned_up,
            "confirmed": self.confirmed,
            "materials": list(self.materials),
            "confirmation": self.confirmation,
        }

    def render(self) -> str:
        """Render a compact, human-readable report (the scanner stop report)."""
        state = "closed" if self.closed else ("closing" if self.closing else "open")
        lines = [
            f"Settlement report {self.name!r} [{state}]",
            f"  materials tracked          : {self.tracked}",
            f"  produced with results     : {self.produced}",
            f"  failed / skipped          : {self.failed} / {self.skipped}",
            f"  still executing           : {self.in_flight}",
            f"  cleanup pending / done    : {self.cleanup_pending} / {self.cleaned_up}",
            f"  confirmed by result querier: {self.confirmed}",
        ]
        if self.confirmation is not None:
            confirmation = self.confirmation
            verdict = "confirmed" if confirmation.get("confirmed") else "not confirmed"
            lines.append(
                f"  result-querier            : {verdict} "
                f"({len(confirmation.get('confirmed_material_ids', ()))} confirmed, "
                f"{len(confirmation.get('missing_material_ids', ()))} missing, "
                f"waited {confirmation.get('waited_seconds', 0.0):.3f}s"
                + (", timed out" if confirmation.get("timed_out") else "")
                + (", error: %s" % confirmation["error"] if confirmation.get("error") else "")
                + ")"
            )
        lines.append("  materials:")
        for material in self.materials:
            outcome = material["outcome"]
            cleanup = material["cleanup_state"]
            confirmed = "yes" if material["confirmed"] else "no"
            lines.append(
                f"    - {material['material_id']} [{outcome}] cleanup={cleanup} "
                f"queried={confirmed} message={material['message_id']}"
            )
            if material.get("error_message"):
                lines.append(f"        error: {material['error_type']}: {material['error_message']}")
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()


@runtime_checkable
class ResultQuerier(Protocol):
    """Something that can confirm a ledger's produced results are observable.

    Implementations may poll an external result store (for example a
    Dramatiq :class:`~dramatiq.results.ResultBackend`) or coordinate with a
    separate result-querying service.
    """

    def confirm(self, ledger: "SettlementLedger", *, timeout: Optional[float] = None) -> Confirmation:
        """Confirm all produced materials are visible/closed."""
        ...


#: A querier is either a :class:`ResultQuerier`-shaped object or a plain
#: callable taking the ledger and returning a bool/Confirmation.
QuerierLike = Callable[["SettlementLedger"], Any] | ResultQuerier


@dataclass(frozen=True)
class _MessageKeyRef:
    """Minimal message-like object carrying only what ResultBackend key building needs."""

    queue_name: str
    actor_name: str
    message_id: str


class BackendResultQuerier:
    """Confirm settlements by reading each produced result back from a Dramatiq
    :class:`~dramatiq.results.ResultBackend`.

    The pass is non-blocking per probe and polls until every produced
    material's result key is readable or the caller's timeout elapses.
    """

    def __init__(self, backend: "ResultBackend", *, poll_interval: float = DEFAULT_QUERY_INTERVAL) -> None:
        self.backend = backend
        self.poll_interval = poll_interval
        self.logger = get_logger(__name__, type(self))

    def confirm(self, ledger: SettlementLedger, *, timeout: Optional[float] = None) -> Confirmation:
        from ..results.errors import ResultMissing

        started = time.monotonic()
        deadline = None if timeout is None else started + max(0.0, timeout)
        pending: dict[str, SettlementRecord] = {record.material_id: record for record in ledger.produced_records()}
        confirmed_ids: list[str] = []

        while pending:
            still_missing: dict[str, SettlementRecord] = {}
            for material_id, record in list(pending.items()):
                reference = _MessageKeyRef(record.queue_name, record.actor_name, record.message_id)
                try:
                    self.backend.get_result(reference, block=False)
                except ResultMissing:
                    still_missing[material_id] = record
                except Exception as error:  # noqa: BLE001 - report querier failure, don't kill shutdown
                    self.logger.warning("Result query for material %r failed: %s", material_id, error, exc_info=True)
                    return Confirmation(
                        confirmed=False,
                        checked=len(confirmed_ids),
                        confirmed_material_ids=confirmed_ids,
                        missing_material_ids=list(pending),
                        waited_seconds=time.monotonic() - started,
                        error="%s: %s" % (type(error).__name__, error),
                    )
                else:
                    confirmed_ids.append(material_id)

            pending = still_missing
            if not pending:
                return Confirmation(
                    confirmed=True,
                    checked=len(confirmed_ids),
                    confirmed_material_ids=confirmed_ids,
                    missing_material_ids=[],
                    waited_seconds=time.monotonic() - started,
                )

            if deadline is not None and time.monotonic() >= deadline:
                return Confirmation(
                    confirmed=False,
                    checked=len(confirmed_ids),
                    confirmed_material_ids=confirmed_ids,
                    missing_material_ids=list(pending),
                    waited_seconds=time.monotonic() - started,
                    timed_out=True,
                )
            time.sleep(self.poll_interval)

        return Confirmation(confirmed=True, checked=0, waited_seconds=time.monotonic() - started)


def default_material_id(message: "MessageProxy") -> str:
    """Extract a stable business material id from a message.

    Lookup order: ``options["material_id"]``, ``kwargs["material_id"]``,
    the first positional arg when it is a scalar, finally the Dramatiq
    ``message_id``.
    """
    options = getattr(message, "options", None) or {}
    material_id = options.get("material_id")
    if material_id is not None:
        return str(material_id)

    kwargs = getattr(message, "kwargs", None) or {}
    material_id = kwargs.get("material_id")
    if material_id is not None:
        return str(material_id)

    args = getattr(message, "args", None) or ()
    if args and isinstance(args[0], (str, int)) and not isinstance(args[0], bool):
        return str(args[0])

    return str(getattr(message, "message_id", id(message)))


class SettlementLedger:
    """Thread-safe ledger of material settlements and the shutdown report.

    The ledger is the readable face of the closing aspect: middleware hooks
    record lifecycle transitions and any thread may query the settled
    materials or render the stop report while workers are still draining or
    while cleanup callbacks are lagging.
    """

    def __init__(self, *, name: str = "settlement", clock: Callable[[], float] = time.monotonic) -> None:
        self.name = name
        self._clock = clock
        self._condition = threading.Condition(threading.RLock())
        self._records: dict[str, SettlementRecord] = {}
        self._order: list[str] = []
        self._closing = False
        self._closed = False
        self._closed_event = threading.Event()
        self.close_report: Optional[SettlementReport] = None
        self.confirmation: Optional[Confirmation] = None
        self.logger = get_logger(__name__, "SettlementLedger(%s)" % name)

    # -- recording hooks (called by SettlementMiddleware) -----------------

    def _ensure_record_locked(
        self,
        material_id: str,
        *,
        message: Optional["MessageProxy"] = None,
        message_id: Optional[str] = None,
        actor_name: Optional[str] = None,
        queue_name: Optional[str] = None,
    ) -> SettlementRecord:
        record = self._records.get(material_id)
        if record is None:
            record = SettlementRecord(material_id=material_id, started_at=self._clock())
            self._records[material_id] = record
            self._order.append(material_id)

        if message is not None:
            message_id = message_id if message_id is not None else getattr(message, "message_id", "")
            actor_name = actor_name if actor_name is not None else getattr(message, "actor_name", "")
            queue_name = queue_name if queue_name is not None else getattr(message, "queue_name", "")
        if message_id is not None:
            record.message_id = message_id
        if actor_name is not None:
            record.actor_name = actor_name
        if queue_name is not None:
            record.queue_name = queue_name
        return record

    def mark_started(
        self,
        material_id: str,
        *,
        message: Optional["MessageProxy"] = None,
        message_id: Optional[str] = None,
        actor_name: Optional[str] = None,
        queue_name: Optional[str] = None,
        **extra: Any,
    ) -> SettlementRecord:
        """Record that a material has been picked up and is executing."""
        with self._condition:
            record = self._ensure_record_locked(
                material_id,
                message=message,
                message_id=message_id,
                actor_name=actor_name,
                queue_name=queue_name,
            )
            if extra:
                record.extra.update(extra)
            self._condition.notify_all()
            return record

    def record_settlement(
        self,
        material_id: str,
        *,
        message: Optional["MessageProxy"] = None,
        message_id: Optional[str] = None,
        actor_name: Optional[str] = None,
        queue_name: Optional[str] = None,
        result: Any = None,
        exception: Optional[BaseException] = None,
        outcome: Optional[str] = None,
    ) -> SettlementRecord:
        """Record a terminal processing outcome (result written / actor done)."""
        with self._condition:
            record = self._ensure_record_locked(
                material_id,
                message=message,
                message_id=message_id,
                actor_name=actor_name,
                queue_name=queue_name,
            )
            record.attempts += 1
            record.settled_at = self._clock()
            if exception is not None:
                record.outcome = SettlementOutcome.FAILED.value
                record.result = None
                record.error_type = type(exception).__name__
                record.error_message = str(exception)
            else:
                record.outcome = outcome or SettlementOutcome.SUCCEEDED.value
                record.result = result
                record.error_type = None
                record.error_message = None
            self._condition.notify_all()
            return record

    def record_skipped(self, material_id: str, *, message: Optional["MessageProxy"] = None) -> SettlementRecord:
        """Record a message that was skipped by middleware."""
        with self._condition:
            record = self._ensure_record_locked(material_id, message=message)
            record.attempts += 1
            record.settled_at = self._clock()
            record.outcome = SettlementOutcome.SKIPPED.value
            self._condition.notify_all()
            return record

    def mark_cleanup_pending(self, material_id: str) -> SettlementRecord:
        """Mark the post-settlement cleanup phase as started but unfinished."""
        with self._condition:
            record = self._ensure_record_locked(material_id)
            record.cleanup_state = CleanupState.PENDING.value
            record.cleanup_started_at = self._clock()
            self._condition.notify_all()
            return record

    def mark_cleaned_up(self, material_id: str) -> SettlementRecord:
        """Mark the cleanup callback for a material as finished."""
        with self._condition:
            record = self._ensure_record_locked(material_id)
            record.cleanup_state = CleanupState.DONE.value
            record.cleanup_started_at = record.cleanup_started_at or self._clock()
            record.cleaned_up_at = self._clock()
            self._condition.notify_all()
            return record

    # -- reads --------------------------------------------------------------

    def get(self, material_id: str) -> Optional[SettlementRecord]:
        """Return the live record for a material, or ``None`` if unknown."""
        with self._condition:
            return self._records.get(material_id)

    def snapshot(self, material_id: str) -> Optional[dict[str, Any]]:
        """Return a serializable snapshot dict for one material."""
        with self._condition:
            record = self._records.get(material_id)
            return record.to_dict() if record is not None else None

    def records(self) -> list[SettlementRecord]:
        """Return all records in first-seen order (live objects)."""
        with self._condition:
            return [self._records[material_id] for material_id in self._order]

    def settled_records(self) -> list[SettlementRecord]:
        """Return records that reached a terminal outcome."""
        with self._condition:
            return [record for record in self.records() if record.is_settled]

    def produced_records(self) -> list[SettlementRecord]:
        """Return materials that successfully produced a processing result."""
        with self._condition:
            return [record for record in self.records() if record.is_produced]

    def failed_records(self) -> list[SettlementRecord]:
        with self._condition:
            return [record for record in self.records() if record.outcome == SettlementOutcome.FAILED.value]

    def cleanup_pending_records(self) -> list[SettlementRecord]:
        with self._condition:
            return [record for record in self.records() if record.cleanup_state == CleanupState.PENDING.value]

    @property
    def tracked_count(self) -> int:
        with self._condition:
            return len(self._records)

    @property
    def produced_count(self) -> int:
        with self._condition:
            return sum(record.is_produced for record in self._records.values())

    @property
    def settled_count(self) -> int:
        with self._condition:
            return sum(record.is_settled for record in self._records.values())

    @property
    def failed_count(self) -> int:
        with self._condition:
            return sum(record.outcome == SettlementOutcome.FAILED.value for record in self._records.values())

    @property
    def cleanup_pending_count(self) -> int:
        with self._condition:
            return sum(record.cleanup_state == CleanupState.PENDING.value for record in self._records.values())

    @property
    def cleaned_up_count(self) -> int:
        with self._condition:
            return sum(record.cleanup_state == CleanupState.DONE.value for record in self._records.values())

    @property
    def closed(self) -> bool:
        return self._closed_event.is_set()

    def wait_closed(self, timeout: Optional[float] = None) -> bool:
        """Wait until :meth:`close` has finished. Returns True if closed."""
        return self._closed_event.wait(timeout)

    def wait_for(
        self,
        predicate: Callable[["SettlementLedger"], bool],
        timeout: Optional[float] = None,
        interval: float = 0.01,
    ) -> bool:
        """Wait until ``predicate(self)`` is true or the timeout elapses."""
        deadline = None if timeout is None else self._clock() + max(0.0, timeout)
        with self._condition:
            while not predicate(self):
                remaining = None
                if deadline is not None:
                    remaining = deadline - self._clock()
                    if remaining <= 0:
                        return False
                self._condition.wait(timeout=interval if remaining is None else min(interval, remaining))
            return True

    def wait_for_produced(self, count: int, timeout: Optional[float] = None) -> bool:
        """Wait until at least ``count`` materials have produced results."""
        return self.wait_for(lambda ledger: ledger.produced_count >= count, timeout=timeout)

    # -- reporting and close -----------------------------------------------

    def _build_report_locked(self, confirmation: Optional[Confirmation] = None) -> SettlementReport:
        records = [self._records[material_id] for material_id in self._order]
        return SettlementReport(
            name=self.name,
            generated_at=self._clock(),
            closing=self._closing,
            closed=self._closed,
            tracked=len(records),
            in_flight=sum(not record.is_settled for record in records),
            settled=sum(record.is_settled for record in records),
            produced=sum(record.is_produced for record in records),
            failed=sum(record.outcome == SettlementOutcome.FAILED.value for record in records),
            skipped=sum(record.outcome == SettlementOutcome.SKIPPED.value for record in records),
            cleanup_pending=sum(record.cleanup_state == CleanupState.PENDING.value for record in records),
            cleaned_up=sum(record.cleanup_state == CleanupState.DONE.value for record in records),
            confirmed=sum(record.confirmed for record in records),
            materials=[record.to_dict() for record in records],
            confirmation=confirmation.to_dict() if confirmation is not None else None,
        )

    def report(self) -> SettlementReport:
        """Build a consistent snapshot report of the current ledger state."""
        with self._condition:
            return self._build_report_locked(self.confirmation)

    def render_report(self) -> str:
        """Return the human-readable stop report text."""
        return self.report().render()

    def confirm(self, querier: QuerierLike, *, timeout: Optional[float] = None) -> Confirmation:
        """Run a result querier and mark the confirmed materials."""
        confirmation = _invoke_querier(querier, self, timeout)
        with self._condition:
            self.confirmation = confirmation
            confirmed_at = self._clock()
            for material_id in confirmation.confirmed_material_ids:
                record = self._records.get(material_id)
                if record is not None:
                    record.confirmed = True
                    record.confirmed_at = confirmed_at
            self._condition.notify_all()
        return confirmation

    def close(self, *, querier: Optional[QuerierLike] = None, timeout: Optional[float] = None) -> SettlementReport:
        """Close the books and produce the final readable report.

        When ``querier`` is provided it is awaited with ``timeout`` (seconds;
        ``None`` waits indefinitely).  This is the caller-side observation
        deadline; the middleware supplies its own default when it drives
        close from ``before_worker_shutdown``.

        Closing is idempotent: once closed, further calls return the cached
        report.
        """
        with self._condition:
            if self._closed:
                return self.close_report or self._build_report_locked(self.confirmation)
            self._closing = True

        confirmation = self.confirm(querier, timeout=timeout) if querier is not None else self.confirmation

        with self._condition:
            self._closed = True
            report = self._build_report_locked(confirmation)
            self.close_report = report
            self._closed_event.set()
            self._condition.notify_all()
            return report


def _invoke_querier(querier: QuerierLike, ledger: SettlementLedger, timeout: Optional[float]) -> Confirmation:
    if hasattr(querier, "confirm"):
        confirmation = querier.confirm(ledger, timeout=timeout)
    else:
        result = querier(ledger)
        if isinstance(result, Confirmation):
            confirmation = result
        else:
            confirmation = Confirmation(
                confirmed=bool(result),
                checked=ledger.produced_count,
                confirmed_material_ids=([record.material_id for record in ledger.produced_records()] if result else []),
            )
    if not isinstance(confirmation, Confirmation):
        raise TypeError("result querier must return a Confirmation or bool, got %r" % type(confirmation))
    return confirmation


class SettlementMiddleware(Middleware):
    """Dramatiq middleware that maintains a :class:`SettlementLedger`.

    It records ``before_process_message``/``after_process_message``/
    ``after_skip_message`` transitions and, by default, closes the ledger
    (optionally waiting on the configured result querier) from
    ``before_worker_shutdown`` -- the first hook of ``Worker.stop``, which
    runs before worker threads are signalled to stop.  The ledger remains
    readable for the whole shutdown drain.

    Parameters:
      ledger: A pre-existing ledger to share with the scanner service.
        A new one is created when omitted and exposed as ``self.ledger``.
      result_querier: Optional :class:`ResultQuerier` (or callable) used to
        confirm the results at shutdown.
      close_timeout: Seconds to wait for ``result_querier`` inside the
        shutdown hook.  Defaults to :data:`DEFAULT_CLOSE_TIMEOUT`; pass
        ``None`` to wait indefinitely.
      material_id_fn: Extracts the business material id from a message.
      close_on_worker_shutdown: When False, the middleware only records;
        the caller drives ``ledger.close`` itself.
      name: Ledger/report name.
    """

    def __init__(
        self,
        ledger: Optional[SettlementLedger] = None,
        *,
        result_querier: Optional[QuerierLike] = None,
        close_timeout: Optional[float] = DEFAULT_CLOSE_TIMEOUT,
        material_id_fn: Optional[Callable[["MessageProxy"], str]] = None,
        close_on_worker_shutdown: bool = True,
        name: Optional[str] = None,
    ) -> None:
        self.ledger = ledger or SettlementLedger(name=name or "settlement")
        self.result_querier = result_querier
        self.close_timeout = close_timeout
        self.material_id_fn = material_id_fn or default_material_id
        self.close_on_worker_shutdown = close_on_worker_shutdown
        self.logger = get_logger(__name__, type(self))

    @property
    def report(self) -> SettlementReport:
        """The current ledger report (convenience accessor)."""
        return self.ledger.report()

    def _material_id(self, message: "MessageProxy") -> str:
        try:
            return self.material_id_fn(message)
        except Exception:  # noqa: BLE001 - never break the processing chain over id extraction
            self.logger.warning("Failed to extract material id from %r; using message id.", message, exc_info=True)
            return str(getattr(message, "message_id", id(message)))

    def before_process_message(self, broker: "Broker", message: "MessageProxy") -> None:
        self.ledger.mark_started(self._material_id(message), message=message)

    def after_process_message(
        self,
        broker: "Broker",
        message: "MessageProxy",
        *,
        result: Any = None,
        exception: Optional[BaseException] = None,
    ) -> None:
        self.ledger.record_settlement(
            self._material_id(message),
            message=message,
            result=result,
            exception=exception,
        )

    def after_skip_message(self, broker: "Broker", message: "MessageProxy") -> None:
        self.ledger.record_skipped(self._material_id(message), message=message)

    def before_worker_shutdown(self, broker: "Broker", worker: Any) -> None:
        if not self.close_on_worker_shutdown:
            return
        self.logger.info(
            "Closing settlement ledger %r (querier=%s).", self.ledger.name, self.result_querier is not None
        )
        self.ledger.close(querier=self.result_querier, timeout=self.close_timeout)

    def after_worker_shutdown(self, broker: "Broker", worker: Any) -> None:
        if self.close_on_worker_shutdown and not self.ledger.closed:
            self.ledger.close(querier=self.result_querier, timeout=self.close_timeout)


#: Short alias for the aspect-style reference.
SettlementAspect = SettlementMiddleware

__all__ = [
    "BackendResultQuerier",
    "CleanupState",
    "Confirmation",
    "DEFAULT_CLOSE_TIMEOUT",
    "DEFAULT_QUERY_INTERVAL",
    "ResultQuerier",
    "SettlementAspect",
    "SettlementLedger",
    "SettlementMiddleware",
    "SettlementOutcome",
    "SettlementRecord",
    "SettlementReport",
    "default_material_id",
]
