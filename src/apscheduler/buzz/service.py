"""
Buzz-plan submission service with queryable receipts and idempotent retries.

The console calls :meth:`BuzzPlanSubmissionService.submit_create` /
:meth:`submit_update` with a stable ``submission_id`` (the submission credential
returned to the caller).  The service records a ``QUEUED`` receipt and hands the
intent to a single background worker (the "asynchronous queue").  The worker
validates business rules and drives the *synchronous* APScheduler
:class:`~apscheduler.Scheduler` API at the datastore write boundary, then moves
the receipt to ``ACCEPTED`` / ``REJECTED`` / ``CONFLICT``.

Timeout recovery flow (the scenario from the task):

1. The console submits an intent and waits on the receipt with a client deadline.
2. The datastore write is clamped (see :mod:`apscheduler.buzz.clamp`) so the
   client deadline expires first; the receipt is still ``QUEUED``.
3. The console queries the receipt (``QUEUED``) and the schedule store (plan not
   yet visible or already visible depending on where the clamp sits).
4. The console resends the *same* intent with the *same* ``submission_id``;
   the service coalesces the replay and never issues a second datastore write.
5. :meth:`reconcile` cross-checks receipt + schedules and proves there is exactly
   one buzz plan.
"""

from __future__ import annotations

import logging
import threading
from contextlib import ExitStack
from queue import Queue
from typing import Any, Literal

from apscheduler import ConflictingIdError, ScheduleLookupError, Scheduler
from apscheduler.datastores.memory import MemoryDataStore

from .dispatch import BuzzDispatcher, set_default_dispatcher
from .gateway import ApschedulerBuzzGateway
from .model import (
    BuzzPlanRequest,
    BuzzPlanValidationError,
    ReconciliationReport,
    SubmissionReceipt,
    SubmissionStatus,
    intent_fingerprint,
    utcnow,
    uuid_hex,
)
from .receipts import ReceiptStore

logger = logging.getLogger(__name__)

_QueueJob = tuple[str, Literal["create", "update"], BuzzPlanRequest, str, str]


class BuzzPlanSubmissionService:
    """Thread-safe facade over the sync APScheduler scheduler and a receipt queue."""

    def __init__(
        self,
        *,
        data_store: Any | None = None,
        scheduler: Scheduler | None = None,
        receipt_store: ReceiptStore | None = None,
        dispatcher: BuzzDispatcher | None = None,
        worker_name: str = "buzz-plan-submission-worker",
        start_scheduler_loop: bool = True,
    ) -> None:
        self._injected_scheduler = scheduler
        self._owns_scheduler = scheduler is None
        if scheduler is None:
            scheduler = Scheduler(data_store=data_store or MemoryDataStore())
        self._scheduler = scheduler
        self._gateway = ApschedulerBuzzGateway(scheduler)
        self._receipts = receipt_store or ReceiptStore()
        self._dispatcher = dispatcher or BuzzDispatcher()
        self._worker_name = worker_name
        self._start_scheduler_loop = start_scheduler_loop
        self._queue: Queue[_QueueJob | None] = Queue()
        self._requests: dict[str, BuzzPlanRequest] = {}
        self._worker: threading.Thread | None = None
        self._exit_stack = ExitStack()
        self._previous_dispatcher: BuzzDispatcher | None = None
        self._lifecycle_lock = threading.Lock()
        self._started = False

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> BuzzPlanSubmissionService:
        with self._lifecycle_lock:
            if self._started:
                return self
            try:
                if self._owns_scheduler:
                    # Enters the sync scheduler context: starts the blocking
                    # portal thread and the underlying async scheduler.
                    self._exit_stack.enter_context(self._scheduler)
                    if self._start_scheduler_loop:
                        # Start the schedule/job processing loops in the portal
                        # thread so stored buzz plans actually ring.
                        self._scheduler.start_in_background()
                self._previous_dispatcher = set_default_dispatcher(self._dispatcher)
                self._worker = threading.Thread(
                    target=self._worker_loop,
                    name=self._worker_name,
                    daemon=True,
                )
                self._worker.start()
            except BaseException:
                self._exit_stack.close()
                if self._previous_dispatcher is not None:
                    set_default_dispatcher(self._previous_dispatcher)
                    self._previous_dispatcher = None
                raise
            self._started = True
            logger.info("Buzz plan submission service started")
            return self

    def close(self, *, join_timeout: float = 5.0) -> None:
        with self._lifecycle_lock:
            if not self._started:
                return
            self._queue.put(None)
            if self._worker is not None:
                self._worker.join(timeout=join_timeout)
            if self._owns_scheduler:
                self._exit_stack.close()
            if self._previous_dispatcher is not None:
                set_default_dispatcher(self._previous_dispatcher)
                self._previous_dispatcher = None
            self._started = False
            logger.info("Buzz plan submission service stopped")

    def __enter__(self) -> BuzzPlanSubmissionService:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    # -- public query surface ------------------------------------------------

    @property
    def receipts(self) -> ReceiptStore:
        return self._receipts

    @property
    def gateway(self) -> ApschedulerBuzzGateway:
        return self._gateway

    @property
    def dispatcher(self) -> BuzzDispatcher:
        return self._dispatcher

    @property
    def scheduler(self) -> Scheduler:
        return self._scheduler

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    def get_receipt(self, submission_id: str) -> SubmissionReceipt | None:
        return self._receipts.get(submission_id)

    def wait_for_receipt(
        self, submission_id: str, timeout: float | None = None
    ) -> SubmissionReceipt | None:
        """Wait for a receipt to become terminal.

        On timeout the still-``QUEUED`` receipt is returned (the caller models
        the client giving up while the backend keeps processing).
        """
        return self._receipts.wait_for_terminal(submission_id, timeout=timeout)

    def get_plan(self, plan_id: str):
        return self._gateway.get_plan(plan_id)

    def list_plans(self):
        return self._gateway.list_plans()

    def reconcile(self, submission_id: str) -> ReconciliationReport | None:
        """Cross-check a receipt against the live schedule store.

        Counts every stored schedule sharing the receipt's stable ``plan_id``
        or intent fingerprint; ``duplicate_count`` is anything beyond the one
        expected schedule for the intent.
        """
        receipt = self._receipts.get(submission_id)
        if receipt is None:
            return None

        views = self._gateway.list_plans()
        matching = [
            view
            for view in views
            if view.plan_id == receipt.plan_id
            or view.intent_fingerprint == receipt.intent_fingerprint
        ]
        schedule_present = any(view.plan_id == receipt.plan_id for view in views)
        fingerprint_match = any(
            view.intent_fingerprint == receipt.intent_fingerprint for view in matching
        )
        count = len(matching)
        duplicate_count = max(0, count - 1)
        notes: list[str] = []
        if receipt.status is SubmissionStatus.QUEUED:
            notes.append("receipt still queued; the write boundary may be in flight")
        if receipt.status is SubmissionStatus.ACCEPTED and not schedule_present:
            notes.append("receipt says accepted but no schedule is visible")
        if duplicate_count:
            notes.append(f"found {count} schedules for one intent")

        consistent = (
            receipt.status is SubmissionStatus.ACCEPTED
            and schedule_present
            and count == 1
            and fingerprint_match
        )
        return ReconciliationReport(
            submission_id=submission_id,
            receipt_status=receipt.status,
            plan_id=receipt.plan_id,
            schedule_present=schedule_present,
            schedule_id=receipt.schedule_id,
            receipt_schedule_id=receipt.schedule_id,
            fingerprint_match=fingerprint_match,
            matching_schedule_count=count,
            duplicate_count=duplicate_count,
            consistent=consistent,
            notes=tuple(notes),
        )

    # -- submission entry points --------------------------------------------

    def submit_create(
        self,
        request: BuzzPlanRequest,
        *,
        submission_id: str | None = None,
    ) -> SubmissionReceipt:
        return self._submit("create", request, submission_id)

    def submit_update(
        self,
        request: BuzzPlanRequest,
        *,
        submission_id: str | None = None,
    ) -> SubmissionReceipt:
        return self._submit("update", request, submission_id)

    def submit_and_wait_create(
        self,
        request: BuzzPlanRequest,
        *,
        submission_id: str | None = None,
        timeout: float = 5.0,
    ) -> SubmissionReceipt:
        receipt = self.submit_create(request, submission_id=submission_id)
        return self.wait_for_receipt(receipt.submission_id, timeout=timeout) or receipt

    def submit_and_wait_update(
        self,
        request: BuzzPlanRequest,
        *,
        submission_id: str | None = None,
        timeout: float = 5.0,
    ) -> SubmissionReceipt:
        receipt = self.submit_update(request, submission_id=submission_id)
        return self.wait_for_receipt(receipt.submission_id, timeout=timeout) or receipt

    def retry(self, submission_id: str) -> SubmissionReceipt | None:
        """Re-enqueue a still-queued receipt (e.g. after a transient worker error)."""
        receipt = self._receipts.get(submission_id)
        if receipt is None:
            return None
        if receipt.status is not SubmissionStatus.QUEUED:
            return receipt
        request = self._requests.get(submission_id)
        if request is None:
            return receipt
        if not receipt.in_flight:
            self._enqueue(
                submission_id,
                receipt.operation,
                request,
                receipt.plan_id,
                receipt.intent_fingerprint,
            )
        return receipt

    # -- internals -----------------------------------------------------------

    def _submit(
        self,
        operation: Literal["create", "update"],
        request: BuzzPlanRequest,
        submission_id: str | None,
    ) -> SubmissionReceipt:
        request.validate_structure(operation=operation)
        submission_id = submission_id or f"sub-{uuid_hex()}"
        plan_id = request.resolved_plan_id()
        fingerprint = intent_fingerprint(operation, request, plan_id)
        self._requests[submission_id] = request

        existing = self._receipts.get(submission_id)
        if existing is not None:
            if existing.intent_fingerprint == fingerprint:
                # Same credential and same intent: the timeout-retry path.
                self._receipts.note_replay(submission_id)
                refreshed = self._receipts.get(submission_id)
                assert refreshed is not None
                if (
                    refreshed.status is SubmissionStatus.QUEUED
                    and not refreshed.in_flight
                ):
                    self._enqueue(
                        submission_id, operation, request, plan_id, fingerprint
                    )
                return refreshed

            # Same submission credential reused for a different intent: the
            # resend cannot be deduplicated and must surface as a conflict.
            return (
                self._receipts.transition(
                    submission_id,
                    SubmissionStatus.CONFLICT,
                    note="resend reused the submission id with a different intent",
                    conflict_code="idempotency_key_intent_mismatch",
                    conflict_expected_fingerprint=existing.intent_fingerprint,
                    conflict_actual_fingerprint=fingerprint,
                )
                or existing
            )

        receipt = SubmissionReceipt(
            submission_id=submission_id,
            operation=operation,
            plan_id=plan_id,
            intent_fingerprint=fingerprint,
        )
        self._receipts.put(receipt)
        self._enqueue(submission_id, operation, request, plan_id, fingerprint)
        return receipt

    def _enqueue(
        self,
        submission_id: str,
        operation: Literal["create", "update"],
        request: BuzzPlanRequest,
        plan_id: str,
        fingerprint: str,
    ) -> None:
        self._queue.put((submission_id, operation, request, plan_id, fingerprint))

    def _worker_loop(self) -> None:
        while True:
            job = self._queue.get()
            try:
                if job is None:
                    return
                self._process_job(job)
            except Exception:
                logger.exception("Unhandled error while processing buzz submission")
            finally:
                self._queue.task_done()

    def _process_job(self, job: _QueueJob) -> None:
        submission_id, operation, request, plan_id, fingerprint = job
        receipt = self._receipts.get(submission_id)
        if receipt is None:
            return

        self._receipts.update_fields(
            submission_id, in_flight=True, attempts=receipt.attempts + 1
        )
        try:
            if operation == "create":
                view = self._gateway.create(
                    request,
                    plan_id,
                    submission_id=submission_id,
                    fingerprint=fingerprint,
                )
            else:
                view = self._gateway.update(
                    request,
                    plan_id,
                    submission_id=submission_id,
                    fingerprint=fingerprint,
                )
        except ScheduleLookupError as exc:
            self._receipts.transition_from(
                submission_id,
                {SubmissionStatus.QUEUED},
                SubmissionStatus.REJECTED,
                note="business rule: target plan does not exist",
                reject_code="plan_not_found",
                reject_reason=str(exc),
                in_flight=False,
            )
            return
        except ConflictingIdError as exc:
            self._handle_storage_conflict(submission_id, plan_id, fingerprint, exc)
            return
        except (ValueError, TypeError, BuzzPlanValidationError) as exc:
            self._receipts.transition_from(
                submission_id,
                {SubmissionStatus.QUEUED},
                SubmissionStatus.REJECTED,
                note="business rule: schedule specification is invalid",
                reject_code="invalid_schedule",
                reject_reason=str(exc),
                in_flight=False,
            )
            return
        except Exception as exc:
            logger.exception(
                "Buzz submission %s failed at the datastore boundary", submission_id
            )
            self._receipts.update_fields(
                submission_id,
                in_flight=False,
                last_error=f"{type(exc).__name__}: {exc}",
            )
            return
        else:
            moved, _ = self._receipts.transition_from(
                submission_id,
                {SubmissionStatus.QUEUED},
                SubmissionStatus.ACCEPTED,
                note="datastore write accepted",
                schedule_id=view.schedule_id,
                accepted_at=utcnow(),
                last_error=None,
                in_flight=False,
            )
            if not moved:
                logger.warning(
                    "Receipt %s left QUEUED before the write completed; "
                    "acceptance not recorded",
                    submission_id,
                )
        finally:
            self._receipts.update_fields(submission_id, in_flight=False)

    def _handle_storage_conflict(
        self,
        submission_id: str,
        plan_id: str,
        fingerprint: str,
        exc: ConflictingIdError,
    ) -> None:
        existing = self._gateway.get_plan(plan_id)
        if existing is not None and existing.intent_fingerprint == fingerprint:
            # The first (timed-out) attempt actually stored the identical intent.
            # Reuse it: the resend must not create another schedule.
            self._receipts.transition_from(
                submission_id,
                {SubmissionStatus.QUEUED},
                SubmissionStatus.ACCEPTED,
                note="storage already holds the identical intent; reconciled",
                schedule_id=plan_id,
                reconciled=True,
                accepted_at=utcnow(),
                in_flight=False,
            )
            return

        self._receipts.transition_from(
            submission_id,
            {SubmissionStatus.QUEUED},
            SubmissionStatus.CONFLICT,
            note="schedule id already exists with a different intent",
            conflict_code="schedule_id_conflict",
            conflict_expected_fingerprint=existing.intent_fingerprint
            if existing is not None
            else None,
            conflict_actual_fingerprint=fingerprint,
            reject_reason=str(exc),
            in_flight=False,
        )
