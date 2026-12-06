"""
Buzz-plan (蜂鸣计划) console backend: queryable submission receipts with
idempotent retry semantics built on top of the synchronous APScheduler API.

Public entry points:

* :class:`BuzzPlanSubmissionService` -- submit/create/update, query receipts,
  wait with a client timeout and reconcile against stored schedules.
* :class:`SubmissionReceipt` / :class:`SubmissionStatus` -- the submission
  credential and its four states (queued / accepted / rejected / conflict).
* :class:`BuzzPlanRequest` / :class:`ScheduleIntent` -- the plan intent model.
* :class:`WriteBoundaryClamp` / :class:`ClampedDataStore` -- deterministic seam
  for clamping the datastore write boundary in timeout/retry tests.
* :class:`BuzzDispatcher` / :func:`dispatch_buzz` -- the buzz action sink.
"""

from __future__ import annotations

from .clamp import ClampedDataStore, WriteBoundaryClamp
from .dispatch import BuzzDispatcher, BuzzDispatchRecord, dispatch_buzz
from .gateway import ApschedulerBuzzGateway, build_trigger, view_from_schedule
from .model import (
    BuzzPlanError,
    BuzzPlanRequest,
    BuzzPlanValidationError,
    BuzzPlanView,
    ReceiptTransition,
    ReconciliationReport,
    ScheduleIntent,
    SubmissionConflictError,
    SubmissionReceipt,
    SubmissionStatus,
    intent_fingerprint,
)
from .receipts import ReceiptStore
from .service import BuzzPlanSubmissionService

__all__ = [
    "ApschedulerBuzzGateway",
    "BuzzDispatcher",
    "BuzzDispatchRecord",
    "BuzzPlanError",
    "BuzzPlanRequest",
    "BuzzPlanSubmissionService",
    "BuzzPlanValidationError",
    "BuzzPlanView",
    "ClampedDataStore",
    "ReconciliationReport",
    "ReceiptStore",
    "ReceiptTransition",
    "ScheduleIntent",
    "SubmissionConflictError",
    "SubmissionReceipt",
    "SubmissionStatus",
    "WriteBoundaryClamp",
    "build_trigger",
    "dispatch_buzz",
    "intent_fingerprint",
    "view_from_schedule",
]
