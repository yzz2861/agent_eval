"""
Gateway between buzz-plan intents and the synchronous APScheduler API.

All schedule writes go through :meth:`ApschedulerBuzzGateway.upsert` which
calls :meth:`apscheduler.Scheduler.add_schedule` (the synchronous portal call
that ultimately reaches ``DataStore.add_schedule`` -- the boundary clamped by
:class:`~apscheduler.buzz.clamp.WriteBoundaryClamp`).
"""

from __future__ import annotations

import logging
from typing import Any

from apscheduler import ConflictPolicy, ScheduleLookupError, Scheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger

from .dispatch import dispatch_buzz
from .model import BuzzPlanRequest, BuzzPlanView, ScheduleIntent

logger = logging.getLogger(__name__)

METADATA_NAMESPACE = "buzz_console"
METADATA_SCHEMA_VERSION = 1


def build_trigger(intent: ScheduleIntent, default_timezone: str | None = None):
    """Build the concrete APScheduler trigger for a schedule intent."""
    timezone = intent.timezone or default_timezone
    if intent.kind == "interval":
        return IntervalTrigger(seconds=intent.interval_seconds or 0.0)
    if intent.kind == "cron":
        return CronTrigger.from_crontab(
            intent.cron_expression or "", timezone=timezone or "local"
        )
    if intent.kind == "at":
        return DateTrigger(run_time=intent.run_at)
    raise ValueError(f"unknown schedule kind: {intent.kind!r}")


def build_metadata(
    request: BuzzPlanRequest,
    *,
    operation: str,
    submission_id: str,
    fingerprint: str,
) -> dict[str, Any]:
    """Build JSON-compatible schedule metadata carrying the full intent."""
    return {
        METADATA_NAMESPACE: {
            "schema": METADATA_SCHEMA_VERSION,
            "operation": operation,
            "submission_id": submission_id,
            "intent_fingerprint": fingerprint,
            "business_key": request.business_key,
            "request": request.to_json_dict(),
        }
    }


def _buzz_kwargs(request: BuzzPlanRequest, plan_id: str) -> dict[str, str]:
    return {
        "plan_id": plan_id,
        "target": request.target,
        "message": request.message,
        "sound": request.sound,
        "priority": request.priority,
    }


def view_from_schedule(schedule: Any) -> BuzzPlanView | None:
    """Map a stored APScheduler ``Schedule`` back to a :class:`BuzzPlanView`."""
    namespace = schedule.metadata.get(METADATA_NAMESPACE)
    if not isinstance(namespace, dict):
        return None
    request_data = namespace.get("request") or {}
    return BuzzPlanView(
        plan_id=schedule.id,
        schedule_id=schedule.id,
        name=request_data.get("name", schedule.id),
        target=request_data.get("target", ""),
        message=request_data.get("message", ""),
        sound=request_data.get("sound", "default"),
        priority=request_data.get("priority", "normal"),
        enabled=not schedule.paused,
        trigger_description=repr(schedule.trigger),
        next_fire_time=schedule.next_fire_time,
        intent_fingerprint=namespace.get("intent_fingerprint"),
        business_key=namespace.get("business_key"),
        metadata=dict(schedule.metadata),
    )


class ApschedulerBuzzGateway:
    """Thin adapter over a running synchronous :class:`~apscheduler.Scheduler`."""

    def __init__(self, scheduler: Scheduler) -> None:
        self._scheduler = scheduler

    @property
    def scheduler(self) -> Scheduler:
        return self._scheduler

    def create(
        self,
        request: BuzzPlanRequest,
        plan_id: str,
        *,
        submission_id: str,
        fingerprint: str,
    ) -> BuzzPlanView:
        """Create a schedule; a duplicate plan id raises ``ConflictingIdError``."""
        trigger = build_trigger(request.schedule, request.timezone)
        schedule_id = self._scheduler.add_schedule(
            dispatch_buzz,
            trigger,
            id=plan_id,
            kwargs=_buzz_kwargs(request, plan_id),
            paused=not request.enabled,
            metadata=build_metadata(
                request,
                operation="create",
                submission_id=submission_id,
                fingerprint=fingerprint,
            ),
            conflict_policy=ConflictPolicy.exception,
        )
        return self.get_plan(schedule_id) or self._minimal_view(
            request, plan_id, fingerprint
        )

    def update(
        self,
        request: BuzzPlanRequest,
        plan_id: str,
        *,
        submission_id: str,
        fingerprint: str,
    ) -> BuzzPlanView:
        """Replace an existing schedule; missing plans raise ``ScheduleLookupError``."""
        self._scheduler.get_schedule(plan_id)
        trigger = build_trigger(request.schedule, request.timezone)
        schedule_id = self._scheduler.add_schedule(
            dispatch_buzz,
            trigger,
            id=plan_id,
            kwargs=_buzz_kwargs(request, plan_id),
            paused=not request.enabled,
            metadata=build_metadata(
                request,
                operation="update",
                submission_id=submission_id,
                fingerprint=fingerprint,
            ),
            conflict_policy=ConflictPolicy.replace,
        )
        return self.get_plan(schedule_id) or self._minimal_view(
            request, plan_id, fingerprint
        )

    def get_plan(self, plan_id: str) -> BuzzPlanView | None:
        try:
            schedule = self._scheduler.get_schedule(plan_id)
        except ScheduleLookupError:
            return None
        return view_from_schedule(schedule)

    def list_plans(self) -> list[BuzzPlanView]:
        views: list[BuzzPlanView] = []
        for schedule in self._scheduler.get_schedules():
            view = view_from_schedule(schedule)
            if view is not None:
                views.append(view)
        return views

    def find_by_fingerprint(self, fingerprint: str) -> list[BuzzPlanView]:
        return [
            view for view in self.list_plans() if view.intent_fingerprint == fingerprint
        ]

    def count_matching(self, plan_id: str, fingerprint: str) -> int:
        """Count schedules that represent the same intent/plan identity."""
        return sum(
            1
            for view in self.list_plans()
            if view.plan_id == plan_id or view.intent_fingerprint == fingerprint
        )

    @staticmethod
    def _minimal_view(
        request: BuzzPlanRequest, plan_id: str, fingerprint: str
    ) -> BuzzPlanView:
        return BuzzPlanView(
            plan_id=plan_id,
            schedule_id=plan_id,
            name=request.name,
            target=request.target,
            message=request.message,
            sound=request.sound,
            priority=request.priority,
            enabled=request.enabled,
            trigger_description=repr(request.schedule),
            next_fire_time=None,
            intent_fingerprint=fingerprint,
            business_key=request.business_key,
            metadata={},
        )
