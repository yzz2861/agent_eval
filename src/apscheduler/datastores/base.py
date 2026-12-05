from __future__ import annotations

from contextlib import AsyncExitStack
from datetime import datetime
from logging import Logger

import attrs

from .._enums import CalendarEntryType
from .._retry import RetryMixin
from .._structures import CalendarEntry
from ..abc import DataStore, EventBroker, Serializer
from ..serializers.pickle import PickleSerializer


@attrs.define(kw_only=True)
class BaseDataStore(DataStore):
    """Base class for data stores."""

    _event_broker: EventBroker = attrs.field(init=False)
    _logger: Logger = attrs.field(init=False)

    async def start(
        self, exit_stack: AsyncExitStack, event_broker: EventBroker, logger: Logger
    ) -> None:
        self._event_broker = event_broker
        self._logger = logger

    async def get_calendar_entries(
        self, start: datetime, end: datetime
    ) -> list[CalendarEntry]:
        if start.tzinfo is None or end.tzinfo is None:
            raise ValueError("both start and end must be timezone aware datetimes")

        if end <= start:
            raise ValueError("end must be later than start")

        # Localize the bounds so the window is expressed in local wall-clock time.
        # Using fold=1 for the end keeps both UTC instants of a repeated local time
        # (autumn DST fallback) inside a window covering that local time.
        window_start = start.replace(fold=0)
        window_end = end.replace(fold=1)
        start_ts = window_start.timestamp()
        end_ts = window_end.timestamp()

        def within_window(fire_time: datetime) -> bool:
            timestamp = fire_time.timestamp()
            return start_ts <= timestamp < end_ts

        entries: list[CalendarEntry] = []
        jobs = await self.get_jobs()
        schedules = await self.get_schedules()

        # Record the identity of every already dispatched scheduled job so that
        # matching schedule candidates can be suppressed.
        dispatched: set[tuple[str, float]] = set()
        schedules_by_id = {schedule.id: schedule for schedule in schedules}
        for job in jobs:
            if job.schedule_id is None or job.scheduled_fire_time is None:
                continue

            fire_time = job.original_scheduled_time
            if not within_window(fire_time):
                continue

            dispatched.add((job.schedule_id, fire_time.timestamp()))
            entries.append(
                CalendarEntry(
                    type=CalendarEntryType.job,
                    schedule_id=job.schedule_id,
                    task_id=job.task_id,
                    fire_time=fire_time,
                    job_id=job.id,
                    job=job,
                    schedule=schedules_by_id.get(job.schedule_id),
                )
            )

        # Replay every eligible schedule's trigger against the window. Trigger state is
        # snapshotted and restored afterwards so looking up future fire times never
        # consumes the actual trigger used by the scheduler.
        for schedule in schedules:
            if schedule.paused or schedule.next_fire_time is None:
                continue

            trigger = schedule.trigger
            state = trigger.__getstate__()
            try:
                fire_time = schedule.next_fire_time
                while fire_time is not None and fire_time.timestamp() < end_ts:
                    if (
                        within_window(fire_time)
                        and (schedule.id, fire_time.timestamp()) not in dispatched
                    ):
                        entries.append(
                            CalendarEntry(
                                type=CalendarEntryType.schedule_candidate,
                                schedule_id=schedule.id,
                                task_id=schedule.task_id,
                                fire_time=fire_time,
                                schedule=schedule,
                            )
                        )

                    fire_time = trigger.next()
            finally:
                trigger.__setstate__(state)

        entries.sort(key=lambda entry: (entry.fire_time, entry.schedule_id))
        return entries


@attrs.define(kw_only=True)
class BaseExternalDataStore(BaseDataStore, RetryMixin):
    """
    Base class for data stores using an external service such as a database.

    :param serializer: the serializer used to (de)serialize tasks, schedules and jobs
        for storage
    :param start_from_scratch: erase all existing data during startup (useful for test
        suites)
    """

    serializer: Serializer = attrs.field(factory=PickleSerializer)
    start_from_scratch: bool = attrs.field(default=False)
