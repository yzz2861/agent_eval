"""Fixed pairing and one-time re-pairing of two field sampling instruments.

Two instruments (``primary`` and ``secondary``) run on separate APScheduler
instances that share one ``MemoryDataStore`` and one event broker.  Each
sampling day produces one ``SampleObservation`` per instrument.  The secondary
instrument has a fixed trigger time:

- when the secondary fires and the primary has not produced a successful
  observation for the same day yet, the day is recorded as
  ``PairStatus.missing_pair`` (the secondary arrived without a partner);
- if the primary then succeeds later on the same day, that single successful
  observation is consumed once to upgrade the record to
  ``PairStatus.late_pair``;
- when the primary is cancelled (or otherwise fails to produce a successful
  observation) the day stays closed as ``PairStatus.missing_pair``;
- when the primary succeeds before the secondary fires, the day closes
  directly as ``PairStatus.paired``.

Every ``SamplePair`` keeps references to the observations (and the job release
events) that produced it, so each of the three possible relationships has a
verifiable source.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import Enum, auto
from typing import Any
from uuid import UUID

import attrs
from attr.validators import instance_of

from .. import AsyncScheduler, JobOutcome, JobReleased, SchedulerRole
from ..abc import EventBroker, Subscription
from ..datastores.memory import MemoryDataStore
from ..eventbrokers.local import LocalEventBroker
from ..triggers.date import DateTrigger

PRIMARY = "primary"
SECONDARY = "secondary"
SUCCESSFUL_OUTCOMES = frozenset({JobOutcome.success})


class PairStatus(Enum):
    """Outcome of pairing the two instruments for one sampling day."""

    paired = auto()
    """Both observations succeeded, with the primary ready first."""

    late_pair = auto()
    """The secondary first recorded a missing pair, then the primary succeeded."""

    missing_pair = auto()
    """The secondary fired without a successful primary and no re-pair happened."""


@attrs.define(kw_only=True, frozen=True)
class SampleObservation:
    """One successful or failed reading produced by one instrument."""

    instrument: str = attrs.field(validator=instance_of(str))
    sample_date: date = attrs.field(validator=instance_of(date))
    job_id: UUID
    outcome: JobOutcome
    finished_at: datetime = attrs.field(validator=instance_of(datetime))
    value: Any = None

    @property
    def succeeded(self) -> bool:
        return self.outcome in SUCCESSFUL_OUTCOMES


@attrs.define(kw_only=True)
class SamplePair:
    """The pairing record for one sampling day, including its audit trail."""

    sample_date: date
    status: PairStatus = PairStatus.missing_pair
    primary: SampleObservation | None = attrs.field(default=None)
    secondary: SampleObservation | None = attrs.field(default=None)
    sources: list[JobReleased] = attrs.field(factory=list)
    _repaired: bool = attrs.field(init=False, default=False)

    def describe_sources(self) -> dict[str, Any]:
        """Return a plain-data summary suitable for assertions or reporting."""
        return {
            "sample_date": self.sample_date.isoformat(),
            "status": self.status.name,
            "primary_job": str(self.primary.job_id) if self.primary else None,
            "primary_outcome": self.primary.outcome.name if self.primary else None,
            "secondary_job": str(self.secondary.job_id) if self.secondary else None,
            "secondary_outcome": (
                self.secondary.outcome.name if self.secondary else None
            ),
            "source_events": [
                {
                    "job_id": str(event.job_id),
                    "task_id": event.task_id,
                    "outcome": event.outcome.name,
                    "scheduled_start": event.scheduled_start.isoformat()
                    if event.scheduled_start
                    else None,
                }
                for event in self.sources
            ],
        }


@attrs.define(eq=False)
class SamplingPairCoordinator:
    """Apply the fixed pairing / one-time re-pair rule across two schedules.

    The coordinator subscribes to ``JobReleased`` events on the shared event
    broker and keeps one ``SamplePair`` per sampling day in memory.  Both
    schedulers feed the same coordinator, so the rule is applied identically
    regardless of which scheduler ran which job.
    """

    task_ids: dict[str, str]
    _pairs: dict[date, SamplePair] = attrs.field(factory=dict, init=False)
    _subscription: Subscription | None = attrs.field(default=None, init=False)

    def attach(self, event_broker: EventBroker) -> None:
        """Subscribe to job release events from the shared event broker."""
        if self._subscription is not None:
            raise RuntimeError("this coordinator is already attached to a broker")

        self._subscription = event_broker.subscribe(
            self._on_job_released, {JobReleased}
        )

    def detach(self) -> None:
        """Stop listening for job release events."""
        if self._subscription is not None:
            self._subscription.unsubscribe()
            self._subscription = None

    @property
    def pairs(self) -> dict[date, SamplePair]:
        return self._pairs

    def get_pair(self, sample_date: date) -> SamplePair:
        return self._pairs[sample_date]

    def _on_job_released(self, event: JobReleased) -> None:
        instrument = self._instrument_for_task(event.task_id)
        if instrument is None:
            return

        sample_date = self._sample_date_from_event(event, instrument)
        observation = SampleObservation(
            instrument=instrument,
            sample_date=sample_date,
            job_id=event.job_id,
            outcome=event.outcome,
            finished_at=event.timestamp,
        )
        pair = self._pairs.setdefault(sample_date, SamplePair(sample_date=sample_date))
        pair.sources.append(event)
        self._apply(pair, instrument, observation)

    def _instrument_for_task(self, task_id: str) -> str | None:
        for instrument, registered_task_id in self.task_ids.items():
            if task_id == registered_task_id:
                return instrument

        return None

    def _sample_date_from_event(self, event: JobReleased, instrument: str) -> date:
        if event.schedule_id is not None:
            try:
                sample_date = date.fromisoformat(
                    "-".join(event.schedule_id.rsplit("-", 3)[-3:])
                )
            except ValueError:
                sample_date = None

            if sample_date is not None:
                return sample_date

        scheduled_start = event.scheduled_start
        if scheduled_start is None:
            raise ValueError(
                f"{instrument} job {event.job_id} has no scheduled fire time; "
                "fixed pairing requires scheduled jobs"
            )

        return scheduled_start.date()

    def _apply(
        self, pair: SamplePair, instrument: str, observation: SampleObservation
    ) -> None:
        if instrument == SECONDARY:
            pair.secondary = observation
            if pair.primary is not None and pair.primary.succeeded:
                pair.status = PairStatus.paired
            else:
                pair.status = PairStatus.missing_pair
            return

        pair.primary = observation
        if not observation.succeeded:
            return

        if pair.secondary is None:
            pair.status = PairStatus.paired
        elif not pair._repaired:
            pair.status = PairStatus.late_pair
            pair._repaired = True


def build_sampling_schedulers(
    *,
    primary_task_id: str = "field.primary_sample",
    secondary_task_id: str = "field.secondary_sample",
) -> tuple[AsyncScheduler, AsyncScheduler, SamplingPairCoordinator]:
    """Create two schedulers sharing one memory data store and one event broker."""

    data_store = MemoryDataStore()
    event_broker = LocalEventBroker()
    primary_scheduler = AsyncScheduler(
        data_store=data_store,
        event_broker=event_broker,
        identity="instrument-primary",
        role=SchedulerRole.scheduler,
    )
    secondary_scheduler = AsyncScheduler(
        data_store=data_store,
        event_broker=event_broker,
        identity="instrument-secondary",
        role=SchedulerRole.worker,
    )
    coordinator = SamplingPairCoordinator(
        task_ids={PRIMARY: primary_task_id, SECONDARY: secondary_task_id}
    )
    return primary_scheduler, secondary_scheduler, coordinator


async def schedule_sample(
    scheduler: AsyncScheduler,
    *,
    task_id: str,
    sample_date: date,
    run_at: datetime,
) -> str:
    """Add a one-shot ``DateTrigger`` schedule for one sampling day."""

    return await scheduler.add_schedule(
        task_id,
        DateTrigger(run_at),
        id=f"{task_id}-{sample_date.isoformat()}",
        kwargs={"sample_date": sample_date},
    )
