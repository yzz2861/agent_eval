"""
Paired source-trigger / before-after action iteration on top of croniter.

Use case: a schedule (e.g. a call center reconciliation) fires on a cron
expression, and actions must run at a fixed real duration before and after
every trigger (e.g. snapshots 40 minutes either side).  Around DST
transitions the offsets must be elapsed time, not wall-clock arithmetic:
subtracting 40 local minutes from a trigger next to a fold or gap does not
land 40 real minutes away.

Every action produced here carries its source trigger, so duplicated local
trigger times (fall-back folds) and colliding action times remain
attributable to the exact trigger instance that caused them.
"""

import datetime
from dataclasses import dataclass
from typing import Iterator, List, Optional

from .croniter import UTC_DT, croniter

BEFORE = "before"
AFTER = "after"


def shift_real(dt: datetime.datetime, delta: datetime.timedelta) -> datetime.datetime:
    """Shift an aware datetime by a real elapsed duration.

    Plain dt + delta on an aware datetime performs wall-clock arithmetic
    and silently keeps the local fields across a DST transition.  Doing the
    arithmetic in UTC and converting back keeps the elapsed duration exact.
    """
    if dt.tzinfo is None:
        return dt + delta
    return (dt.astimezone(UTC_DT) + delta).astimezone(dt.tzinfo)


@dataclass(frozen=True)
class ScheduledAction:
    """A single before/after action with a link back to its source trigger."""

    kind: str
    offset: datetime.timedelta
    trigger: datetime.datetime
    fire_at: datetime.datetime
    sequence: int


@dataclass(frozen=True)
class PairedTrigger:
    """One cron trigger paired with its before and after actions."""

    sequence: int
    trigger: datetime.datetime
    before: ScheduledAction
    after: ScheduledAction

    @property
    def actions(self) -> tuple:
        return (self.before, self.after)


class PairedActionIterator:
    """Iterate cron triggers together with their paired before/after actions.

    "before" and "after" are real elapsed durations (positive timedeltas
    meaning "that long before/after the trigger").  Action fire times are
    computed in UTC, so they stay exactly that duration from the actual
    trigger instant even across DST folds and gaps.
    """

    def __init__(
        self,
        expr_format: str,
        start_time: Optional[datetime.datetime] = None,
        before: datetime.timedelta = datetime.timedelta(minutes=40),
        after: datetime.timedelta = datetime.timedelta(minutes=40),
        **croniter_kwargs,
    ) -> None:
        if before < datetime.timedelta(0) or after < datetime.timedelta(0):
            raise ValueError("before/after offsets must be non-negative durations")
        croniter_kwargs.setdefault("ret_type", datetime.datetime)
        self._cron = croniter(expr_format, start_time, **croniter_kwargs)
        self.before = before
        self.after = after
        self._sequence = 0

    def __iter__(self) -> "PairedActionIterator":
        return self

    def __next__(self) -> PairedTrigger:
        trigger = self._cron.get_next(datetime.datetime)
        self._sequence += 1
        return PairedTrigger(
            sequence=self._sequence,
            trigger=trigger,
            before=ScheduledAction(
                kind=BEFORE,
                offset=-self.before,
                trigger=trigger,
                fire_at=shift_real(trigger, -self.before),
                sequence=self._sequence,
            ),
            after=ScheduledAction(
                kind=AFTER,
                offset=self.after,
                trigger=trigger,
                fire_at=shift_real(trigger, self.after),
                sequence=self._sequence,
            ),
        )

    @classmethod
    def actions_in_window(
        cls,
        expr_format: str,
        window_start: datetime.datetime,
        window_end: datetime.datetime,
        before: datetime.timedelta = datetime.timedelta(minutes=40),
        after: datetime.timedelta = datetime.timedelta(minutes=40),
        tz: Optional[datetime.tzinfo] = None,
        **croniter_kwargs,
    ) -> List[ScheduledAction]:
        """Find every action firing inside [window_start, window_end].

        The window bounds are instants and may be expressed in any timezone;
        the cron expression itself is evaluated in "tz" (defaulting to the
        timezone of window_start).

        Actions are sorted by fire time; each one still references the source
        trigger that produced it, so duplicates and collisions keep their own
        origin.
        """
        if window_end < window_start:
            raise ValueError("window_end must not be earlier than window_start")
        if tz is None:
            tz = window_start.tzinfo
        # An action lands in the window only if its trigger lies in
        # [window_start - after, window_end + before] in elapsed time.
        scan_start = shift_real(window_start, -after)
        scan_end = shift_real(window_end, before)
        if tz is not None and scan_start.tzinfo is not None:
            scan_start = scan_start.astimezone(tz)
        # croniter yields triggers strictly after its start time; nudge the
        # scan start back so a trigger exactly on the bound is included.
        scan_start -= datetime.timedelta(microseconds=1)
        it = cls(expr_format, scan_start, before=before, after=after, **croniter_kwargs)
        found: List[ScheduledAction] = []
        for paired in it:
            if _to_utc(paired.trigger) > _to_utc(scan_end):
                break
            for action in paired.actions:
                if _to_utc(window_start) <= _to_utc(action.fire_at) <= _to_utc(window_end):
                    found.append(action)
        found.sort(key=lambda action: (_to_utc(action.fire_at), action.sequence, action.kind))
        return found


def _to_utc(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(UTC_DT)


def iter_paired(
    expr_format: str,
    start_time: Optional[datetime.datetime] = None,
    before: datetime.timedelta = datetime.timedelta(minutes=40),
    after: datetime.timedelta = datetime.timedelta(minutes=40),
    **croniter_kwargs,
) -> Iterator[PairedTrigger]:
    """Convenience wrapper returning a PairedActionIterator."""
    return PairedActionIterator(
        expr_format, start_time, before=before, after=after, **croniter_kwargs
    )
