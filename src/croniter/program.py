from __future__ import annotations

from datetime import date, datetime, time, timedelta, tzinfo
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Union

from dateutil.tz import datetime_exists

from .croniter import UTC_DT, croniter


class AnchorPolicy(str, Enum):
    EARLIEST = "earliest"
    LATEST = "latest"


class ProgramDayError(ValueError):
    """Invalid program-day input."""


def _instant_before(value: datetime) -> datetime:
    return (value.astimezone(UTC_DT) - timedelta(microseconds=1)).astimezone(value.tzinfo)


@dataclass(frozen=True)
class ProgramDayAnchor:
    start: datetime
    end: datetime
    kind: str
    note: str
    start_inclusive: bool = True

    @property
    def is_ambiguous(self) -> bool:
        return self.kind == "fold"

    @property
    def is_nonexistent(self) -> bool:
        return self.kind == "gap"


@dataclass(frozen=True)
class ProgramDayFirst:
    program_day: date
    local_first: Optional[datetime]
    absolute_first: Optional[datetime]
    anchor: ProgramDayAnchor
    events: tuple[datetime, ...]

    @property
    def matches(self) -> bool:
        if self.local_first is None or self.absolute_first is None:
            return self.local_first is self.absolute_first
        return (
            self.local_first.astimezone(UTC_DT)
            == self.absolute_first.astimezone(UTC_DT)
        )


@dataclass(frozen=True)
class ProgramDayComparison:
    local_first: Optional[datetime]
    absolute_first: Optional[datetime]
    events: tuple[datetime, ...]
    anchor: ProgramDayAnchor

    @property
    def matches(self) -> bool:
        if self.local_first is None or self.absolute_first is None:
            return self.local_first is self.absolute_first
        return (
            self.local_first.astimezone(UTC_DT)
            == self.absolute_first.astimezone(UTC_DT)
        )

    @property
    def difference(self) -> Optional[timedelta]:
        if self.local_first is None or self.absolute_first is None:
            return None
        return self.absolute_first.astimezone(UTC_DT) - self.local_first.astimezone(UTC_DT)


def _resolve_local_time(value: datetime, policy: AnchorPolicy) -> ProgramDayAnchor:
    if value.tzinfo is None:
        raise ProgramDayError("value must be timezone-aware")
    is_earliest = policy is AnchorPolicy.EARLIEST
    localize = getattr(value.tzinfo, "localize", None)

    if localize is not None:
        import pytz

        naive = value.replace(tzinfo=None)
        try:
            resolved = localize(naive, is_dst=None)
            kind = "normal"
            note = "Local wall time exists once."
        except pytz.AmbiguousTimeError:
            candidates = sorted(
                (
                    localize(naive, is_dst=True),
                    localize(naive, is_dst=False),
                ),
                key=lambda item: item.astimezone(UTC_DT),
            )
            resolved = candidates[0] if is_earliest else candidates[-1]
            kind = "fold"
            note = "Ambiguous local wall time resolved by anchor policy."
        except pytz.NonExistentTimeError:
            candidates = sorted(
                (
                    localize(naive, is_dst=True),
                    localize(naive, is_dst=False),
                ),
                key=lambda item: item.astimezone(UTC_DT),
            )
            resolved = candidates[0] if is_earliest else candidates[-1]
            kind = "gap"
            note = "Non-existent local wall time resolved by anchor policy."
    else:
        alternative = value.replace(fold=0 if value.fold else 1)
        if not datetime_exists(value):
            candidates = sorted(
                (value.replace(fold=0), value.replace(fold=1)),
                key=lambda item: item.astimezone(UTC_DT),
            )
            resolved = candidates[0] if is_earliest else candidates[-1]
            kind = "gap"
            note = "Non-existent local wall time resolved by anchor policy."
        elif value.utcoffset() != alternative.utcoffset():
            candidates = sorted(
                (value.replace(fold=0), value.replace(fold=1)),
                key=lambda item: item.astimezone(UTC_DT),
            )
            resolved = candidates[0] if is_earliest else candidates[-1]
            kind = "fold"
            note = "Ambiguous local wall time resolved by anchor policy."
        else:
            resolved = value
            kind = "normal"
            note = "Local wall time exists once."

    return ProgramDayAnchor(
        resolved,
        resolved,
        kind,
        note,
        policy is AnchorPolicy.EARLIEST,
    )


def program_day_anchor(
    day: date,
    tzinfo: tzinfo,
    start_time: time = time(0, 0),
    duration: timedelta = timedelta(days=1),
    policy: Union[str, AnchorPolicy] = AnchorPolicy.EARLIEST,
) -> ProgramDayAnchor:
    """Resolve the inclusive start and exclusive end of a local program day."""
    if tzinfo is None:
        raise ProgramDayError("tzinfo must not be None")
    if duration <= timedelta(0):
        raise ProgramDayError("duration must be positive")

    policy = AnchorPolicy(policy)
    naive_start = datetime.combine(day, start_time)
    start = naive_start.replace(tzinfo=tzinfo)
    start_anchor = _resolve_local_time(start, policy)

    end_day = day + timedelta(days=1)
    naive_end = datetime.combine(end_day, start_time)
    end = naive_end.replace(tzinfo=tzinfo)
    end_anchor = _resolve_local_time(end, policy)

    end = start_anchor.start + duration
    if duration == timedelta(days=1):
        end = end_anchor.start

    end_instant = end.astimezone(UTC_DT).timestamp()
    start_instant = start_anchor.start.astimezone(UTC_DT).timestamp()
    if end_instant <= start_instant:
        raise ProgramDayError("program day must end after it starts")

    uses_named_end = duration == timedelta(days=1)
    boundary_is_gap = start_anchor.kind == "gap" or (
        uses_named_end and end_anchor.kind == "gap"
    )
    boundary_is_fold = start_anchor.kind == "fold" or (
        uses_named_end and end_anchor.kind == "fold"
    )

    if boundary_is_gap:
        kind = "gap"
        note = "A program-day boundary is in a DST gap; the selected edge is mediated."
    elif boundary_is_fold:
        kind = "fold"
        note = "A program-day boundary is ambiguous; the selected edge is mediated."
    else:
        kind = "normal"
        note = "Both program-day boundaries exist once."

    return ProgramDayAnchor(
        start_anchor.start,
        end,
        kind,
        note,
        start_anchor.start_inclusive,
    )


def _events_in_anchor(
    expression: str,
    anchor: ProgramDayAnchor,
    limit: int,
) -> tuple[datetime, ...]:
    if limit <= 0:
        raise ProgramDayError("limit must be positive")

    events: list[datetime] = []
    search_start = _instant_before(anchor.start)
    iterator = croniter(expression, search_start, ret_type=datetime)
    anchor_start = anchor.start.astimezone(UTC_DT).timestamp()
    anchor_end = anchor.end.astimezone(UTC_DT).timestamp()
    start_inclusive = anchor.start_inclusive
    for _ in range(limit):
        event = iterator.get_next(datetime).astimezone(anchor.start.tzinfo)
        event_instant = event.astimezone(UTC_DT).timestamp()
        if event_instant < anchor_start or (
            not start_inclusive and event_instant == anchor_start
        ):
            continue
        if event_instant >= anchor_end:
            break
        events.append(event)
    else:
        raise ProgramDayError("event limit reached before the program day ended")

    return tuple(events)


def first_program_day_event(
    expression: str,
    day: date,
    tzinfo: tzinfo,
    start_time: time = time(0, 0),
    duration: timedelta = timedelta(days=1),
    policy: Union[str, AnchorPolicy] = AnchorPolicy.EARLIEST,
    limit: int = 1000,
) -> ProgramDayFirst:
    """Return the old local-first and new absolute-first event for one program day."""
    anchor = program_day_anchor(day, tzinfo, start_time, duration, policy)
    events = _events_in_anchor(expression, anchor, limit)
    local_first = events[0] if events else None
    absolute_first = (
        min(events, key=lambda event: event.astimezone(UTC_DT).timestamp())
        if events
        else None
    )
    return ProgramDayFirst(day, local_first, absolute_first, anchor, events)


def compare_program_day_firsts(
    expression: str,
    day: date,
    tzinfo: tzinfo,
    start_time: time = time(0, 0),
    duration: timedelta = timedelta(days=1),
    policy: Union[str, AnchorPolicy] = AnchorPolicy.EARLIEST,
    limit: int = 1000,
) -> ProgramDayComparison:
    """Compare the first event by local program-day order and absolute UTC order."""
    result = first_program_day_event(
        expression, day, tzinfo, start_time, duration, policy, limit
    )
    return ProgramDayComparison(
        result.local_first,
        result.absolute_first,
        result.events,
        result.anchor,
    )
