from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple, Union

from dateutil.tz import datetime_exists

from .croniter import UTC_DT, croniter, datetime_to_timestamp


_ONE_MICROSECOND = datetime.timedelta(microseconds=1)


def _as_utc(when: datetime.datetime) -> datetime.datetime:
    """Interpret a naive datetime as UTC and normalize an aware one.

    Segment ownership is always decided on the absolute UTC timeline.  A naive
    input therefore means UTC, not the process local timezone.
    """
    if when.tzinfo is None:
        return when.replace(tzinfo=UTC_DT)
    return when.astimezone(UTC_DT)


@dataclass(frozen=True)
class TimezoneTransition:
    """A jurisdiction change at one absolute UTC instant."""

    at: datetime.datetime
    tzinfo: datetime.tzinfo

    def __post_init__(self):
        if self.tzinfo is None:
            raise ValueError("tzinfo must not be None")
        object.__setattr__(self, "at", _as_utc(self.at))


@dataclass(frozen=True)
class TimezoneSegment:
    """One half-open interval ``[starts_at, ends_at)`` on the UTC timeline."""

    tzinfo: datetime.tzinfo
    starts_at: Optional[datetime.datetime] = None
    ends_at: Optional[datetime.datetime] = None
    index: int = 0

    def contains(self, when: datetime.datetime) -> bool:
        instant = _as_utc(when)
        if self.starts_at is not None and instant < self.starts_at:
            return False
        if self.ends_at is not None and instant >= self.ends_at:
            return False
        return True


class TimezoneSchedule:
    """Keep one cron schedule across explicit timezone jurisdiction changes.

    The cron fields are always evaluated in the local wall clock of the segment
    that owns the candidate instant.  Segments are half-open on the UTC timeline:
    a boundary instant belongs to the new segment.

    Repeated local wall clocks are two different UTC instants, one on each side
    of the change, and both may be emitted.  A wall clock that does not exist is
    never emitted; evaluation resumes at the next (or previous) matching wall
    clock that does exist.

    ``transitions`` accepts ``(when, tzinfo)`` pairs, where ``when`` is aware or
    naive-UTC.  A first pair with ``when=None`` can name the initial timezone;
    otherwise the initial timezone comes from ``start_time.tzinfo``.
    """

    def __init__(
        self,
        expr_format: str,
        start_time: datetime.datetime,
        transitions: Optional[
            Iterable[
                Union[
                    TimezoneTransition,
                    Tuple[Optional[datetime.datetime], datetime.tzinfo],
                ]
            ]
        ] = None,
        *,
        day_or: bool = True,
        max_years_between_matches: Optional[int] = None,
        second_at_beginning: bool = False,
        hash_id: Optional[Union[bytes, str]] = None,
    ):
        if not isinstance(start_time, datetime.datetime):
            raise TypeError("start_time must be a datetime.datetime")

        self.expr_format = expr_format
        self.day_or = day_or
        self.max_years_between_matches = max_years_between_matches
        self.second_at_beginning = second_at_beginning
        self.hash_id = hash_id

        initial_tz = start_time.tzinfo or UTC_DT
        parsed_transitions = []
        if transitions is None:
            items = ()
        elif isinstance(transitions, TimezoneTransition):
            items = (transitions,)
        elif hasattr(transitions, "items"):
            items = transitions.items()
        elif (
            isinstance(transitions, tuple)
            and len(transitions) == 2
            and (
                transitions[0] is None
                or isinstance(transitions[0], datetime.datetime)
                or isinstance(transitions[0], datetime.tzinfo)
            )
        ):
            items = (transitions,)
        else:
            items = transitions
        for item in items or ():
            if isinstance(item, TimezoneTransition):
                parsed_transitions.append(item)
                continue
            first, second = item
            if isinstance(first, datetime.tzinfo):
                tzinfo, when = first, second
            else:
                when, tzinfo = first, second
            if tzinfo is None:
                raise ValueError("timezone definition must not be None")
            if when is None:
                initial_tz = tzinfo
                continue
            parsed_transitions.append(TimezoneTransition(when, tzinfo))

        parsed_transitions.sort(key=lambda transition: transition.at)
        for previous, current in zip(parsed_transitions, parsed_transitions[1:]):
            if previous.at == current.at:
                raise ValueError("timezone transitions must have distinct UTC instants")

        self.transitions = tuple(parsed_transitions)
        self.segments = self._build_segments(initial_tz)
        self._current = _as_utc(start_time)

    def _build_segments(self, initial_tz: datetime.tzinfo) -> Tuple[TimezoneSegment, ...]:
        timezones = [initial_tz]
        timezones.extend(transition.tzinfo for transition in self.transitions)
        segments = []
        for index, tzinfo in enumerate(timezones):
            starts_at = None if index == 0 else self.transitions[index - 1].at
            ends_at = self.transitions[index].at if index < len(self.transitions) else None
            segments.append(TimezoneSegment(tzinfo, starts_at, ends_at, index))
        return tuple(segments)

    def _segment_index_for(self, when: datetime.datetime) -> int:
        instant = _as_utc(when)
        for index, segment in enumerate(self.segments):
            if segment.contains(instant):
                return index
        raise ValueError(f"{instant.isoformat()} is outside the configured schedule")

    def segment_for(self, when: datetime.datetime) -> TimezoneSegment:
        """Return the jurisdiction record that owns ``when`` on the UTC timeline."""
        return self.segments[self._segment_index_for(when)]

    def timezone_for(self, when: datetime.datetime) -> datetime.tzinfo:
        return self.segment_for(when).tzinfo

    def set_current(self, start_time: datetime.datetime, force: bool = True) -> datetime.datetime:
        if force or self._current is None:
            self._current = _as_utc(start_time)
        return self._current

    def get_current(self, ret_type: Optional[type] = None):
        ret_type = ret_type or datetime.datetime
        if issubclass(ret_type, datetime.datetime):
            return self._current.astimezone(self.segment_for(self._current).tzinfo)
        return datetime_to_timestamp(self._current)

    def _new_iterator(self, seed: datetime.datetime, segment: TimezoneSegment):
        return croniter(
            self.expr_format,
            seed.astimezone(segment.tzinfo),
            ret_type=datetime.datetime,
            day_or=self.day_or,
            max_years_between_matches=self.max_years_between_matches,
            second_at_beginning=self.second_at_beginning,
            hash_id=self.hash_id,
        )

    def _next_from(self, when: datetime.datetime) -> datetime.datetime:
        probe = _as_utc(when)
        index = self._segment_index_for(probe)
        for position in range(index, len(self.segments)):
            segment = self.segments[position]
            if position == index:
                seed = probe
            elif segment.starts_at is not None:
                # The boundary belongs to this segment, so step one microsecond
                # back and let get_next include a fire time exactly on it.
                seed = segment.starts_at - _ONE_MICROSECOND
            else:  # pragma: no cover - only the first segment has no start
                seed = probe

            candidate = self._new_iterator(seed, segment).get_next(datetime.datetime)
            candidate_utc = _as_utc(candidate)
            if segment.ends_at is None or candidate_utc < segment.ends_at:
                return candidate
            probe = segment.ends_at

        raise ValueError("no next timezone segment available")

    def _prev_from(self, when: datetime.datetime) -> datetime.datetime:
        probe = _as_utc(when)
        index = self._segment_index_for(probe)
        for position in range(index, -1, -1):
            segment = self.segments[position]
            if position == index:
                seed = probe
            elif segment.ends_at is not None:
                # The boundary belongs to the following segment, so this
                # segment's get_prev must stop strictly before it.
                seed = segment.ends_at
            else:  # pragma: no cover - only the last segment has no end
                seed = probe

            candidate = self._new_iterator(seed, segment).get_prev(datetime.datetime)
            candidate_utc = _as_utc(candidate)
            if segment.starts_at is None or candidate_utc >= segment.starts_at:
                return candidate
            probe = segment.starts_at

        raise ValueError("no previous timezone segment available")

    @staticmethod
    def _return(candidate: datetime.datetime, ret_type: Optional[type]):
        ret_type = ret_type or datetime.datetime
        if issubclass(ret_type, datetime.datetime):
            return candidate
        return datetime_to_timestamp(candidate)

    def get_next(self, ret_type: Optional[type] = None, start_time=None, update_current=True):
        if start_time is not None:
            self.set_current(start_time, force=True)
        candidate = self._next_from(self._current)
        if update_current:
            self._current = _as_utc(candidate)
        return self._return(candidate, ret_type)

    def get_prev(self, ret_type: Optional[type] = None, start_time=None, update_current=True):
        if start_time is not None:
            self.set_current(start_time, force=True)
        candidate = self._prev_from(self._current)
        if update_current:
            self._current = _as_utc(candidate)
        return self._return(candidate, ret_type)

    def all_next(self, ret_type: Optional[type] = None):
        while True:
            yield self.get_next(ret_type=ret_type)

    def all_prev(self, ret_type: Optional[type] = None):
        while True:
            yield self.get_prev(ret_type=ret_type)

    def __iter__(self):
        return self

    def __next__(self):
        return self.get_next(datetime.datetime)

    def match(
        self,
        testdate: datetime.datetime,
        precision_in_seconds: Optional[int] = None,
    ) -> bool:
        """Match ``testdate`` in the jurisdiction that owns its UTC instant."""
        if testdate.tzinfo is not None and not datetime_exists(testdate):
            return False
        instant = _as_utc(testdate)
        segment = self.segment_for(instant)
        local = instant.astimezone(segment.tzinfo)
        return croniter.match(
            self.expr_format,
            local,
            day_or=self.day_or,
            second_at_beginning=self.second_at_beginning,
            precision_in_seconds=precision_in_seconds,
        )


def croniter_range_timezones(
    start: datetime.datetime,
    stop: datetime.datetime,
    expr_format: str,
    transitions: Iterable[
        Union[TimezoneTransition, Tuple[Optional[datetime.datetime], datetime.tzinfo]]
    ],
    *,
    ret_type: Optional[type] = None,
    day_or: bool = True,
    exclude_ends: bool = False,
    second_at_beginning: bool = False,
    hash_id: Optional[Union[bytes, str]] = None,
):
    """Yield one cron fire-time list across explicit UTC timezone changes."""
    start_utc = _as_utc(start)
    stop_utc = _as_utc(stop)
    if start_utc == stop_utc:
        if exclude_ends:
            return
        schedule = TimezoneSchedule(
            expr_format,
            start,
            transitions,
            day_or=day_or,
            second_at_beginning=second_at_beginning,
            hash_id=hash_id,
        )
        if schedule.match(start):
            value = start.astimezone(schedule.segment_for(start).tzinfo)
            yield datetime_to_timestamp(value) if ret_type is float else value
        return

    forward = start_utc < stop_utc
    schedule = TimezoneSchedule(
        expr_format,
        start,
        transitions,
        day_or=day_or,
        second_at_beginning=second_at_beginning,
        hash_id=hash_id,
    )

    if not exclude_ends and schedule.match(start):
        value = start.astimezone(schedule.segment_for(start).tzinfo)
        yield datetime_to_timestamp(value) if ret_type is float else value

    step = schedule.get_next if forward else schedule.get_prev
    while True:
        value = step(datetime.datetime)
        value_utc = _as_utc(value)
        in_range = value_utc < stop_utc if forward else value_utc > stop_utc
        if not in_range:
            if not exclude_ends and value_utc == stop_utc and schedule.match(value):
                yield datetime_to_timestamp(value) if ret_type is float else value
            return
        yield datetime_to_timestamp(value) if ret_type is float else value
