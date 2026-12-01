"""Calendar exceptions layered over a normal croniter schedule.

The exception layer keeps the cron expression as the source of recurring work and
adds two calendar-aware overrides:

* exclude whole local days (holidays / shutdown days),
* add explicit local times (makeup work shifts).

Every rule carries an explicit integer ``priority``.  The highest priority wins;
when priorities are equal the more specific rule wins in this order:
``include`` > ``exclude`` > base cron.  That default means an explicit makeup
time still runs when it falls on an excluded day, while ordinary cron matches on
that day are suppressed.

Day decisions are always made against a local calendar date, never by adding or
subtracting 24 hours, so daylight-saving transitions keep the intended day.
"""

from __future__ import annotations

import bisect
import datetime as dt
from dataclasses import dataclass
from time import time
from typing import Iterable, Iterator, Literal, NamedTuple, Optional, Union

from .croniter import (
    CroniterBadDateError,
    CroniterBadTypeRangeError,
    croniter,
    datetime_to_timestamp,
)

DayValue = Union[dt.date, dt.datetime, str]
TimeValue = Union[dt.datetime, dt.date, str, int, float]
RangeValue = Union[dt.datetime, dt.date, int, float]

DEFAULT_EXCLUSION_PRIORITY = 100
DEFAULT_INCLUSION_PRIORITY = 200
DEFAULT_BASE_PRIORITY = 0

_MICROSECOND = 1_000_000

__all__ = [
    "DEFAULT_BASE_PRIORITY",
    "DEFAULT_EXCLUSION_PRIORITY",
    "DEFAULT_INCLUSION_PRIORITY",
    "CroniterExceptionLayer",
    "DayExclusion",
    "ExcludeDayRule",
    "IncludeTimeRule",
    "ManifestEntry",
    "TimeInclusion",
]


def _priority(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    return value


def _rule_id(value: str, name: str = "rule_id") -> str:
    if not isinstance(value, str) or not value:
        raise TypeError(f"{name} must be a non-empty string")
    return value


def _values(value):
    """Treat scalars as a one-item collection while leaving iterables intact."""
    if isinstance(value, (str, dt.date, dt.datetime)):
        return (value,)
    try:
        return iter(value)
    except TypeError:
        return (value,)


@dataclass(frozen=True)
class ExcludeDayRule:
    """Suppress every match whose local calendar date is in ``days``."""

    days: tuple[DayValue, ...]
    rule_id: str = "day-exclusion"
    priority: int = DEFAULT_EXCLUSION_PRIORITY


@dataclass(frozen=True)
class IncludeTimeRule:
    """Emit explicit local times, regardless of the base cron expression."""

    times: tuple[TimeValue, ...]
    rule_id: str = "makeup"
    priority: int = DEFAULT_INCLUSION_PRIORITY


@dataclass(frozen=True)
class ManifestEntry:
    """One emitted instant and the rule that decided it."""

    time: dt.datetime
    rule_id: str
    priority: int
    kind: Literal["base", "include"]
    local_date: dt.date

    @property
    def rule(self) -> str:
        """Alias for :attr:`rule_id`."""
        return self.rule_id

    @property
    def decided_by(self) -> str:
        """Alias for :attr:`rule_id`."""
        return self.rule_id

    def __str__(self) -> str:
        return (
            f"{self.time.isoformat()} | {self.kind} | {self.rule_id} "
            f"(priority={self.priority})"
        )


class _RuleMeta(NamedTuple):
    rule_id: str
    priority: int
    kind: Literal["base", "include", "exclude"]
    tie_rank: int


class CroniterExceptionLayer:
    """Wrap a croniter schedule with local-day exclusions and additions.

    The layer mirrors ``croniter``'s public iteration contract: ``get_next`` and
    ``get_prev`` are strictly after/before the current instant, ``update_current``
    controls whether the cursor advances, and ``all_next``/``all_prev`` yield
    consecutive matches.  Local-day exclusion is applied on top of those matches.

    If ``tzinfo`` is supplied (or ``start_time`` is timezone-aware), all returned
    datetimes are timezone-aware in that zone.  Otherwise naive datetimes keep
    croniter's naive wall-clock semantics (effectively UTC for the epoch conversion).

    Priority resolution is explicit.  ``include`` wins over ``exclude`` on a tie,
    and ``exclude`` wins over the base cron expression on a tie.  Higher numeric
    priorities always win first, so raising an exclusion above an inclusion makes
    the shutdown rule authoritative again.
    """

    def __init__(
        self,
        expr_format: str,
        start_time: Optional[Union[dt.datetime, float]] = None,
        ret_type: type = float,
        day_or: bool = True,
        max_years_between_matches: Optional[int] = None,
        second_at_beginning: bool = False,
        *,
        tzinfo: Optional[dt.tzinfo] = None,
        base_rule_id: str = "base-cron",
        base_priority: int = DEFAULT_BASE_PRIORITY,
        exclude_days: Iterable[DayValue] = (),
        include_times: Iterable[TimeValue] = (),
        exclusion_priority: int = DEFAULT_EXCLUSION_PRIORITY,
        inclusion_priority: int = DEFAULT_INCLUSION_PRIORITY,
    ) -> None:
        if not issubclass(ret_type, (float, dt.datetime)):
            raise TypeError("Invalid ret_type, only 'float' or 'datetime' is acceptable.")

        self._ret_type = ret_type
        self._max_years_btw_matches_explicitly_set = max_years_between_matches is not None
        self._base_rule_id = _rule_id(base_rule_id, "base_rule_id")
        self._base_priority = _priority(base_priority, "base_priority")

        self.tzinfo: Optional[dt.tzinfo]
        if tzinfo is not None:
            self._aware = True
            self.tzinfo = tzinfo
        elif isinstance(start_time, dt.datetime) and start_time.tzinfo is not None:
            self._aware = True
            self.tzinfo = start_time.tzinfo
        else:
            self._aware = False
            self.tzinfo = None

        start_dt = self._coerce_time(time() if start_time is None else start_time)
        self._base = croniter(
            expr_format,
            start_dt,
            ret_type=dt.datetime,
            day_or=day_or,
            max_years_between_matches=max_years_between_matches,
            second_at_beginning=second_at_beginning,
        )

        self.cur: float = self._base.cur
        self.start_time: float = self._base.start_time
        self.dst_start_time: float = self._base.dst_start_time
        self._is_prev = False

        self._exclusions: dict[dt.date, list[_RuleMeta]] = {}
        self._includes_by_us: dict[int, list[_RuleMeta]] = {}
        self._include_us_sorted: list[int] = []
        self._includes_by_day: dict[dt.date, list[tuple[int, _RuleMeta]]] = {}

        if exclude_days:
            self.add_exclusion(
                exclude_days, rule_id="day-exclusion", priority=exclusion_priority
            )
        if include_times:
            self.add_inclusion(
                include_times, rule_id="makeup", priority=inclusion_priority
            )

    # ------------------------------------------------------------------
    # Rule configuration
    # ------------------------------------------------------------------
    def add_exclusion(
        self,
        days: Iterable[DayValue] | DayValue,
        *,
        rule_id: str = "day-exclusion",
        priority: int = DEFAULT_EXCLUSION_PRIORITY,
    ) -> "CroniterExceptionLayer":
        """Exclude one or more local calendar days.

        ``days`` accepts ``date`` objects, aware/naive ``datetime`` objects (their
        local date is used), or ISO date strings.
        """
        meta = _RuleMeta(
            _rule_id(rule_id),
            _priority(priority, "priority"),
            "exclude",
            1,
        )
        for value in _values(days):
            day = self._coerce_day(value)
            self._exclusions.setdefault(day, []).append(meta)
        return self

    def add_inclusion(
        self,
        times: Iterable[TimeValue] | TimeValue,
        *,
        rule_id: str = "makeup",
        priority: int = DEFAULT_INCLUSION_PRIORITY,
    ) -> "CroniterExceptionLayer":
        """Add explicit local work times (for example makeup shifts)."""
        meta = _RuleMeta(
            _rule_id(rule_id),
            _priority(priority, "priority"),
            "include",
            2,
        )
        for value in _values(times):
            when = self._coerce_time(value)
            ts_us = self._to_us(when)
            entries = self._includes_by_us.setdefault(ts_us, [])
            if meta not in entries:
                entries.append(meta)
            day_entries = self._includes_by_day.setdefault(when.date(), [])
            item = (ts_us, meta)
            if item not in day_entries:
                day_entries.append(item)
        self._rebuild_includes()
        return self

    # Friendly aliases for the two rule kinds.
    exclude_days = add_exclusion
    include_times = add_inclusion
    add_makeup = add_inclusion

    def add_rule(self, rule: Union[ExcludeDayRule, IncludeTimeRule]) -> "CroniterExceptionLayer":
        """Add a rule object created with :class:`ExcludeDayRule` or :class:`IncludeTimeRule`."""
        if isinstance(rule, ExcludeDayRule):
            return self.add_exclusion(
                rule.days, rule_id=rule.rule_id, priority=rule.priority
            )
        if isinstance(rule, IncludeTimeRule):
            return self.add_inclusion(
                rule.times, rule_id=rule.rule_id, priority=rule.priority
            )
        raise TypeError("rule must be an ExcludeDayRule or IncludeTimeRule")

    def _rebuild_includes(self) -> None:
        self._include_us_sorted = sorted(self._includes_by_us)
        for entries in self._includes_by_day.values():
            entries.sort(key=lambda item: item[0])

    # ------------------------------------------------------------------
    # Public croniter-compatible iteration
    # ------------------------------------------------------------------
    def get_next(self, ret_type=None, start_time=None, update_current=True):
        return self._get_next(ret_type, start_time, False, update_current)

    def get_prev(self, ret_type=None, start_time=None, update_current=True):
        return self._get_next(ret_type, start_time, True, update_current)

    def _get_next(self, ret_type, start_time, is_prev, update_current):
        if start_time is not None:
            self.set_current(start_time)
        if update_current is None:
            update_current = True
        if is_prev is None:
            is_prev = self._is_prev
        self._is_prev = is_prev
        ret_type = ret_type or self._ret_type
        if not issubclass(ret_type, (float, dt.datetime)):
            raise TypeError("Invalid ret_type, only 'float' or 'datetime' is acceptable.")

        entry = self._find(self._to_us(self.get_current(dt.datetime)), is_prev)
        if update_current:
            self.cur = datetime_to_timestamp(entry.time)
        return self._output(entry, ret_type)

    def get_current(self, ret_type=None):
        ret_type = ret_type or self._ret_type
        if issubclass(ret_type, dt.datetime):
            return self._from_timestamp(self.cur)
        return self.cur

    def set_current(self, start_time: Optional[Union[dt.datetime, dt.date, float]], force=True):
        if start_time is not None and (force or self.cur is None):
            if isinstance(start_time, dt.date):
                current = datetime_to_timestamp(self._coerce_time(start_time))
            else:
                current = float(start_time)
            self.start_time = current
            self.dst_start_time = self.start_time
            self.cur = self.start_time
        return self.cur

    def all_next(self, ret_type=None, start_time=None, update_current=None):
        return self._all(ret_type, start_time, False, update_current)

    def all_prev(self, ret_type=None, start_time=None, update_current=None):
        return self._all(ret_type, start_time, True, update_current)

    def _all(self, ret_type, start_time, is_prev, update_current):
        try:
            while True:
                yield self._get_next(ret_type, start_time, is_prev, update_current)
                start_time = None
        except CroniterBadDateError:
            if self._max_years_btw_matches_explicitly_set:
                return
            raise

    def iter(self, *args, **kwargs):
        return self.all_prev(*args, **kwargs) if self._is_prev else self.all_next(
            *args, **kwargs
        )

    def __iter__(self):
        return self

    def __next__(self):
        return self._get_next(None, None, None, None)

    next = __next__

    # ------------------------------------------------------------------
    # Ranges and manifests
    # ------------------------------------------------------------------
    def iter_range(
        self,
        start: RangeValue,
        stop: RangeValue,
        ret_type: Optional[type] = None,
        *,
        exclude_ends: bool = False,
    ) -> Iterator[Union[dt.datetime, float]]:
        """Yield exception-aware matches from ``start`` to ``stop``.

        Forward and reverse ranges are supported, matching ``croniter_range``
        semantics.  Endpoints are inclusive unless ``exclude_ends`` is set.  The
        same instant is never yielded twice, even when a base match and an
        inclusion point coincide.
        """
        auto_ret, start_us, stop_us = self._range_bounds(start, stop, exclude_ends)
        ret_type = ret_type or auto_ret
        if not issubclass(ret_type, (float, dt.datetime)):
            raise TypeError("Invalid ret_type, only 'float' or 'datetime' is acceptable.")

        is_prev = stop_us <= start_us
        cursor_us = start_us
        while True:
            try:
                entry = self._find(cursor_us, is_prev)
            except CroniterBadDateError:
                return
            entry_us = self._to_us(entry.time)
            if is_prev:
                if entry_us <= stop_us:
                    return
            elif entry_us >= stop_us:
                return
            yield self._output(entry, ret_type)
            cursor_us = entry_us

    range = iter_range

    def iter_manifest(
        self,
        start: Optional[RangeValue] = None,
        stop: Optional[RangeValue] = None,
        *,
        reverse: bool = False,
        exclude_ends: bool = False,
    ) -> Iterator[ManifestEntry]:
        """Yield :class:`ManifestEntry` objects for an interval.

        The manifest is open ended when ``stop`` is omitted; callers can stop the
        generator themselves.  Each entry names the winning ``rule_id``.  When
        ``stop`` is provided, forward or reverse direction is inferred from the
        bounds (``reverse`` only applies to the open-ended form).
        """
        if start is None:
            start = self.get_current(dt.datetime)

        if stop is None:
            start_us = self._to_us(self._coerce_range_value(start))
            stop_us = None
            is_prev = reverse
        else:
            _, start_us, stop_us = self._range_bounds(start, stop, exclude_ends)
            is_prev = stop_us <= start_us

        cursor_us = start_us
        while True:
            try:
                entry = self._find(cursor_us, is_prev)
            except CroniterBadDateError:
                return
            entry_us = self._to_us(entry.time)
            if stop_us is not None:
                if is_prev and entry_us <= stop_us:
                    return
                if not is_prev and entry_us >= stop_us:
                    return
            yield entry
            cursor_us = entry_us

    def manifest(
        self,
        start: RangeValue,
        stop: RangeValue,
        *,
        reverse: bool = False,
        exclude_ends: bool = False,
    ) -> list[ManifestEntry]:
        """Return a printable run manifest for ``start`` to ``stop``."""
        return list(
            self.iter_manifest(
                start, stop, reverse=reverse, exclude_ends=exclude_ends
            )
        )

    run_manifest = manifest

    def manifest_lines(
        self,
        start: RangeValue,
        stop: RangeValue,
        *,
        exclude_ends: bool = False,
    ) -> list[str]:
        """Return the run manifest as printable one-line rule decisions."""
        return [
            str(entry)
            for entry in self.iter_manifest(start, stop, exclude_ends=exclude_ends)
        ]

    # ------------------------------------------------------------------
    # Candidate resolution
    # ------------------------------------------------------------------
    def _find(self, cursor_us: int, is_prev: bool) -> ManifestEntry:
        while True:
            candidate = self._next_candidate(cursor_us, is_prev)
            if candidate is None:
                message = "failed to find prev date" if is_prev else "failed to find next date"
                raise CroniterBadDateError(message)
            candidate_us, base_present = candidate
            entry = self._resolve(candidate_us, base_present)
            if entry is not None:
                return entry

            if self._can_skip_day(candidate_us, is_prev):
                cursor_us = self._skipped_cursor(candidate_us, is_prev)
            else:
                cursor_us = candidate_us

    def _next_candidate(self, cursor_us: int, is_prev: bool):
        base_us = self._base_candidate(cursor_us, is_prev)
        include_us = self._include_candidate(cursor_us, is_prev)

        candidates = [value for value in (base_us, include_us) if value is not None]
        if not candidates:
            return None
        candidate_us = max(candidates) if is_prev else min(candidates)
        return candidate_us, base_us == candidate_us

    def _base_candidate(self, cursor_us: int, is_prev: bool) -> Optional[int]:
        self._base.set_current(cursor_us / _MICROSECOND)
        try:
            if is_prev:
                value = self._base.get_prev(dt.datetime)
            else:
                value = self._base.get_next(dt.datetime)
        except CroniterBadDateError:
            return None
        return self._to_us(self._coerce_time(value))

    def _include_candidate(self, cursor_us: int, is_prev: bool) -> Optional[int]:
        values = self._include_us_sorted
        if is_prev:
            index = bisect.bisect_left(values, cursor_us) - 1
            return values[index] if index >= 0 else None
        index = bisect.bisect_right(values, cursor_us)
        return values[index] if index < len(values) else None

    def _resolve(self, ts_us: int, base_present: bool) -> Optional[ManifestEntry]:
        when = self._from_us(ts_us)
        day = when.date()
        matches: list[_RuleMeta] = []
        if base_present:
            matches.append(_RuleMeta(self._base_rule_id, self._base_priority, "base", 0))
        matches.extend(self._includes_by_us.get(ts_us, ()))
        matches.extend(self._exclusions.get(day, ()))
        if not matches:
            return None

        winner = max(matches, key=lambda item: (item.priority, item.tie_rank))
        if winner.kind == "base":
            kind: Literal["base", "include"] = "base"
        elif winner.kind == "include":
            kind = "include"
        else:
            return None
        return ManifestEntry(
            time=when,
            rule_id=winner.rule_id,
            priority=winner.priority,
            kind=kind,
            local_date=day,
        )

    def _can_skip_day(self, candidate_us: int, is_prev: bool) -> bool:
        """Return True when the rest of the local day cannot emit anything."""
        day = self._from_us(candidate_us).date()
        exclusions = self._exclusions.get(day)
        if not exclusions:
            return False

        top_exclusion = max(item.priority for item in exclusions)
        # A base match can only beat an exclusion by a strictly higher priority.
        if self._base_priority > top_exclusion:
            return False

        day_start_us, day_end_us = self._day_bounds_us(day)
        for include_us, meta in self._includes_by_day.get(day, ()):
            if is_prev:
                in_range = day_start_us <= include_us < candidate_us
            else:
                in_range = candidate_us < include_us < day_end_us
            if in_range and meta.priority >= top_exclusion:
                return False
        return True

    def _skipped_cursor(self, candidate_us: int, is_prev: bool) -> int:
        """Move to the adjacent calendar-day boundary, never by 24 hours."""
        day = self._from_us(candidate_us).date()
        if is_prev:
            return self._day_start_us(day)
        next_start_us = self._day_start_us(day + dt.timedelta(days=1))
        return next_start_us - 1

    # ------------------------------------------------------------------
    # Time / day normalization
    # ------------------------------------------------------------------
    def _coerce_time(self, value: TimeValue) -> dt.datetime:
        if isinstance(value, dt.datetime):
            when = value
        elif isinstance(value, dt.date):
            when = dt.datetime.combine(value, dt.time.min)
        elif isinstance(value, str):
            text = value.strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            when = dt.datetime.fromisoformat(text)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if self._aware:
                assert self.tzinfo is not None
                return dt.datetime.fromtimestamp(value, tz=self.tzinfo)
            return dt.datetime.fromtimestamp(value, tz=dt.timezone.utc).replace(tzinfo=None)
        else:
            raise TypeError(
                "time values must be datetime, date, ISO-8601 string, or timestamp"
            )
        return self._in_local_zone(when)

    def _coerce_day(self, value: DayValue) -> dt.date:
        if isinstance(value, dt.datetime):
            return self._coerce_time(value).date()
        if isinstance(value, dt.date):
            return value
        if isinstance(value, str):
            return dt.date.fromisoformat(value.strip())
        raise TypeError("day values must be date, datetime, or ISO-8601 date string")

    def _in_local_zone(self, value: dt.datetime) -> dt.datetime:
        if self._aware:
            assert self.tzinfo is not None
            if value.tzinfo is None:
                localize = getattr(self.tzinfo, "localize", None)
                if localize is not None:
                    try:
                        return localize(value)
                    except Exception:
                        try:
                            return localize(value, is_dst=False)
                        except Exception:
                            return localize(value, is_dst=True)
                return value.replace(tzinfo=self.tzinfo)
            return value.astimezone(self.tzinfo)

        if value.tzinfo is not None:
            return value.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return value

    def _local_day_start(self, day: dt.date) -> dt.datetime:
        return self._in_local_zone(dt.datetime.combine(day, dt.time.min))

    def _day_bounds_us(self, day: dt.date) -> tuple[int, int]:
        start_us = self._day_start_us(day)
        end_us = self._day_start_us(day + dt.timedelta(days=1))
        return start_us, end_us

    def _day_start_us(self, day: dt.date) -> int:
        return self._to_us(self._local_day_start(day))

    def _to_us(self, value: dt.datetime) -> int:
        return int(round(datetime_to_timestamp(value) * _MICROSECOND))

    def _from_us(self, ts_us: int) -> dt.datetime:
        return self._from_timestamp(ts_us / _MICROSECOND)

    def _from_timestamp(self, timestamp: float) -> dt.datetime:
        if self._aware:
            assert self.tzinfo is not None
            return dt.datetime.fromtimestamp(timestamp, tz=self.tzinfo)
        return dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).replace(tzinfo=None)

    def _coerce_range_value(self, value: RangeValue) -> dt.datetime:
        if isinstance(value, (dt.datetime, dt.date)):
            return self._coerce_time(value)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return self._from_timestamp(float(value))
        raise TypeError("range bounds must be datetime, date, or timestamp")

    def _range_bounds(self, start: RangeValue, stop: RangeValue, exclude_ends: bool):
        start_numeric = isinstance(start, (int, float)) and not isinstance(start, bool)
        stop_numeric = isinstance(stop, (int, float)) and not isinstance(stop, bool)
        if start_numeric != stop_numeric:
            raise CroniterBadTypeRangeError(
                f"The start and stop must be same type.  {type(start)} != {type(stop)}"
            )
        auto_ret = float if start_numeric else dt.datetime

        start_dt = self._coerce_range_value(start)
        stop_dt = self._coerce_range_value(stop)
        start_us = self._to_us(start_dt)
        stop_us = self._to_us(stop_dt)
        if not exclude_ends:
            if start_us <= stop_us:
                start_us -= 1
                stop_us += 1
            else:
                start_us += 1
                stop_us -= 1
        return auto_ret, start_us, stop_us

    def _output(self, entry: ManifestEntry, ret_type: type):
        if issubclass(ret_type, dt.datetime):
            return entry.time
        return datetime_to_timestamp(entry.time)


# Short aliases kept for discoverability in user code.
DayExclusion = ExcludeDayRule
TimeInclusion = IncludeTimeRule
