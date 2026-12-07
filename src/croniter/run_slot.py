from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from typing import Any, Generic, Mapping, Optional, TypeVar

from .croniter import UTC_DT, croniter

GlobalParamT = TypeVar("GlobalParamT")
DailyParamT = TypeVar("DailyParamT")


@dataclass(frozen=True)
class RunSlot(Generic[GlobalParamT, DailyParamT]):
    run_time: datetime
    task_number: int
    daily_task_number: int
    global_params: GlobalParamT
    daily_params: DailyParamT
    params: Any
    transition_source: Optional[str]
    global_segment_start: int
    daily_segment_start: int


class RunSlotResolver(Generic[GlobalParamT, DailyParamT]):
    """Resolve the parameter groups applicable to actual cron occurrences."""

    def __init__(
        self,
        cron_expression: str,
        global_params: Mapping[int, GlobalParamT],
        daily_params: Mapping[int, DailyParamT],
        *,
        start_time: Optional[datetime] = None,
        priority: str = "global",
        task_number_base: int = 0,
        daily_task_number_base: int = 1,
        **croniter_kwargs: Any,
    ) -> None:
        self.cron_expression = cron_expression
        self.priority = self._validate_priority(priority)
        self.task_number_base = self._validate_base(task_number_base, "task_number_base")
        self.daily_task_number_base = self._validate_base(
            daily_task_number_base, "daily_task_number_base"
        )
        self.global_params = self._validate_table(
            global_params, self.task_number_base, "global_params"
        )
        self.daily_params = self._validate_table(
            daily_params, self.daily_task_number_base, "daily_task_number_base"
        )
        self.start_time = start_time
        self.croniter_kwargs = croniter_kwargs

    def get_slot(
        self,
        when: datetime,
        *,
        direction: str = "current",
        duplicate_occurrence: str = "earliest",
        priority: Optional[str] = None,
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        occurrence = self._resolve_occurrence(when, direction, duplicate_occurrence)
        return self._build_slot(occurrence, self._validate_priority(priority or self.priority))

    def get_slot_for_task_number(
        self, task_number: int, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        if not isinstance(task_number, int) or isinstance(task_number, bool):
            raise TypeError("task_number must be an integer")
        if task_number < self.task_number_base:
            raise ValueError("task_number is before the configured task number base")

        cursor = self._new_iterator(self._default_start_time())
        occurrence = cursor.get_next(datetime)
        for _ in range(task_number - self.task_number_base):
            occurrence = cursor.get_next(datetime)
        return self._build_slot(occurrence, self._validate_priority(priority or self.priority))

    def get_slot_for_daily_occurrence(
        self, day: date, daily_task_number: int, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        if not isinstance(daily_task_number, int) or isinstance(daily_task_number, bool):
            raise TypeError("daily_task_number must be an integer")
        if daily_task_number < self.daily_task_number_base:
            raise ValueError("daily_task_number is before the configured daily task number base")

        local_day = day.date() if isinstance(day, datetime) else day
        start_time = self._default_start_time()
        tzinfo = start_time.tzinfo
        midnight = self._combine_local_time(local_day, time.min, tzinfo)
        cursor = self._new_iterator(midnight - timedelta(microseconds=1))
        occurrence = cursor.get_next(datetime)
        if occurrence.date() != local_day:
            raise ValueError(f"the cron expression has no occurrence on {local_day.isoformat()}")
        for _ in range(daily_task_number - self.daily_task_number_base):
            occurrence = cursor.get_next(datetime)
            if occurrence.date() != local_day:
                raise ValueError(
                    "daily_task_number is greater than the number of occurrences on "
                    f"{local_day.isoformat()}"
                )
        return self._build_slot(occurrence, self._validate_priority(priority or self.priority))

    def get_previous(
        self, when: datetime, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        return self.get_slot(when, direction="previous", priority=priority)

    def get_next(
        self, when: datetime, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        return self.get_slot(when, direction="next", priority=priority)

    def get_neighbors(
        self, when: datetime, *, priority: Optional[str] = None
    ) -> tuple[
        RunSlot[GlobalParamT, DailyParamT],
        RunSlot[GlobalParamT, DailyParamT],
        RunSlot[GlobalParamT, DailyParamT],
    ]:
        current = self.get_slot(when, priority=priority)
        previous = self.get_strict_previous(current.run_time, priority=priority)
        following = self.get_strict_next(current.run_time, priority=priority)
        return previous, current, following

    def get_strict_previous(
        self, when: datetime, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        occurrence = self._new_iterator(when).get_prev(datetime)
        return self._build_slot(occurrence, self._validate_priority(priority or self.priority))

    def get_strict_next(
        self, when: datetime, *, priority: Optional[str] = None
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        occurrence = self._new_iterator(when).get_next(datetime)
        return self._build_slot(occurrence, self._validate_priority(priority or self.priority))

    def _resolve_occurrence(
        self, when: datetime, direction: str, duplicate_occurrence: str
    ) -> datetime:
        self._validate_datetime(when)
        if direction not in {"current", "next", "previous", "nearest"}:
            raise ValueError("direction must be one of: current, next, previous, nearest")
        if duplicate_occurrence not in {"earliest", "latest"}:
            raise ValueError("duplicate_occurrence must be 'earliest' or 'latest'")

        if direction == "next":
            return self._new_iterator(when).get_next(datetime)
        if direction == "previous":
            return self._new_iterator(when).get_prev(datetime)

        first = self._find_occurrence_at_wall_clock(when - timedelta(microseconds=1), when)
        if direction == "current":
            if first is None:
                raise LookupError("the supplied datetime is not an actual cron occurrence")
            second = self._new_iterator(first).get_next(datetime)
            if when.fold and self._same_wall_clock(second, when):
                return second
            if duplicate_occurrence == "latest" and self._same_wall_clock(second, when):
                return second
            return first

        previous = self._new_iterator(when).get_prev(datetime)
        following = self._new_iterator(when).get_next(datetime)
        previous_distance = abs((when - previous).total_seconds())
        following_distance = abs((following - when).total_seconds())
        return previous if previous_distance < following_distance else following

    def _find_occurrence_at_wall_clock(
        self, start: datetime, wall_clock: datetime
    ) -> Optional[datetime]:
        cursor = self._new_iterator(start)
        while True:
            occurrence = cursor.get_next(datetime)
            if self._same_wall_clock(occurrence, wall_clock):
                return occurrence
            if occurrence.replace(tzinfo=None) > wall_clock.replace(tzinfo=None):
                return None
            if occurrence.date() > wall_clock.date():
                return None

    def _build_slot(
        self, target: datetime, priority: str
    ) -> RunSlot[GlobalParamT, DailyParamT]:
        start_time = self._start_time_for(target)
        if self._timestamp(target) < self._timestamp(start_time):
            raise LookupError("the supplied datetime is before the resolver start time")
        cursor = self._new_iterator(start_time)
        occurrence = cursor.get_next(datetime)
        task_number = self.task_number_base
        daily_task_number = self.daily_task_number_base
        previous_global_start: Optional[int] = self._segment_start(
            self.global_params, task_number
        )
        previous_daily_start: Optional[int] = self._segment_start(
            self.daily_params, daily_task_number
        )
        selected_source: Optional[str] = None

        while True:
            global_start = self._segment_start(self.global_params, task_number)
            daily_start = self._segment_start(self.daily_params, daily_task_number)
            global_changed = previous_global_start != global_start
            daily_changed = previous_daily_start != daily_start
            transition_source = self._transition_source(
                global_changed, daily_changed, priority
            )
            global_params = self.global_params[global_start]
            daily_params = self.daily_params[daily_start]
            if self._same_instant(occurrence, target):
                if transition_source == "daily":
                    params = daily_params
                elif transition_source == "global":
                    params = global_params
                else:
                    params = (
                        daily_params if selected_source == "daily" else global_params
                    )
                return RunSlot(
                    occurrence,
                    task_number,
                    daily_task_number,
                    global_params,
                    daily_params,
                    params,
                    transition_source,
                    global_start,
                    daily_start,
                )
            if self._timestamp(occurrence) > self._timestamp(target):
                raise LookupError("the supplied datetime is before the resolver start time")

            if transition_source is not None:
                selected_source = transition_source
            previous_global_start = global_start
            previous_daily_start = daily_start
            following = cursor.get_next(datetime)
            task_number += 1
            if following.date() == occurrence.date():
                daily_task_number += 1
            else:
                daily_task_number = self.daily_task_number_base
            occurrence = following

    def _new_iterator(self, when: datetime) -> croniter:
        return croniter(
            self.cron_expression,
            when,
            ret_type=datetime,
            **self.croniter_kwargs,
        )

    def _validate_datetime(self, when: datetime) -> None:
        if not isinstance(when, datetime):
            raise TypeError("when must be a datetime instance")
        start_is_aware = self.start_time is not None and self.start_time.tzinfo is not None
        query_is_aware = when.tzinfo is not None
        if self.start_time is not None and start_is_aware != query_is_aware:
            raise TypeError("aware and naive datetimes cannot be mixed")

    def _start_time_for(self, when: datetime) -> datetime:
        if self.start_time is not None:
            return self.start_time
        return self._default_start_time(when.tzinfo)

    def _default_start_time(self, tzinfo: Any = None) -> datetime:
        epoch = datetime(1970, 1, 1)
        if self.start_time is not None:
            return self.start_time
        if tzinfo is None:
            return epoch
        return self._combine_local_time(epoch.date(), epoch.time(), tzinfo)

    @staticmethod
    def _combine_local_time(local_day: date, local_time: time, tzinfo: Any) -> datetime:
        midnight = datetime.combine(local_day, local_time)
        localize = getattr(tzinfo, "localize", None)
        if localize is not None:
            return localize(midnight)
        return midnight.replace(tzinfo=tzinfo)

    @staticmethod
    def _same_wall_clock(left: datetime, right: datetime) -> bool:
        return left.replace(tzinfo=None) == right.replace(tzinfo=None)

    @staticmethod
    def _same_instant(left: datetime, right: datetime) -> bool:
        if left.tzinfo is None or right.tzinfo is None:
            return left == right
        return left.astimezone(UTC_DT) == right.astimezone(UTC_DT)

    @staticmethod
    def _timestamp(value: datetime) -> float:
        if value.tzinfo is None:
            return value.timestamp()
        return value.astimezone(UTC_DT).timestamp()

    @staticmethod
    def _transition_source(
        global_changed: bool, daily_changed: bool, priority: str
    ) -> Optional[str]:
        if global_changed and daily_changed:
            return priority
        if global_changed:
            return "global"
        if daily_changed:
            return "daily"
        return None

    @staticmethod
    def _segment_start(table: Mapping[int, Any], index: int) -> int:
        return max(start for start in table if start <= index)

    @staticmethod
    def _validate_priority(priority: str) -> str:
        if priority not in {"global", "daily"}:
            raise ValueError("priority must be 'global' or 'daily'")
        return priority

    @staticmethod
    def _validate_base(value: int, name: str) -> int:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"{name} must be an integer")
        if value < 0:
            raise ValueError(f"{name} must be >= 0")
        return value

    @staticmethod
    def _validate_table(
        table: Mapping[int, Any], base: int, name: str
    ) -> Mapping[int, Any]:
        if not isinstance(table, Mapping):
            raise TypeError(f"{name} must be a mapping of segment start to parameters")
        for start in table:
            if not isinstance(start, int) or isinstance(start, bool):
                raise TypeError(f"{name} segment starts must be integers")
            if start < base:
                raise ValueError(f"{name} has a segment starting before its numbering base")
        if base not in table:
            raise ValueError(f"{name} must define a segment starting at its numbering base")
        return dict(table)


__all__ = ["RunSlot", "RunSlotResolver"]
