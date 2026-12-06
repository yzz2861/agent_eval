from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from typing import Literal, Optional

from .croniter import croniter_range

ScheduleSide = Literal["sample", "calibration"]
Month = tuple[int, int]


@dataclass(frozen=True)
class CronSchedule:
    expression: str
    timezone: tzinfo
    day_or: bool = True
    second_at_beginning: bool = False


@dataclass(frozen=True)
class ScheduledOccurrence:
    schedule: CronSchedule
    when: datetime
    ordinal: int
    month: Month


@dataclass(frozen=True)
class OccurrencePair:
    ordinal: int
    month: Month
    sample: ScheduledOccurrence
    calibration: ScheduledOccurrence


@dataclass(frozen=True)
class UnpairedOccurrence:
    side: ScheduleSide
    occurrence: ScheduledOccurrence
    reason: str


@dataclass(frozen=True)
class MonthlyOccurrencePairing:
    month: Month
    sample_occurrences: tuple[ScheduledOccurrence, ...]
    calibration_occurrences: tuple[ScheduledOccurrence, ...]
    pairs: tuple[OccurrencePair, ...]
    unpaired: tuple[UnpairedOccurrence, ...]

    def lookup_occurrence(self, when: datetime) -> OccurrencePair | UnpairedOccurrence:
        for pair in self.pairs:
            if pair.sample.when == when or pair.calibration.when == when:
                return pair
        for unpaired in self.unpaired:
            if unpaired.occurrence.when == when:
                return unpaired
        raise KeyError(when)

    def lookup_ordinal(self, ordinal: int) -> OccurrencePair | UnpairedOccurrence:
        for pair in self.pairs:
            if pair.ordinal == ordinal:
                return pair
        for unpaired in self.unpaired:
            if unpaired.occurrence.ordinal == ordinal:
                return unpaired
        raise KeyError((self.month, ordinal))


@dataclass(frozen=True)
class ScheduleOccurrencePairing:
    month_timezone: tzinfo
    hot_zone_window: Optional[tuple[datetime, datetime]]
    months: tuple[MonthlyOccurrencePairing, ...]
    _occurrence_index: dict[datetime, OccurrencePair | UnpairedOccurrence] = field(
        repr=False, compare=False
    )

    def lookup_occurrence(self, when: datetime) -> OccurrencePair | UnpairedOccurrence:
        try:
            return self._occurrence_index[when]
        except KeyError:
            raise KeyError(when) from None

    def lookup_ordinal(
        self, month: Month, ordinal: int
    ) -> OccurrencePair | UnpairedOccurrence:
        for monthly in self.months:
            if monthly.month == month:
                return monthly.lookup_ordinal(ordinal)
        raise KeyError((month, ordinal))

    @property
    def pairs(self) -> tuple[OccurrencePair, ...]:
        return tuple(pair for month in self.months for pair in month.pairs)

    @property
    def unpaired_occurrences(self) -> tuple[UnpairedOccurrence, ...]:
        return tuple(unpaired for month in self.months for unpaired in month.unpaired)


def pair_sampling_and_calibration(
    sampling_schedule: CronSchedule,
    calibration_schedule: CronSchedule,
    start_month: Month,
    end_month: Optional[Month] = None,
    month_timezone: Optional[tzinfo] = None,
    hot_zone_window: Optional[tuple[datetime, datetime]] = None,
) -> ScheduleOccurrencePairing:
    """Pair same-order cron matches from a sampling and calibration schedule."""
    _validate_schedule(sampling_schedule, "sampling_schedule")
    _validate_schedule(calibration_schedule, "calibration_schedule")
    _validate_month(start_month, "start_month")
    if end_month is None:
        end_month = start_month
    _validate_month(end_month, "end_month")
    if start_month > end_month:
        raise ValueError("end_month must not be before start_month")
    if month_timezone is None:
        if sampling_schedule.timezone != calibration_schedule.timezone:
            raise ValueError(
                "month_timezone is required when the two schedules use different timezones"
            )
        month_timezone = sampling_schedule.timezone
    elif not isinstance(month_timezone, tzinfo):
        raise TypeError("month_timezone must be a datetime.tzinfo instance")
    if hot_zone_window is not None:
        _validate_hot_zone_window(hot_zone_window)

    months: list[MonthlyOccurrencePairing] = []
    current_month = start_month
    while current_month <= end_month:
        months.append(
            _pair_month(
                current_month,
                month_timezone,
                sampling_schedule,
                calibration_schedule,
                hot_zone_window,
            )
        )
        current_month = _add_months(current_month, 1)

    occurrence_index: dict[datetime, OccurrencePair | UnpairedOccurrence] = {}
    for monthly in months:
        for pair in monthly.pairs:
            occurrence_index[pair.sample.when] = pair
            occurrence_index[pair.calibration.when] = pair
        for unpaired in monthly.unpaired:
            occurrence_index[unpaired.occurrence.when] = unpaired

    return ScheduleOccurrencePairing(
        month_timezone=month_timezone,
        hot_zone_window=hot_zone_window,
        months=tuple(months),
        _occurrence_index=occurrence_index,
    )


def _pair_month(
    month: Month,
    month_timezone: tzinfo,
    sampling_schedule: CronSchedule,
    calibration_schedule: CronSchedule,
    hot_zone_window: Optional[tuple[datetime, datetime]],
) -> MonthlyOccurrencePairing:
    reference_start = _localize(month_timezone, month[0], month[1], 1)
    next_month = _add_months(month, 1)
    reference_end = _localize(month_timezone, next_month[0], next_month[1], 1)

    samples = _occurrences_in_month(
        sampling_schedule, month, reference_start, reference_end, hot_zone_window
    )
    calibrations = _occurrences_in_month(
        calibration_schedule, month, reference_start, reference_end, hot_zone_window
    )

    samples_by_ordinal = {occurrence.ordinal: occurrence for occurrence in samples}
    calibrations_by_ordinal = {occurrence.ordinal: occurrence for occurrence in calibrations}
    ordinals = sorted(set(samples_by_ordinal).union(calibrations_by_ordinal))

    pairs: list[OccurrencePair] = []
    unpaired: list[UnpairedOccurrence] = []
    for ordinal in ordinals:
        sample = samples_by_ordinal.get(ordinal)
        calibration = calibrations_by_ordinal.get(ordinal)
        if sample is not None and calibration is not None:
            pairs.append(
                OccurrencePair(
                    ordinal=ordinal,
                    month=month,
                    sample=sample,
                    calibration=calibration,
                )
            )
        elif sample is not None:
            reason = _unpaired_reason("calibration", hot_zone_window)
            unpaired.append(
                UnpairedOccurrence(
                    side="sample",
                    occurrence=sample,
                    reason=reason,
                )
            )
        else:
            reason = _unpaired_reason("sampling", hot_zone_window)
            unpaired.append(
                UnpairedOccurrence(
                    side="calibration",
                    occurrence=calibration,
                    reason=reason,
                )
            )

    return MonthlyOccurrencePairing(
        month=month,
        sample_occurrences=tuple(samples),
        calibration_occurrences=tuple(calibrations),
        pairs=tuple(pairs),
        unpaired=tuple(unpaired),
    )


def _occurrences_in_month(
    schedule: CronSchedule,
    month: Month,
    reference_start: datetime,
    reference_end: datetime,
    hot_zone_window: Optional[tuple[datetime, datetime]],
) -> list[ScheduledOccurrence]:
    start = reference_start.astimezone(schedule.timezone)
    end = reference_end.astimezone(schedule.timezone)
    matches = croniter_range(
        start,
        end,
        schedule.expression,
        day_or=schedule.day_or,
        exclude_ends=True,
        second_at_beginning=schedule.second_at_beginning,
    )
    occurrences: list[ScheduledOccurrence] = []
    for ordinal, when in enumerate(matches, start=1):
        if hot_zone_window is not None and not (
            hot_zone_window[0] <= when <= hot_zone_window[1]
        ):
            continue
        occurrences.append(
            ScheduledOccurrence(schedule=schedule, when=when, ordinal=ordinal, month=month)
        )
    return occurrences


def _validate_schedule(schedule: CronSchedule, name: str) -> None:
    if not isinstance(schedule, CronSchedule):
        raise TypeError(f"{name} must be a CronSchedule")
    if not isinstance(schedule.timezone, tzinfo):
        raise TypeError(f"{name}.timezone must be a datetime.tzinfo instance")


def _unpaired_reason(missing_side: ScheduleSide, hot_zone_window) -> str:
    if hot_zone_window is None:
        return f"no {missing_side} occurrence with the same monthly ordinal"
    return (
        f"no {missing_side} occurrence with the same monthly ordinal "
        "inside the hot-zone window"
    )


def _validate_month(value: Month, name: str) -> None:
    if (
        not isinstance(value, tuple)
        or len(value) != 2
        or not isinstance(value[0], int)
        or not isinstance(value[1], int)
        or not 1 <= value[1] <= 12
    ):
        raise ValueError(f"{name} must be a (year, month) tuple with a month from 1 to 12")


def _validate_hot_zone_window(window: tuple[datetime, datetime]) -> None:
    if (
        not isinstance(window, tuple)
        or len(window) != 2
        or not all(isinstance(value, datetime) for value in window)
    ):
        raise TypeError("hot_zone_window must be a tuple of two timezone-aware datetimes")
    start, end = window
    if (
        start.tzinfo is None
        or end.tzinfo is None
        or start.utcoffset() is None
        or end.utcoffset() is None
    ):
        raise ValueError("hot_zone_window datetimes must be timezone-aware")
    if start > end:
        raise ValueError("hot_zone_window start must not be after its end")


def _localize(timezone: tzinfo, year: int, month: int, day: int) -> datetime:
    naive = datetime(year, month, day)
    localize = getattr(timezone, "localize", None)
    if localize is not None:
        return localize(naive)
    return naive.replace(tzinfo=timezone)


def _add_months(month: Month, amount: int) -> Month:
    total = month[0] * 12 + month[1] - 1 + amount
    return total // 12, total % 12 + 1
