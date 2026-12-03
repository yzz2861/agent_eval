import datetime
from dataclasses import dataclass
from typing import Optional

from .croniter import DOW_ALPHAS, CroniterUnsupportedSyntaxError, croniter


UTC = datetime.timezone.utc
_WEEKDAY_NAMES = {value: key for key, value in DOW_ALPHAS.items()}


@dataclass(frozen=True)
class CronRuleSegment:
    start: datetime.datetime
    end: datetime.datetime
    expressions: tuple[str, ...]


@dataclass(frozen=True)
class CronTimezoneTranslation:
    source_expression: str
    source_timezone: datetime.tzinfo
    target_timezone: datetime.tzinfo
    window_start: datetime.datetime
    window_end: datetime.datetime
    segments: tuple[CronRuleSegment, ...]
    segment_boundary: Optional[tuple[datetime.datetime, datetime.datetime]]

    @property
    def requires_segmentation(self) -> bool:
        return len(self.segments) > 1

    @property
    def conflicting_dates(self) -> Optional[tuple[datetime.datetime, datetime.datetime]]:
        return self.segment_boundary

    @property
    def rule(self) -> Optional[str]:
        if len(self.segments) == 1 and len(self.segments[0].expressions) == 1:
            return self.segments[0].expressions[0]
        return None


def _as_aware(value: datetime.datetime, name: str) -> datetime.datetime:
    if not isinstance(value, datetime.datetime):
        raise TypeError(f"{name} must be a datetime.datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _validate_supported_expression(expression: str) -> bool:
    expanded, nth_weekday_of_month = croniter.expand(expression)
    if len(expanded) != 5:
        raise CroniterUnsupportedSyntaxError(
            "timezone conversion only supports five-field cron expressions"
        )

    fields = expression.split()
    if len(fields) != 5:
        raise CroniterUnsupportedSyntaxError(
            "timezone conversion only supports five-field cron expressions"
        )

    minute_field, hour_field, day_field, month_field, dow_field = fields
    if not (minute_field.isascii() and minute_field.isdigit()):
        raise CroniterUnsupportedSyntaxError(
            "timezone conversion only supports a fixed minute and hour"
        )
    if not (hour_field.isascii() and hour_field.isdigit()):
        raise CroniterUnsupportedSyntaxError(
            "timezone conversion only supports a fixed minute and hour"
        )

    minute = int(minute_field)
    hour = int(hour_field)
    if not 0 <= minute <= 59 or not 0 <= hour <= 23:
        raise CroniterUnsupportedSyntaxError("timezone conversion received an invalid fixed time")

    if day_field == "*" and month_field == "*" and dow_field == "*":
        return True

    if day_field == "*" and month_field == "*":
        if (
            "#" not in dow_field
            or "," in dow_field
            or dow_field.lower().startswith("l")
            or len(nth_weekday_of_month) != 1
        ):
            raise CroniterUnsupportedSyntaxError(
                "timezone conversion supports daily rules or one nth weekday rule"
            )
        weekday_name, nth_text = dow_field.split("#", 1)
        weekday_name = weekday_name.lower()
        if weekday_name not in DOW_ALPHAS or not nth_text.isdigit():
            raise CroniterUnsupportedSyntaxError(
                "timezone conversion supports one numeric nth weekday rule"
            )
        nth = int(nth_text)
        if not 1 <= nth <= 5:
            raise CroniterUnsupportedSyntaxError("nth weekday must be between 1 and 5")
        return False

    raise CroniterUnsupportedSyntaxError(
        "timezone conversion only supports daily rules or one nth weekday monthly rule"
    )


def _target_events(
    expression: str,
    source_timezone: datetime.tzinfo,
    target_timezone: datetime.tzinfo,
    window_start: datetime.datetime,
    window_end: datetime.datetime,
) -> tuple[datetime.datetime, ...]:
    search_start = window_start.astimezone(source_timezone) - datetime.timedelta(microseconds=1)
    iterator = croniter(expression, search_start, ret_type=datetime.datetime)
    events = []

    while True:
        source_event = iterator.get_next(datetime.datetime)
        target_event = source_event.astimezone(target_timezone)
        if target_event > window_end:
            break
        events.append(target_event)
        if len(events) > 100000:
            raise ValueError("timezone conversion window contains more than 100000 triggers")

    if not events:
        raise CroniterUnsupportedSyntaxError(
            "timezone conversion requires at least one trigger inside the window"
        )
    return tuple(events)


def _event_signature(is_daily: bool, event: datetime.datetime) -> tuple[int, ...]:
    if is_daily:
        return event.minute, event.hour
    weekday = (event.weekday() + 1) % 7
    nth = (event.day - 1) // 7 + 1
    return event.minute, event.hour, weekday, nth


def _format_list(values: list[int]) -> str:
    if len(values) == 1 and values[0] == -1:
        return "*"
    return ",".join(str(value) for value in values)


def _daily_expressions(
    start: datetime.datetime,
    end: datetime.datetime,
    hour: int,
    minute: int,
) -> tuple[str, ...]:
    expressions = []
    cursor = datetime.datetime(start.year, start.month, 1, tzinfo=start.tzinfo)
    end_month = datetime.datetime(end.year, end.month, 1, tzinfo=end.tzinfo)

    while cursor <= end_month:
        is_start_month = (cursor.year, cursor.month) == (start.year, start.month)
        is_end_month = (cursor.year, cursor.month) == (end.year, end.month)
        month_start = start.day if is_start_month else 1
        month_end = end.day if is_end_month else calendar_month_length(cursor.year, cursor.month)
        expression = f"{minute} {hour} {month_start}-{month_end} {cursor.month} *"
        if start.year != end.year:
            expression = f"{expression} 0 {cursor.year}"
        expressions.append(expression)
        if cursor.month == 12:
            cursor = cursor.replace(year=cursor.year + 1, month=1)
        else:
            cursor = cursor.replace(month=cursor.month + 1)

    return tuple(expressions)


def calendar_month_length(year: int, month: int) -> int:
    if month == 12:
        next_month = datetime.datetime(year + 1, 1, 1, tzinfo=UTC)
    else:
        next_month = datetime.datetime(year, month + 1, 1, tzinfo=UTC)
    return (next_month - datetime.timedelta(days=1)).day


def _monthly_expression(
    signature: tuple[int, ...],
    months: list[int],
    year: Optional[int] = None,
) -> str:
    minute, hour, weekday, nth = signature
    expression = f"{minute} {hour} * {_format_list(months)} {_WEEKDAY_NAMES[weekday]}#{nth}"
    if year is not None:
        expression = f"{expression} 0 {year}"
    return expression


def _build_segments(
    is_daily: bool,
    events: tuple[datetime.datetime, ...],
) -> tuple[tuple[CronRuleSegment, ...], Optional[tuple[datetime.datetime, datetime.datetime]]]:
    groups: list[list[datetime.datetime]] = []
    signatures: list[tuple[int, ...]] = []
    boundary = None

    for index, event in enumerate(events):
        signature = _event_signature(is_daily, event)
        if not groups or signature != signatures[-1]:
            if groups and boundary is None:
                boundary = (events[index - 1], event)
            groups.append([event])
            signatures.append(signature)
        else:
            groups[-1].append(event)

    segments = []
    for group, signature in zip(groups, signatures):
        start = group[0]
        end = group[-1]
        if is_daily:
            expressions = _daily_expressions(start, end, signature[1], signature[0])
        else:
            months_by_year: dict[int, list[int]] = {}
            for event in group:
                months_by_year.setdefault(event.year, [])
                if event.month not in months_by_year[event.year]:
                    months_by_year[event.year].append(event.month)
            include_year = start.year != end.year
            expressions = tuple(
                _monthly_expression(signature, months, year if include_year else None)
                for year, months in months_by_year.items()
            )
        segments.append(CronRuleSegment(start=start, end=end, expressions=expressions))

    return tuple(segments), boundary


def translate_cron_timezone(
    expression: str,
    source_timezone: datetime.tzinfo,
    window_start: datetime.datetime,
    window_end: datetime.datetime,
    target_timezone: Optional[datetime.tzinfo] = None,
) -> CronTimezoneTranslation:
    if not isinstance(expression, str):
        raise TypeError("expression must be a string")
    if not isinstance(source_timezone, datetime.tzinfo):
        raise TypeError("source_timezone must be a datetime.tzinfo")

    target_timezone = target_timezone or UTC
    if not isinstance(target_timezone, datetime.tzinfo):
        raise TypeError("target_timezone must be a datetime.tzinfo or None")

    window_start = _as_aware(window_start, "window_start")
    window_end = _as_aware(window_end, "window_end")
    if window_start > window_end:
        raise ValueError("window_start must be earlier than or equal to window_end")

    is_daily = _validate_supported_expression(expression)
    events = _target_events(
        expression,
        source_timezone,
        target_timezone,
        window_start,
        window_end,
    )
    segments, boundary = _build_segments(is_daily, events)

    return CronTimezoneTranslation(
        source_expression=expression,
        source_timezone=source_timezone,
        target_timezone=target_timezone,
        window_start=window_start,
        window_end=window_end,
        segments=segments,
        segment_boundary=boundary,
    )
