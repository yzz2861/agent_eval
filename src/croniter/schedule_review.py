"""Bounded offline review of cron schedules against machine capacity.

The entry point turns every cron expression into the real fire instants
produced by the croniter.croniter iterator, pairs each fire with the task's
agreed maximum runtime, and sweeps the resulting occupancy intervals.

All interval arithmetic is performed on absolute UTC instants. This keeps
the two tricky acceptance scenarios exact:

* tasks that cross midnight keep their full agreed duration instead of being
  clipped to the local calendar day;
* the two local occurrences emitted for a DST fall-back (the repeated local
  wall clock) stay distinct and each instance releases the machine at its own
  true end instant (fire_utc + max_runtime), never at a wall-clock addition
  that ignores the offset change.

Public entry points:

* review_schedule -- programmatic API taking TaskSpec objects;
* review_config -- build a report from a JSON-compatible mapping;
* review_file -- load a JSON config file and review it;
* main -- command line interface (python -m croniter.schedule_review).

The JSON config schema is documented in examples/schedule_review/README.rst
and in the README.rst section 'Offline schedule review'.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Mapping, Sequence

from .croniter import CroniterError, croniter

UTC = timezone.utc
SCHEMA_VERSION = "croniter.schedule_review/v1"

# Safety valve for a misconfigured window/expression pair. The review is
# bounded by the requested window, but this keeps a pathological input from
# spinning forever in a calling process.
MAX_INSTANCES_PER_TASK = 1_000_000


class ScheduleReviewError(ValueError):
    """Base class for schedule review errors."""


class ConfigError(ScheduleReviewError):
    """The review configuration is missing or invalid."""


_DURATION_UNITS: dict[str, int] = {
    "s": 1,
    "sec": 1,
    "secs": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "mins": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "d": 86400,
    "day": 86400,
    "days": 86400,
}

_COMPOUND_PART_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([A-Za-z]+)")
_ISO_DURATION_RE = re.compile(
    r"^P(?:(\d+(?:\.\d+)?)D)?(?:T(?:(\d+(?:\.\d+)?)H)?"
    r"(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)S)?)?$",
    re.IGNORECASE,
)
_OFFSET_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def parse_duration(value: Any) -> float:
    """Parse a maximum runtime into seconds.

    Accepted forms: numbers (3600) interpreted as seconds; unit strings
    like '90s', '30m', '2h', '1d'; compound strings like '1h30m' or
    '2 h 15 min 30 s'; and ISO 8601 durations like 'PT1H30M' or 'P1D'.
    """
    if isinstance(value, bool):
        raise ConfigError(f"invalid duration {value!r}: boolean is not a duration")
    if isinstance(value, (int, float)):
        seconds = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ConfigError("duration must not be empty")
        if text.upper().startswith("P"):
            match = _ISO_DURATION_RE.match(text)
            if match is None:
                raise ConfigError(f"unsupported ISO duration {value!r}")
            days, hours, minutes, seconds_part = match.groups()
            seconds = (
                float(days or 0) * 86400
                + float(hours or 0) * 3600
                + float(minutes or 0) * 60
                + float(seconds_part or 0)
            )
        else:
            compact = re.sub(r"\s+", "", text).lower()
            parts = _COMPOUND_PART_RE.findall(text)
            rebuilt = "".join(f"{amount}{unit.lower()}" for amount, unit in parts)
            if parts and rebuilt == compact:
                seconds = 0.0
                for amount, unit in parts:
                    multiplier = _DURATION_UNITS.get(unit.lower())
                    if multiplier is None:
                        raise ConfigError(f"unknown duration unit {unit!r} in {value!r}")
                    seconds += float(amount) * multiplier
            else:
                try:
                    seconds = float(text)
                except ValueError as exc:
                    raise ConfigError(f"unsupported duration {value!r}") from exc
    else:
        raise ConfigError(f"unsupported duration value {value!r}")

    if seconds <= 0:
        raise ConfigError(f"max runtime must be positive, got {value!r}")
    return seconds


def resolve_timezone(spec: Any) -> tzinfo:
    """Resolve an IANA zone name, fixed offset, tzinfo or None (UTC)."""
    if spec is None:
        return UTC
    if isinstance(spec, tzinfo):
        return spec
    if not isinstance(spec, str):
        raise ConfigError(f"timezone must be a string or tzinfo, got {type(spec).__name__}")
    name = spec.strip()
    if name in ("UTC", "Z", "Etc/UTC", "GMT"):
        return UTC
    offset_match = _OFFSET_RE.match(name.removeprefix("UTC").removeprefix("GMT"))
    if offset_match is not None:
        sign, hours, minutes = offset_match.groups()
        offset = timedelta(hours=int(hours), minutes=int(minutes))
        return timezone(offset if sign == "+" else -offset)
    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        try:
            return ZoneInfo(name)
        except ZoneInfoNotFoundError:
            pass
    except ImportError:  # pragma: no cover - Python 3.9 always has zoneinfo
        pass
    try:
        import pytz

        return pytz.timezone(name)
    except Exception as exc:  # pytz missing or unknown zone
        raise ConfigError(f"unknown timezone {spec!r}") from exc


def timezone_name(tz: tzinfo, fallback: str | None = None) -> str:
    """Best-effort stable name for a resolved timezone."""
    key = getattr(tz, "key", None)
    if isinstance(key, str):
        return key
    zone = getattr(tz, "zone", None)
    if isinstance(zone, str):
        return zone
    if fallback:
        return fallback
    return "UTC"


def parse_datetime(value: Any, tz: tzinfo | None = None, *, field_name: str = "time") -> datetime:
    """Parse an ISO-8601 datetime (or epoch number) into an aware datetime.

    Naive values are interpreted in tz (default UTC).
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, bool):
        raise ConfigError(f"{field_name} must be a datetime string, got {value!r}")
    elif isinstance(value, (int, float)):
        parsed = datetime.fromtimestamp(float(value), UTC)
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ConfigError(f"{field_name} must be an ISO-8601 datetime, got {value!r}") from exc
    else:
        raise ConfigError(f"{field_name} has unsupported type {type(value).__name__}")

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz or UTC)
    return parsed


def to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ConfigError("datetime must be timezone-aware for schedule review")
    return value.astimezone(UTC)


def iso_utc(value: datetime) -> str:
    return to_utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_in_zone(value: datetime, tz: tzinfo) -> str:
    return to_utc(value).astimezone(tz).isoformat()


@dataclass(frozen=True)
class TaskSpec:
    """One cron business configured on the reviewed machine."""

    id: str
    cron: str
    max_runtime_seconds: float
    timezone: tzinfo = UTC
    timezone_label: str | None = None
    name: str | None = None

    @classmethod
    def from_dict(
        cls, data: Mapping[str, Any], *, default_timezone: tzinfo = UTC, index: int = 0
    ) -> TaskSpec:
        if not isinstance(data, Mapping):
            raise ConfigError(f"task #{index + 1} must be an object, got {type(data).__name__}")

        task_id = data.get("id") or data.get("task_id") or data.get("name") or f"task-{index + 1}"
        task_id = str(task_id)
        cron_expr = (
            data.get("cron") or data.get("expression") or data.get("schedule") or data.get("expr")
        )
        if not cron_expr or not isinstance(cron_expr, str):
            raise ConfigError(f"task {task_id!r} is missing a cron expression")

        runtime_value = data.get("max_runtime")
        if runtime_value is None:
            runtime_value = data.get(
                "max_runtime_seconds",
                data.get("runtime", data.get("duration", data.get("max_duration"))),
            )
        if runtime_value is None:
            raise ConfigError(f"task {task_id!r} is missing max_runtime")
        max_runtime = parse_duration(runtime_value)

        tz_spec = data.get("timezone") or data.get("tz") or data.get("zone")
        task_tz = resolve_timezone(tz_spec) if tz_spec is not None else default_timezone
        label = str(tz_spec) if tz_spec is not None else timezone_name(default_timezone)
        name = data.get("name") or data.get("title") or data.get("business")

        return cls(
            id=task_id,
            cron=cron_expr.strip(),
            max_runtime_seconds=max_runtime,
            timezone=task_tz,
            timezone_label=label,
            name=str(name) if name is not None else None,
        )


@dataclass
class Instance:
    """A single raw cron trigger and its derived occupancy interval."""

    instance_id: str
    task_id: str
    task_name: str | None
    cron: str
    timezone: str
    scheduled_local: str
    local_wall: str
    fold: int
    utc_offset_seconds: int
    started_at_utc: str
    started_at_local: str
    max_runtime_seconds: float
    ended_at_utc: str
    ended_at_local: str
    crosses_midnight: bool
    dst_repeated: bool = False
    cutoff_status: str = "running"
    reason: str | None = None
    reason_codes: list[str] = field(default_factory=list)


@dataclass
class LoadPoint:
    """Concurrency observed at one load-change instant."""

    at_utc: str
    at_local: str
    concurrency: int
    net_change: int = 0


@dataclass
class OverloadInfo:
    at_utc: str
    at_local: str
    capacity: int
    concurrency: int
    involved_instance_ids: list[str]
    newly_started_instance_ids: list[str]
    already_running_instance_ids: list[str]
    involved_instances: list[Instance]


@dataclass
class StillRunning:
    instance: Instance
    reason_code: str
    reason: str
    seconds_beyond_cutoff: float


@dataclass
class ReviewReport:
    """Complete bounded schedule review result."""

    schema: str
    generated_at_utc: str
    window_start_utc: str
    window_end_utc: str
    window_start_local: str
    window_end_local: str
    default_timezone: str
    cutoff_utc: str
    cutoff_local: str
    capacity: int | None
    task_count: int
    instance_count: int
    peak_concurrency: int
    peak_at_utc: str | None
    peak_at_local: str | None
    overloaded: bool
    first_overload: OverloadInfo | None
    load_timeline: list[LoadPoint]
    instances: list[Instance]
    still_running: list[StillRunning]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def to_text(self) -> str:
        return render_text_report(self)


@dataclass
class _Occurrence:
    """Internal enumerated raw trigger with absolute interval bounds."""

    task: TaskSpec
    trigger: datetime
    start_utc: datetime
    end_utc: datetime

    @property
    def instance_id(self) -> str:
        return f"{self.task.id}@{self.start_utc.strftime('%Y%m%dT%H%M%SZ')}"


def _extract_capacity(config: Mapping[str, Any]) -> int | None:
    keys = (
        "capacity",
        "max_concurrency",
        "concurrency_limit",
        "max_running",
        "max_concurrent_jobs",
        "concurrency",
        "worker_count",
        "machine_capacity",
        "max_parallel",
        "slots",
        "machine_slots",
        "limit",
    )
    candidates = [config[key] for key in keys if config.get(key) is not None]
    for nested_key in ("machine", "host", "resources", "constraints"):
        nested = config.get(nested_key)
        if isinstance(nested, Mapping):
            for key in keys:
                if nested.get(key) is not None:
                    candidates.append(nested[key])
    if not candidates:
        return None
    value = candidates[0]
    if isinstance(value, bool):
        raise ConfigError(f"capacity must be a positive integer, got {value!r}")
    if isinstance(value, int):
        capacity = value
    elif isinstance(value, float) and value.is_integer():
        capacity = int(value)
    elif isinstance(value, str) and value.strip().isdigit():
        capacity = int(value.strip())
    else:
        raise ConfigError(f"capacity must be a positive integer, got {value!r}")
    if capacity < 0:
        raise ConfigError(f"capacity must be >= 0, got {capacity}")
    return capacity


def _extract_window(
    config: Mapping[str, Any], default_tz: tzinfo
) -> tuple[datetime, datetime, tzinfo]:
    window = config.get("window")
    window_mapping = window if isinstance(window, Mapping) else {}
    tz_spec = (
        config.get("timezone")
        or config.get("tz")
        or config.get("zone")
        or window_mapping.get("timezone")
        or window_mapping.get("tz")
        or window_mapping.get("zone")
    )
    zone = resolve_timezone(tz_spec) if tz_spec is not None else default_tz

    start_value = config.get("start")
    if start_value is None:
        start_value = config.get(
            "window_start",
            config.get("start_time", config.get("begin", config.get("from"))),
        )
    end_value = config.get("end")
    if end_value is None:
        end_value = config.get(
            "window_end",
            config.get(
                "end_time",
                config.get("finish", config.get("to", config.get("until"))),
            ),
        )
    if isinstance(window_mapping, Mapping):
        start_value = (
            start_value
            or window_mapping.get("start")
            or window_mapping.get("start_time")
            or window_mapping.get("begin")
            or window_mapping.get("from")
        )
        end_value = (
            end_value
            or window_mapping.get("end")
            or window_mapping.get("end_time")
            or window_mapping.get("finish")
            or window_mapping.get("to")
            or window_mapping.get("until")
        )
    if start_value is None or end_value is None:
        raise ConfigError("review window requires 'start' and 'end' (or a 'window' object)")

    start = parse_datetime(start_value, zone, field_name="window.start")
    end = parse_datetime(end_value, zone, field_name="window.end")
    start_utc, end_utc = to_utc(start), to_utc(end)
    if end_utc <= start_utc:
        raise ConfigError("review window end must be strictly after start")
    return start_utc, end_utc, zone


def _extract_tasks(config: Mapping[str, Any], default_tz: tzinfo) -> list[TaskSpec]:
    raw_tasks = config.get(
        "tasks",
        config.get(
            "jobs",
            config.get(
                "crons",
                config.get(
                    "services",
                    config.get("cron_jobs", config.get("entries", config.get("items"))),
                ),
            ),
        ),
    )
    if raw_tasks is None:
        raise ConfigError("config must contain a 'tasks' list (or 'jobs'/'crons')")
    if isinstance(raw_tasks, Mapping):
        raw_list = [
            dict(data, id=key) if isinstance(data, Mapping) else {"id": key, "cron": data}
            for key, data in raw_tasks.items()
        ]
    elif isinstance(raw_tasks, Sequence) and not isinstance(raw_tasks, (str, bytes)):
        raw_list = list(raw_tasks)
    else:
        raise ConfigError("'tasks' must be a list of task objects")
    if not raw_list:
        raise ConfigError("at least one task is required")
    tasks = [
        TaskSpec.from_dict(item, default_timezone=default_tz, index=index)
        for index, item in enumerate(raw_list)
    ]
    ids = [task.id for task in tasks]
    duplicates = sorted({tid for tid in ids if ids.count(tid) > 1})
    if duplicates:
        raise ConfigError(f"duplicate task ids: {', '.join(duplicates)}")
    return tasks


def _enumerate_occurrences(
    task: TaskSpec,
    window_start_utc: datetime,
    upper_utc: datetime,
) -> list[_Occurrence]:
    """Enumerate croniter fires that can touch the review window.

    The per-task lookback equals the task's maximum runtime so every instance
    already running at the window start is included. A small seed margin
    covers croniter's minute/second forward offset.
    """
    runtime = timedelta(seconds=task.max_runtime_seconds)
    lookback_start = window_start_utc - runtime
    seed_utc = lookback_start - timedelta(minutes=2)
    seed_local = seed_utc.astimezone(task.timezone)

    try:
        iterator = croniter(task.cron, seed_local)
    except CroniterError as exc:
        raise ConfigError(
            f"task {task.id!r} has invalid cron expression {task.cron!r}: {exc}"
        ) from exc

    occurrences: list[_Occurrence] = []
    while True:
        try:
            trigger = iterator.get_next(datetime)
        except CroniterError as exc:
            raise ConfigError(
                f"task {task.id!r} cron iteration failed for {task.cron!r}: {exc}"
            ) from exc
        start_utc = to_utc(trigger)
        if start_utc > upper_utc:
            break
        occurrences.append(
            _Occurrence(
                task=task,
                trigger=trigger,
                start_utc=start_utc,
                # Real elapsed duration on the absolute timeline; adding the
                # timedelta to a UTC instant is DST-proof.
                end_utc=start_utc + runtime,
            )
        )
        if len(occurrences) >= MAX_INSTANCES_PER_TASK:
            raise ConfigError(
                f"task {task.id!r} exceeded {MAX_INSTANCES_PER_TASK} instances; "
                "narrow the review window or check the cron expression"
            )
    return occurrences


def _load_at(moment: datetime, occurrences: Sequence[_Occurrence]) -> int:
    """Point-in-time occupancy with half-open intervals [start, end)."""
    return sum(1 for occ in occurrences if occ.start_utc <= moment < occ.end_utc)


def _format_duration(seconds: float) -> str:
    total = int(round(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}天")
    if hours:
        parts.append(f"{hours}小时")
    if minutes:
        parts.append(f"{minutes}分")
    if secs or not parts:
        parts.append(f"{secs}秒")
    return "".join(parts)


def _build_instance(
    occ: _Occurrence,
    *,
    cutoff_utc: datetime,
    repeated_walls: set[tuple[str, str]],
) -> Instance:
    task = occ.task
    trigger = occ.trigger
    end_local = occ.end_utc.astimezone(task.timezone)
    local_wall = trigger.strftime("%Y-%m-%d %H:%M:%S")
    offset = trigger.utcoffset()
    if occ.start_utc <= cutoff_utc < occ.end_utc:
        status = "running"
    elif occ.start_utc > cutoff_utc:
        status = "upcoming"
    else:
        status = "finished"
    return Instance(
        instance_id=occ.instance_id,
        task_id=task.id,
        task_name=task.name,
        cron=task.cron,
        timezone=timezone_name(task.timezone, task.timezone_label),
        scheduled_local=trigger.isoformat(),
        local_wall=local_wall,
        fold=int(getattr(trigger, "fold", 0) or 0),
        utc_offset_seconds=int(offset.total_seconds()) if offset is not None else 0,
        started_at_utc=iso_utc(occ.start_utc),
        started_at_local=occ.start_utc.astimezone(task.timezone).isoformat(),
        max_runtime_seconds=task.max_runtime_seconds,
        ended_at_utc=iso_utc(occ.end_utc),
        ended_at_local=end_local.isoformat(),
        crosses_midnight=trigger.date() != end_local.date(),
        dst_repeated=(task.id, local_wall) in repeated_walls,
        cutoff_status=status,
    )


def _build_reason(inst: Instance, cutoff_utc: datetime) -> tuple[str, list[str], float]:
    end_utc = datetime.strptime(inst.ended_at_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    beyond = (end_utc - cutoff_utc).total_seconds()
    codes = ["extends_beyond_cutoff"]
    cutoff_local = iso_in_zone(cutoff_utc, resolve_timezone(inst.timezone))
    clauses = [
        f"任务 {inst.task_id} 的原始触发 {inst.scheduled_local}（cron 表达式 {inst.cron}，"
        f"时区 {inst.timezone}）按约定最大运行 {_format_duration(inst.max_runtime_seconds)} "
        f"占用机器，实际结束瞬间为 {inst.ended_at_local}（{inst.ended_at_utc}），"
        f"晚于审阅截止 {cutoff_local}，超出 {_format_duration(max(beyond, 0))}"
    ]
    if inst.crosses_midnight:
        codes.append("crosses_midnight")
        clauses.append("该实例按任务时区的本地日历跨越零点，运行时长未被午夜截断")
    if inst.dst_repeated:
        codes.append("dst_repeated_local_time")
        clauses.append(
            f"该本地墙钟时刻在夏令时回拨中重复出现（fold={inst.fold}，"
            f"UTC 偏移 {inst.utc_offset_seconds / 3600:+.0f} 小时），"
            "本次对应独立的绝对触发瞬间，结束时刻按该瞬间加真实时长计算"
        )
    return "；".join(clauses) + "。", codes, max(beyond, 0.0)


def review_schedule(
    tasks: Sequence[TaskSpec | Mapping[str, Any]],
    window_start: datetime | str,
    window_end: datetime | str,
    *,
    capacity: int | None = None,
    as_of: datetime | str | None = None,
    default_timezone: str | tzinfo = "UTC",
    generated_at: datetime | None = None,
) -> ReviewReport:
    """Run a bounded offline capacity review.

    tasks may be TaskSpec instances or plain config mappings. Window bounds
    and as_of accept aware datetimes or ISO-8601 strings.
    """
    default_zone = resolve_timezone(default_timezone)
    start_utc = to_utc(parse_datetime(window_start, default_zone, field_name="window.start"))
    end_utc = to_utc(parse_datetime(window_end, default_zone, field_name="window.end"))
    if end_utc <= start_utc:
        raise ConfigError("review window end must be strictly after start")
    if as_of is None:
        cutoff_utc = end_utc
    else:
        cutoff_utc = to_utc(parse_datetime(as_of, default_zone, field_name="as_of"))

    specs: list[TaskSpec] = []
    for index, task in enumerate(tasks):
        if isinstance(task, TaskSpec):
            specs.append(task)
        elif isinstance(task, Mapping):
            specs.append(TaskSpec.from_dict(task, default_timezone=default_zone, index=index))
        else:
            raise ConfigError(f"task #{index + 1} must be a TaskSpec or mapping")
    if not specs:
        raise ConfigError("at least one task is required")

    upper_utc = max(end_utc, cutoff_utc)
    occurrences: list[_Occurrence] = []
    for task in specs:
        occurrences.extend(_enumerate_occurrences(task, start_utc, upper_utc))

    # Keep only instances whose occupancy intersects the review window.
    relevant = [occ for occ in occurrences if occ.start_utc <= end_utc and occ.end_utc > start_utc]
    relevant.sort(key=lambda occ: (occ.start_utc, occ.task.id, occ.end_utc))

    # Mark DST-repeated raw wall times (two distinct absolute fires sharing
    # task + local wall clock, e.g. the fall-back 01:30 pair).
    wall_groups: dict[tuple[str, str], list[_Occurrence]] = {}
    for occ in relevant:
        wall = occ.trigger.strftime("%Y-%m-%d %H:%M:%S")
        wall_groups.setdefault((occ.task.id, wall), []).append(occ)
    repeated_walls = {
        key for key, group in wall_groups.items() if len({occ.start_utc for occ in group}) > 1
    }

    instances = [
        _build_instance(occ, cutoff_utc=cutoff_utc, repeated_walls=repeated_walls)
        for occ in relevant
    ]
    instance_by_id = {inst.instance_id: inst for inst in instances}

    # Event sweep over absolute instants with half-open intervals [start, end).
    initial_count = _load_at(start_utc, relevant)
    checkpoints: list[tuple[datetime, int, int]] = [(start_utc, initial_count, 0)]
    events: dict[datetime, list[tuple[int, str, str]]] = {}
    for occ in relevant:
        if start_utc < occ.start_utc <= end_utc:
            events.setdefault(occ.start_utc, []).append((1, "start", occ.instance_id))
        if start_utc < occ.end_utc <= end_utc:
            events.setdefault(occ.end_utc, []).append((-1, "end", occ.instance_id))

    current = initial_count
    for moment in sorted(events):
        group = events[moment]
        end_count = sum(1 for delta, _, _ in group if delta == -1)
        start_count = sum(1 for delta, _, _ in group if delta == 1)
        # At the end instant the interval is already released; at the start
        # instant it is occupied. Drop first, then rise, so the count at the
        # exact instant equals load(moment).
        current -= end_count
        current += start_count
        checkpoints.append((moment, current, start_count - end_count))

    timeline = [
        LoadPoint(
            at_utc=iso_utc(moment),
            at_local=iso_in_zone(moment, default_zone),
            concurrency=count,
            net_change=net,
        )
        for moment, count, net in checkpoints
    ]

    peak_concurrency = max((count for _, count, _ in checkpoints), default=0)
    peak_moments = [moment for moment, count, _ in checkpoints if count == peak_concurrency]
    peak_at = peak_moments[0] if peak_moments else None

    warnings: list[str] = []
    if capacity is None:
        warnings.append("未提供机器容量（capacity），仅报告并发曲线与峰值，不判定首次超额")
    if repeated_walls:
        warnings.append(
            f"检测到 {len(repeated_walls)} 个夏令时回拨重复本地时刻，"
            "已按 croniter 的两个真实触发分别计算绝对结束瞬间"
        )

    first_overload: OverloadInfo | None = None
    overloaded = False
    if capacity is not None:
        overload_moment = next(
            (moment for moment, count, _ in checkpoints if count > capacity), None
        )
        if overload_moment is not None:
            overloaded = True
            active = [occ for occ in relevant if occ.start_utc <= overload_moment < occ.end_utc]
            active.sort(key=lambda occ: (occ.start_utc, occ.task.id))
            involved = [instance_by_id[occ.instance_id] for occ in active]
            new_ids = [occ.instance_id for occ in active if occ.start_utc == overload_moment]
            new_id_set = set(new_ids)
            already_ids = [
                inst.instance_id for inst in involved if inst.instance_id not in new_id_set
            ]
            first_overload = OverloadInfo(
                at_utc=iso_utc(overload_moment),
                at_local=iso_in_zone(overload_moment, default_zone),
                capacity=capacity,
                concurrency=len(active),
                involved_instance_ids=[inst.instance_id for inst in involved],
                newly_started_instance_ids=new_ids,
                already_running_instance_ids=already_ids,
                involved_instances=involved,
            )

    still_running: list[StillRunning] = []
    for inst in instances:
        if inst.cutoff_status == "running":
            reason, codes, beyond = _build_reason(inst, cutoff_utc)
            inst.reason = reason
            inst.reason_codes = codes
            still_running.append(
                StillRunning(
                    instance=inst,
                    reason_code=codes[0],
                    reason=reason,
                    seconds_beyond_cutoff=beyond,
                )
            )
    still_running.sort(key=lambda item: (-item.seconds_beyond_cutoff, item.instance.instance_id))

    generated = generated_at or datetime.now(UTC)
    return ReviewReport(
        schema=SCHEMA_VERSION,
        generated_at_utc=iso_utc(generated),
        window_start_utc=iso_utc(start_utc),
        window_end_utc=iso_utc(end_utc),
        window_start_local=iso_in_zone(start_utc, default_zone),
        window_end_local=iso_in_zone(end_utc, default_zone),
        default_timezone=timezone_name(default_zone, str(default_timezone)),
        cutoff_utc=iso_utc(cutoff_utc),
        cutoff_local=iso_in_zone(cutoff_utc, default_zone),
        capacity=capacity,
        task_count=len(specs),
        instance_count=len(instances),
        peak_concurrency=peak_concurrency,
        peak_at_utc=iso_utc(peak_at) if peak_at is not None else None,
        peak_at_local=iso_in_zone(peak_at, default_zone) if peak_at is not None else None,
        overloaded=overloaded,
        first_overload=first_overload,
        load_timeline=timeline,
        instances=instances,
        still_running=still_running,
        warnings=warnings,
    )


def review_config(config: Mapping[str, Any]) -> ReviewReport:
    """Build a ReviewReport from a JSON-compatible config mapping."""
    if not isinstance(config, Mapping):
        raise ConfigError("configuration must be a JSON object")
    top_tz_spec = config.get("timezone") or config.get("tz") or config.get("zone")
    default_tz = resolve_timezone(top_tz_spec)
    start_utc, end_utc, window_zone = _extract_window(config, default_tz)
    tasks = _extract_tasks(config, window_zone)
    capacity = _extract_capacity(config)
    as_of = (
        config.get("as_of")
        or config.get("now")
        or config.get("cutoff")
        or config.get("reference_time")
    )
    generated_at_raw = config.get("generated_at")
    generated_at = (
        parse_datetime(generated_at_raw, window_zone, field_name="generated_at")
        if generated_at_raw
        else None
    )
    return review_schedule(
        tasks,
        start_utc,
        end_utc,
        capacity=capacity,
        as_of=as_of,
        default_timezone=window_zone,
        generated_at=generated_at,
    )


def review_file(path: str | Path) -> ReviewReport:
    """Load a JSON config file and run the review."""
    config_path = Path(path)
    try:
        raw = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_path}: {exc}") from exc
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {config_path}: {exc}") from exc
    return review_config(config)


def render_text_report(report: ReviewReport) -> str:
    """Render a concise Chinese human-readable review report."""
    lines: list[str] = []
    add = lines.append
    add("=" * 72)
    add("夜班 Cron 排程容量审阅报告（离线有界）")
    add("=" * 72)
    add(f"报告模式: {report.schema}    生成于(UTC): {report.generated_at_utc}")
    add(
        f"审阅窗口(本地 {report.default_timezone}): "
        f"{report.window_start_local}  ~  {report.window_end_local}"
    )
    add(f"审阅窗口(UTC): {report.window_start_utc}  ~  {report.window_end_utc}")
    add(f"截止时刻(当前仍在运行判定): {report.cutoff_local} ({report.cutoff_utc})")
    capacity_text = str(report.capacity) if report.capacity is not None else "未设置"
    add(
        f"机器容量上限: {capacity_text}    任务数: {report.task_count}    "
        f"原始实例数: {report.instance_count}"
    )
    add(
        f"峰值并发: {report.peak_concurrency}    "
        f"峰值时刻: {report.peak_at_local} ({report.peak_at_utc})"
    )
    add("")

    if report.first_overload is not None:
        overload = report.first_overload
        add("-" * 72)
        add("【首次超额】")
        add(f"时刻(本地): {overload.at_local}")
        add(f"时刻(UTC):   {overload.at_utc}")
        add(f"并发 {overload.concurrency} > 容量 {overload.capacity}")
        add(f"涉及原始实例 {len(overload.involved_instances)} 个:")
        new_id_set = set(overload.newly_started_instance_ids)
        for inst in overload.involved_instances:
            tag = " [该瞬间新触发]" if inst.instance_id in new_id_set else " [此前已在运行]"
            dst = " [DST重复本地时刻]" if inst.dst_repeated else ""
            cross = " [跨零点]" if inst.crosses_midnight else ""
            add(
                f"  * {inst.instance_id}{tag}{dst}{cross}\n"
                f"      任务={inst.task_id}({inst.task_name or '-'}) "
                f"cron={inst.cron} tz={inst.timezone}\n"
                f"      原始触发={inst.scheduled_local} "
                f"(wall={inst.local_wall}, fold={inst.fold}, "
                f"offset={inst.utc_offset_seconds}s)\n"
                f"      占用区间(UTC): {inst.started_at_utc} -> {inst.ended_at_utc} "
                f"(最大运行 {_format_duration(inst.max_runtime_seconds)})\n"
                f"      结束瞬间(本地): {inst.ended_at_local}"
            )
    elif report.capacity is not None:
        add("【首次超额】窗口内未发生超额（并发始终不超过容量）。")
    else:
        add("【首次超额】未提供容量，无法判定；请在配置中设置 capacity。")
    add("")

    add("-" * 72)
    add(f"【截止时仍在运行】共 {len(report.still_running)} 个实例")
    if not report.still_running:
        add("  无：所有原始实例均在截止时刻的实际结束瞬间之前释放。")
    for item in report.still_running:
        inst = item.instance
        add(f"  * {inst.instance_id}  超出截止 {_format_duration(item.seconds_beyond_cutoff)}")
        add(f"      原因: {item.reason}")
    add("")

    add("-" * 72)
    add("【负载变化时间线】（仅列变化点，半开区间，结束瞬间即下降）")
    for point in report.load_timeline:
        delta = ""
        if point.net_change > 0:
            delta = f"  (+{point.net_change})"
        elif point.net_change < 0:
            delta = f"  ({point.net_change})"
        add(f"  {point.at_local}  /  {point.at_utc}  并发={point.concurrency}{delta}")
    add("")

    if report.warnings:
        add("-" * 72)
        add("【提示】")
        for warning in report.warnings:
            add(f"  - {warning}")
    add("=" * 72)
    return "\n".join(lines) + "\n"


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in {"review", "run", "audit", "check"}:
        args = args[1:]
    return args


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="croniter-schedule-review",
        description="Bounded offline cron capacity review (croniter triggers + max runtimes).",
    )
    parser.add_argument(
        "config", nargs="?", help="JSON config path; use '-' or omit with piped stdin"
    )
    parser.add_argument("--config", "-c", dest="config_path", help="JSON config path")
    parser.add_argument("--input", dest="config_path", help="Alias for --config")
    parser.add_argument("--output", "-o", help="Write the report to this file as well as stdout")
    parser.add_argument(
        "--format",
        "-f",
        choices=("json", "text"),
        default="json",
        help="Report format (default: json)",
    )
    parser.add_argument("--indent", type=int, default=2, help="JSON indent (default: 2)")
    parser.add_argument(
        "--fail-on-overload",
        action="store_true",
        help="Exit with code 3 when a first overload is found (useful in CI)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(_normalize_argv(argv))

    config_path = args.config_path or args.config
    try:
        if config_path is None or config_path == "-":
            if argv is None and sys.stdin is not None and sys.stdin.isatty():
                parser.error("missing config: pass a JSON path or pipe JSON via stdin")
            config = json.loads(sys.stdin.read())
            report = review_config(config)
        else:
            report = review_file(config_path)
    except ConfigError as exc:
        print(f"schedule-review: error: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"schedule-review: error: invalid JSON: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"schedule-review: error: {exc}", file=sys.stderr)
        return 2

    rendered = report.to_json(indent=args.indent) if args.format == "json" else report.to_text()
    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"schedule-review: cannot write output: {exc}", file=sys.stderr)
            return 2
    print(rendered)
    if args.fail_on_overload and report.first_overload is not None:
        return 3
    return 0


# Convenience aliases for callers that prefer a descriptive verb/name.
run_review = review_schedule
analyze_schedule = review_schedule
audit_schedule = review_schedule
schedule_review = review_schedule
ScheduleReviewReport = ReviewReport


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
