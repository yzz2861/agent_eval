"""Service-oriented cron schedule change preview.

When a recurring schedule is revised (for example monthly clearing moved from
the last working day of the month to the day before it), the operations team
needs to know *which historical announcement entries* are affected: which
triggers were moved, which were appended and which were withdrawn.

This module builds that preview on top of :class:`croniter.croniter`:

* The caller declares **local periods** (``PeriodSpec``), e.g. the calendar
  month ``2026-02`` in ``Asia/Shanghai``. Croniter enumerates every fire time
  inside each period; triggers are ordered by absolute instant and receive a
  1-based **in-group ordinal** (组内序号).
* Old and new triggers are paired by ``(period key, ordinal)``. A paired
  entry whose instant changed is ``moved`` (移动); an ordinal present only on
  the old side is ``removed`` (撤掉); an ordinal present only on the new side
  is ``added`` (追加).
* DST fall-back repeated hours (``repeated_hour``) and spring-forward gaps
  (``gap_hour``) are detected on the local wall clock and rendered as readable
  markers. Periods whose old/new trigger counts differ are flagged with a
  ``count_mismatch`` (次数不匹配) marker.

The :class:`ChangePreviewService` returns structured
:class:`ChangePreviewReport` objects that serialize to JSON and render as a
Chinese text report via :func:`render_report_text`. The module CLI runs the
three canonical acceptance trials (a February move, a local repeated hour and
deletion of the second in-period entry):

.. code-block:: bash

    python -m croniter.change_preview demo

.. code-block:: python

    from croniter.change_preview import (
        ChangePreviewService,
        ChangePreviewRequest,
        month_period,
    )

    report = ChangePreviewService(timezone="Asia/Shanghai").preview(
        ChangePreviewRequest(
            title="二月清算变更",
            old_cron="0 18 * * l5",
            new_cron="0 18 26 2 *",
            periods=[month_period(2026, 2, "Asia/Shanghai")],
        )
    )
    print(report.render_text())
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, tzinfo as TzInfo, timezone as utc_timezone
from typing import Any, Optional, Sequence, Union

from dateutil.tz import datetime_ambiguous, datetime_exists

from .croniter import croniter

__all__ = [
    "UNCHANGED",
    "MOVED",
    "ADDED",
    "REMOVED",
    "STATUS_LABELS",
    "DST_REPEATED_HOUR",
    "DST_GAP_HOUR",
    "PeriodSpec",
    "Trigger",
    "DstConflict",
    "PairRecord",
    "PeriodPreview",
    "ReportSummary",
    "ChangePreviewRequest",
    "ChangePreviewReport",
    "ChangePreviewService",
    "month_period",
    "iter_month_periods",
    "resolve_timezone",
    "wall_dst_status",
    "normalize_expressions",
    "expand_period_triggers",
    "expand_expressions",
    "pair_triggers",
    "build_dst_conflicts",
    "render_report_text",
    "preview_change",
    "canonical_scenarios",
    "canonical_acceptance_checks",
    "main",
]

# Pair statuses. The Chinese labels are the human-readable markers used in
# the rendered announcement preview.
UNCHANGED = "unchanged"
MOVED = "moved"
ADDED = "added"
REMOVED = "removed"

STATUS_LABELS: dict[str, str] = {
    UNCHANGED: "保留",
    MOVED: "移动",
    ADDED: "追加",
    REMOVED: "撤掉",
}

DST_REPEATED_HOUR = "repeated_hour"
DST_GAP_HOUR = "gap_hour"

CronInput = Union[str, Sequence[str]]
TimezoneInput = Union[str, "datetime.tzinfo", None]

# Safety guard for pathological expressions (e.g. ``* * * * *`` over a very
# long period is still small; this only guards against runaway iteration).
MAX_TRIGGERS_PER_PERIOD = 100_000


# ---------------------------------------------------------------------------
# Timezone / period helpers
# ---------------------------------------------------------------------------


def resolve_timezone(tz: TimezoneInput) -> TzInfo:
    """Resolve a timezone name/tzinfo to a concrete ``tzinfo``."""
    if tz is None:
        return utc_timezone.utc
    if isinstance(tz, TzInfo):
        return tz
    if isinstance(tz, str):
        try:
            from zoneinfo import ZoneInfo

            return ZoneInfo(tz)
        except Exception:
            pass
        try:
            from dateutil import tz as dateutil_tz

            resolved = dateutil_tz.gettz(tz)
            if resolved is not None:
                return resolved
        except Exception:
            pass
        try:
            import pytz

            return pytz.timezone(tz)
        except Exception as exc:  # pragma: no cover - environment dependent
            raise ValueError(f"无法解析时区: {tz!r}") from exc
    raise TypeError(f"不支持的时区类型: {type(tz).__name__}")


def _localize(naive: datetime, tzinfo: TzInfo) -> datetime:
    """Attach ``tzinfo`` to a naive wall time, honoring pytz ``localize``."""
    localize = getattr(tzinfo, "localize", None)
    if callable(localize):
        return localize(naive)
    return naive.replace(tzinfo=tzinfo)


def _as_aware(value: datetime, tzinfo: TzInfo) -> datetime:
    if value.tzinfo is None:
        return _localize(value, tzinfo)
    return value


def format_offset(offset: timedelta) -> str:
    """Format a UTC offset as ``+08:00`` / ``-05:00``."""
    total = int(offset.total_seconds())
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    hours, remainder = divmod(total, 3600)
    minutes = remainder // 60
    return f"{sign}{hours:02d}:{minutes:02d}"


@dataclasses.dataclass(frozen=True)
class PeriodSpec:
    """A caller-declared local period used as a pairing group.

    ``start``/``end`` are a half-open window ``[start, end)``. Naive
    datetimes are interpreted in ``timezone`` (or the request timezone).
    ``key`` is the stable group label shown in the report, e.g. ``2026-02``.
    """

    key: str
    start: datetime
    end: datetime
    timezone: TimezoneInput = None


def month_period(
    year: int,
    month: int,
    tz: TimezoneInput = "UTC",
    key: Optional[str] = None,
) -> PeriodSpec:
    """Build a ``PeriodSpec`` covering one calendar month in ``tz``."""
    if not 1 <= month <= 12:
        raise ValueError(f"month 必须在 1..12 之间，得到 {month!r}")
    start = datetime(year, month, 1, 0, 0, 0)
    if month == 12:
        end = datetime(year + 1, 1, 1, 0, 0, 0)
    else:
        end = datetime(year, month + 1, 1, 0, 0, 0)
    return PeriodSpec(key or f"{year:04d}-{month:02d}", start, end, tz)


def iter_month_periods(
    start_year: int,
    start_month: int,
    count: int,
    tz: TimezoneInput = "UTC",
) -> list[PeriodSpec]:
    """Yield ``count`` consecutive monthly ``PeriodSpec`` objects."""
    if count < 1:
        raise ValueError("count 必须 >= 1")
    periods: list[PeriodSpec] = []
    base = start_year * 12 + (start_month - 1)
    for index in range(count):
        year, month0 = divmod(base + index, 12)
        periods.append(month_period(year, month0 + 1, tz=tz))
    return periods


def wall_dst_status(wall: datetime, tzinfo: TzInfo) -> tuple[Optional[str], str]:
    """Classify a naive local wall clock against DST transitions.

    Returns ``(kind, message)`` where ``kind`` is
    :data:`DST_REPEATED_HOUR` for a fall-back ambiguous hour,
    :data:`DST_GAP_HOUR` for a spring-forward nonexistent hour, or
    ``(None, "")`` for a normal wall time.
    """
    aware = _localize(wall, tzinfo)
    try:
        exists = datetime_exists(aware)
        ambiguous = datetime_ambiguous(aware)
    except Exception:
        return None, ""
    if not exists:
        return (
            DST_GAP_HOUR,
            "本地墙钟落在夏令时春令跳空区间，该时刻在本地不存在",
        )
    if ambiguous:
        return (
            DST_REPEATED_HOUR,
            "本地墙钟落在秋令回退重复小时，同一墙钟对应两个不同 UTC 时刻",
        )
    return None, ""


# ---------------------------------------------------------------------------
# Trigger enumeration (croniter) and DST annotation
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Trigger:
    """One cron fire inside a declared period, with its in-group ordinal."""

    ordinal: int
    wall: datetime
    local: datetime
    utc: datetime
    offset: str
    fold: int
    cron: str
    dst_kind: Optional[str] = None
    dst_note: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ordinal": self.ordinal,
            "cron": self.cron,
            "wall_local": self.wall.strftime("%Y-%m-%d %H:%M:%S"),
            "local_iso": self.local.isoformat(),
            "utc_iso": self.utc.isoformat(),
            "offset": self.offset,
            "tzname": self.local.tzname(),
            "fold": self.fold,
            "dst_kind": self.dst_kind,
            "dst_note": self.dst_note,
        }


@dataclasses.dataclass
class DstConflict:
    """A readable DST conflict attached to one period and wall clock."""

    period_key: str
    kind: str
    wall_local: str
    timezone: str
    message: str
    occurrences: list[Trigger] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "period_key": self.period_key,
            "kind": self.kind,
            "wall_local": self.wall_local,
            "timezone": self.timezone,
            "message": self.message,
            "occurrences": [item.to_dict() for item in self.occurrences],
        }


def normalize_expressions(cron: CronInput) -> list[str]:
    """Normalize a cron expression or a list of expressions to strings."""
    if isinstance(cron, str):
        expressions = [cron]
    else:
        expressions = list(cron)
    normalized = [expr.strip() for expr in expressions if expr and expr.strip()]
    if not normalized:
        raise ValueError("至少需要一个 cron 表达式")
    for expr in normalized:
        if not croniter.is_valid(expr):
            raise ValueError(f"非法 cron 表达式: {expr!r}")
    return normalized


def expand_period_triggers(
    cron_expr: str,
    period: PeriodSpec,
    tzinfo: TzInfo,
) -> list[Trigger]:
    """Enumerate one cron expression's fires inside ``period`` via croniter."""
    start = _as_aware(period.start, tzinfo)
    end = _as_aware(period.end, tzinfo)
    if end <= start:
        raise ValueError(f"周期 {period.key!r} 的结束时间必须晚于开始时间")

    # Seed one minute before the window so a fire exactly on the period start
    # is not skipped by croniter's strict "next after seed" stepping.
    seed = start - timedelta(minutes=1)
    iterator = croniter(cron_expr, seed, ret_type=datetime)

    fired: list[datetime] = []
    for _ in range(MAX_TRIGGERS_PER_PERIOD + 1):
        current = iterator.get_next(datetime)
        if current >= end:
            break
        if current >= start:
            fired.append(current)
    else:  # pragma: no cover - guard only
        raise RuntimeError(
            f"周期 {period.key!r} 内 {cron_expr!r} 触发数超过上限 {MAX_TRIGGERS_PER_PERIOD}"
        )

    # croniter already walks forward in time; sorting makes the ordinal
    # definition explicit and robust (notably for the duplicated DST hour).
    fired.sort(key=lambda item: item.astimezone(utc_timezone.utc))

    triggers: list[Trigger] = []
    for ordinal, current in enumerate(fired, start=1):
        wall = current.replace(tzinfo=None)
        dst_kind, dst_note = wall_dst_status(wall, tzinfo)
        offset = current.utcoffset() or timedelta(0)
        triggers.append(
            Trigger(
                ordinal=ordinal,
                wall=wall,
                local=current,
                utc=current.astimezone(utc_timezone.utc),
                offset=format_offset(offset),
                fold=getattr(current, "fold", 0),
                cron=cron_expr,
                dst_kind=dst_kind,
                dst_note=dst_note or None,
            )
        )
    return triggers


def expand_expressions(
    expressions: Sequence[str],
    period: PeriodSpec,
    tzinfo: TzInfo,
) -> list[Trigger]:
    """Expand several cron entries and re-number the merged group."""
    merged: list[Trigger] = []
    for expression in expressions:
        merged.extend(expand_period_triggers(expression, period, tzinfo))
    merged.sort(key=lambda trigger: (trigger.utc, trigger.wall))
    return [
        dataclasses.replace(trigger, ordinal=ordinal)
        for ordinal, trigger in enumerate(merged, start=1)
    ]


def build_dst_conflicts(
    period_key: str,
    timezone_name: str,
    triggers: Sequence[Trigger],
) -> list[DstConflict]:
    """Group DST-annotated triggers into readable conflict records."""
    grouped: dict[tuple[str, datetime], list[Trigger]] = defaultdict(list)
    for trigger in triggers:
        if trigger.dst_kind is not None:
            grouped[(trigger.dst_kind, trigger.wall)].append(trigger)

    conflicts: list[DstConflict] = []
    for (kind, wall), occurrences in sorted(grouped.items(), key=lambda item: item[0][1]):
        ordered = sorted(occurrences, key=lambda trigger: trigger.utc)
        if kind == DST_REPEATED_HOUR:
            message = (
                f"墙钟 {wall:%Y-%m-%d %H:%M} 在 {timezone_name} 秋令回退中重复，"
                f"同一本地时间有 {len(ordered)} 个 UTC 实例"
            )
        else:
            message = (
                f"墙钟 {wall:%Y-%m-%d %H:%M} 在 {timezone_name} 春令跳空中不存在，"
                "croniter 会顺延到下一有效时刻"
            )
        conflicts.append(
            DstConflict(
                period_key=period_key,
                kind=kind,
                wall_local=wall.strftime("%Y-%m-%d %H:%M:%S"),
                timezone=timezone_name,
                message=message,
                occurrences=ordered,
            )
        )
    return conflicts


def merge_dst_conflicts(
    old_conflicts: Sequence[DstConflict],
    new_conflicts: Sequence[DstConflict],
) -> list[DstConflict]:
    """Merge old/new DST records for the same wall clock, de-duplicating."""
    merged: dict[tuple[str, str], DstConflict] = {}
    for conflict in [*old_conflicts, *new_conflicts]:
        key = (conflict.kind, conflict.wall_local)
        if key not in merged:
            merged[key] = dataclasses.replace(conflict, occurrences=list(conflict.occurrences))
            continue
        existing = merged[key]
        known = {occurrence.utc.isoformat() for occurrence in existing.occurrences}
        for occurrence in conflict.occurrences:
            if occurrence.utc.isoformat() not in known:
                existing.occurrences.append(occurrence)
                known.add(occurrence.utc.isoformat())
        existing.occurrences.sort(key=lambda item: item.utc)
    return sorted(merged.values(), key=lambda conflict: conflict.wall_local)


# ---------------------------------------------------------------------------
# Ordinal pairing and report model
# ---------------------------------------------------------------------------


def human_delta(seconds: Optional[int]) -> str:
    """Render an integer-second shift as Chinese human duration."""
    if seconds is None:
        return ""
    if seconds == 0:
        return "同一时刻"
    direction = "提前" if seconds < 0 else "推迟"
    total = abs(seconds)
    days, remainder = divmod(total, 86_400)
    hours, remainder = divmod(remainder, 3_600)
    minutes, _ = divmod(remainder, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days} 天")
    if hours:
        parts.append(f"{hours} 小时")
    if minutes and days == 0:
        parts.append(f"{minutes} 分钟")
    if not parts:
        parts.append("不足 1 分钟")
    return f"{direction} {''.join(parts)}"


@dataclasses.dataclass
class PairRecord:
    """Old/new triggers paired by ``(period key, in-group ordinal)``."""

    period_key: str
    ordinal: int
    status: str
    old: Optional[Trigger] = None
    new: Optional[Trigger] = None
    delta_seconds: Optional[int] = None
    delta_text: Optional[str] = None
    flags: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "period_key": self.period_key,
            "ordinal": self.ordinal,
            "status": self.status,
            "status_label": STATUS_LABELS[self.status],
            "old": self.old.to_dict() if self.old else None,
            "new": self.new.to_dict() if self.new else None,
            "delta_seconds": self.delta_seconds,
            "delta_text": self.delta_text,
            "flags": self.flags,
        }


def pair_triggers(
    period_key: str,
    old_triggers: Sequence[Trigger],
    new_triggers: Sequence[Trigger],
) -> list[PairRecord]:
    """Pair old/new triggers by their 1-based ordinal inside the period."""
    pairs: list[PairRecord] = []
    group_size = max(len(old_triggers), len(new_triggers))
    for ordinal in range(1, group_size + 1):
        old = old_triggers[ordinal - 1] if ordinal <= len(old_triggers) else None
        new = new_triggers[ordinal - 1] if ordinal <= len(new_triggers) else None

        flags: list[str] = []
        if old is not None and old.dst_kind:
            flags.append(f"dst_{old.dst_kind}")
        if new is not None and new.dst_kind:
            flag = f"dst_{new.dst_kind}"
            if flag not in flags:
                flags.append(flag)

        if old is not None and new is not None:
            if old.utc == new.utc:
                status = UNCHANGED
                delta_seconds: Optional[int] = 0
            else:
                status = MOVED
                delta_seconds = int((new.utc - old.utc).total_seconds())
        elif old is not None:
            status = REMOVED
            delta_seconds = None
        else:
            status = ADDED
            delta_seconds = None

        pairs.append(
            PairRecord(
                period_key=period_key,
                ordinal=ordinal,
                status=status,
                old=old,
                new=new,
                delta_seconds=delta_seconds,
                delta_text=human_delta(delta_seconds),
                flags=flags,
            )
        )
    return pairs


@dataclasses.dataclass
class PeriodPreview:
    """All pairing/DST/count results for one caller-declared period."""

    key: str
    timezone: str
    start_local: str
    end_local: str
    old_cron: str
    new_cron: str
    old_count: int
    new_count: int
    count_mismatch: bool
    count_delta: int
    pairs: list[PairRecord]
    dst_conflicts: list[DstConflict]

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "timezone": self.timezone,
            "start_local": self.start_local,
            "end_local": self.end_local,
            "old_cron": self.old_cron,
            "new_cron": self.new_cron,
            "old_count": self.old_count,
            "new_count": self.new_count,
            "count_mismatch": self.count_mismatch,
            "count_delta": self.count_delta,
            "pairs": [pair.to_dict() for pair in self.pairs],
            "dst_conflicts": [conflict.to_dict() for conflict in self.dst_conflicts],
        }


@dataclasses.dataclass
class ReportSummary:
    periods: int
    moved: int
    added: int
    removed: int
    unchanged: int
    mismatched_periods: list[str]
    dst_conflicts: int
    affected_old_entries: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ChangePreviewRequest:
    """Service request: old/new schedule declarations plus local periods."""

    old_cron: CronInput
    new_cron: CronInput
    periods: Sequence[PeriodSpec]
    title: str = "Cron 计划变更预览"
    timezone: TimezoneInput = "UTC"


@dataclasses.dataclass
class ChangePreviewReport:
    """Structured change preview; render with ``render_text`` or ``to_json``."""

    title: str
    old_cron: str
    new_cron: str
    timezone: str
    generated_at: datetime
    periods: list[PeriodPreview]

    def summary(self) -> ReportSummary:
        moved = added = removed = unchanged = 0
        mismatched: list[str] = []
        dst_conflicts = 0
        affected = 0
        for period in self.periods:
            if period.count_mismatch:
                mismatched.append(period.key)
            dst_conflicts += len(period.dst_conflicts)
            for pair in period.pairs:
                if pair.status == MOVED:
                    moved += 1
                elif pair.status == ADDED:
                    added += 1
                elif pair.status == REMOVED:
                    removed += 1
                else:
                    unchanged += 1
                if pair.old is not None and (
                    pair.status in (MOVED, REMOVED) or pair.old.dst_kind is not None
                ):
                    affected += 1
        return ReportSummary(
            periods=len(self.periods),
            moved=moved,
            added=added,
            removed=removed,
            unchanged=unchanged,
            mismatched_periods=mismatched,
            dst_conflicts=dst_conflicts,
            affected_old_entries=affected,
        )

    def affected_old_entries(self) -> list[dict[str, Any]]:
        """All old-side entries the preview can locate (moved/removed/DST)."""
        entries: list[dict[str, Any]] = []
        for period in self.periods:
            for pair in period.pairs:
                if pair.old is None:
                    continue
                reasons: list[str] = []
                if pair.status == MOVED:
                    reasons.append(MOVED)
                elif pair.status == REMOVED:
                    reasons.append(REMOVED)
                if pair.old.dst_kind:
                    reasons.append(pair.old.dst_kind)
                if reasons:
                    entries.append(
                        {
                            "period": period.key,
                            "ordinal": pair.ordinal,
                            "status": pair.status,
                            "status_label": STATUS_LABELS[pair.status],
                            "old_wall": pair.old.wall.strftime("%Y-%m-%d %H:%M:%S"),
                            "old_local_iso": pair.old.local.isoformat(),
                            "old_utc_iso": pair.old.utc.isoformat(),
                            "offset": pair.old.offset,
                            "reasons": reasons,
                        }
                    )
        return entries

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "old_cron": self.old_cron,
            "new_cron": self.new_cron,
            "timezone": self.timezone,
            "generated_at": self.generated_at.isoformat(timespec="seconds"),
            "summary": self.summary().to_dict(),
            "affected_old_entries": self.affected_old_entries(),
            "periods": [period.to_dict() for period in self.periods],
        }

    def to_json(self, indent: int = 2, ensure_ascii: bool = False) -> str:
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=ensure_ascii,
            default=_json_default,
        )

    def render_text(self) -> str:
        return render_report_text(self)


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class ChangePreviewService:
    """Build :class:`ChangePreviewReport` objects from change requests."""

    def __init__(self, timezone: TimezoneInput = "UTC") -> None:
        self.default_timezone = resolve_timezone(timezone)
        self.default_timezone_label = timezone if isinstance(timezone, str) else "UTC"

    def preview(self, request: ChangePreviewRequest) -> ChangePreviewReport:
        if not request.periods:
            raise ValueError("ChangePreviewRequest.periods 不能为空")

        old_expressions = normalize_expressions(request.old_cron)
        new_expressions = normalize_expressions(request.new_cron)
        request_tz_label = request.timezone if isinstance(request.timezone, str) else "UTC"

        period_previews: list[PeriodPreview] = []
        for spec in request.periods:
            tz_label = (
                spec.timezone
                if isinstance(spec.timezone, str) and spec.timezone
                else request_tz_label
            )
            tzinfo = resolve_timezone(spec.timezone or request.timezone or "UTC")
            start_local = _as_aware(spec.start, tzinfo)
            end_local = _as_aware(spec.end, tzinfo)

            old_triggers = expand_expressions(old_expressions, spec, tzinfo)
            new_triggers = expand_expressions(new_expressions, spec, tzinfo)
            pairs = pair_triggers(spec.key, old_triggers, new_triggers)

            old_conflicts = build_dst_conflicts(spec.key, tz_label, old_triggers)
            new_conflicts = build_dst_conflicts(spec.key, tz_label, new_triggers)
            conflicts = merge_dst_conflicts(old_conflicts, new_conflicts)

            old_cron_display = ", ".join(old_expressions)
            new_cron_display = ", ".join(new_expressions)
            period_previews.append(
                PeriodPreview(
                    key=spec.key,
                    timezone=tz_label,
                    start_local=start_local.strftime("%Y-%m-%d %H:%M:%S %z"),
                    end_local=end_local.strftime("%Y-%m-%d %H:%M:%S %z"),
                    old_cron=old_cron_display,
                    new_cron=new_cron_display,
                    old_count=len(old_triggers),
                    new_count=len(new_triggers),
                    count_mismatch=len(old_triggers) != len(new_triggers),
                    count_delta=len(new_triggers) - len(old_triggers),
                    pairs=pairs,
                    dst_conflicts=conflicts,
                )
            )

        return ChangePreviewReport(
            title=request.title,
            old_cron=", ".join(old_expressions),
            new_cron=", ".join(new_expressions),
            timezone=request_tz_label,
            generated_at=datetime.now(utc_timezone.utc),
            periods=period_previews,
        )


def preview_change(
    old_cron: CronInput,
    new_cron: CronInput,
    periods: Sequence[PeriodSpec],
    *,
    title: str = "Cron 计划变更预览",
    timezone: TimezoneInput = "UTC",
) -> ChangePreviewReport:
    """Convenience functional entry point for a single preview request."""
    return ChangePreviewService(timezone=timezone).preview(
        ChangePreviewRequest(
            old_cron=old_cron,
            new_cron=new_cron,
            periods=periods,
            title=title,
            timezone=timezone,
        )
    )


# ---------------------------------------------------------------------------
# Chinese text rendering
# ---------------------------------------------------------------------------

STATUS_DST_LABEL: dict[str, str] = {
    DST_REPEATED_HOUR: "DST重复小时",
    DST_GAP_HOUR: "DST跳空",
}

REASON_LABELS: dict[str, str] = {
    UNCHANGED: "保留",
    MOVED: "移动",
    ADDED: "追加",
    REMOVED: "撤掉",
    DST_REPEATED_HOUR: "DST重复小时",
    DST_GAP_HOUR: "DST跳空",
}


def _trigger_line(trigger: Trigger) -> str:
    dst_tag = f"  [{STATUS_DST_LABEL[trigger.dst_kind]}]" if trigger.dst_kind else ""
    return (
        f"{trigger.wall.strftime('%Y-%m-%d %H:%M:%S')} {trigger.offset} "
        f"{trigger.local.tzname()} (fold={trigger.fold})"
        f"  UTC={trigger.utc.isoformat(timespec='seconds')}"
        f"  cron={trigger.cron!r}{dst_tag}"
    )


def _compact_unchanged_line(pair: PairRecord) -> str:
    old = pair.old
    wall = old.wall.strftime("%Y-%m-%d %H:%M") if old else "?"
    offset = old.offset if old else ""
    return f"  配对 #{pair.ordinal} [保留] {wall} {offset} 新旧触发一致"


def _pair_section_lines(pairs: Sequence[PairRecord]) -> list[str]:
    """Render notable pairs in full; collapse runs of plain unchanged pairs."""
    lines: list[str] = []
    run: list[PairRecord] = []

    def flush_run() -> None:
        if not run:
            return
        if len(run) == 1:
            lines.append(_compact_unchanged_line(run[0]))
        else:
            first, last = run[0], run[-1]
            first_wall = first.old.wall.strftime("%m-%d %H:%M") if first.old else "?"
            last_wall = last.old.wall.strftime("%m-%d %H:%M") if last.old else "?"
            lines.append(
                f"  配对 #{first.ordinal}–#{last.ordinal} [保留] "
                f"共 {len(run)} 条常规触发新旧一致（{first_wall} … {last_wall}）"
            )
        run.clear()

    for pair in pairs:
        if pair.status != UNCHANGED or pair.flags:
            flush_run()
            lines.extend(_pair_lines(pair))
        else:
            run.append(pair)
    flush_run()
    return lines


def _pair_lines(pair: PairRecord) -> list[str]:
    label = STATUS_LABELS[pair.status]
    lines = [f"  配对 #{pair.ordinal} [{label}]"]
    if pair.flags:
        readable = [STATUS_DST_LABEL.get(flag.removeprefix("dst_"), flag) for flag in pair.flags]
        lines[-1] = lines[-1].rstrip() + f"  标记: {', '.join(readable)}"
    if pair.old is not None:
        lines.append(f"    旧触发: {_trigger_line(pair.old)}")
    else:
        lines.append("    旧触发: —（该组内序号在旧计划中不存在）")
    if pair.new is not None:
        lines.append(f"    新触发: {_trigger_line(pair.new)}")
    else:
        lines.append("    新触发: —（该组内序号在新计划中不存在）")
    if pair.status == MOVED and pair.delta_text:
        lines.append(f"    时间差: {pair.delta_text}")
    return lines


def _dst_conflict_lines(conflict: DstConflict) -> list[str]:
    kind_label = STATUS_DST_LABEL.get(conflict.kind, conflict.kind)
    lines = [f"  [{kind_label}] {conflict.wall_local} ({conflict.timezone})  {conflict.message}"]
    for index, occurrence in enumerate(conflict.occurrences, start=1):
        lines.append(
            f"    实例 {index}: {occurrence.local.isoformat(timespec='seconds')} "
            f"{occurrence.local.tzname()} fold={occurrence.fold} "
            f"→ UTC {occurrence.utc.isoformat(timespec='seconds')} "
            f"(组内序号 #{occurrence.ordinal})"
        )
    return lines


def render_report_text(report: ChangePreviewReport) -> str:
    """Render the report as a readable Chinese plain-text announcement."""
    bar = "─" * 76
    thick = "═" * 76
    lines = [
        thick,
        f" Croniter 服务化变更预览 · {report.title}",
        thick,
        f" 旧计划: {report.old_cron}",
        f" 新计划: {report.new_cron}",
        f" 预览时区: {report.timezone}",
        " 配对规则: 按调用方声明的本地周期分组，组内按时间顺序编号，旧/新同序号配对",
        f" 生成时间: {report.generated_at.isoformat(timespec='seconds')}",
    ]

    for index, period in enumerate(report.periods, start=1):
        mismatch_tag = "  [次数不匹配]" if period.count_mismatch else ""
        lines.extend(
            [
                "",
                bar,
                f" 周期 {index}/{len(report.periods)} 组键={period.key} "
                f"时区={period.timezone}{mismatch_tag}",
                f" 本地窗口: [{period.start_local}, {period.end_local})",
                f" 组内触发计数: 旧 {period.old_count} 条 / 新 {period.new_count} 条 "
                f"→ 次数{'一致' if not period.count_mismatch else f'不一致（新-旧={period.count_delta:+d}）'}",
                bar,
            ]
        )
        lines.extend(_pair_section_lines(period.pairs))

        lines.append("")
        if period.dst_conflicts:
            lines.append(f" DST 冲突标记（{len(period.dst_conflicts)} 处）:")
            for conflict in period.dst_conflicts:
                lines.extend(_dst_conflict_lines(conflict))
        else:
            lines.append(" DST 冲突: 无")

    summary = report.summary()
    lines.extend(
        [
            "",
            bar,
            " 汇总: "
            f"移动 {summary.moved} · 追加 {summary.added} · 撤掉 {summary.removed} · "
            f"保留 {summary.unchanged} · DST 冲突 {summary.dst_conflicts} 处",
        ]
    )
    if summary.mismatched_periods:
        lines.append(f" 次数不匹配周期: {', '.join(summary.mismatched_periods)}")
    affected = report.affected_old_entries()
    lines.append(f" 受影响旧时间定位（{len(affected)} 条）:")
    if not affected:
        lines.append("   （无）")
    for entry in affected:
        reason_text = ", ".join(REASON_LABELS.get(reason, reason) for reason in entry["reasons"])
        lines.append(
            f"   - [{entry['period']}] 组内 #{entry['ordinal']} "
            f"[{entry['status_label']}] {entry['old_wall']} {entry['offset']} "
            f"UTC={entry['old_utc_iso']}  原因: {reason_text}"
        )
    lines.append(bar)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Canonical acceptance trials (the three scenarios from the task)
# ---------------------------------------------------------------------------


def canonical_scenarios() -> list[ChangePreviewRequest]:
    """The three trial requests: February move, DST repeat, second deleted."""
    return [
        ChangePreviewRequest(
            title="二月清算变更：每月最后一个工作日 → 前一日",
            old_cron="0 18 * * l5",
            new_cron="0 18 26 2 *",
            timezone="Asia/Shanghai",
            periods=[month_period(2026, 2, "Asia/Shanghai", key="2026-02")],
        ),
        ChangePreviewRequest(
            title="本地重复小时：纽约秋令回退 01:30 同一墙钟两次",
            old_cron="30 1 * * *",
            new_cron="30 1 * * *",
            timezone="America/New_York",
            periods=[month_period(2026, 11, "America/New_York", key="2026-11")],
        ),
        ChangePreviewRequest(
            title="周期内第二条被删：每月 1 日/15 日双触发 → 仅保留 1 日",
            old_cron="0 10 1,15 * *",
            new_cron="0 10 1 * *",
            timezone="Asia/Shanghai",
            periods=[month_period(2026, 2, "Asia/Shanghai", key="2026-02")],
        ),
    ]


def canonical_acceptance_checks(
    scenario_id: str, report: ChangePreviewReport
) -> list[tuple[str, bool, str]]:
    """Assert the report locates the affected old time for one trial."""
    checks: list[tuple[str, bool, str]] = []
    period = report.periods[0]

    if scenario_id == "february":
        moved_pairs = [pair for pair in period.pairs if pair.status == MOVED]
        checks.append(
            ("二月周期恰好 1 对移动", len(moved_pairs) == 1, f"moved={len(moved_pairs)}")
        )
        pair = moved_pairs[0] if moved_pairs else None
        old_ok = bool(
            pair
            and pair.old
            and pair.old.local.isoformat().startswith("2026-02-27T18:00:00+08:00")
        )
        new_ok = bool(
            pair
            and pair.new
            and pair.new.local.isoformat().startswith("2026-02-26T18:00:00+08:00")
        )
        delta_ok = bool(pair and pair.delta_seconds == -86_400)
        checks.append(
            ("定位被移动旧时间 2026-02-27 18:00 +08:00", old_ok, "旧触发 = 2026-02-27 18:00 CST")
        )
        checks.append(
            ("新时间为前一日 2026-02-26 18:00 +08:00", new_ok, "新触发 = 2026-02-26 18:00 CST")
        )
        checks.append(
            ("时间差为提前 1 天", delta_ok, f"delta={pair.delta_seconds if pair else None}")
        )
        text = report.render_text()
        checks.append(
            (
                "文本报告含旧时间与[移动]标记",
                "2026-02-27 18:00:00" in text and "[移动]" in text,
                "render_text",
            )
        )

    elif scenario_id == "dst":
        checks.append(
            (
                "DST 周期新旧各 31 条（含重复实例）",
                period.old_count == 31 and period.new_count == 31,
                f"old={period.old_count} new={period.new_count}",
            )
        )
        conflict = next(
            (
                c
                for c in period.dst_conflicts
                if c.kind == DST_REPEATED_HOUR and c.wall_local.startswith("2026-11-01 01:30")
            ),
            None,
        )
        checks.append(
            (
                "标记 2026-11-01 01:30 重复小时冲突",
                conflict is not None,
                conflict.wall_local if conflict else "未找到冲突",
            )
        )
        utc_values = (
            sorted(occurrence.utc.isoformat() for occurrence in conflict.occurrences)
            if conflict
            else []
        )
        expected = ["2026-11-01T05:30:00+00:00", "2026-11-01T06:30:00+00:00"]
        checks.append(
            ("两个实例分别为 EDT -04:00 与 EST -05:00", utc_values == expected, str(utc_values))
        )
        flagged = [pair for pair in period.pairs if "dst_repeated_hour" in pair.flags]
        checks.append(
            (
                "配对 #1/#2 携带 DST 标记",
                len(flagged) == 2,
                f"flagged_pairs={[p.ordinal for p in flagged]}",
            )
        )
        text = report.render_text()
        checks.append(
            (
                "文本报告含[DST重复小时]与两个偏移",
                "[DST重复小时]" in text and "-04:00" in text and "-05:00" in text,
                "render_text",
            )
        )

    elif scenario_id == "deleted":
        removed_pairs = [pair for pair in period.pairs if pair.status == REMOVED]
        checks.append(
            (
                "周期次数不匹配（旧 2 / 新 1）",
                period.count_mismatch and period.old_count == 2 and period.new_count == 1,
                f"old={period.old_count} new={period.new_count}",
            )
        )
        checks.append(
            (
                "恰好 1 条撤掉（组内 #2）",
                len(removed_pairs) == 1 and removed_pairs[0].ordinal == 2,
                f"removed={[p.ordinal for p in removed_pairs]}",
            )
        )
        removed_old = removed_pairs[0].old if removed_pairs else None
        old_ok = bool(
            removed_old and removed_old.local.isoformat().startswith("2026-02-15T10:00:00+08:00")
        )
        checks.append(
            (
                "定位被删旧时间 2026-02-15 10:00 +08:00",
                old_ok,
                removed_old.local.isoformat() if removed_old else "无旧触发",
            )
        )
        first_pair = period.pairs[0]
        keep_ok = first_pair.status == UNCHANGED and bool(
            first_pair.old
            and first_pair.old.local.isoformat().startswith("2026-02-01T10:00:00+08:00")
        )
        checks.append(("组内 #1（2 月 1 日）保留配对", keep_ok, f"status={first_pair.status}"))
        text = report.render_text()
        checks.append(
            (
                "文本报告含[撤掉]/[次数不匹配]与旧时间",
                "[撤掉]" in text and "[次数不匹配]" in text and "2026-02-15 10:00:00" in text,
                "render_text",
            )
        )
    else:
        raise ValueError(f"未知验收场景: {scenario_id!r}")

    return checks


SCENARIO_IDS = ("february", "dst", "deleted")


def run_canonical_demo(
    scenario: str = "all",
) -> tuple[list[ChangePreviewReport], list[tuple[str, bool, str]]]:
    """Run the canonical trials and return ``(reports, acceptance_checks)``."""
    requests = canonical_scenarios()
    if scenario == "all":
        selected = list(enumerate(SCENARIO_IDS))
    else:
        selected = [(SCENARIO_IDS.index(scenario), scenario)]

    service = ChangePreviewService()
    reports: list[ChangePreviewReport] = []
    all_checks: list[tuple[str, bool, str]] = []
    for index, scenario_id in selected:
        request = requests[index]
        report = service.preview(request)
        reports.append(report)
        for name, ok, detail in canonical_acceptance_checks(scenario_id, report):
            all_checks.append((f"{scenario_id}: {name}", ok, detail))
    return reports, all_checks


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m croniter.change_preview",
        description="基于 croniter 的服务化 cron 变更预览：配对新旧触发并标记移动/追加/撤掉、DST 与次数不匹配。",
    )
    subparsers = parser.add_subparsers(dest="command")

    demo_parser = subparsers.add_parser(
        "demo", help="运行三个验收场景（二月变更 / DST 重复小时 / 第二条删除）"
    )
    demo_parser.add_argument(
        "--scenario", choices=[*SCENARIO_IDS, "all"], default="all", help="只运行指定场景"
    )
    demo_parser.add_argument("--json", action="store_true", help="输出结构化 JSON")

    preview_parser = subparsers.add_parser("preview", help="对任意新旧 cron 与月份周期生成预览")
    preview_parser.add_argument(
        "--old",
        required=True,
        action="append",
        help="旧 cron 表达式；可重复传入多个公告条目（字段内逗号列表直接保留）",
    )
    preview_parser.add_argument(
        "--new",
        required=True,
        action="append",
        help="新 cron 表达式；可重复传入多个公告条目",
    )
    preview_parser.add_argument(
        "--tz", default="UTC", help="本地时区，如 Asia/Shanghai / America/New_York"
    )
    preview_parser.add_argument("--month", required=True, help="周期月份 YYYY-MM")
    preview_parser.add_argument("--key", default=None, help="周期组键（默认同 --month）")
    preview_parser.add_argument("--title", default="自定义 Cron 变更预览", help="报告标题")
    preview_parser.add_argument("--json", action="store_true", help="输出结构化 JSON")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "preview":
        try:
            year_text, month_text = args.month.split("-")
            year, month = int(year_text), int(month_text)
        except (ValueError, AttributeError):
            parser.error("--month 必须是 YYYY-MM 形式")
        request = ChangePreviewRequest(
            title=args.title,
            old_cron=args.old,
            new_cron=args.new,
            timezone=args.tz,
            periods=[month_period(year, month, args.tz, key=args.key or args.month)],
        )
        report = ChangePreviewService(timezone=args.tz).preview(request)
        print(report.to_json() if args.json else report.render_text())
        return 0

    scenario = getattr(args, "scenario", "all") or "all"
    as_json = getattr(args, "json", False)
    reports, checks = run_canonical_demo(scenario=scenario)
    failed = sum(1 for _name, ok, _detail in checks if not ok)
    if as_json:
        print(json.dumps([report.to_dict() for report in reports], ensure_ascii=False, indent=2))
        if failed:
            print(f"验收未通过: {failed} 项检查失败", file=sys.stderr)
            return 1
        return 0
    else:
        for report in reports:
            print(report.render_text())
            print()
        print("=" * 76)
        print(" 验收自检（报告必须能定位被影响的旧时间）:")
        for name, ok, detail in checks:
            print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        print("=" * 76)
        if failed:
            print(f" 验收未通过: {failed} 项检查失败", file=sys.stderr)
            return 1
        print(f" 全部 {len(checks)} 项验收检查通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
