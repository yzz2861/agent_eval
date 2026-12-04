#!/usr/bin/env python
"""
Bounded coverage-responsibility validation for cron expressions.

Several on-call systems may declare their own cron schedules independently.
When hand-over gaps appear, reading the expressions side by side does not
answer the operational question: *which declared source is responsible for
each required shift, and which required shift has no owner?*

This module answers that question with a deterministic, bounded scan:

* The **baseline cron** defines the shifts that must be covered. Only baseline
  occurrences are ever assigned; source occurrences that never coincide with
  a baseline occurrence are irrelevant.
* Each **source rule** declares a cron expression, a stable name and a
  priority. A source covers a baseline occurrence when its own schedule has an
  occurrence at the same absolute instant (UTC equality), so DST fold times
  are never conflated by naive wall-clock comparison.
* A unique highest-priority covering rule owns the occurrence. When the
  highest priority tier is shared by several covering rules the occurrence is
  reported as ``ambiguous`` instead of guessing an owner.
* An occurrence with no covering rule is ``uncovered``; the report exposes
  the first uncovered point directly.
* Every finding carries both local evidence (ISO-8601 with the zone offset and
  ``fold``) and UTC evidence (``...Z``), which is essential around DST
  fall-back transitions where one wall time happens twice.

The scan is always bounded: callers must supply either an ``end`` datetime or
a ``limit`` of baseline occurrences, and an internal ``max_occurrences``
safety cap prevents runaway enumeration.

Example (month-end-only rule plus a DST fall-back crossing rule)::

    from datetime import datetime
    from zoneinfo import ZoneInfo
    from croniter.coverage import SourceRule, check_coverage

    report = check_coverage(
        "0 0 * * *",
        [
            SourceRule("month_end_crew", "0 0 L * *", priority=1),
            SourceRule("early_month_crew", "0 0 1-27 * *", priority=10),
        ],
        start=datetime(2026, 1, 1, tzinfo=ZoneInfo("Asia/Shanghai")),
        end=datetime(2026, 4, 1, tzinfo=ZoneInfo("Asia/Shanghai")),
        tz="Asia/Shanghai",
    )
    print(report.first_uncovered.local, report.first_uncovered.utc)

    dst_report = check_coverage(
        "30 1 * * *",
        [SourceRule("fallback_watch", "30 1 * * *", priority=1)],
        start=datetime(2025, 11, 2, 0, 0, tzinfo=ZoneInfo("America/New_York")),
        end=datetime(2025, 11, 3, 0, 0, tzinfo=ZoneInfo("America/New_York")),
        tz="America/New_York",
    )
    for finding in dst_report.findings:
        print(finding.local, finding.utc, finding.status, finding.owner)
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo
from typing import Any, Optional, Union
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil.tz import gettz, tzlocal

from .croniter import UTC_DT, CroniterBadDateError, CroniterError, croniter

#: Baseline occurrence has exactly one highest-priority covering source.
COVERED = "covered"
#: Several covering sources share the highest priority tier.
AMBIGUOUS = "ambiguous"
#: No declared source fires at the baseline instant.
UNCOVERED = "uncovered"

TimezoneLike = Union[str, tzinfo, None]
BoundLike = Union[datetime, int, float, None]
SourceSpec = Union["SourceRule", Mapping[str, Any], Sequence[Any], str]

__all__ = [
    "AMBIGUOUS",
    "COVERED",
    "UNCOVERED",
    "CoverageBoundsError",
    "CoverageChecker",
    "CoverageError",
    "CoverageFinding",
    "CoverageMatch",
    "CoveragePoint",
    "CoverageReport",
    "CoverageRule",
    "CoverageResult",
    "CoverageSource",
    "CoverageValidator",
    "Candidate",
    "CoverageIssue",
    "DutyRule",
    "OccurrenceEvidence",
    "ResponsibilityRule",
    "SourceCron",
    "SourceRule",
    "TimeEvidence",
    "analyze_coverage",
    "check_coverage",
    "coerce_source_rule",
    "find_first_uncovered",
    "first_uncovered_at",
    "validate_coverage",
]


class CoverageError(CroniterError):
    """Base class for coverage-responsibility validation errors."""


class CoverageBoundsError(CoverageError):
    """Raised when a coverage scan is not bounded or exceeds its cap."""


def resolve_timezone(tz: TimezoneLike, default: Optional[tzinfo] = None) -> tzinfo:
    """Resolve an IANA name or ``tzinfo`` to a concrete timezone."""
    if tz is None:
        return default if default is not None else tzlocal()
    if isinstance(tz, tzinfo):
        return tz
    if isinstance(tz, str):
        try:
            return ZoneInfo(tz)
        except ZoneInfoNotFoundError:
            resolved = gettz(tz)
            if resolved is not None:
                return resolved
            raise CoverageError(f"Unknown timezone {tz!r}") from None
    raise TypeError(f"Unsupported timezone value: {tz!r}")


def timezone_label(tz: tzinfo) -> str:
    """Best human-readable label for a resolved timezone."""
    key = getattr(tz, "key", None)
    if isinstance(key, str) and key:
        return key
    zone = getattr(tz, "zone", None)
    if isinstance(zone, str) and zone:
        return zone
    name = tz.tzname(None)
    if name:
        return name
    return repr(tz)


def format_utc_offset(offset: Optional[timedelta]) -> str:
    """Format a UTC offset as ``+HH:MM`` (or ``+HH:MM:SS`` when needed)."""
    if offset is None:
        return "+00:00"
    total_seconds = int(offset.total_seconds())
    sign = "+" if total_seconds >= 0 else "-"
    total_seconds = abs(total_seconds)
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if seconds:
        return f"{sign}{hours:02d}:{minutes:02d}:{seconds:02d}"
    return f"{sign}{hours:02d}:{minutes:02d}"


@dataclass(frozen=True)
class TimeEvidence:
    """Local and UTC evidence for one occurrence instant."""

    #: ISO-8601 local wall time with the active UTC offset (fold-aware).
    local: str
    #: ISO-8601 UTC instant using the ``Z`` suffix.
    utc: str
    #: Naive local wall-clock time, e.g. ``2025-11-02T01:30:00``.
    wall: str
    #: POSIX timestamp of the absolute instant.
    timestamp: float
    #: Timezone abbreviation reported by the zone, e.g. ``EDT``/``EST``.
    tzname: str
    #: Active UTC offset as ``+HH:MM``.
    utc_offset: str
    #: PEP 495 fold (0 = first pass through a repeated wall time, 1 = second).
    fold: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "local": self.local,
            "utc": self.utc,
            "wall_local": self.wall,
            "timestamp": self.timestamp,
            "tzname": self.tzname,
            "utc_offset": self.utc_offset,
            "fold": self.fold,
        }


def build_time_evidence(moment: datetime) -> TimeEvidence:
    """Build :class:`TimeEvidence` for an aware (or UTC-assumed) datetime."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC_DT)
    utc_moment = moment.astimezone(UTC_DT)
    utc_iso = utc_moment.isoformat()
    if utc_iso.endswith("+00:00"):
        utc_iso = utc_iso[: -len("+00:00")] + "Z"
    return TimeEvidence(
        local=moment.isoformat(),
        utc=utc_iso,
        wall=moment.replace(tzinfo=None).isoformat(),
        timestamp=moment.timestamp(),
        tzname=moment.tzname() or "UTC",
        utc_offset=format_utc_offset(moment.utcoffset()),
        fold=moment.fold,
    )


def instant_key(moment: datetime) -> datetime:
    """Hashable UTC-normalized key used for instant-exact coverage matching."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC_DT)
    return moment.astimezone(UTC_DT)


def _coerce_priority(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"priority must be an int, got {type(value).__name__}")
    return value


@dataclass(frozen=True, eq=False)
class SourceRule:
    """A cron schedule declared by one on-call source system.

    ``priority`` uses the convention *smaller number = higher precedence*
    (``1`` is primary, ``10`` is backup). The checker can be switched to
    ``priority_direction="max"`` for teams that treat larger numbers as higher
    priority. Equality of the winning priority tier always produces ambiguity.
    """

    name: str
    expr: str
    priority: int = 100
    tz: TimezoneLike = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise CoverageError("SourceRule.name must be a non-empty string")
        if not isinstance(self.expr, str) or not self.expr.strip():
            raise CoverageError(f"SourceRule {self.name!r}: expr must be a non-empty string")
        _coerce_priority(self.priority)

    def timezone_label(self, default: Optional[tzinfo] = None) -> str:
        return timezone_label(resolve_timezone(self.tz, default))

    def to_dict(self, default_tz: Optional[tzinfo] = None) -> dict[str, Any]:
        return {
            "name": self.name,
            "expr": self.expr,
            "priority": self.priority,
            "timezone": self.timezone_label(default_tz),
        }


def coerce_source_rule(spec: SourceSpec, index: int) -> SourceRule:
    """Normalize a rule given as :class:`SourceRule`, mapping, tuple or string."""
    if isinstance(spec, SourceRule):
        return spec
    if isinstance(spec, str):
        return SourceRule(name=f"source-{index + 1}", expr=spec)
    if isinstance(spec, Mapping):
        name = spec.get("name", spec.get("source", spec.get("id")))
        expr = spec.get("expr", spec.get("expression", spec.get("cron")))
        priority = spec.get("priority", spec.get("prio", 100))
        tz_value = spec.get("tz", spec.get("timezone"))
        if name is None:
            name = f"source-{index + 1}"
        if expr is None:
            raise CoverageError(f"Source rule {name!r} is missing a cron expression")
        return SourceRule(
            name=str(name),
            expr=str(expr),
            priority=_coerce_priority(priority),
            tz=tz_value
            if isinstance(tz_value, (str, tzinfo)) or tz_value is None
            else str(tz_value),
        )
    if isinstance(spec, Sequence):
        items = list(spec)
        if not items:
            raise CoverageError("Source rule sequence must not be empty")
        if len(items) == 1:
            return SourceRule(name=f"source-{index + 1}", expr=str(items[0]))
        name, expr = str(items[0]), str(items[1])
        priority = _coerce_priority(items[2]) if len(items) > 2 else 100
        tz_value = items[3] if len(items) > 3 else None
        if tz_value is not None and not isinstance(tz_value, (str, tzinfo)):
            tz_value = str(tz_value)
        return SourceRule(name=name, expr=expr, priority=priority, tz=tz_value)
    raise TypeError(f"Unsupported source rule specification: {type(spec).__name__}")


@dataclass(frozen=True)
class Candidate:
    """One source rule covering a baseline occurrence, with its evidence."""

    rule: SourceRule
    evidence: TimeEvidence
    timezone_label: str = ""

    @property
    def priority(self) -> int:
        return self.rule.priority

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.rule.name,
            "expr": self.rule.expr,
            "priority": self.rule.priority,
            "timezone": self.timezone_label or self.evidence.tzname,
            "evidence": self.evidence.to_dict(),
        }


@dataclass
class CoverageFinding:
    """Assignment decision for a single baseline occurrence."""

    index: int
    at: datetime
    evidence: TimeEvidence
    status: str
    candidates: list[Candidate] = field(default_factory=list)
    owner: Optional[str] = None
    priority: Optional[int] = None
    tied_rules: list[str] = field(default_factory=list)

    @property
    def local(self) -> str:
        return self.evidence.local

    @property
    def utc(self) -> str:
        return self.evidence.utc

    @property
    def is_covered(self) -> bool:
        return self.status == COVERED

    @property
    def is_ambiguous(self) -> bool:
        return self.status == AMBIGUOUS

    @property
    def is_uncovered(self) -> bool:
        return self.status == UNCOVERED

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "local": self.evidence.local,
            "utc": self.evidence.utc,
            "wall_local": self.evidence.wall,
            "timezone": self.evidence.tzname,
            "utc_offset": self.evidence.utc_offset,
            "fold": self.evidence.fold,
            "timestamp": self.evidence.timestamp,
            "owner": self.owner,
            "priority": self.priority,
            "tied_rules": list(self.tied_rules),
            "candidates": [candidate.to_dict() for candidate in self.candidates],
        }


@dataclass
class CoverageReport:
    """Result of a bounded coverage-responsibility scan."""

    baseline_expr: str
    timezone: str
    findings: list[CoverageFinding]
    rules: list[SourceRule]
    window_start: Optional[TimeEvidence] = None
    window_end: Optional[TimeEvidence] = None
    limit: Optional[int] = None
    max_occurrences: int = 100_000
    priority_direction: str = "min"
    default_tzinfo: Any = None

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def covered_findings(self) -> list[CoverageFinding]:
        return [finding for finding in self.findings if finding.status == COVERED]

    @property
    def ambiguous_findings(self) -> list[CoverageFinding]:
        return [finding for finding in self.findings if finding.status == AMBIGUOUS]

    @property
    def uncovered_findings(self) -> list[CoverageFinding]:
        return [finding for finding in self.findings if finding.status == UNCOVERED]

    @property
    def covered_count(self) -> int:
        return len(self.covered_findings)

    @property
    def ambiguous_count(self) -> int:
        return len(self.ambiguous_findings)

    @property
    def uncovered_count(self) -> int:
        return len(self.uncovered_findings)

    @property
    def first_uncovered(self) -> Optional[CoverageFinding]:
        return self.uncovered_findings[0] if self.uncovered_findings else None

    @property
    def first_ambiguous(self) -> Optional[CoverageFinding]:
        return self.ambiguous_findings[0] if self.ambiguous_findings else None

    @property
    def first_issue(self) -> Optional[CoverageFinding]:
        """Earliest baseline point that is not uniquely owned."""
        for finding in self.findings:
            if finding.status != COVERED:
                return finding
        return None

    @property
    def fully_covered(self) -> bool:
        """True when every baseline point has at least one covering source."""
        return self.uncovered_count == 0

    @property
    def unambiguous(self) -> bool:
        """True when no priority tie was reported."""
        return self.ambiguous_count == 0

    @property
    def clean(self) -> bool:
        """True when every baseline point has exactly one responsible owner."""
        return self.fully_covered and self.unambiguous

    @property
    def covered(self) -> list[CoverageFinding]:
        """Alias for covered_findings."""
        return self.covered_findings

    @property
    def ambiguous(self) -> list[CoverageFinding]:
        """Alias for ambiguous_findings."""
        return self.ambiguous_findings

    @property
    def uncovered(self) -> list[CoverageFinding]:
        """Alias for uncovered_findings."""
        return self.uncovered_findings

    @property
    def assignments(self) -> list[CoverageFinding]:
        """All per-baseline assignment findings in chronological order."""
        return self.findings

    @property
    def first_uncovered_point(self) -> Optional[CoverageFinding]:
        """Alias for first_uncovered."""
        return self.first_uncovered

    @property
    def first_uncovered_at(self) -> Optional[datetime]:
        """The first uncovered baseline instant as an aware datetime."""
        finding = self.first_uncovered
        return finding.at if finding is not None else None

    def summary(self) -> dict[str, Any]:
        first_uncovered = self.first_uncovered
        first_ambiguous = self.first_ambiguous
        return {
            "total": self.total,
            "covered": self.covered_count,
            "ambiguous": self.ambiguous_count,
            "uncovered": self.uncovered_count,
            "fully_covered": self.fully_covered,
            "unambiguous": self.unambiguous,
            "clean": self.clean,
            "first_uncovered_index": first_uncovered.index if first_uncovered else None,
            "first_ambiguous_index": first_ambiguous.index if first_ambiguous else None,
            "owners": sorted(
                {finding.owner for finding in self.covered_findings if finding.owner}
            ),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_expr": self.baseline_expr,
            "timezone": self.timezone,
            "priority_direction": self.priority_direction,
            "window": {
                "start": self.window_start.to_dict() if self.window_start else None,
                "end": self.window_end.to_dict() if self.window_end else None,
                "limit": self.limit,
                "max_occurrences": self.max_occurrences,
            },
            "rules": [rule.to_dict(self.default_tzinfo) for rule in self.rules],
            "summary": self.summary(),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_json(self, *, indent: Optional[int] = 2, ensure_ascii: bool = False) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    def render_text(self) -> str:
        """Human-readable report with local and UTC evidence per finding."""
        lines: list[str] = [
            "Cron coverage responsibility report",
            "=" * 44,
            f"Baseline cron : {self.baseline_expr!r}",
            f"Timezone      : {self.timezone}",
            "Priority      : "
            + (
                "smaller number wins (min)"
                if self.priority_direction == "min"
                else "larger number wins (max)"
            ),
        ]
        if self.window_start is not None:
            window_end_local = self.window_end.local if self.window_end else "limit mode"
            window_end_utc = self.window_end.utc if self.window_end else "limit mode"
            lines.append(f"Window local  : {self.window_start.local} -> {window_end_local}")
            lines.append(f"Window UTC    : {self.window_start.utc} -> {window_end_utc}")
        lines.append(f"Sources       : {len(self.rules)} rule(s)")
        for rule in self.rules:
            lines.append(
                f"  - {rule.name}: expr={rule.expr!r} priority={rule.priority} "
                f"tz={rule.timezone_label(self.default_tzinfo)}"
            )
        summary = self.summary()
        lines.append(
            f"Summary       : {summary['total']} baseline occurrence(s) | "
            f"{summary['covered']} covered, {summary['ambiguous']} ambiguous, "
            f"{summary['uncovered']} uncovered"
        )
        if self.first_uncovered is not None:
            first = self.first_uncovered
            lines.append(f"First uncovered: #{first.index} local={first.local} utc={first.utc}")
        else:
            lines.append("First uncovered: none")
        if self.first_ambiguous is not None:
            first_ambiguous = self.first_ambiguous
            lines.append(
                f"First ambiguous: #{first_ambiguous.index} "
                f"local={first_ambiguous.local} utc={first_ambiguous.utc}"
            )
        else:
            lines.append("First ambiguous: none")
        lines.append("-" * 44)
        if not self.findings:
            lines.append("(no baseline occurrences in the bounded window)")
        for finding in self.findings:
            lines.append(
                f"#{finding.index:<3} {finding.status.upper():<9} "
                f"local={finding.local}  utc={finding.utc}"
            )
            if finding.status == COVERED:
                lines.append(f"      owner={finding.owner} priority={finding.priority}")
            elif finding.status == AMBIGUOUS:
                lines.append(
                    f"      ambiguous at priority={finding.priority}: "
                    f"{', '.join(finding.tied_rules)}"
                )
            for candidate in finding.candidates:
                lines.append(
                    f"      candidate {candidate.rule.name} p={candidate.priority} "
                    f"expr={candidate.rule.expr!r} local={candidate.evidence.local} "
                    f"utc={candidate.evidence.utc}"
                )
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render_text()


def _coerce_bound(value: BoundLike, tz: tzinfo) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        moment = datetime.fromtimestamp(float(value), UTC_DT)
    else:
        raise TypeError(
            f"Bound must be a datetime, epoch number or None, got {type(value).__name__}"
        )
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=tz)
    return moment.astimezone(tz)


def _resolve_bound_aliases(
    start: BoundLike, end: BoundLike, extra: dict[str, Any]
) -> tuple[BoundLike, BoundLike]:
    """Accept common start/end keyword aliases such as start_time."""
    start_keys = ("start_time", "start_datetime", "start_at", "from_time")
    end_keys = ("end_time", "end_datetime", "end_at", "to_time")
    if start is None:
        for key in start_keys:
            if key in extra:
                start = extra.pop(key)
                break
    else:
        for key in start_keys:
            extra.pop(key, None)
    if end is None:
        for key in end_keys:
            if key in extra:
                end = extra.pop(key)
                break
    else:
        for key in end_keys:
            extra.pop(key, None)
    window = extra.pop("window", None)
    if window is not None and start is None and end is None:
        try:
            start, end = window
        except (TypeError, ValueError) as exc:
            raise CoverageError("window must be a (start, end) pair") from exc
    return start, end


class CoverageChecker:
    """Run bounded coverage-responsibility checks for one baseline cron."""

    def __init__(
        self,
        baseline_expr: str,
        sources: Sequence[SourceSpec],
        *,
        tz: TimezoneLike = None,
        priority_direction: str = "min",
        day_or: bool = True,
        second_at_beginning: bool = False,
        max_occurrences: int = 100_000,
        **extra: Any,
    ) -> None:
        if not isinstance(baseline_expr, str) or not baseline_expr.strip():
            raise CoverageError("baseline_expr must be a non-empty cron expression")
        if priority_direction not in ("min", "max"):
            raise ValueError("priority_direction must be 'min' or 'max'")
        if isinstance(max_occurrences, bool) or not isinstance(max_occurrences, int):
            raise TypeError("max_occurrences must be an int")
        if max_occurrences < 1:
            raise ValueError("max_occurrences must be >= 1")

        tz = extra.pop("timezone", extra.pop("tz_name", tz))
        if extra:
            raise TypeError(
                f"CoverageChecker got unexpected keyword argument(s): {sorted(extra)!r}"
            )

        self.baseline_expr = baseline_expr
        self.default_tz = resolve_timezone(tz)
        self.priority_direction = priority_direction
        self.day_or = day_or
        self.second_at_beginning = second_at_beginning
        self.max_occurrences = max_occurrences
        self.rules: list[SourceRule] = [
            coerce_source_rule(spec, index) for index, spec in enumerate(sources)
        ]
        names = [rule.name for rule in self.rules]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise CoverageError(f"Duplicate source rule names are not allowed: {duplicates!r}")

    def _enumerate(
        self,
        expr: str,
        tz: tzinfo,
        start: datetime,
        end: Optional[datetime],
        limit: Optional[int],
    ) -> list[datetime]:
        """Enumerate cron occurrences in ``[start, end)`` (inclusive start)."""
        start = start.astimezone(tz)
        if end is not None:
            end = end.astimezone(tz)
        # Seed one microsecond before ``start`` so a match exactly on the
        # lower bound is returned by croniter's strictly-after cursor.
        seed = start - timedelta(microseconds=1)
        iterator = croniter(
            expr,
            seed,
            ret_type=datetime,
            day_or=self.day_or,
            second_at_beginning=self.second_at_beginning,
            max_years_between_matches=50,
        )
        occurrences: list[datetime] = []
        while True:
            try:
                moment = iterator.get_next(datetime)
            except CroniterBadDateError:
                break
            if end is not None and moment >= end:
                break
            if moment < start:
                continue
            occurrences.append(moment)
            if len(occurrences) > self.max_occurrences:
                raise CoverageBoundsError(
                    f"Cron expression {expr!r} exceeded max_occurrences="
                    f"{self.max_occurrences}; narrow the window, set limit, or raise "
                    "max_occurrences"
                )
            if limit is not None and len(occurrences) >= limit:
                break
        return occurrences

    def check(
        self,
        start: BoundLike = None,
        end: BoundLike = None,
        *,
        limit: Optional[int] = None,
        **extra: Any,
    ) -> CoverageReport:
        """Execute the bounded scan and return a CoverageReport."""
        start, end = _resolve_bound_aliases(start, end, extra)
        if extra:
            raise TypeError(
                f"CoverageChecker.check got unexpected keyword argument(s): {sorted(extra)!r}"
            )
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1
        ):
            raise ValueError("limit must be a positive int")

        start_dt = _coerce_bound(start, self.default_tz)
        if start_dt is None:
            start_dt = datetime.now(self.default_tz)
        end_dt = _coerce_bound(end, self.default_tz)

        if end_dt is not None and end_dt <= start_dt:
            raise CoverageBoundsError("Coverage window requires end > start")
        if end_dt is None and limit is None:
            raise CoverageBoundsError(
                "Coverage check is bounded: provide end=... for a time window or "
                "limit=N for a fixed number of baseline occurrences"
            )

        baseline_dates = self._enumerate(
            self.baseline_expr, self.default_tz, start_dt, end_dt, limit
        )

        if end_dt is not None:
            source_end = end_dt
        elif baseline_dates:
            # Include a source match exactly on the last baseline instant.
            source_end = baseline_dates[-1] + timedelta(microseconds=1)
        else:
            source_end = start_dt

        rule_indexes: list[dict[datetime, TimeEvidence]] = []
        for rule in self.rules:
            rule_tz = resolve_timezone(rule.tz, self.default_tz)
            rule_dates = self._enumerate(rule.expr, rule_tz, start_dt, source_end, None)
            index: dict[datetime, TimeEvidence] = {}
            for moment in rule_dates:
                key = instant_key(moment)
                if key not in index:
                    index[key] = build_time_evidence(moment)
            rule_indexes.append(index)

        findings: list[CoverageFinding] = []
        for sequence, baseline_moment in enumerate(baseline_dates, start=1):
            key = instant_key(baseline_moment)
            baseline_evidence = build_time_evidence(baseline_moment)
            candidates: list[Candidate] = []
            for rule, index in zip(self.rules, rule_indexes):
                source_evidence = index.get(key)
                if source_evidence is None:
                    continue
                rule_tz = resolve_timezone(rule.tz, self.default_tz)
                candidates.append(
                    Candidate(
                        rule=rule,
                        evidence=source_evidence,
                        timezone_label=timezone_label(rule_tz),
                    )
                )

            if not candidates:
                finding = CoverageFinding(
                    index=sequence,
                    at=baseline_moment,
                    evidence=baseline_evidence,
                    status=UNCOVERED,
                )
            else:
                if self.priority_direction == "min":
                    best_priority = min(candidate.priority for candidate in candidates)
                else:
                    best_priority = max(candidate.priority for candidate in candidates)
                top_tier = [
                    candidate for candidate in candidates if candidate.priority == best_priority
                ]
                candidates.sort(
                    key=lambda candidate: (
                        candidate.priority
                        if self.priority_direction == "min"
                        else -candidate.priority,
                        candidate.rule.name,
                    )
                )
                if len(top_tier) == 1:
                    winner = top_tier[0]
                    finding = CoverageFinding(
                        index=sequence,
                        at=baseline_moment,
                        evidence=baseline_evidence,
                        status=COVERED,
                        candidates=candidates,
                        owner=winner.rule.name,
                        priority=best_priority,
                    )
                else:
                    tied_names = sorted(candidate.rule.name for candidate in top_tier)
                    finding = CoverageFinding(
                        index=sequence,
                        at=baseline_moment,
                        evidence=baseline_evidence,
                        status=AMBIGUOUS,
                        candidates=candidates,
                        priority=best_priority,
                        tied_rules=tied_names,
                    )
            findings.append(finding)

        return CoverageReport(
            baseline_expr=self.baseline_expr,
            timezone=timezone_label(self.default_tz),
            findings=findings,
            rules=list(self.rules),
            window_start=build_time_evidence(start_dt),
            window_end=build_time_evidence(end_dt) if end_dt is not None else None,
            limit=limit,
            max_occurrences=self.max_occurrences,
            priority_direction=self.priority_direction,
            default_tzinfo=self.default_tz,
        )

    # Verb-style aliases for callers that prefer validate()/run().
    validate = check
    run = check


def check_coverage(
    baseline_expr: str,
    sources: Sequence[SourceSpec],
    start: BoundLike = None,
    end: BoundLike = None,
    *,
    tz: TimezoneLike = None,
    limit: Optional[int] = None,
    priority_direction: str = "min",
    day_or: bool = True,
    second_at_beginning: bool = False,
    max_occurrences: int = 100_000,
    **extra: Any,
) -> CoverageReport:
    """Validate coverage of ``baseline_expr`` by the declared source crons.

    See :class:`CoverageChecker` for the full semantics. The scan is bounded by
    ``[start, end)`` or by ``limit`` baseline occurrences.
    """
    tz = extra.pop("timezone", extra.pop("tz_name", tz))
    start, end = _resolve_bound_aliases(start, end, extra)
    if extra:
        raise TypeError(f"check_coverage() got unexpected keyword argument(s): {sorted(extra)!r}")
    checker = CoverageChecker(
        baseline_expr,
        sources,
        tz=tz,
        priority_direction=priority_direction,
        day_or=day_or,
        second_at_beginning=second_at_beginning,
        max_occurrences=max_occurrences,
    )
    return checker.check(start, end, limit=limit)


def find_first_uncovered(
    baseline_expr: str,
    sources: Sequence[SourceSpec],
    start: BoundLike = None,
    end: BoundLike = None,
    *,
    tz: TimezoneLike = None,
    limit: Optional[int] = None,
    priority_direction: str = "min",
    day_or: bool = True,
    second_at_beginning: bool = False,
    max_occurrences: int = 100_000,
    **extra: Any,
) -> Optional[CoverageFinding]:
    """Return the first uncovered baseline finding, or ``None`` if fully covered."""
    return check_coverage(
        baseline_expr,
        sources,
        start,
        end,
        tz=tz,
        limit=limit,
        priority_direction=priority_direction,
        day_or=day_or,
        second_at_beginning=second_at_beginning,
        max_occurrences=max_occurrences,
        **extra,
    ).first_uncovered


def first_uncovered_at(
    baseline_expr: str,
    sources: Sequence[SourceSpec],
    start: BoundLike = None,
    end: BoundLike = None,
    *,
    tz: TimezoneLike = None,
    limit: Optional[int] = None,
    **kwargs: Any,
) -> Optional[datetime]:
    """Return the first uncovered baseline instant as an aware datetime."""
    finding = find_first_uncovered(
        baseline_expr, sources, start, end, tz=tz, limit=limit, **kwargs
    )
    return finding.at if finding is not None else None


# ---------------------------------------------------------------------------
# Naming aliases for callers that prefer the domain vocabulary of the task.
# ---------------------------------------------------------------------------
CoverageValidator = CoverageChecker
CoverageAnalyzer = CoverageChecker
CoverageResult = CoverageReport
CoverageValidationReport = CoverageReport
CoveragePoint = CoverageFinding
CoverageIssue = CoverageFinding
CoverageMatch = Candidate
AssignmentCandidate = Candidate
SourceCron = SourceRule
CoverageSource = SourceRule
CoverageRule = SourceRule
DutyRule = SourceRule
ResponsibilityRule = SourceRule
OccurrenceEvidence = TimeEvidence
validate_coverage = check_coverage
analyze_coverage = check_coverage
verify_coverage = check_coverage
coverage_check = check_coverage
first_uncovered = find_first_uncovered
