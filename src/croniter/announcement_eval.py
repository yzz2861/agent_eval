"""Reusable evaluation layer for weekly schedule announcements.

A *schedule group* (a 班表/roster) owns several *notification plans*.  Each
plan is a cron expression that :mod:`croniter.croniter` expands into concrete
candidate instants.  Operations requires that every group emits at most one
announcement per **local business week**, and that the competing plans follow
their priority order.

The layer provides:

* :class:`NotificationPlan` -- a cron plan with a stable id and priority
  (smaller priority value means higher precedence);
* :func:`expand_group` -- seam-safe, half-open ``[start, end)`` expansion via
  croniter; adjacent short windows concatenate to the same instance batch as
  one covering window;
* :func:`merge_by_cycle` -- groups candidates by local week and selects the
  single winner with a deterministic ``(priority, instant, plan_id)`` key,
  recording every skipped candidate with a machine-readable reason, including
  candidates that land on the local weekend;
* :func:`evaluate_schedule` / :func:`evaluate_schedule_windows` -- the
  end-to-end evaluation entry points returning an auditable
  :class:`EvaluationResult`.

The result is a pure function of the plans and the interval: shuffling the
input order while keeping priorities (and stable plan ids) unchanged yields
the same :meth:`EvaluationResult.signature`.

Example
-------

    >>> from datetime import datetime
    >>> from zoneinfo import ZoneInfo
    >>> plans = [
    ...     NotificationPlan(plan_id="mon", cron="0 9 * * 1", priority=1),
    ...     NotificationPlan(plan_id="sat", cron="0 10 * * 6", priority=2),
    ... ]
    >>> tz = ZoneInfo("Asia/Shanghai")
    >>> result = evaluate_schedule(
    ...     "roster-1",
    ...     plans,
    ...     datetime(2026, 12, 7, tzinfo=tz),
    ...     datetime(2026, 12, 14, tzinfo=tz),
    ...     timezone=tz,
    ... )
    >>> result.announcements[0].plan_id
    'mon'
    >>> result.skipped[0].reason
    'priority_superseded'
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from zoneinfo import ZoneInfo

from .croniter import CroniterBadDateError, croniter

__all__ = [
    "WEEKEND_DAYS",
    "WindowSpec",
    "WeekendPolicy",
    "WeekCycle",
    "NotificationPlan",
    "ScheduleGroup",
    "CandidateInstance",
    "SkipRecord",
    "Announcement",
    "CycleDecision",
    "EvaluationResult",
    "resolve_timezone",
    "week_cycle_for",
    "expand_plan",
    "expand_group",
    "expand_windows",
    "merge_by_cycle",
    "evaluate_schedule",
    "evaluate_schedule_windows",
    "evaluate_groups",
]

#: Python ``weekday()`` values for Saturday and Sunday (Monday == 0).
WEEKEND_DAYS: Tuple[int, ...] = (5, 6)

#: Skip reason: a candidate lost to a plan with a smaller priority number.
REASON_PRIORITY_SUPERSEDED = "priority_superseded"
#: Skip reason: same priority; an earlier (or stable tie-broken) candidate won.
REASON_SAME_PRIORITY_EARLIER = "same_priority_earlier_wins"
#: Skip reason: the candidate falls on a local weekend day and the active
#: weekend policy excludes such candidates before priority selection.
REASON_WEEKEND_EXCLUDED = "weekend_excluded"

_SLUG_RE = re.compile(r"[^0-9A-Za-z]+")


class WeekendPolicy(str, Enum):
    """How candidates landing on local weekend days are treated."""

    #: Weekend candidates stay eligible; priority decides (the default).
    PRIORITY = "priority"
    #: Weekend candidates are recorded as skipped before priority selection.
    EXCLUDE_WEEKEND = "exclude_weekend"


TimezoneLike = Optional[Union[str, tzinfo]]
WindowLike = Union["WindowSpec", Tuple[datetime, datetime]]


def resolve_timezone(timezone: TimezoneLike) -> tzinfo:
    """Resolve a timezone name or ``tzinfo`` to a concrete ``tzinfo``."""
    if timezone is None:
        return datetime.now().astimezone().tzinfo or ZoneInfo("UTC")
    if isinstance(timezone, str):
        try:
            return ZoneInfo(timezone)
        except Exception as exc:  # pragma: no cover - defensive zoneinfo errors
            raise ValueError(f"unknown timezone: {timezone!r}") from exc
    if isinstance(timezone, tzinfo):
        return timezone
    raise TypeError(f"timezone must be a str or tzinfo, got {type(timezone)!r}")


def _timezone_name(timezone: tzinfo, requested: TimezoneLike) -> str:
    if isinstance(requested, str):
        return requested
    key = getattr(timezone, "key", None)
    return str(key or timezone)


def as_aware(value: datetime, tz: tzinfo) -> datetime:
    """Attach ``tz`` to a naive datetime or convert an aware one to ``tz``."""
    if not isinstance(value, datetime):
        raise TypeError(f"expected datetime, got {type(value)!r}")
    if value.tzinfo is None:
        return value.replace(tzinfo=tz)
    return value.astimezone(tz)


@dataclass(frozen=True)
class WeekCycle:
    """A local business week as a half-open ``[start, end)`` interval."""

    start: datetime
    end: datetime
    week_start_weekday: int = 0

    @property
    def cycle_id(self) -> str:
        """Stable, order-independent cycle identifier based on the start date."""
        return f"week-{self.start.date().isoformat()}"

    @property
    def label(self) -> str:
        last_day = self.end - timedelta(days=1)
        return f"{self.start.date().isoformat()}..{last_day.date().isoformat()}"


def week_cycle_for(at: datetime, week_start_weekday: int = 0) -> WeekCycle:
    """Return the local week cycle containing aware datetime ``at``.

    ``week_start_weekday`` follows Python's ``weekday()`` convention
    (Monday=0 ... Sunday=6); the default is a Monday-start business week.
    """
    if at.tzinfo is None:
        raise ValueError("week_cycle_for requires a timezone-aware datetime")
    if not 0 <= week_start_weekday <= 6:
        raise ValueError("week_start_weekday must be in 0..6 (Monday=0)")
    day = at.date()
    offset_days = (day.weekday() - week_start_weekday) % 7
    start_date = day - timedelta(days=offset_days)
    start = datetime.combine(start_date, datetime.min.time(), tzinfo=at.tzinfo)
    return WeekCycle(
        start=start,
        end=start + timedelta(days=7),
        week_start_weekday=week_start_weekday,
    )


def _stable_plan_id(plan: "NotificationPlan") -> str:
    slug_source = plan.name or plan.cron
    slug = _SLUG_RE.sub("-", slug_source).strip("-").lower() or "plan"
    fingerprint_source = "\x1f".join(
        (
            plan.cron.strip(),
            str(plan.priority),
            plan.name or "",
            str(plan.timezone or ""),
        )
    )
    fingerprint = hashlib.sha1(fingerprint_source.encode("utf-8")).hexdigest()[:8]
    return f"{slug}-{fingerprint}"


@dataclass(frozen=True)
class NotificationPlan:
    """One cron notification plan belonging to a schedule group.

    ``priority`` is ordered with *smaller values winning* (priority 1 is the
    highest precedence).  ``plan_id`` is the stable identity used by the
    deterministic tie-break; when omitted it is derived from the plan content
    so shuffling inputs cannot change the result.
    """

    cron: str
    priority: int
    plan_id: Optional[str] = None
    name: Optional[str] = None
    timezone: TimezoneLike = None
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.cron, str) or not self.cron.strip():
            raise ValueError("NotificationPlan.cron must be a non-empty cron expression")
        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise TypeError(
                "NotificationPlan.priority must be an int; smaller = higher precedence"
            )
        if self.plan_id is None or not str(self.plan_id).strip():
            object.__setattr__(self, "plan_id", _stable_plan_id(self))


@dataclass(frozen=True)
class ScheduleGroup:
    """A 班表: a group id plus its notification plans and local calendar."""

    group_id: str
    plans: Sequence[NotificationPlan]
    timezone: TimezoneLike = None
    week_start_weekday: int = 0
    weekend_days: Sequence[int] = WEEKEND_DAYS
    weekend_policy: WeekendPolicy = WeekendPolicy.PRIORITY

    def __post_init__(self) -> None:
        if not self.group_id:
            raise ValueError("ScheduleGroup.group_id must be non-empty")
        plans = tuple(self.plans)
        for plan in plans:
            if not isinstance(plan, NotificationPlan):
                raise TypeError("ScheduleGroup.plans must contain NotificationPlan instances")
        object.__setattr__(self, "plans", plans)


@dataclass(frozen=True)
class WindowSpec:
    """A half-open evaluation window ``[start, end)``."""

    start: datetime
    end: datetime
    label: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.start, datetime) or not isinstance(self.end, datetime):
            raise TypeError("WindowSpec start/end must be datetime instances")
        if self.end <= self.start:
            raise ValueError("WindowSpec requires end > start")


@dataclass(frozen=True)
class CandidateInstance:
    """One concrete cron firing assigned to a local week cycle."""

    plan_id: str
    cron: str
    priority: int
    at: datetime
    cycle_id: str
    cycle_start: datetime
    cycle_end: datetime
    on_weekend: bool
    plan_name: Optional[str] = None


@dataclass(frozen=True)
class SkipRecord:
    """An auditable explanation of why a candidate did not become the announcement."""

    plan_id: str
    cron: str
    priority: int
    at: datetime
    cycle_id: str
    reason: str
    message: str
    on_weekend: bool
    plan_name: Optional[str] = None
    winner_plan_id: Optional[str] = None
    winner_at: Optional[datetime] = None
    winner_priority: Optional[int] = None


@dataclass(frozen=True)
class Announcement:
    """The single weekly announcement selected for one cycle."""

    cycle_id: str
    cycle_start: datetime
    cycle_end: datetime
    plan_id: str
    cron: str
    priority: int
    at: datetime
    candidate_count: int
    skipped: Tuple[SkipRecord, ...] = field(default_factory=tuple)
    plan_name: Optional[str] = None


@dataclass(frozen=True)
class CycleDecision:
    """The full merge decision for one local week."""

    cycle: WeekCycle
    candidates: Tuple[CandidateInstance, ...]
    announcement: Optional[Announcement]
    skipped: Tuple[SkipRecord, ...]

    @property
    def winner(self) -> Optional[CandidateInstance]:
        if self.announcement is None:
            return None
        for candidate in self.candidates:
            if (
                candidate.plan_id == self.announcement.plan_id
                and candidate.at == self.announcement.at
            ):
                return candidate
        return None


@dataclass(frozen=True)
class EvaluationResult:
    """All cycles, the selected announcements and the complete skip audit."""

    group_id: str
    timezone: str
    start: datetime
    end: datetime
    week_start_weekday: int
    weekend_policy: str
    weekend_days: Tuple[int, ...]
    plans: Tuple[NotificationPlan, ...]
    candidates: Tuple[CandidateInstance, ...]
    decisions: Tuple[CycleDecision, ...]

    @property
    def announcements(self) -> Tuple[Announcement, ...]:
        return tuple(
            decision.announcement
            for decision in self.decisions
            if decision.announcement is not None
        )

    @property
    def skipped(self) -> Tuple[SkipRecord, ...]:
        return tuple(record for decision in self.decisions for record in decision.skipped)

    def signature(self) -> Tuple[Any, ...]:
        """Order-independent canonical signature used by equivalence checks."""
        plan_sig = tuple(
            sorted(
                (
                    plan.plan_id,
                    plan.cron,
                    plan.priority,
                    plan.name or "",
                    str(plan.timezone or ""),
                    plan.enabled,
                )
                for plan in self.plans
            )
        )
        candidate_sig = tuple(
            sorted(
                (
                    candidate.cycle_id,
                    candidate.at.isoformat(),
                    candidate.plan_id,
                    candidate.priority,
                    candidate.cron,
                    candidate.on_weekend,
                )
                for candidate in self.candidates
            )
        )
        decision_sig = tuple(
            (
                decision.cycle.cycle_id,
                decision.cycle.start.isoformat(),
                decision.cycle.end.isoformat(),
                _announcement_signature(decision.announcement),
                tuple(
                    sorted(
                        (
                            record.plan_id,
                            record.at.isoformat(),
                            record.reason,
                            record.message,
                            record.on_weekend,
                            record.winner_plan_id or "",
                        )
                        for record in decision.skipped
                    )
                ),
            )
            for decision in self.decisions
        )
        return (
            self.group_id,
            self.timezone,
            self.week_start_weekday,
            self.weekend_policy,
            tuple(sorted(self.weekend_days)),
            plan_sig,
            candidate_sig,
            decision_sig,
        )

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serializable audit view (datetimes as ISO-8601 strings)."""
        return {
            "group_id": self.group_id,
            "timezone": self.timezone,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "week_start_weekday": self.week_start_weekday,
            "weekend_policy": self.weekend_policy,
            "weekend_days": list(self.weekend_days),
            "plans": [
                {
                    "plan_id": plan.plan_id,
                    "name": plan.name,
                    "cron": plan.cron,
                    "priority": plan.priority,
                    "timezone": str(plan.timezone) if plan.timezone is not None else None,
                    "enabled": plan.enabled,
                }
                for plan in self.plans
            ],
            "candidates": [_candidate_dict(candidate) for candidate in self.candidates],
            "announcements": [_announcement_dict(item) for item in self.announcements],
            "decisions": [_decision_dict(decision) for decision in self.decisions],
            "skipped": [_skip_dict(record) for record in self.skipped],
        }


def _candidate_order_key(candidate: CandidateInstance) -> Tuple[datetime, str, str, int]:
    return (candidate.at, candidate.plan_id, candidate.cron, candidate.priority)


def _selection_key(candidate: CandidateInstance) -> Tuple[int, datetime, str, str]:
    return (candidate.priority, candidate.at, candidate.plan_id, candidate.cron)


def _skip_order_key(record: SkipRecord) -> Tuple[datetime, str, str]:
    return (record.at, record.plan_id, record.reason)


def _fmt_at(value: datetime) -> str:
    return value.isoformat()


def _make_skip(
    candidate: CandidateInstance,
    reason: str,
    message: str,
    *,
    winner: Optional[CandidateInstance] = None,
) -> SkipRecord:
    return SkipRecord(
        plan_id=candidate.plan_id,
        plan_name=candidate.plan_name,
        cron=candidate.cron,
        priority=candidate.priority,
        at=candidate.at,
        cycle_id=candidate.cycle_id,
        reason=reason,
        message=message,
        on_weekend=candidate.on_weekend,
        winner_plan_id=winner.plan_id if winner is not None else None,
        winner_at=winner.at if winner is not None else None,
        winner_priority=winner.priority if winner is not None else None,
    )


def _coerce_window(window: WindowLike, group_tz: tzinfo) -> WindowSpec:
    if isinstance(window, WindowSpec):
        return WindowSpec(
            start=as_aware(window.start, group_tz),
            end=as_aware(window.end, group_tz),
            label=window.label,
        )
    if isinstance(window, tuple) and len(window) == 2:
        start, end = window
        return WindowSpec(start=as_aware(start, group_tz), end=as_aware(end, group_tz))
    raise TypeError(f"window must be a WindowSpec or (start, end) tuple, got {type(window)!r}")


def expand_plan(
    plan: NotificationPlan,
    start: datetime,
    end: datetime,
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> Tuple[CandidateInstance, ...]:
    """Expand one plan over half-open ``[start, end)`` via croniter.

    The iterator is seeded one microsecond before ``start`` so a firing
    exactly at ``start`` is included, while a firing exactly at ``end`` is
    excluded.  This makes adjacent windows stitch without gaps or duplicates.
    """
    if not isinstance(plan, NotificationPlan):
        raise TypeError("plan must be a NotificationPlan")
    if not plan.enabled:
        return ()

    group_tz = resolve_timezone(timezone)
    lo = as_aware(start, group_tz)
    hi = as_aware(end, group_tz)
    if hi <= lo:
        raise ValueError("expansion window requires end > start")

    plan_tz = resolve_timezone(plan.timezone) if plan.timezone is not None else group_tz
    lo_plan = lo.astimezone(plan_tz)
    hi_plan = hi.astimezone(plan_tz)

    # Seed just before the lower bound: croniter.get_next() returns the first
    # match strictly after its current position, so the epsilon makes a match
    # at ``lo`` visible while the ``< hi_plan`` test enforces the open upper end.
    iterator = croniter(plan.cron, lo_plan - timedelta(microseconds=1), ret_type=datetime)
    candidates: List[CandidateInstance] = []
    try:
        firing = iterator.get_next(datetime)
        while firing < hi_plan:
            at_group = firing.astimezone(group_tz)
            cycle = week_cycle_for(at_group, week_start_weekday)
            candidates.append(
                CandidateInstance(
                    plan_id=plan.plan_id,
                    plan_name=plan.name,
                    cron=plan.cron,
                    priority=plan.priority,
                    at=at_group,
                    cycle_id=cycle.cycle_id,
                    cycle_start=cycle.start,
                    cycle_end=cycle.end,
                    on_weekend=at_group.weekday() in tuple(weekend_days),
                )
            )
            firing = iterator.get_next(datetime)
    except CroniterBadDateError:
        # croniter gives up after its search horizon for expressions that have
        # no match in range (e.g. Feb 31); treat that as no instances.
        pass
    return tuple(sorted(candidates, key=_candidate_order_key))


def expand_group(
    plans: Iterable[NotificationPlan],
    start: datetime,
    end: datetime,
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> Tuple[CandidateInstance, ...]:
    """Expand every plan in a group and return time-ordered candidates."""
    candidates: List[CandidateInstance] = []
    for plan in plans:
        candidates.extend(
            expand_plan(
                plan,
                start,
                end,
                timezone=timezone,
                week_start_weekday=week_start_weekday,
                weekend_days=weekend_days,
            )
        )
    return tuple(sorted(candidates, key=_candidate_order_key))


def expand_windows(
    plans: Iterable[NotificationPlan],
    windows: Sequence[WindowLike],
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> Tuple[CandidateInstance, ...]:
    """Expand each adjacent half-open window and concatenate the batches.

    For ordered, contiguous partitions ``[t0, t1), [t1, t2), ...`` the result
    is identical (same instances, same order) to ``expand_group(plans, t0,
    tn)`` thanks to the seam-safe expansion.
    """
    group_tz = resolve_timezone(timezone)
    pooled: List[CandidateInstance] = []
    for window in windows:
        spec = _coerce_window(window, group_tz)
        pooled.extend(
            expand_group(
                plans,
                spec.start,
                spec.end,
                timezone=group_tz,
                week_start_weekday=week_start_weekday,
                weekend_days=weekend_days,
            )
        )
    return tuple(pooled)


def _coerce_policy(policy: Union[WeekendPolicy, str]) -> WeekendPolicy:
    if isinstance(policy, WeekendPolicy):
        return policy
    return WeekendPolicy(policy)


def merge_by_cycle(
    candidates: Iterable[CandidateInstance],
    *,
    weekend_policy: Union[WeekendPolicy, str] = WeekendPolicy.PRIORITY,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
    week_start_weekday: int = 0,
) -> Tuple[CycleDecision, ...]:
    """Merge same-group candidates into one decision per local week.

    Selection key is ``(priority asc, instant asc, plan_id asc, cron asc)``,
    so the outcome never depends on the order candidates were supplied in.
    """
    policy = _coerce_policy(weekend_policy)
    weekend_day_set = frozenset(weekend_days)

    groups: Dict[str, List[CandidateInstance]] = {}
    cycles: Dict[str, WeekCycle] = {}
    for candidate in candidates:
        groups.setdefault(candidate.cycle_id, []).append(candidate)
        cycles.setdefault(
            candidate.cycle_id,
            WeekCycle(candidate.cycle_start, candidate.cycle_end, week_start_weekday),
        )

    decisions: List[CycleDecision] = []
    for cycle_id in sorted(groups, key=lambda cid: cycles[cid].start):
        cycle = cycles[cycle_id]
        cycle_candidates = tuple(sorted(groups[cycle_id], key=_candidate_order_key))
        skip_records: List[SkipRecord] = []
        eligible: List[CandidateInstance] = []

        if policy is WeekendPolicy.EXCLUDE_WEEKEND:
            for candidate in cycle_candidates:
                if candidate.at.weekday() in weekend_day_set:
                    skip_records.append(
                        _make_skip(
                            candidate,
                            REASON_WEEKEND_EXCLUDED,
                            f"Plan {candidate.plan_id!r} ({candidate.cron}) fires at "
                            f"{_fmt_at(candidate.at)} local, which falls on a local weekend "
                            f"day (weekday={candidate.at.weekday()}, weekend_days="
                            f"{sorted(weekend_day_set)}); the exclude_weekend policy skips "
                            f"this candidate before priority selection for cycle {cycle_id}.",
                        )
                    )
                else:
                    eligible.append(candidate)
        else:
            eligible.extend(cycle_candidates)

        winner = min(eligible, key=_selection_key) if eligible else None

        announcement: Optional[Announcement] = None
        if winner is not None:
            for candidate in sorted(eligible, key=_selection_key)[1:]:
                if candidate.priority > winner.priority:
                    reason = REASON_PRIORITY_SUPERSEDED
                    message = (
                        f"Plan {candidate.plan_id!r} (priority {candidate.priority}, "
                        f"cron {candidate.cron}) candidate at {_fmt_at(candidate.at)} is "
                        f"skipped in cycle {cycle_id}: higher-priority plan "
                        f"{winner.plan_id!r} (priority {winner.priority}) is selected at "
                        f"{_fmt_at(winner.at)}."
                    )
                else:
                    reason = REASON_SAME_PRIORITY_EARLIER
                    message = (
                        f"Plan {candidate.plan_id!r} (priority {candidate.priority}) "
                        f"candidate at {_fmt_at(candidate.at)} is skipped in cycle "
                        f"{cycle_id}: same-priority plan {winner.plan_id!r} candidate at "
                        f"{_fmt_at(winner.at)} wins by earliest occurrence / stable "
                        f"identity tie-break."
                    )
                if candidate.on_weekend:
                    message += (
                        f" Note: this skipped candidate itself lands on the local weekend "
                        f"(weekday={candidate.at.weekday()})."
                    )
                skip_records.append(_make_skip(candidate, reason, message, winner=winner))

            ordered_skips = tuple(sorted(skip_records, key=_skip_order_key))
            announcement = Announcement(
                cycle_id=cycle.cycle_id,
                cycle_start=cycle.start,
                cycle_end=cycle.end,
                plan_id=winner.plan_id,
                plan_name=winner.plan_name,
                cron=winner.cron,
                priority=winner.priority,
                at=winner.at,
                candidate_count=len(cycle_candidates),
                skipped=ordered_skips,
            )

        ordered_skips = tuple(sorted(skip_records, key=_skip_order_key))
        decisions.append(
            CycleDecision(
                cycle=cycle,
                candidates=cycle_candidates,
                announcement=announcement,
                skipped=ordered_skips,
            )
        )
    return tuple(decisions)


def evaluate_schedule(
    group_id: str,
    plans: Iterable[NotificationPlan],
    start: datetime,
    end: datetime,
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_policy: Union[WeekendPolicy, str] = WeekendPolicy.PRIORITY,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> EvaluationResult:
    """Expand a group's plans over ``[start, end)`` and merge weekly cycles."""
    plan_tuple = tuple(plans)
    for plan in plan_tuple:
        if not isinstance(plan, NotificationPlan):
            raise TypeError("plans must be NotificationPlan instances")
    if not group_id:
        raise ValueError("group_id must be non-empty")

    tz = resolve_timezone(timezone)
    lo = as_aware(start, tz)
    hi = as_aware(end, tz)
    candidates = expand_group(
        plan_tuple,
        lo,
        hi,
        timezone=tz,
        week_start_weekday=week_start_weekday,
        weekend_days=weekend_days,
    )
    decisions = merge_by_cycle(
        candidates,
        weekend_policy=weekend_policy,
        weekend_days=weekend_days,
        week_start_weekday=week_start_weekday,
    )
    return EvaluationResult(
        group_id=group_id,
        timezone=_timezone_name(tz, timezone),
        start=lo,
        end=hi,
        week_start_weekday=week_start_weekday,
        weekend_policy=_coerce_policy(weekend_policy).value,
        weekend_days=tuple(weekend_days),
        plans=plan_tuple,
        candidates=candidates,
        decisions=decisions,
    )


def evaluate_schedule_windows(
    group_id: str,
    plans: Iterable[NotificationPlan],
    windows: Sequence[WindowLike],
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_policy: Union[WeekendPolicy, str] = WeekendPolicy.PRIORITY,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> EvaluationResult:
    """Evaluate a partition of short windows by pooling their instances first.

    The windows must be ordered, adjacent half-open intervals.  Candidates are
    concatenated across windows and merged once by business cycle, so a week
    cut by a window seam still produces exactly one announcement.
    """
    if not windows:
        raise ValueError("at least one window is required")
    tz = resolve_timezone(timezone)
    specs = [_coerce_window(window, tz) for window in windows]
    candidates = expand_windows(
        plans,
        specs,
        timezone=tz,
        week_start_weekday=week_start_weekday,
        weekend_days=weekend_days,
    )
    decisions = merge_by_cycle(
        candidates,
        weekend_policy=weekend_policy,
        weekend_days=weekend_days,
        week_start_weekday=week_start_weekday,
    )
    return EvaluationResult(
        group_id=group_id,
        timezone=_timezone_name(tz, timezone),
        start=specs[0].start,
        end=specs[-1].end,
        week_start_weekday=week_start_weekday,
        weekend_policy=_coerce_policy(weekend_policy).value,
        weekend_days=tuple(weekend_days),
        plans=tuple(plans),
        candidates=candidates,
        decisions=decisions,
    )


def evaluate_groups(
    groups: Iterable[ScheduleGroup],
    start: datetime,
    end: datetime,
    *,
    timezone: TimezoneLike = None,
    week_start_weekday: int = 0,
    weekend_policy: Union[WeekendPolicy, str] = WeekendPolicy.PRIORITY,
    weekend_days: Sequence[int] = WEEKEND_DAYS,
) -> Tuple[EvaluationResult, ...]:
    """Evaluate many schedule groups (班表) with shared window defaults.

    Each group keeps its own timezone / week / weekend overrides; every group
    independently gets at most one announcement per local week.
    """
    results: List[EvaluationResult] = []
    for group in groups:
        if not isinstance(group, ScheduleGroup):
            raise TypeError("groups must be ScheduleGroup instances")
        results.append(
            evaluate_schedule(
                group.group_id,
                group.plans,
                start,
                end,
                timezone=group.timezone if group.timezone is not None else timezone,
                week_start_weekday=group.week_start_weekday or week_start_weekday,
                weekend_policy=group.weekend_policy or weekend_policy,
                weekend_days=group.weekend_days if group.weekend_days else weekend_days,
            )
        )
    return tuple(results)


def _candidate_dict(candidate: CandidateInstance) -> Dict[str, Any]:
    return {
        "plan_id": candidate.plan_id,
        "plan_name": candidate.plan_name,
        "cron": candidate.cron,
        "priority": candidate.priority,
        "at": candidate.at.isoformat(),
        "cycle_id": candidate.cycle_id,
        "on_weekend": candidate.on_weekend,
    }


def _skip_dict(record: SkipRecord) -> Dict[str, Any]:
    return {
        "plan_id": record.plan_id,
        "plan_name": record.plan_name,
        "cron": record.cron,
        "priority": record.priority,
        "at": record.at.isoformat(),
        "cycle_id": record.cycle_id,
        "reason": record.reason,
        "message": record.message,
        "on_weekend": record.on_weekend,
        "winner_plan_id": record.winner_plan_id,
        "winner_at": record.winner_at.isoformat() if record.winner_at else None,
        "winner_priority": record.winner_priority,
    }


def _announcement_dict(announcement: Announcement) -> Dict[str, Any]:
    return {
        "cycle_id": announcement.cycle_id,
        "cycle_start": announcement.cycle_start.isoformat(),
        "cycle_end": announcement.cycle_end.isoformat(),
        "plan_id": announcement.plan_id,
        "plan_name": announcement.plan_name,
        "cron": announcement.cron,
        "priority": announcement.priority,
        "at": announcement.at.isoformat(),
        "candidate_count": announcement.candidate_count,
        "skipped": [_skip_dict(record) for record in announcement.skipped],
    }


def _decision_dict(decision: CycleDecision) -> Dict[str, Any]:
    return {
        "cycle_id": decision.cycle.cycle_id,
        "label": decision.cycle.label,
        "cycle_start": decision.cycle.start.isoformat(),
        "cycle_end": decision.cycle.end.isoformat(),
        "candidate_count": len(decision.candidates),
        "announcement": _announcement_dict(decision.announcement)
        if decision.announcement is not None
        else None,
        "skipped": [_skip_dict(record) for record in decision.skipped],
    }


def _announcement_signature(announcement: Optional[Announcement]) -> Tuple[Any, ...]:
    if announcement is None:
        return (None,)
    return (
        announcement.cycle_id,
        announcement.plan_id,
        announcement.at.isoformat(),
        announcement.priority,
        announcement.cron,
        announcement.candidate_count,
    )
