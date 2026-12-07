from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Optional

from .croniter import CroniterBadCronError, CroniterBadDateError, croniter, croniter_range


INSUFFICIENT_EVIDENCE = "insufficient_evidence"
REFUTED = "refuted"
INVALID_CANDIDATE = "invalid_candidate"


@dataclass(frozen=True)
class CronCandidate:
    expression: str
    day_or: bool = True

    @property
    def label(self) -> str:
        connector = "OR" if self.day_or else "AND"
        return f"{self.expression} ({connector})"


@dataclass(frozen=True)
class CompleteGap:
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.end <= self.start:
            raise ValueError("complete gap end must be later than start")


@dataclass(frozen=True)
class AuditEvidence:
    known_start: datetime
    complete_gaps: tuple[CompleteGap, ...] = ()

    def __post_init__(self) -> None:
        previous_end: Optional[datetime] = None
        for gap in self.complete_gaps:
            if gap.start < self.known_start:
                raise ValueError("complete gaps cannot begin before known_start")
            if previous_end is not None and gap.start < previous_end:
                raise ValueError("complete gaps must not overlap")
            previous_end = gap.end


@dataclass(frozen=True)
class CandidateResult:
    candidate: CronCandidate
    status: str
    earliest_future: Optional[datetime] = None
    horizon: Optional[datetime] = None
    occurrences_in_gaps: tuple[tuple[CompleteGap, tuple[datetime, ...]], ...] = ()
    sample_occurrences: tuple[datetime, ...] = ()
    error: Optional[str] = None

    @property
    def label(self) -> str:
        return self.candidate.label


@dataclass(frozen=True)
class CandidateAuditReport:
    evidence: AuditEvidence
    results: tuple[CandidateResult, ...]
    field_combinations: tuple[str, ...]
    search_exhaustive: bool
    horizon: datetime
    observation_horizon: Optional[datetime] = None
    limit: Optional[int] = None
    truncated: bool = False
    surviving_results: tuple[CandidateResult, ...] = field(init=False)

    def __post_init__(self) -> None:
        survivors = tuple(
            result for result in self.results if result.status == INSUFFICIENT_EVIDENCE
        )
        object.__setattr__(self, "surviving_results", survivors)

    def as_text(self) -> str:
        lines = [
            "Cron candidate audit",
            f"Known start: {_format_datetime(self.evidence.known_start)}",
            f"Search horizon: {_format_datetime(self.horizon)}",
            f"Observation horizon: {_format_datetime(self.observation_horizon)}",
            f"Field combinations: {', '.join(self.field_combinations)}",
            f"Search exhaustive: {'yes' if self.search_exhaustive else 'no'}",
        ]
        if self.limit is not None:
            lines.append(f"Candidate limit: {self.limit}")
            lines.append(f"Candidate search truncated: {'yes' if self.truncated else 'no'}")

        if self.evidence.complete_gaps:
            lines.append("Complete gaps:")
            lines.extend(
                f"- {_format_datetime(gap.start)} to {_format_datetime(gap.end)}"
                for gap in self.evidence.complete_gaps
            )
        else:
            lines.append("Complete gaps: none")

        lines.append("Candidates:")
        for result in self.results:
            lines.append(f"- {result.label}: {result.status}")
            if result.error is not None:
                lines.append(f"  error: {result.error}")
            if result.status == INSUFFICIENT_EVIDENCE and result.earliest_future is not None:
                lines.append(f"  earliest future: {_format_datetime(result.earliest_future)}")
            elif result.status == INSUFFICIENT_EVIDENCE and result.horizon is not None:
                lines.append(f"  earliest future: none before {_format_datetime(result.horizon)}")
            for gap, occurrences in result.occurrences_in_gaps:
                for occurrence in occurrences:
                    lines.append(
                        "  refuted by occurrence: "
                        f"{_format_datetime(occurrence)} in complete gap "
                        f"{_format_datetime(gap.start)} to {_format_datetime(gap.end)}"
                    )
            if result.sample_occurrences:
                lines.append(
                    "  sample occurrences: "
                    + ", ".join(
                        _format_datetime(occurrence)
                        for occurrence in result.sample_occurrences
                    )
                )
        return "\n".join(lines)


def audit_cron_candidates(
    evidence: AuditEvidence,
    candidates: Iterable[CronCandidate],
    horizon: datetime,
    limit: Optional[int] = None,
    observation_horizon: Optional[datetime] = None,
) -> CandidateAuditReport:
    candidate_list = tuple(candidates)
    if limit is not None:
        if limit < 1:
            raise ValueError("limit must be a positive integer")
        truncated = len(candidate_list) > limit
        candidate_list = candidate_list[:limit]
    else:
        truncated = False

    _validate_timeline(evidence.known_start, horizon)
    if observation_horizon is None:
        observation_horizon = evidence.known_start + timedelta(days=40)
    _validate_timeline(evidence.known_start, observation_horizon)
    for gap in evidence.complete_gaps:
        if gap.start < observation_horizon and gap.end > observation_horizon:
            raise ValueError("observation horizon cannot split a complete gap")
    results = tuple(
        _audit_candidate(candidate, evidence, horizon, observation_horizon)
        for candidate in candidate_list
    )
    return CandidateAuditReport(
        evidence=evidence,
        results=results,
        field_combinations=("supplied",),
        search_exhaustive=False,
        horizon=horizon,
        observation_horizon=observation_horizon,
        limit=limit,
        truncated=truncated,
    )


def search_field_combinations(
    evidence: AuditEvidence,
    minute_hour_options: Iterable[str],
    day_options: Iterable[str],
    month_options: Iterable[str],
    weekday_options: Iterable[str],
    horizon: datetime,
    combinations: Iterable[str] = ("dom", "dow", "dom_or_dow", "dom_and_dow", "last_dow"),
    limit: Optional[int] = None,
    observation_horizon: Optional[datetime] = None,
) -> CandidateAuditReport:
    combination_list = tuple(combinations)
    allowed = {"dom", "dow", "dom_or_dow", "dom_and_dow", "last_dow"}
    unknown = sorted(set(combination_list) - allowed)
    if unknown:
        raise ValueError(f"unknown field combinations: {', '.join(unknown)}")

    minute_hour = tuple(minute_hour_options)
    days = tuple(day_options)
    months = tuple(month_options)
    weekdays = tuple(weekday_options)
    if not minute_hour or not days or not months or not weekdays:
        raise ValueError("all field option groups must contain at least one value")

    candidates: list[CronCandidate] = []
    for time_expression in minute_hour:
        for month in months:
            if "dom" in combination_list:
                for day in days:
                    candidates.append(CronCandidate(f"{time_expression} {day} {month} *"))
            if "dow" in combination_list:
                for weekday in weekdays:
                    candidates.append(CronCandidate(f"{time_expression} * {month} {weekday}"))
            if "dom_or_dow" in combination_list:
                for day in days:
                    for weekday in weekdays:
                        candidates.append(
                            CronCandidate(f"{time_expression} {day} {month} {weekday}", True)
                        )
            if "dom_and_dow" in combination_list:
                for day in days:
                    for weekday in weekdays:
                        candidates.append(
                            CronCandidate(f"{time_expression} {day} {month} {weekday}", False)
                        )
            if "last_dow" in combination_list:
                for weekday in weekdays:
                    candidates.append(CronCandidate(f"{time_expression} * {month} L{weekday}"))

    report = audit_cron_candidates(
        evidence,
        candidates,
        horizon,
        limit=limit,
        observation_horizon=observation_horizon,
    )
    return CandidateAuditReport(
        evidence=report.evidence,
        results=report.results,
        field_combinations=combination_list,
        search_exhaustive=False,
        horizon=report.horizon,
        observation_horizon=report.observation_horizon,
        limit=report.limit,
        truncated=report.truncated,
    )


def _audit_candidate(
    candidate: CronCandidate,
    evidence: AuditEvidence,
    horizon: datetime,
    observation_horizon: datetime,
) -> CandidateResult:
    try:
        iterator = croniter(
            candidate.expression,
            evidence.known_start,
            ret_type=datetime,
            day_or=candidate.day_or,
        )
    except CroniterBadCronError as exc:
        return CandidateResult(
            candidate=candidate,
            status=INVALID_CANDIDATE,
            horizon=horizon,
            error=str(exc),
        )

    try:
        occurrences_in_gaps = tuple(
            (gap, _occurrences_between(candidate, gap.start, gap.end))
            for gap in evidence.complete_gaps
        )
        occurrences_in_gaps = tuple(
            (gap, occurrences) for gap, occurrences in occurrences_in_gaps if occurrences
        )
        if occurrences_in_gaps:
            return CandidateResult(
                candidate=candidate,
                status=REFUTED,
                horizon=horizon,
                occurrences_in_gaps=occurrences_in_gaps,
            )

        earliest_future = _earliest_future(iterator, evidence.known_start, horizon)
        sample_occurrences = _occurrences_between(
            candidate,
            evidence.known_start,
            observation_horizon,
        )
        return CandidateResult(
            candidate=candidate,
            status=INSUFFICIENT_EVIDENCE,
            earliest_future=earliest_future,
            horizon=horizon,
            sample_occurrences=sample_occurrences,
        )
    except CroniterBadCronError as exc:
        return CandidateResult(
            candidate=candidate,
            status=INVALID_CANDIDATE,
            horizon=horizon,
            error=str(exc),
        )


def _occurrences_between(
    candidate: CronCandidate, start: datetime, end: datetime
) -> tuple[datetime, ...]:
    try:
        return tuple(
            croniter_range(start, end, candidate.expression, day_or=candidate.day_or)
        )
    except CroniterBadDateError:
        return ()


def _earliest_future(
    iterator: croniter, known_start: datetime, horizon: datetime
) -> Optional[datetime]:
    try:
        next_occurrence = iterator.get_next(datetime)
    except CroniterBadDateError:
        return None
    if next_occurrence > horizon:
        return None
    return next_occurrence


def _validate_timeline(known_start: datetime, horizon: datetime) -> None:
    if horizon <= known_start:
        raise ValueError("horizon must be later than known_start")


def _format_datetime(value: datetime) -> str:
    return value.isoformat()
