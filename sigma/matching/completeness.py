from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Iterable

from sigma.matching.event import EventLogSource
from sigma.rule.logsource import SigmaLogSource

if TYPE_CHECKING:
    from sigma.matching.event import Event


def _aware(value: datetime) -> datetime:
    """Normalize timestamps for comparison while accepting naive test data."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _event_source(event: Event) -> tuple[Any, Any]:
    """Return the collector/source and partition carried by an event."""
    source = getattr(event, "source", None)
    partition = getattr(event, "partition", None)
    data = getattr(event, "data", {}) or {}
    if source is None:
        for key in ("source", "collector", "collector_id", "agent_id"):
            if key in data:
                source = data[key]
                break
    if partition is None:
        for key in ("partition", "shard", "partition_id"):
            if key in data:
                partition = data[key]
                break
    return source, partition


def _sigma_logsource(logsource: EventLogSource | SigmaLogSource | None) -> SigmaLogSource | None:
    """Convert lightweight event logsource descriptors to Sigma containment objects."""
    if isinstance(logsource, SigmaLogSource):
        return logsource
    if logsource is None:
        return None
    if logsource.category is None and logsource.product is None and logsource.service is None:
        return None
    return SigmaLogSource(
        category=logsource.category,
        product=logsource.product,
        service=logsource.service,
    )


@dataclass(frozen=True)
class OutageInterval:
    """A known interruption in a source, represented as a half-open interval.

    ``end`` is ``None`` while the interruption is still ongoing.  An event exactly
    at ``start`` is considered missing, an event exactly at ``end`` is considered
    available again.
    """

    start: datetime
    end: datetime | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        start = _aware(self.start)
        end = _aware(self.end) if self.end is not None else None
        if end is not None and end < start:
            raise ValueError("outage end must not be before start")
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)

    def closed(self, end: datetime) -> OutageInterval:
        """Return a copy of an ongoing outage closed at ``end``."""
        return OutageInterval(start=self.start, end=end, reason=self.reason)

    def clipped(
        self, window_start: datetime, window_end: datetime
    ) -> tuple[datetime, datetime] | None:
        """Intersect the outage with an inclusive correlation window."""
        start = max(_aware(self.start), _aware(window_start))
        end = min(
            _aware(self.end) if self.end is not None else _aware(window_end), _aware(window_end)
        )
        if start >= end:
            return None
        return start, end


@dataclass
class SourceStatus:
    """Completeness state for one collector source/partition.

    A status may be scoped by source id, partition id and/or a logsource filter.  Only
    statuses that overlap the events (or group values) of a correlation group are used
    when deciding whether its count is complete.
    """

    source: Any = None
    watermark: datetime | None = None
    outages: list[OutageInterval] = field(default_factory=list)
    partition: Any = None
    logsource: EventLogSource | None = None
    recovered_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.watermark is not None:
            self.watermark = _aware(self.watermark)
        if self.recovered_at is not None:
            self.recovered_at = _aware(self.recovered_at)

    @property
    def name(self) -> Any:
        return self.source

    def set_watermark(self, watermark: datetime) -> None:
        self.watermark = _aware(watermark)

    def add_outage(
        self, start: datetime, end: datetime | None = None, reason: str | None = None
    ) -> OutageInterval:
        outage = OutageInterval(start=start, end=end, reason=reason)
        self.outages.append(outage)
        return outage

    def recover(
        self, timestamp: datetime | None = None, backfilled_until: datetime | None = None
    ) -> None:
        """Close ongoing outages and, optionally, advance the completeness frontier."""
        recovered = _aware(timestamp) if timestamp is not None else None
        if recovered is not None:
            self.recovered_at = recovered
            self.outages = [
                outage if outage.end is not None else outage.closed(recovered)
                for outage in self.outages
            ]
        if backfilled_until is not None:
            self.watermark = _aware(backfilled_until)

    def matches_event(self, event: Event) -> bool:
        event_source, event_partition = _event_source(event)

        if isinstance(self.source, (EventLogSource, SigmaLogSource)):
            status_ls = _sigma_logsource(self.source)
            event_ls = _sigma_logsource(event.logsource)
            if status_ls is None or event_ls is None or event_ls not in status_ls:
                return False
        elif self.source is not None:
            if event_source is not None:
                if self.source != event_source:
                    return False
            elif event_partition is not None:
                # A partition-only event cannot disprove a source id when the
                # status also scopes the same partition or logsource.
                if self.partition is None and self.logsource is None:
                    if self.source != event_partition:
                        return False
                elif self.partition is not None and self.partition != event_partition:
                    return False
            elif self.logsource is None and self.partition is None:
                return False

        if self.partition is not None:
            if event_partition is not None:
                if self.partition != event_partition:
                    return False
            elif event_source is not None:
                if self.partition != event_source:
                    return False

        if self.logsource is not None:
            status_ls = _sigma_logsource(self.logsource)
            event_ls = _sigma_logsource(event.logsource)
            if status_ls is None or event_ls is None or event_ls not in status_ls:
                return False
        return True

    def matches_group_values(self, group_values: tuple[Any, ...]) -> bool:
        values = {str(value) for value in group_values if value is not None}
        if self.partition is not None and str(self.partition) in values:
            return True
        if self.source is not None and not isinstance(
            self.source, (EventLogSource, SigmaLogSource)
        ):
            if str(self.source) in values:
                return True
        return False

    def unknown_intervals(
        self, window_start: datetime, window_end: datetime
    ) -> list[tuple[datetime, datetime]]:
        """Return intervals in the window for which events may still be missing."""
        window_start = _aware(window_start)
        window_end = _aware(window_end)
        unknown: list[tuple[datetime, datetime]] = []

        if self.watermark is not None and self.watermark < window_end:
            start = max(self.watermark, window_start)
            if start < window_end:
                unknown.append((start, window_end))

        # A watermark beyond the end of an outage means that interval has been
        # replayed and is no longer speculative.  Without a watermark, known
        # interruptions remain unknown even after the collector recovers.
        outage_start = (
            max(window_start, self.watermark) if self.watermark is not None else window_start
        )
        for outage in self.outages:
            clipped = outage.clipped(outage_start, window_end)
            if clipped is not None:
                unknown.append(clipped)

        return _merge_intervals(unknown)


def _merge_intervals(
    intervals: Iterable[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    merged: list[list[datetime]] = []
    for start, end in sorted(intervals, key=lambda item: item[0]):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


@dataclass(frozen=True)
class CompletenessAssessment:
    """Coverage assessment for a set of sources over one correlation window."""

    complete: bool
    unknown_intervals: tuple[tuple[datetime, datetime], ...] = ()
    sources: tuple[str, ...] = ()

    @property
    def unknown_seconds(self) -> float:
        return sum((end - start).total_seconds() for start, end in self.unknown_intervals)


class CompletenessTracker:
    """Registry of source watermarks and known collector interruption intervals."""

    def __init__(self) -> None:
        self._statuses: dict[tuple[Any, Any], SourceStatus] = {}

    @staticmethod
    def _key(source: Any, partition: Any) -> tuple[Any, Any]:
        return source, partition

    @property
    def statuses(self) -> dict[tuple[Any, Any], SourceStatus]:
        return self._statuses

    def get(self, source: Any = None, partition: Any = None) -> SourceStatus | None:
        return self._statuses.get(self._key(source, partition))

    def register(
        self,
        source: Any = None,
        watermark: datetime | None = None,
        *,
        partition: Any = None,
        logsource: EventLogSource | None = None,
    ) -> SourceStatus:
        key = self._key(source, partition)
        status = self._statuses.get(key)
        if status is None:
            status = SourceStatus(
                source=source,
                watermark=watermark,
                partition=partition,
                logsource=logsource,
            )
            self._statuses[key] = status
        else:
            if watermark is not None:
                status.set_watermark(watermark)
            if logsource is not None:
                status.logsource = logsource
        return status

    def set_watermark(
        self,
        source: Any = None,
        watermark: datetime | None = None,
        *,
        partition: Any = None,
        logsource: EventLogSource | None = None,
    ) -> SourceStatus:
        if watermark is None:
            if isinstance(source, datetime):
                watermark, source = source, None
            else:
                raise TypeError("set_watermark() requires a watermark timestamp")
        status = self.register(source, partition=partition, logsource=logsource)
        status.set_watermark(watermark)
        return status

    def add_outage(
        self,
        source: Any = None,
        start: datetime | None = None,
        end: datetime | None = None,
        *,
        partition: Any = None,
        logsource: EventLogSource | None = None,
        reason: str | None = None,
    ) -> OutageInterval:
        if start is None:
            raise TypeError("add_outage() requires a start timestamp")
        status = self.register(source, partition=partition, logsource=logsource)
        return status.add_outage(start, end, reason)

    def recover(
        self,
        source: Any = None,
        timestamp: datetime | None = None,
        *,
        partition: Any = None,
        backfilled_until: datetime | None = None,
    ) -> SourceStatus:
        status = self.register(source, partition=partition)
        status.recover(timestamp, backfilled_until)
        return status

    def seemingly_relevant(
        self,
        matches: list[Any],
        group_values: tuple[Any, ...] = (),
    ) -> list[SourceStatus]:
        """Select statuses that can affect this group; unrelated partitions are ignored."""
        relevant: list[SourceStatus] = []
        for status in self._statuses.values():
            if status in relevant:
                continue
            if any(status.matches_event(event) for match in matches for event in match.events):
                relevant.append(status)
            elif status.matches_group_values(group_values):
                relevant.append(status)
        return relevant

    def assess(
        self,
        window_start: datetime,
        window_end: datetime,
        matches: list[Any],
        group_values: tuple[Any, ...] = (),
    ) -> CompletenessAssessment:
        relevant = self.seemingly_relevant(matches, group_values)
        unknown: list[tuple[datetime, datetime]] = []
        for status in relevant:
            unknown.extend(status.unknown_intervals(window_start, window_end))
        merged = _merge_intervals(unknown)
        return CompletenessAssessment(
            complete=not merged,
            unknown_intervals=tuple(merged),
            sources=tuple(str(status.name) for status in relevant),
        )


@dataclass(frozen=True)
class CorrelationAssessment:
    """Numeric bounds and certainty of a correlation condition."""

    lower_bound: int | float | None
    upper_bound: int | float | None
    possible: bool
    confirmed: bool
    complete: bool
    unknown_intervals: tuple[tuple[datetime, datetime], ...] = ()
    sources: tuple[str, ...] = ()

    @property
    def is_partial(self) -> bool:
        return not self.complete

    @property
    def unknown_seconds(self) -> float:
        return sum((end - start).total_seconds() for start, end in self.unknown_intervals)

    @classmethod
    def complete_value(cls, value: int | float, satisfied: bool) -> CorrelationAssessment:
        return cls(
            lower_bound=value,
            upper_bound=value,
            possible=satisfied,
            confirmed=satisfied,
            complete=True,
        )

    @classmethod
    def uncertain_value(
        cls,
        lower_bound: int | float,
        possible: bool,
        confirmed: bool,
        completeness: CompletenessAssessment,
    ) -> CorrelationAssessment:
        return cls(
            lower_bound=lower_bound,
            upper_bound=None,
            possible=possible,
            confirmed=confirmed,
            complete=False,
            unknown_intervals=completeness.unknown_intervals,
            sources=completeness.sources,
        )
