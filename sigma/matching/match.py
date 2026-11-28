from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sigma.matching.completeness import CorrelationAssessment
    from sigma.matching.event import Event
    from sigma.rule.base import SigmaRuleBase


@dataclass
class SigmaMatch:
    """Result of a successful Sigma rule match against one or more events."""

    rule: SigmaRuleBase
    events: list[Event]
    timestamp: datetime
    group_values: dict[str, Any] | None = None
    alert_id: str | None = None
    lower_bound: int | float | None = None
    upper_bound: int | float | None = None
    possible: bool = True
    confirmed: bool = True
    complete: bool = True
    assessment: CorrelationAssessment | None = None

    @property
    def evidence(self) -> list[Event]:
        """Evidence accumulated under this alert identity."""
        return self.events

    @property
    def identity(self) -> str | None:
        return self.alert_id

    @property
    def correlation_id(self) -> str | None:
        return self.alert_id

    @property
    def alert_identity(self) -> str | None:
        return self.alert_id

    @property
    def count_lower_bound(self) -> int | float | None:
        return self.lower_bound

    @property
    def count_upper_bound(self) -> int | float | None:
        return self.upper_bound

    @property
    def is_possible(self) -> bool:
        return self.possible

    @property
    def possibility(self) -> bool:
        return self.possible

    @property
    def count_possible(self) -> bool:
        return self.possible

    @property
    def is_confirmed(self) -> bool:
        return self.confirmed

    @property
    def is_complete(self) -> bool:
        return self.complete

    @property
    def uncertain(self) -> bool:
        return not self.complete

    @property
    def unknown_intervals(self) -> tuple[tuple[datetime, datetime], ...]:
        if self.assessment is None:
            return ()
        return self.assessment.unknown_intervals

    @property
    def sources(self) -> tuple[str, ...]:
        if self.assessment is None:
            return ()
        return self.assessment.sources
