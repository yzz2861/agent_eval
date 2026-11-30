from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sigma.collection import SigmaCollection
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch
from sigma.matching.matcher import SigmaMatcher
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule.rule import SigmaRule


@dataclass(frozen=True)
class AlertEvidence:
    """Independent evidence proving that one Sigma detection matched an event."""

    rule_id: UUID | None
    rule_name: str | None
    rule_title: str
    condition: tuple[str, ...]
    tags: frozenset[str]
    disposition: str | None
    event_index: int
    event: Event
    match: SigmaMatch

    @classmethod
    def from_match(
        cls,
        match: SigmaMatch,
        event_index: int,
        event: Event,
        disposition: str | None,
    ) -> "AlertEvidence":
        rule = match.rule
        if not isinstance(rule, SigmaRule):
            raise TypeError("Alert coordination only supports matches for SigmaRule objects")
        return cls(
            rule_id=rule.id,
            rule_name=rule.name,
            rule_title=rule.title,
            condition=tuple(rule.detection.condition),
            tags=frozenset(str(tag) for tag in rule.tags),
            disposition=disposition,
            event_index=event_index,
            event=event,
            match=match,
        )


@dataclass(frozen=True)
class CoordinatedAction:
    """One executable disposition and the evidence that independently justifies it."""

    disposition: str
    evidence: tuple[AlertEvidence, ...]


@dataclass(frozen=True)
class CoordinatedAlert:
    """A display grouping and the separately executable actions it contains."""

    event_index: int
    event: Event
    evidence: tuple[AlertEvidence, ...]
    shared_tags: frozenset[str]
    display_only: bool
    display_only_reasons: tuple[str, ...]
    actions: tuple[CoordinatedAction, ...]


@dataclass
class AlertCoordinationResult:
    """Result of an offline alert coordination simulation."""

    alerts: tuple[CoordinatedAlert, ...]
    uncoordinated_evidence: tuple[AlertEvidence, ...] = field(default_factory=tuple)

    @property
    def evidence(self) -> tuple[AlertEvidence, ...]:
        return (
            tuple(item for alert in self.alerts for item in alert.evidence)
            + self.uncoordinated_evidence
        )


class AlertCoordinationSimulator:
    """Group Sigma matches for offline review without merging their dispositions."""

    def __init__(
        self,
        collection: SigmaCollection,
        mergeable_tags: Iterable[str],
        allowed_dispositions: Iterable[str],
        disposition_by_rule: Mapping[str | UUID, str] | None = None,
        pipeline: ProcessingPipeline | None = None,
        matcher: SigmaMatcher | None = None,
    ) -> None:
        self.mergeable_tags = frozenset(mergeable_tags)
        self.allowed_dispositions = frozenset(allowed_dispositions)
        self.disposition_by_rule = dict(disposition_by_rule or {})
        self._owns_matcher = matcher is None
        self.matcher = matcher or SigmaMatcher(collection, pipeline=pipeline)

    def simulate(self, events: Sequence[Event]) -> AlertCoordinationResult:
        uncoordinated: list[AlertEvidence] = []
        grouped_evidence: list[list[AlertEvidence]] = []

        for event_index, event in enumerate(events):
            eligible_evidence: list[AlertEvidence] = []
            for match in self.matcher.match(event):
                rule = match.rule
                if not isinstance(rule, SigmaRule):
                    continue
                evidence = AlertEvidence.from_match(
                    match,
                    event_index,
                    event,
                    self._disposition_for_rule(rule),
                )
                if evidence.tags & self.mergeable_tags:
                    eligible_evidence.append(evidence)
                else:
                    uncoordinated.append(evidence)
            grouped_evidence.extend(
                self._group_by_shared_mergeable_tag(eligible_evidence, uncoordinated)
            )

        alerts = tuple(
            self._coordinate_event(evidence_items) for evidence_items in grouped_evidence
        )
        return AlertCoordinationResult(
            alerts=alerts,
            uncoordinated_evidence=tuple(uncoordinated),
        )

    def close(self) -> None:
        if self._owns_matcher:
            self.matcher.close()

    def __enter__(self) -> "AlertCoordinationSimulator":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _coordinate_event(self, evidence_items: Sequence[AlertEvidence]) -> CoordinatedAlert:
        event_index = evidence_items[0].event_index
        event = evidence_items[0].event
        shared_tags = self._shared_mergeable_tags(evidence_items)
        reasons: list[str] = []

        if not shared_tags:
            reasons.append("no shared mergeable tag")

        dispositions = {item.disposition for item in evidence_items}
        if len(dispositions) > 1:
            reasons.append("different dispositions require separate actions")
        if None in dispositions:
            reasons.append("missing disposition")

        unsupported = dispositions - self.allowed_dispositions - {None}
        if unsupported:
            reasons.append("disposition outside allowed scope: " + ", ".join(sorted(unsupported)))

        actions: list[CoordinatedAction] = []
        for disposition in sorted(disposition for disposition in dispositions if disposition):
            if disposition not in self.allowed_dispositions:
                continue
            actions.append(
                CoordinatedAction(
                    disposition=disposition,
                    evidence=tuple(
                        item for item in evidence_items if item.disposition == disposition
                    ),
                )
            )

        return CoordinatedAlert(
            event_index=event_index,
            event=event,
            evidence=tuple(evidence_items),
            shared_tags=shared_tags,
            display_only=bool(reasons),
            display_only_reasons=tuple(reasons),
            actions=tuple(actions),
        )

    def _shared_mergeable_tags(
        self,
        evidence_items: Sequence[AlertEvidence],
    ) -> frozenset[str]:
        if not evidence_items:
            return frozenset()
        shared = set(evidence_items[0].tags)
        for item in evidence_items[1:]:
            shared &= item.tags
        return frozenset(shared & self.mergeable_tags)

    def _group_by_shared_mergeable_tag(
        self,
        evidence_items: Sequence[AlertEvidence],
        uncoordinated: list[AlertEvidence],
    ) -> list[list[AlertEvidence]]:
        components: list[list[AlertEvidence]] = []
        for evidence in evidence_items:
            matching_components = [
                component
                for component in components
                if any(
                    (other.tags & self.mergeable_tags) & (evidence.tags & self.mergeable_tags)
                    for other in component
                )
            ]
            if not matching_components:
                components.append([evidence])
                continue

            merged_component = [evidence]
            for component in matching_components:
                merged_component.extend(component)
                components.remove(component)
            components.append(merged_component)

        grouped: list[list[AlertEvidence]] = []
        for component in components:
            if len(component) == 1:
                uncoordinated.append(component[0])
            else:
                grouped.append(component)
        return grouped

    def _disposition_for_rule(self, rule: SigmaRule) -> str | None:
        if rule.name is not None and rule.name in self.disposition_by_rule:
            return self.disposition_by_rule[rule.name]
        if rule.id is not None and rule.id in self.disposition_by_rule:
            return self.disposition_by_rule[rule.id]
        if rule.title in self.disposition_by_rule:
            return self.disposition_by_rule[rule.title]
        custom_disposition = rule.custom_attributes.get("disposition")
        if isinstance(custom_disposition, str):
            return custom_disposition
        return None
