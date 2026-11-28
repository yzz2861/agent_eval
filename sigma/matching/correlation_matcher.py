from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha1
from statistics import median
from typing import Any

from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionItem,
    CorrelationConditionNOT,
    CorrelationConditionOR,
    SigmaCorrelationCondition,
    SigmaCorrelationConditionOperator,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
    SigmaRuleReference,
)
from sigma.matching.event import Event
from sigma.matching.match import SigmaMatch
from sigma.matching.state import SlidingWindowState
from sigma.matching.completeness import (
    CompletenessAssessment,
    CompletenessTracker,
    CorrelationAssessment,
)


def _group_token(group_key: tuple[Any, ...]) -> tuple[str, ...]:
    """Convert possibly unhashable group values into a stable mapping key."""
    return tuple(repr(value) for value in group_key)


@dataclass
class _AlertRecord:
    alert_id: str
    window_start: datetime
    window_end: datetime
    events: list[Event] = field(default_factory=list)


class SigmaCorrelationRuleMatcher:
    """Evaluates a SigmaCorrelationRule by tracking matches from referenced base rules."""

    def __init__(
        self,
        rule: SigmaCorrelationRule,
        max_state: int | None = None,
        max_events_per_match: int | None = 100,
        completeness: CompletenessTracker | None = None,
    ) -> None:
        self.rule = rule
        self.max_events_per_match = max_events_per_match
        self.completeness = completeness or CompletenessTracker()
        self._state = SlidingWindowState(
            window_seconds=rule.timespan.seconds,
            max_entries=max_state,
        )
        self._latest_timestamp: datetime | None = None
        self._alerts: dict[tuple[str, tuple[str, ...]], _AlertRecord] = {}
        # Track which base rule names are relevant
        self._rule_names: set[str] = set()
        if rule.rules:
            for ref in rule.rules:
                self._rule_names.add(ref.reference)
        elif isinstance(rule.condition, SigmaExtendedCorrelationCondition):
            for name in rule.condition.get_referenced_rules():
                self._rule_names.add(name)

    def receive_match(self, match: SigmaMatch, source_rule_name: str) -> list[SigmaMatch]:
        """Process an incoming match from a base rule and return correlation matches if any."""
        group_key = self._extract_group_key(match)
        self._state.add(group_key, match)

        # Recovered/late events still belong to the newest open window. Evaluating at
        # the latest event time prevents a backfilled event from rewinding the window
        # and keeps its evidence attached to the alert already raised for this group.
        now = match.timestamp
        if self._latest_timestamp is None or now > self._latest_timestamp:
            self._latest_timestamp = now
        else:
            now = self._latest_timestamp

        window_matches = self._state.get_window(group_key, now)
        result = self._evaluate(window_matches, group_key, now)
        return result

    def _extract_group_key(self, match: SigmaMatch) -> tuple[Any, ...]:
        """Extract group-by field values from match events."""
        if not self.rule.group_by:
            return ()

        values: list[Any] = []
        event = match.events[0] if match.events else None
        if event is None:
            return tuple(None for _ in self.rule.group_by)

        for field_name in self.rule.group_by:
            # Check aliases
            resolved_field = self._resolve_alias(field_name, match)
            values.append(event.data.get(resolved_field))
        return tuple(values)

    def _resolve_alias(self, field_name: str, match: SigmaMatch) -> str:
        """Resolve field alias to actual field name based on source rule."""
        if field_name in self.rule.aliases.aliases:
            alias = self.rule.aliases.aliases[field_name]
            # Try to find mapping for the source rule
            for ref, mapped_field in alias.mapping.items():
                if hasattr(ref, "rule") and ref.rule is match.rule:
                    return mapped_field
        return field_name

    def _evaluate(
        self,
        window_matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """Evaluate the correlation condition against current window state."""
        ctype = self.rule.type
        condition = self.rule.condition

        if ctype == SigmaCorrelationType.EVENT_COUNT:
            return self._eval_event_count(window_matches, group_key, now, condition)
        elif ctype == SigmaCorrelationType.VALUE_COUNT:
            return self._eval_value_count(window_matches, group_key, now, condition)
        elif ctype == SigmaCorrelationType.TEMPORAL:
            return self._eval_temporal(window_matches, group_key, now)
        elif ctype == SigmaCorrelationType.TEMPORAL_ORDERED:
            return self._eval_temporal_ordered(window_matches, group_key, now)
        elif ctype == SigmaCorrelationType.VALUE_SUM:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "sum")
        elif ctype == SigmaCorrelationType.VALUE_AVG:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "avg")
        elif ctype == SigmaCorrelationType.VALUE_MEDIAN:
            return self._eval_value_aggregate(window_matches, group_key, now, condition, "median")
        elif ctype == SigmaCorrelationType.VALUE_PERCENTILE:
            return self._eval_value_aggregate(
                window_matches, group_key, now, condition, "percentile"
            )
        return []

    def _compare(
        self, op: SigmaCorrelationConditionOperator, value: Any, threshold: int | float
    ) -> bool:
        """Compare a value against a threshold using the given operator."""
        if value is None:
            return False
        op_map = {
            SigmaCorrelationConditionOperator.LT: lambda a, b: a < b,
            SigmaCorrelationConditionOperator.LTE: lambda a, b: a <= b,
            SigmaCorrelationConditionOperator.GT: lambda a, b: a > b,
            SigmaCorrelationConditionOperator.GTE: lambda a, b: a >= b,
            SigmaCorrelationConditionOperator.EQ: lambda a, b: a == b,
            SigmaCorrelationConditionOperator.NEQ: lambda a, b: a != b,
        }
        return bool(op_map[op](value, threshold))

    def _collect_events(self, matches: list[SigmaMatch]) -> list[Event]:
        """Collect events from matches, respecting the max_events_per_match limit."""
        events: list[Event] = []
        limit = self.max_events_per_match
        if limit is None:
            for m in matches:
                events.extend(m.events)
        else:
            for m in matches:
                for e in m.events:
                    if len(events) >= limit:
                        return events
                    events.append(e)
        return events

    def _make_group_values(self, group_key: tuple[Any, ...]) -> dict[str, Any] | None:
        if not self.rule.group_by:
            return None
        return dict(zip(self.rule.group_by, group_key))

    def _completeness(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: datetime,
    ) -> CompletenessAssessment:
        window_start = now - timedelta(seconds=self._state.window_seconds)
        return self.completeness.assess(window_start, now, matches, group_key)

    def _bound_outcome(
        self,
        op: SigmaCorrelationConditionOperator,
        lower_bound: int | float,
        threshold: int | float,
    ) -> tuple[bool, bool]:
        """Return ``(possible, confirmed)`` when unknown events can only add matches."""
        if op in (
            SigmaCorrelationConditionOperator.GT,
            SigmaCorrelationConditionOperator.GTE,
        ):
            return True, self._compare(op, lower_bound, threshold)
        if op == SigmaCorrelationConditionOperator.LT:
            return self._compare(op, lower_bound, threshold), False
        if op == SigmaCorrelationConditionOperator.LTE:
            return self._compare(op, lower_bound, threshold), False
        if op == SigmaCorrelationConditionOperator.EQ:
            return lower_bound <= threshold, False
        if op == SigmaCorrelationConditionOperator.NEQ:
            if lower_bound > threshold:
                return True, True
            return True, False
        return False, False

    def _assess_numeric(
        self,
        op: SigmaCorrelationConditionOperator,
        observed: int | float,
        threshold: int | float,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: datetime,
    ) -> CorrelationAssessment:
        completeness = self._completeness(matches, group_key, now)
        if completeness.complete:
            return CorrelationAssessment.complete_value(
                observed, self._compare(op, observed, threshold)
            )
        possible, confirmed = self._bound_outcome(op, observed, threshold)
        return CorrelationAssessment.uncertain_value(observed, possible, confirmed, completeness)

    def _assess_aggregate(
        self,
        op: SigmaCorrelationConditionOperator,
        threshold: int | float,
        observed: int | float,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: datetime,
        monotonic: bool = False,
    ) -> CorrelationAssessment:
        """Conservative assessment for aggregates whose sign/direction is unknown."""
        completeness = self._completeness(matches, group_key, now)
        if completeness.complete:
            return CorrelationAssessment.complete_value(
                observed, self._compare(op, observed, threshold)
            )
        if not monotonic:
            return CorrelationAssessment.uncertain_value(observed, True, False, completeness)
        possible, confirmed = self._bound_outcome(op, observed, threshold)
        return CorrelationAssessment.uncertain_value(observed, possible, confirmed, completeness)

    def _assess_presence(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: datetime,
        satisfied: bool,
    ) -> CorrelationAssessment:
        completeness = self._completeness(matches, group_key, now)
        return CorrelationAssessment(
            lower_bound=None,
            upper_bound=None,
            possible=satisfied or not completeness.complete,
            confirmed=satisfied,
            complete=completeness.complete,
            unknown_intervals=completeness.unknown_intervals,
            sources=completeness.sources,
        )

    def _merge_evidence(self, existing: list[Event], incoming: list[Event]) -> list[Event]:
        events: list[Event] = []
        seen: set[int] = set()
        for event in sorted(existing + incoming, key=lambda item: item.timestamp):
            marker = id(event)
            if marker in seen:
                continue
            seen.add(marker)
            events.append(event)
            if self.max_events_per_match is not None and len(events) >= self.max_events_per_match:
                break
        return events

    def _alert_identity(
        self,
        rule_name: str,
        group_token: tuple[str, ...],
        anchor: datetime,
    ) -> str:
        material = "|".join((rule_name, repr(group_token), anchor.isoformat())).encode("utf-8")
        return f"{rule_name}:{sha1(material).hexdigest()[:16]}"

    def _emit(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: datetime,
        assessment: CorrelationAssessment,
    ) -> list[SigmaMatch]:
        """Emit a correlation match, reusing the alert identity for overlapping windows."""
        if not assessment.possible:
            return []

        cutoff = now - timedelta(seconds=self._state.window_seconds)
        for key, record in list(self._alerts.items()):
            if record.window_end < cutoff:
                del self._alerts[key]

        rule_name = self.rule.name or self.rule.title or "correlation"
        key = (rule_name, _group_token(group_key))
        incoming = self._collect_events(matches)
        record = self._alerts.get(key)
        if record is not None and record.window_end >= cutoff:
            record.events = self._merge_evidence(record.events, incoming)
            if incoming:
                first = min(event.timestamp for event in incoming)
                if first < record.window_start:
                    record.window_start = first
            if now > record.window_end:
                record.window_end = now
            alert_id = record.alert_id
            evidence = record.events
        else:
            evidence = self._merge_evidence([], incoming)
            anchor = min((event.timestamp for event in incoming), default=now)
            alert_id = self._alert_identity(rule_name, key[1], anchor)
            self._alerts[key] = _AlertRecord(
                alert_id=alert_id,
                window_start=anchor,
                window_end=now,
                events=evidence,
            )

        return [
            SigmaMatch(
                rule=self.rule,
                events=evidence,
                timestamp=now,
                group_values=self._make_group_values(group_key),
                alert_id=alert_id,
                lower_bound=assessment.lower_bound,
                upper_bound=assessment.upper_bound,
                possible=assessment.possible,
                confirmed=assessment.confirmed,
                complete=assessment.complete,
                assessment=assessment,
            )
        ]

    def _eval_event_count(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        count = len(matches)
        assessment = self._assess_numeric(
            condition.op, count, condition.count, matches, group_key, now
        )
        return self._emit(matches, group_key, now, assessment)

    def _eval_value_count(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        field_ref = condition.fieldref
        if field_ref is None:
            return []
        # Count distinct values of the field
        values: set[Any] = set()
        for m in matches:
            for e in m.events:
                val = e.data.get(field_ref)  # type: ignore[arg-type]
                if val is not None:
                    values.add(val)
        assessment = self._assess_numeric(
            condition.op, len(values), condition.count, matches, group_key, now
        )
        return self._emit(matches, group_key, now, assessment)

    def _eval_extended_expr(
        self, node: CorrelationConditionItem | SigmaRuleReference, fired_rules: set[str]
    ) -> bool:
        """Recursively evaluate a boolean extended correlation condition expression."""
        if isinstance(node, SigmaRuleReference):
            return node.reference in fired_rules
        elif isinstance(node, CorrelationConditionAND):
            return all(self._eval_extended_expr(arg, fired_rules) for arg in node.args)
        elif isinstance(node, CorrelationConditionOR):
            return any(self._eval_extended_expr(arg, fired_rules) for arg in node.args)
        elif isinstance(node, CorrelationConditionNOT):
            return not self._eval_extended_expr(node.args[0], fired_rules)
        return False

    def _eval_ordered_extended_expr(
        self,
        node: CorrelationConditionItem | SigmaRuleReference,
        rule_first_fire: dict[str, Any],
    ) -> tuple[bool, Any]:
        """Evaluate a boolean expression with ordering constraints.

        Returns (satisfied, last_timestamp) where last_timestamp is the timestamp of the
        last positively matched rule in the sub-expression (None for negated sub-expressions).
        For AND, each successive operand's first-fire timestamp must be >= previous operand's.
        """
        if isinstance(node, SigmaRuleReference):
            ts = rule_first_fire.get(node.reference)
            return ts is not None, ts
        elif isinstance(node, CorrelationConditionAND):
            last_ts: Any = None
            for arg in node.args:
                ok, ts = self._eval_ordered_extended_expr(arg, rule_first_fire)
                if not ok:
                    return False, None
                if last_ts is not None and ts is not None and ts < last_ts:
                    return False, None
                if ts is not None:
                    last_ts = ts
            return True, last_ts
        elif isinstance(node, CorrelationConditionOR):
            for arg in node.args:
                ok, ts = self._eval_ordered_extended_expr(arg, rule_first_fire)
                if ok:
                    return True, ts
            return False, None
        elif isinstance(node, CorrelationConditionNOT):
            ok, _ = self._eval_ordered_extended_expr(node.args[0], rule_first_fire)
            return not ok, None
        return False, None

    def _eval_temporal(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """All referenced rules must fire within the time window."""
        if isinstance(self.rule.condition, SigmaExtendedCorrelationCondition):
            fired_rules: set[str] = {
                name for m in matches if (name := getattr(m.rule, "name", None))
            }
            satisfied = self._eval_extended_expr(self.rule.condition.parsed, fired_rules)
            return self._emit(
                matches,
                group_key,
                now,
                self._assess_presence(matches, group_key, now, satisfied),
            )
        matched_rules: set[str] = set()
        for m in matches:
            if hasattr(m.rule, "name") and m.rule.name:
                matched_rules.add(m.rule.name)
        satisfied = bool(self._rule_names and self._rule_names.issubset(matched_rules))
        return self._emit(
            matches,
            group_key,
            now,
            self._assess_presence(matches, group_key, now, satisfied),
        )

    def _eval_temporal_ordered(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
    ) -> list[SigmaMatch]:
        """All referenced rules must fire in order within the time window."""
        if isinstance(self.rule.condition, SigmaExtendedCorrelationCondition):
            rule_first_fire: dict[str, Any] = {}
            for m in sorted(matches, key=lambda x: x.timestamp):
                name = getattr(m.rule, "name", None)
                if name and name not in rule_first_fire:
                    rule_first_fire[name] = m.timestamp
            ok, _ = self._eval_ordered_extended_expr(self.rule.condition.parsed, rule_first_fire)
            return self._emit(
                matches,
                group_key,
                now,
                self._assess_presence(matches, group_key, now, ok),
            )
        if not self.rule.rules:
            return []
        expected_order = [ref.reference for ref in self.rule.rules]
        # Find first occurrence of each in order
        seen_idx = 0
        for m in sorted(matches, key=lambda x: x.timestamp):
            if hasattr(m.rule, "name") and m.rule.name == expected_order[seen_idx]:
                seen_idx += 1
                if seen_idx >= len(expected_order):
                    return self._emit(
                        matches,
                        group_key,
                        now,
                        self._assess_presence(matches, group_key, now, True),
                    )
        return self._emit(
            matches,
            group_key,
            now,
            self._assess_presence(matches, group_key, now, False),
        )

    def _eval_value_aggregate(
        self,
        matches: list[SigmaMatch],
        group_key: tuple[Any, ...],
        now: Any,
        condition: Any,
        agg_type: str,
    ) -> list[SigmaMatch]:
        if not isinstance(condition, SigmaCorrelationCondition):
            return []
        field_ref = condition.fieldref
        if field_ref is None:
            return []

        values: list[float] = []
        for m in matches:
            for e in m.events:
                val = e.data.get(field_ref)  # type: ignore[arg-type]
                if val is not None:
                    try:
                        values.append(float(val))
                    except (ValueError, TypeError):
                        pass

        if not values:
            return []

        if agg_type == "sum":
            result = sum(values)
        elif agg_type == "avg":
            result = sum(values) / len(values)
        elif agg_type == "median":
            result = median(values)
        elif agg_type == "percentile":
            percentile = condition.percentile or 95
            sorted_vals = sorted(values)
            idx = int(len(sorted_vals) * percentile / 100)
            idx = min(idx, len(sorted_vals) - 1)
            result = sorted_vals[idx]
        else:
            return []

        assessment = self._assess_aggregate(
            condition.op,
            condition.count,
            result,
            matches,
            group_key,
            now,
            monotonic=agg_type == "sum",
        )
        return self._emit(matches, group_key, now, assessment)
