from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field as dataclass_field
from typing import List, Optional, Sequence, Tuple

from pypika.terms import Case, LiteralValue, NullValue, ValueWrapper

from .predicates import Predicate, Partition, UNKNOWN, classify, fields_in
from .values import Bound, Interval, ValueSet


_UNRESOLVED = object()


def field_name(value: object) -> str:
    """Accept either a column name or a PyPika Field as the analysis target."""

    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    return value if isinstance(value, str) else str(value)


def result_value(term: object):
    """Return the Python value a THEN/ELSE term would produce when possible."""

    if isinstance(term, NullValue):
        return None
    if isinstance(term, ValueWrapper):
        return term.value
    if isinstance(term, LiteralValue):
        return getattr(term, "_value", _UNRESOLVED)
    return _UNRESOLVED


def _json_value(value: object):
    if value is _UNRESOLVED:
        return None
    if isinstance(value, (int, float, str, bool)) or value is None:
        return value
    return str(value)


@dataclass
class WhenAnalysis:
    index: int
    ordinal: int
    condition_sql: str
    result_sql: str
    result_value: object
    predicate: Predicate = dataclass_field(repr=False, compare=False)
    truth: Partition = dataclass_field(repr=False, compare=False)
    intended: ValueSet = ValueSet()
    reachable: ValueSet = ValueSet()
    uncovered: ValueSet = ValueSet()
    uncovered_sources: List[int] = dataclass_field(default_factory=list)
    unknown: ValueSet = ValueSet()
    unknown_reasons: List[str] = dataclass_field(default_factory=list)
    fully_masked: bool = False
    supported: bool = True

    @property
    def shadowed(self) -> ValueSet:
        """Points intended by this WHEN but already claimed by earlier WHENs."""

        return self.uncovered

    @property
    def shadowed_by(self) -> List[int]:
        return self.uncovered_sources

    def source_dict(self) -> dict:
        return {
            "condition_sql": self.condition_sql,
            "result_sql": self.result_sql,
            "result_value": _json_value(self.result_value),
            "result_resolved": self.result_value is not _UNRESOLVED,
        }

    def to_dict(self) -> dict:
        return {
            "when": self.ordinal,
            "source": self.source_dict(),
            "supported": self.supported,
            "intended": self.intended.to_dict(),
            "reachable": self.reachable.to_dict(),
            "uncovered": self.uncovered.to_dict(),
            "uncovered_sources": self.uncovered_sources,
            "shadowed": self.shadowed.to_dict(),
            "shadowed_by": self.shadowed_by,
            "unknown": self.unknown.to_dict(),
            "unknown_reasons": self.unknown_reasons,
            "fully_masked": self.fully_masked,
        }


@dataclass
class Prediction:
    sample: object
    branch: object  # 1-based WHEN ordinal, "ELSE", or None when unresolved
    result: object
    certain: bool

    @property
    def result_resolved(self) -> bool:
        return self.result is not _UNRESOLVED

    def to_dict(self) -> dict:
        return {
            "sample": _json_value(self.sample),
            "branch": self.branch,
            "result": _json_value(self.result),
            "result_resolved": self.result_resolved,
            "certain": self.certain,
        }


@dataclass
class CaseAnalysis:
    field: str
    original_sql: str
    builder_preserved: bool
    whens: List[WhenAnalysis]
    else_sql: Optional[str]
    else_value: object
    covered: ValueSet
    uncovered: ValueSet
    else_reachable: ValueSet
    fields_seen: List[str]
    warnings: List[str] = dataclass_field(default_factory=list)

    def predict(self, sample: object) -> Prediction:
        saw_unsupported = False

        for when in self.whens:
            if not when.supported:
                saw_unsupported = True
            verdict = when.predicate.eval_at(sample, self.field)
            if verdict is UNKNOWN:
                continue
            if verdict is True:
                certain = not saw_unsupported and when.result_value is not _UNRESOLVED
                return Prediction(sample, when.ordinal, when.result_value, certain)

        certain = not saw_unsupported and self.else_value is not _UNRESOLVED
        return Prediction(sample, "ELSE", self.else_value, certain)

    def to_dict(self) -> dict:
        return {
            "field": self.field,
            "original_sql": self.original_sql,
            "builder_preserved": self.builder_preserved,
            "fields_seen": self.fields_seen,
            "whens": [when.to_dict() for when in self.whens],
            "else": {
                "sql": self.else_sql,
                "value": _json_value(self.else_value),
                "resolved": self.else_value is not _UNRESOLVED,
                "reachable": self.else_reachable.to_dict(),
            },
            "covered": self.covered.to_dict(),
            "uncovered": self.uncovered.to_dict(),
            "masked_whens": [when.ordinal for when in self.whens if when.fully_masked],
            "warnings": self.warnings,
        }


def _infer_field(case: Case, explicit: Optional[str], warnings: List[str]) -> Tuple[str, List[str]]:
    counts: Counter = Counter()
    for criterion, _ in case._cases:
        for name in fields_in(criterion):
            counts[name] += 1

    fields_seen = sorted(counts)
    if explicit is not None:
        return explicit, sorted(set(fields_seen) | {explicit})

    if len(fields_seen) == 1:
        return fields_seen[0], fields_seen
    if not fields_seen:
        warnings.append("no column references found in WHEN conditions")
        return "<no-column>", fields_seen

    chosen = counts.most_common(1)[0][0]
    warnings.append(
        "multiple columns referenced (%s); interval analysis is scoped to %r" % (
            ", ".join(fields_seen),
            chosen,
        )
    )
    return chosen, fields_seen


def analyze_case(case: Case, field: Optional[str] = None, domain: Optional[ValueSet] = None) -> CaseAnalysis:
    """Analyze a PyPika CASE expression without mutating the builder.

    Supports column-to-literal comparisons (``<``, ``<=``, ``>``, ``>=``,
    ``=``, ``<>``), ``BETWEEN``, ``IS NULL`` / ``IS NOT NULL``, and
    combinations with AND / OR / NOT.  Everything else is reported as an
    unknown region instead of being guessed.
    """

    cases = getattr(case, "_cases", None)
    if cases is None:
        raise TypeError("analyze_case() expects a pypika.terms.Case instance")
    if not cases:
        raise ValueError("a CASE expression needs at least one WHEN branch")

    original_sql = case.get_sql()
    original_cases_id = id(case._cases)
    original_else_id = id(getattr(case, "_else", None))
    original_term_ids = tuple((id(criterion), id(term)) for criterion, term in case._cases)

    warnings: List[str] = []
    explicit_field = field_name(field) if field is not None else None
    target_field, fields_seen = _infer_field(case, explicit_field, warnings)

    if domain is None:
        work_domain = ValueSet.universe()
    elif isinstance(domain, ValueSet):
        work_domain = domain
    else:
        lower, upper = domain
        work_domain = ValueSet((Interval(Bound(lower, True), Bound(upper, True)),), has_null=False)

    prior_not_true = work_domain
    whens: List[WhenAnalysis] = []
    reachable_by_index: List[ValueSet] = []
    condition_sql_by_index: List[str] = []

    for index, (criterion, term) in enumerate(case._cases):
        predicate = classify(criterion)
        truth = predicate.evaluate(target_field)

        intended = truth.true.intersect(work_domain)
        reachable = prior_not_true.intersect(truth.true)
        uncovered = intended.difference(reachable)

        source_ordinals: List[int] = []
        for earlier in range(index):
            overlap = intended.intersect(reachable_by_index[earlier])
            if overlap:
                source_ordinals.append(earlier + 1)

        eligible_unknown = prior_not_true.intersect(truth.unknown)
        unknown_reasons = list(predicate.reasons())
        if eligible_unknown and predicate.is_supported() and not unknown_reasons:
            if eligible_unknown.has_null:
                unknown_reasons.append(
                    "NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken)"
                )

        fully_masked = bool(intended) and reachable.is_empty
        if fully_masked and source_ordinals:
            warnings.append(
                "WHEN #%d is fully shadowed by WHEN %s"
                % (index + 1, ", ".join("#%d" % ordinal for ordinal in source_ordinals))
            )

        when = WhenAnalysis(
            index=index,
            ordinal=index + 1,
            condition_sql=criterion.get_sql(),
            result_sql=term.get_sql(),
            result_value=result_value(term),
            predicate=predicate,
            truth=truth,
            intended=intended,
            reachable=reachable,
            uncovered=uncovered,
            uncovered_sources=source_ordinals,
            unknown=eligible_unknown,
            unknown_reasons=unknown_reasons,
            fully_masked=fully_masked,
            supported=predicate.is_supported(),
        )
        whens.append(when)

        condition_sql_by_index.append(when.condition_sql)
        reachable_by_index.append(reachable)
        prior_not_true = prior_not_true.difference(truth.true)

        for reason in predicate.reasons():
            reason_text = "WHEN #%d: %s" % (index + 1, reason)
            if reason_text not in warnings:
                warnings.append(reason_text)

    covered = ValueSet()
    for when in whens:
        covered = covered.union(when.intended)
    uncovered = work_domain.difference(covered)
    else_reachable = prior_not_true

    else_term = getattr(case, "_else", None)
    else_sql = else_term.get_sql() if else_term is not None else None
    # With no ELSE branch SQL yields NULL, which is a resolved result.
    else_value = result_value(else_term) if else_term is not None else None

    if else_reachable != uncovered:
        # A mismatch means the partition accounting drifted; surface it rather
        # than silently trusting the report.
        warnings.append("internal coverage accounting mismatch between ELSE reachability and uncovered gaps")

    for when in whens:
        if when.uncovered and not when.uncovered_sources:
            warnings.append("WHEN #%d has uncovered points with no earlier source" % when.ordinal)

    post_sql = case.get_sql()
    builder_preserved = (
        original_sql == post_sql
        and id(case._cases) == original_cases_id
        and id(getattr(case, "_else", None)) == original_else_id
        and tuple((id(criterion), id(term)) for criterion, term in case._cases) == original_term_ids
    )

    if target_field != "<no-column>" and target_field not in fields_seen:
        warnings.append("analysis field %r does not appear in any WHEN condition" % target_field)

    return CaseAnalysis(
        field=target_field,
        original_sql=original_sql,
        builder_preserved=builder_preserved,
        whens=whens,
        else_sql=else_sql,
        else_value=else_value,
        covered=covered,
        uncovered=uncovered,
        else_reachable=else_reachable,
        fields_seen=fields_seen,
        warnings=warnings,
    )


def render_report(analysis: CaseAnalysis, predictions: Optional[Sequence[Prediction]] = None) -> str:
    """Render a stable, human-readable coverage report."""

    lines: List[str] = []
    lines.append("Greenhouse fee CASE coverage analysis")
    lines.append("=" * 40)
    lines.append("field: %s" % analysis.field)
    lines.append("builder preserved (unmodified): %s" % analysis.builder_preserved)
    lines.append("original SQL: %s" % analysis.original_sql)
    lines.append("")

    lines.append("WHEN branches")
    lines.append("-" * 40)
    for when in analysis.whens:
        lines.append("WHEN #%d" % when.ordinal)
        lines.append("  source condition : %s" % when.condition_sql)
        lines.append("  source result    : %s" % when.result_sql)
        lines.append("  intended points  : %s" % when.intended.format())
        lines.append("  reachable points : %s" % when.reachable.format())
        if when.uncovered:
            sources = ", ".join("WHEN #%d" % item for item in when.uncovered_sources) or "unknown source"
            lines.append("  uncovered points : %s  <- taken by %s" % (when.uncovered.format(), sources))
        else:
            lines.append("  uncovered points : ∅")
        if when.fully_masked:
            lines.append("  status           : FULLY MASKED (this tier can never be returned)")
        if when.unknown:
            reasons = "; ".join(when.unknown_reasons) if when.unknown_reasons else "unknown"
            lines.append("  unknown situations: %s  (%s)" % (when.unknown.format(), reasons))
        else:
            lines.append("  unknown situations: ∅")
        lines.append("")

    lines.append("ELSE")
    lines.append("-" * 40)
    lines.append("  source result : %s" % (analysis.else_sql if analysis.else_sql is not None else "<none>"))
    lines.append("  reachable     : %s" % analysis.else_reachable.format())
    lines.append("")
    lines.append("Global coverage")
    lines.append("-" * 40)
    lines.append("  covered by a WHEN : %s" % analysis.covered.format())
    lines.append("  uncovered gaps    : %s" % analysis.uncovered.format())

    if analysis.warnings:
        lines.append("")
        lines.append("Warnings")
        lines.append("-" * 40)
        for warning in analysis.warnings:
            lines.append("  - %s" % warning)

    if predictions is not None:
        lines.append("")
        lines.append("Boundary samples (static prediction)")
        lines.append("-" * 40)
        for prediction in predictions:
            certainty = "certain" if prediction.certain else "UNRESOLVED/unsupported"
            lines.append(
                "  %-8s -> WHEN %-5s result=%r (%s)"
                % (
                    _json_value(prediction.sample),
                    prediction.branch,
                    _json_value(prediction.result),
                    certainty,
                )
            )

    return "\n".join(lines)
