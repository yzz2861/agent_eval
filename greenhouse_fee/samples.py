from __future__ import annotations

from typing import Iterable, List, Optional

from pypika.terms import Case

from .predicates import And, Compare, NotPredicate, Or, Predicate, classify


def _collect_boundaries(predicate: Predicate) -> List[float]:
    if isinstance(predicate, Compare):
        return [predicate.value]
    if isinstance(predicate, (And, Or)):
        return [value for child in predicate.children for value in _collect_boundaries(child)]
    if isinstance(predicate, NotPredicate):
        return _collect_boundaries(predicate.child)
    return []


def boundary_values(case: Case) -> List[float]:
    """Return every literal threshold appearing in supported WHEN conditions."""

    values = []
    for criterion, _ in case._cases:
        values.extend(_collect_boundaries(classify(criterion)))
    return sorted({round(float(value), 10) for value in values})


def boundary_samples(
    case: Case,
    delta: float = 0.5,
    include_null: bool = True,
    extra: Optional[Iterable[float]] = None,
) -> List[object]:
    """Build samples just below, at, and just above each threshold.

    The default spread of ``2 * delta`` on each side guarantees that gaps
    between adjacent thresholds are also probed when the thresholds are
    spaced more than ``delta`` apart.
    """

    boundaries = boundary_values(case)
    samples: List[float] = []

    for boundary in boundaries:
        for offset in (-2 * delta, -delta, 0.0, delta, 2 * delta):
            samples.append(round(boundary + offset, 10))

    if extra is not None:
        samples.extend(float(value) for value in extra)

    if not boundaries and extra is None:
        samples.append(0.0)

    ordered = sorted(set(samples))
    result: List[object] = list(ordered)
    if include_null:
        result.insert(0, None)
    return result
