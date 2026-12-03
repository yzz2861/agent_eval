"""Composable expressions for dividing ordered events into sessions."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Union

from pypika import analytics as an
from pypika.terms import (
    BasicCriterion,
    BetweenCriterion,
    BitwiseAndCriterion,
    BitwiseOrCriterion,
    Case,
    ComplexCriterion,
    ContainsCriterion,
    ExistsCriterion,
    Not,
    NullCriterion,
    PeriodCriterion,
    Term,
)

OrderBy = Union[Term, tuple[Term, Any]]

PredicateTypes = (
    BasicCriterion,
    BetweenCriterion,
    BitwiseAndCriterion,
    BitwiseOrCriterion,
    ComplexCriterion,
    ContainsCriterion,
    ExistsCriterion,
    Not,
    NullCriterion,
    PeriodCriterion,
)
Predicate = Union[BasicCriterion, ComplexCriterion, ContainsCriterion, ExistsCriterion, Not, PeriodCriterion]


def _order_by(window: Any, order_by: Sequence[OrderBy]) -> Any:
    """Apply the caller's complete ordering, including deterministic tie breakers."""
    if not order_by:
        raise ValueError("order_by must contain at least one term")

    for term in order_by:
        if isinstance(term, tuple):
            field, order = term
            window = window.orderby(field, order=order)
        else:
            window = window.orderby(term)
    return window


def previous_event_at(
    timestamp: Term,
    *,
    partition_by: Sequence[Term] = (),
    order_by: Sequence[OrderBy],
) -> an.Lag:
    """Return a lag expression for the preceding timestamp inside each caller-defined window."""
    window = _order_by(an.Lag(timestamp), order_by)
    if partition_by:
        window = window.over(*partition_by)
    return window


def session_start_sum(
    gap_criterion: Predicate,
    *,
    partition_by: Sequence[Term] = (),
    order_by: Sequence[OrderBy],
) -> an.Sum:
    """Return a running count of caller-supplied session-start predicates."""
    if not isinstance(gap_criterion, PredicateTypes):
        raise TypeError("gap_criterion must be a PyPika criterion")

    session_start = Case().when(gap_criterion, 1).else_(0)
    window = _order_by(an.Sum(session_start), order_by)
    if partition_by:
        window = window.over(*partition_by)
    return window
