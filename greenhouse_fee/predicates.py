from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Iterable, List, Optional, Set, Tuple

from pypika import Field
from pypika.enums import Boolean, Equality
from pypika.terms import (
    BasicCriterion,
    BetweenCriterion,
    ComplexCriterion,
    ContainsCriterion,
    EmptyCriterion,
    LiteralValue,
    Not,
    NotNullCriterion,
    NullCriterion,
    NullValue,
    ValueWrapper,
)

from .values import NEG_INF, POS_INF, Bound, Interval, ValueSet


# Tri-state result used when evaluating a predicate against one concrete value.
TRUE = True
FALSE = False
UNKNOWN = None


_OP_MAP = {
    Equality.lt: "lt",
    Equality.lte: "le",
    Equality.gt: "gt",
    Equality.gte: "ge",
    Equality.eq: "eq",
    Equality.ne: "ne",
}

_FLIP = {"lt": "gt", "le": "ge", "gt": "lt", "ge": "le", "eq": "eq", "ne": "ne"}

_NOT_NUMERIC = object()


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float, Decimal)) and not isinstance(value, bool)


def _numeric_literal(term: object):
    if isinstance(term, NullValue):
        return _NOT_NUMERIC
    if isinstance(term, ValueWrapper):
        value = term.value
        return value if _is_number(value) else _NOT_NUMERIC
    if isinstance(term, LiteralValue):
        value = getattr(term, "_value", None)
        return value if _is_number(value) else _NOT_NUMERIC
    return _NOT_NUMERIC


def fields_in(term: object) -> Set[str]:
    """Collect column names referenced anywhere below ``term``."""

    result: Set[str] = set()
    nodes = getattr(term, "nodes_", None)
    if nodes is None:
        return result
    try:
        for node in nodes():
            if isinstance(node, Field):
                result.add(node.name)
    except Exception:
        return result
    return result


@dataclass(frozen=True)
class Partition:
    """Exact TRUE / FALSE / UNKNOWN partition of the value universe."""

    true: ValueSet
    false: ValueSet
    unknown: ValueSet

    def __post_init__(self) -> None:
        # Guard against accidentally overlapping partitions in future edits.
        overlap_tf = self.true.intersect(self.false)
        overlap_tu = self.true.intersect(self.unknown)
        overlap_fu = self.false.intersect(self.unknown)
        if overlap_tf or overlap_tu or overlap_fu:
            raise ValueError("truth partition sets must be disjoint")


def _unknown_partition() -> Partition:
    return Partition(ValueSet(), ValueSet(), ValueSet.universe())


class Predicate:
    """A statically analyzable WHEN condition."""

    def evaluate(self, field: str) -> Partition:
        raise NotImplementedError

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        raise NotImplementedError

    def reasons(self) -> List[str]:
        return []

    def is_supported(self) -> bool:
        return True

    def fields(self) -> Set[str]:
        return set()


@dataclass(frozen=True)
class Compare(Predicate):
    """A single column-to-literal comparison of the form ``column <op> literal``."""

    field_name: str
    op: str
    value: object

    def evaluate(self, field: str) -> Partition:
        if field != self.field_name:
            return _unknown_partition()

        numeric = ValueSet.numeric_universe()
        point = ValueSet.point(self.value)

        if self.op == "lt":
            true = ValueSet((Interval(Bound(NEG_INF), Bound(self.value, False)),))
        elif self.op == "le":
            true = ValueSet((Interval(Bound(NEG_INF), Bound(self.value, True)),))
        elif self.op == "gt":
            true = ValueSet((Interval(Bound(self.value, False), Bound(POS_INF)),))
        elif self.op == "ge":
            true = ValueSet((Interval(Bound(self.value, True), Bound(POS_INF)),))
        elif self.op == "eq":
            true = point
        elif self.op == "ne":
            true = numeric.difference(point)
        else:  # pragma: no cover - guarded by the classifier
            return _unknown_partition()

        false = numeric.difference(true)
        unknown = ValueSet.null_only()
        return Partition(true, false, unknown)

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        if field != self.field_name:
            return UNKNOWN
        if value is None or not _is_number(value):
            return UNKNOWN
        if self.op == "lt":
            return value < self.value
        if self.op == "le":
            return value <= self.value
        if self.op == "gt":
            return value > self.value
        if self.op == "ge":
            return value >= self.value
        if self.op == "eq":
            return value == self.value
        if self.op == "ne":
            return value != self.value
        return UNKNOWN

    def fields(self) -> Set[str]:
        return {self.field_name}


@dataclass(frozen=True)
class NullTest(Predicate):
    """``column IS NULL`` (``is_null=True``) or ``IS NOT NULL``."""

    field_name: str
    is_null: bool

    def evaluate(self, field: str) -> Partition:
        if field != self.field_name:
            return _unknown_partition()
        numeric = ValueSet.numeric_universe()
        if self.is_null:
            return Partition(ValueSet.null_only(), numeric, ValueSet())
        return Partition(numeric, ValueSet.null_only(), ValueSet())

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        if field != self.field_name:
            return UNKNOWN
        return (value is None) if self.is_null else (value is not None)

    def fields(self) -> Set[str]:
        return {self.field_name}


@dataclass(frozen=True)
class And(Predicate):
    children: Tuple[Predicate, ...]

    def __init__(self, children: Iterable[Predicate]) -> None:
        object.__setattr__(self, "children", tuple(children))

    def evaluate(self, field: str) -> Partition:
        universe = ValueSet.universe()
        true = universe
        false = ValueSet()
        for child in self.children:
            part = child.evaluate(field)
            true = true.intersect(part.true)
            false = false.union(part.false)
        unknown = universe.difference(true).difference(false)
        return Partition(true, false, unknown)

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        saw_unknown = False
        for child in self.children:
            result = child.eval_at(value, field)
            if result is FALSE:
                return FALSE
            if result is UNKNOWN:
                saw_unknown = True
        return UNKNOWN if saw_unknown else TRUE

    def reasons(self) -> List[str]:
        return [reason for child in self.children for reason in child.reasons()]

    def is_supported(self) -> bool:
        return all(child.is_supported() for child in self.children)

    def fields(self) -> Set[str]:
        return {field for child in self.children for field in child.fields()}


@dataclass(frozen=True)
class Or(Predicate):
    children: Tuple[Predicate, ...]

    def __init__(self, children: Iterable[Predicate]) -> None:
        object.__setattr__(self, "children", tuple(children))

    def evaluate(self, field: str) -> Partition:
        universe = ValueSet.universe()
        true = ValueSet()
        false = universe
        for child in self.children:
            part = child.evaluate(field)
            true = true.union(part.true)
            false = false.intersect(part.false)
        unknown = universe.difference(true).difference(false)
        return Partition(true, false, unknown)

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        saw_unknown = False
        for child in self.children:
            result = child.eval_at(value, field)
            if result is TRUE:
                return TRUE
            if result is UNKNOWN:
                saw_unknown = True
        return UNKNOWN if saw_unknown else FALSE

    def reasons(self) -> List[str]:
        return [reason for child in self.children for reason in child.reasons()]

    def is_supported(self) -> bool:
        return all(child.is_supported() for child in self.children)

    def fields(self) -> Set[str]:
        return {field for child in self.children for field in child.fields()}


@dataclass(frozen=True)
class NotPredicate(Predicate):
    child: Predicate

    def evaluate(self, field: str) -> Partition:
        part = self.child.evaluate(field)
        return Partition(part.false, part.true, part.unknown)

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        result = self.child.eval_at(value, field)
        if result is UNKNOWN:
            return UNKNOWN
        return not result

    def reasons(self) -> List[str]:
        return self.child.reasons()

    def is_supported(self) -> bool:
        return self.child.is_supported()

    def fields(self) -> Set[str]:
        return self.child.fields()


@dataclass(frozen=True)
class Unknown(Predicate):
    """A condition outside the supported comparison / null-check subset."""

    reason: str

    def evaluate(self, field: str) -> Partition:
        return _unknown_partition()

    def eval_at(self, value: object, field: str) -> Optional[bool]:
        return UNKNOWN

    def reasons(self) -> List[str]:
        return [self.reason]

    def is_supported(self) -> bool:
        return False


def _compare_from_basic(criterion: BasicCriterion) -> Predicate:
    op = _OP_MAP.get(criterion.comparator)
    if op is None:
        return Unknown(f"unsupported comparator {criterion.comparator!r}")

    left_is_field = isinstance(criterion.left, Field)
    right_is_field = isinstance(criterion.right, Field)

    if left_is_field and right_is_field:
        return Unknown("column-to-column comparison is not supported")
    if not left_is_field and not right_is_field:
        return Unknown("no column on either side of the comparison")

    if left_is_field:
        field_name = criterion.left.name
        literal = criterion.right
        use_op = op
    else:
        field_name = criterion.right.name
        literal = criterion.left
        use_op = _FLIP[op]

    if isinstance(literal, NullValue):
        return Unknown("comparison against a NULL literal; use isnull()/isnotnull()")

    value = _numeric_literal(literal)
    if value is _NOT_NUMERIC:
        return Unknown(f"right-hand side is not a numeric literal ({type(literal).__name__})")

    return Compare(field_name, use_op, value)


def classify(criterion: object) -> Predicate:
    """Convert a PyPika criterion into a supported predicate or ``Unknown``."""

    # NotNullCriterion subclasses NullCriterion, so it must be checked first.
    if isinstance(criterion, NotNullCriterion):
        term = getattr(criterion, "term", None)
        if isinstance(term, Field):
            return NullTest(term.name, is_null=False)
        return Unknown("IS NOT NULL is applied to a non-column expression")

    if isinstance(criterion, NullCriterion):
        term = getattr(criterion, "term", None)
        if isinstance(term, Field):
            return NullTest(term.name, is_null=True)
        return Unknown("IS NULL is applied to a non-column expression")

    if isinstance(criterion, Not):
        return NotPredicate(classify(criterion.term))

    if isinstance(criterion, BetweenCriterion):
        term = getattr(criterion, "term", None)
        if not isinstance(term, Field):
            return Unknown("BETWEEN is applied to a non-column expression")
        lower = _numeric_literal(criterion.start)
        upper = _numeric_literal(criterion.end)
        if lower is _NOT_NUMERIC or upper is _NOT_NUMERIC:
            return Unknown("BETWEEN bounds are not numeric literals")
        return And(
            (
                Compare(term.name, "ge", lower),
                Compare(term.name, "le", upper),
            )
        )

    if isinstance(criterion, ComplexCriterion):
        if criterion.comparator == Boolean.and_:
            return And((classify(criterion.left), classify(criterion.right)))
        if criterion.comparator == Boolean.or_:
            return Or((classify(criterion.left), classify(criterion.right)))
        return Unknown(f"boolean operator {criterion.comparator!r} is not supported")

    if isinstance(criterion, BasicCriterion):
        return _compare_from_basic(criterion)

    if isinstance(criterion, ContainsCriterion):
        return Unknown("IN / NOT IN membership is not supported")

    if isinstance(criterion, EmptyCriterion):
        return Unknown("empty criterion has no truth value")

    return Unknown(f"criterion type {type(criterion).__name__} is not supported")
