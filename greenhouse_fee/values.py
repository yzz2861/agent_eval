from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Iterable, List, Optional, Tuple


NEG_INF = float("-inf")
POS_INF = float("inf")


def _fmt_num(value: float) -> str:
    if value == NEG_INF:
        return "-inf"
    if value == POS_INF:
        return "+inf"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


@dataclass(frozen=True)
class Bound:
    """A single interval endpoint."""

    value: float
    inclusive: bool = False

    def __post_init__(self) -> None:
        if self.value in (NEG_INF, POS_INF) and self.inclusive:
            object.__setattr__(self, "inclusive", False)

    def format(self, lower: bool) -> str:
        if self.value == NEG_INF:
            return "-inf"
        if self.value == POS_INF:
            return "+inf"
        return _fmt_num(self.value)


@dataclass(frozen=True)
class Interval:
    """A closed/open interval over the extended real line."""

    lo: Bound
    hi: Bound

    @property
    def is_empty(self) -> bool:
        if self.lo.value > self.hi.value:
            return True
        if self.lo.value == self.hi.value:
            return not (self.lo.inclusive and self.hi.inclusive)
        return False

    def contains(self, value: float) -> bool:
        if value < self.lo.value or value > self.hi.value:
            return False
        if value == self.lo.value and not self.lo.inclusive:
            return False
        if value == self.hi.value and not self.hi.inclusive:
            return False
        return True

    def format(self) -> str:
        if self.lo.value == self.hi.value and self.lo.inclusive and self.hi.inclusive:
            return "{%s}" % _fmt_num(self.lo.value)
        left = "[" if self.lo.inclusive else "("
        right = "]" if self.hi.inclusive else ")"
        return f"{left}{_fmt_num(self.lo.value)}, {_fmt_num(self.hi.value)}{right}"


def _max_lo(a: Bound, b: Bound) -> Bound:
    if a.value > b.value:
        return a
    if a.value < b.value:
        return b
    return Bound(a.value, a.inclusive and b.inclusive)


def _min_hi(a: Bound, b: Bound) -> Bound:
    if a.value < b.value:
        return a
    if a.value > b.value:
        return b
    return Bound(a.value, a.inclusive and b.inclusive)


def _max_hi(a: Bound, b: Bound) -> Bound:
    if a.value > b.value:
        return a
    if a.value < b.value:
        return b
    return Bound(a.value, a.inclusive or b.inclusive)


def _intersect_interval(a: Interval, b: Interval) -> Optional[Interval]:
    interval = Interval(_max_lo(a.lo, b.lo), _min_hi(a.hi, b.hi))
    return None if interval.is_empty else interval


def _subtract_interval(source: Interval, removed: Interval) -> List[Interval]:
    """Return ``source - removed`` as at most two intervals."""

    pieces: List[Interval] = []

    if removed.lo.value != NEG_INF:
        left_hi = Bound(removed.lo.value, not removed.lo.inclusive)
        left = Interval(source.lo, _min_hi(source.hi, left_hi))
        if not left.is_empty:
            pieces.append(left)

    if removed.hi.value != POS_INF:
        right_lo = Bound(removed.hi.value, not removed.hi.inclusive)
        right = Interval(_max_lo(source.lo, right_lo), source.hi)
        if not right.is_empty:
            pieces.append(right)

    return pieces


def _overlaps_or_touches(left: Interval, right: Interval) -> bool:
    if right.lo.value < left.hi.value:
        return True
    if right.lo.value == left.hi.value:
        return left.hi.inclusive or right.lo.inclusive
    return False


def _normalize(intervals: Iterable[Interval]) -> List[Interval]:
    ordered = sorted(
        (interval for interval in intervals if not interval.is_empty),
        key=lambda interval: (interval.lo.value, 0 if interval.lo.inclusive else 1),
    )
    merged: List[Interval] = []

    for interval in ordered:
        if not merged:
            merged.append(interval)
            continue

        current = merged[-1]
        if _overlaps_or_touches(current, interval):
            merged[-1] = Interval(current.lo, _max_hi(current.hi, interval.hi))
        else:
            merged.append(interval)

    return merged


@dataclass(frozen=True)
class ValueSet:
    """A union of disjoint numeric intervals plus an optional NULL element.

    The set is immutable.  All constructors normalize the intervals so that
    rendering and difference operations are deterministic.
    """

    intervals: Tuple[Interval, ...] = ()
    has_null: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "intervals", tuple(_normalize(list(self.intervals))))

    @classmethod
    def universe(cls) -> "ValueSet":
        return cls(
            (Interval(Bound(NEG_INF), Bound(POS_INF)),),
            has_null=True,
        )

    @classmethod
    def numeric_universe(cls) -> "ValueSet":
        return cls(
            (Interval(Bound(NEG_INF), Bound(POS_INF)),),
            has_null=False,
        )

    @classmethod
    def null_only(cls) -> "ValueSet":
        return cls((), has_null=True)

    @classmethod
    def point(cls, value: float) -> "ValueSet":
        return cls((Interval(Bound(value, True), Bound(value, True)),), has_null=False)

    @property
    def is_empty(self) -> bool:
        return not self.intervals and not self.has_null

    @property
    def has_numeric(self) -> bool:
        return bool(self.intervals)

    def contains(self, value: Optional[float]) -> bool:
        if value is None:
            return self.has_null
        return any(interval.contains(value) for interval in self.intervals)

    def union(self, other: "ValueSet") -> "ValueSet":
        return ValueSet(self.intervals + other.intervals, self.has_null or other.has_null)

    def intersect(self, other: "ValueSet") -> "ValueSet":
        intervals = []
        for left in self.intervals:
            for right in other.intervals:
                interval = _intersect_interval(left, right)
                if interval is not None:
                    intervals.append(interval)
        return ValueSet(tuple(intervals), self.has_null and other.has_null)

    def difference(self, other: "ValueSet") -> "ValueSet":
        remaining = list(self.intervals)
        for removed in other.intervals:
            next_remaining: List[Interval] = []
            for interval in remaining:
                next_remaining.extend(_subtract_interval(interval, removed))
            remaining = next_remaining
            if not remaining:
                break
        return ValueSet(tuple(remaining), self.has_null and not other.has_null)

    def complement(self) -> "ValueSet":
        intervals: List[Interval] = []
        cursor = Bound(NEG_INF)

        for interval in self.intervals:
            if interval.lo.value != NEG_INF:
                gap_hi = Bound(interval.lo.value, not interval.lo.inclusive)
                gap = Interval(cursor, gap_hi)
                if not gap.is_empty:
                    intervals.append(gap)
            if interval.hi.value == POS_INF:
                cursor = None
                break
            cursor = Bound(interval.hi.value, not interval.hi.inclusive)

        if cursor is not None:
            tail = Interval(cursor, Bound(POS_INF))
            if not tail.is_empty:
                intervals.append(tail)

        return ValueSet(tuple(intervals), not self.has_null)

    def __or__(self, other: "ValueSet") -> "ValueSet":
        return self.union(other)

    def __and__(self, other: "ValueSet") -> "ValueSet":
        return self.intersect(other)

    def __sub__(self, other: "ValueSet") -> "ValueSet":
        return self.difference(other)

    def __invert__(self) -> "ValueSet":
        return self.complement()

    def __bool__(self) -> bool:
        return not self.is_empty

    def format(self) -> str:
        parts = [interval.format() for interval in self.intervals]
        if self.has_null:
            parts.append("{NULL}")
        return " ∪ ".join(parts) if parts else "∅"

    def to_dict(self) -> dict:
        def number(value: float):
            if value == NEG_INF:
                return "-inf"
            if value == POS_INF:
                return "+inf"
            if isinstance(value, Decimal):
                return float(value)
            return value

        return {
            "text": self.format(),
            "intervals": [
                {
                    "lo": number(interval.lo.value),
                    "lo_inclusive": interval.lo.inclusive,
                    "hi": number(interval.hi.value),
                    "hi_inclusive": interval.hi.inclusive,
                }
                for interval in self.intervals
            ],
            "null": self.has_null,
        }
