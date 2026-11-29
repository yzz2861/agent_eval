# -*- coding: utf-8 -*-

"""Symbolic analysis and order-independent routing for file matchers.

The public entry points are :func:`analyze_pair` (intersection, containment
and shortest witness), :func:`audit` (all pairs) and :class:`Router` /
:func:`route` (multi-hit routing that never resolves ambiguity by list order).
"""

from __future__ import absolute_import

import itertools
from collections import namedtuple

from .declarative import Rule
from .match import match_all
from .rules import rule_for, unprovable_reason
from .types import TYPES


STATUS_INTERSECTS = 'intersects'
STATUS_DISJOINT = 'disjoint'
STATUS_UNPROVABLE = 'unprovable'

ROUTE_NO_MATCH = 'no_match'
ROUTE_MATCHED = 'matched'
ROUTE_AMBIGUOUS = 'ambiguous'


class MatcherInfo(namedtuple(
        'MatcherInfo', 'name mime extension qualname declarative')):
    """Stable description of one matcher or declarative rule."""

    __slots__ = ()

    def to_dict(self):
        return {
            'name': self.name,
            'mime': self.mime,
            'extension': self.extension,
            'qualname': self.qualname,
            'declarative': self.declarative,
        }


class WitnessCheck(namedtuple(
        'WitnessCheck', 'label matcher matched error')):
    """Result of feeding a witness through an existing matcher."""

    __slots__ = ()

    def to_dict(self):
        return {
            'label': self.label,
            'matcher': self.matcher,
            'matched': self.matched,
            'error': self.error,
        }


class ManualReviewRule(namedtuple(
        'ManualReviewRule', 'name mime extension qualname reason')):
    """A matcher that cannot be analysed and therefore needs human review."""

    __slots__ = ()

    def to_dict(self):
        return {
            'name': self.name,
            'mime': self.mime,
            'extension': self.extension,
            'qualname': self.qualname,
            'reason': self.reason,
        }


class PairAnalysis(namedtuple(
        'PairAnalysis',
        'a b status witness witness_length overlap_offsets '
        'a_subset_b b_subset_a relation verification manual_review reason')):
    """Result of comparing two matchers or declarative rules."""

    __slots__ = ()

    @property
    def intersects(self):
        return self.status == STATUS_INTERSECTS

    @property
    def satisfiable(self):
        return self.intersects

    @property
    def shortest_witness(self):
        return self.witness

    @property
    def disjoint(self):
        return self.status == STATUS_DISJOINT

    @property
    def unprovable(self):
        return self.status == STATUS_UNPROVABLE

    @property
    def witness_verified(self):
        """True/False if a witness was checked, otherwise None."""
        if not self.verification:
            return None
        return all(check.matched for check in self.verification)

    def to_dict(self):
        return {
            'a': self.a.to_dict(),
            'b': self.b.to_dict(),
            'status': self.status,
            'witness': (None if self.witness is None
                        else list(bytearray(self.witness))),
            'witness_hex': (None if self.witness is None
                            else bytearray(self.witness).hex()),
            'witness_length': self.witness_length,
            'overlap_offsets': list(self.overlap_offsets),
            'a_subset_b': self.a_subset_b,
            'b_subset_a': self.b_subset_a,
            'relation': self.relation,
            'verification': [check.to_dict()
                             for check in self.verification],
            'manual_review': self.manual_review,
            'reason': self.reason,
        }


class RoutingResult(namedtuple(
        'RoutingResult',
        'status matches selected pairs order_independent manual_review')):
    """Order-independent result of evaluating every matcher."""

    __slots__ = ()

    @property
    def ambiguous(self):
        return self.status == ROUTE_AMBIGUOUS

    @property
    def no_match(self):
        return self.status == ROUTE_NO_MATCH

    @property
    def manual_review_required(self):
        return bool(self.manual_review)

    def to_dict(self):
        return {
            'status': self.status,
            'matches': [
                _matcher_info(matcher, rule_for(matcher)).to_dict()
                for matcher in self.matches
            ],
            'selected': (None if self.selected is None else
                         _matcher_info(self.selected,
                                       rule_for(self.selected)).to_dict()),
            'pairs': [pair.to_dict() for pair in self.pairs],
            'order_independent': self.order_independent,
            'manual_review': [pair.to_dict()
                              for pair in self.manual_review],
        }


class AmbiguousMatchError(ValueError):
    """Raised by strict routing when more than one matcher matches."""

    def __init__(self, result):
        self.result = result
        names = ', '.join(sorted(
            '{0} ({1})'.format(_matcher_info(matcher, rule_for(matcher)).name,
                               _matcher_info(matcher, rule_for(matcher)).mime)
            for matcher in result.matches))
        super(AmbiguousMatchError, self).__init__(
            'ambiguous file type; multiple matchers matched: ' + names)


class AuditReport(namedtuple(
        'AuditReport',
        'pairs overlaps disjoint unprovable manual_review_rules '
        'manual_review_pairs all_overlap_witnesses_verified')):
    """Preflight report over a set of matchers."""

    __slots__ = ()

    def to_dict(self):
        return {
            'pairs': [pair.to_dict() for pair in self.pairs],
            'overlaps': [pair.to_dict() for pair in self.overlaps],
            'disjoint': [pair.to_dict() for pair in self.disjoint],
            'unprovable': [pair.to_dict() for pair in self.unprovable],
            'manual_review_rules': [rule.to_dict()
                                    for rule in self.manual_review_rules],
            'manual_review_pairs': [pair.to_dict()
                                    for pair in self.manual_review_pairs],
            'all_overlap_witnesses_verified':
                self.all_overlap_witnesses_verified,
        }


class ExhaustiveResult(namedtuple(
        'ExhaustiveResult',
        'ok errors universe_size common_witness symbolic')):
    """Comparison of symbolic analysis with a finite exhaustive universe."""

    __slots__ = ()

    def to_dict(self):
        return {
            'ok': self.ok,
            'errors': list(self.errors),
            'universe_size': self.universe_size,
            'common_witness': (
                None if self.common_witness is None
                else list(bytearray(self.common_witness))),
            'symbolic': self.symbolic.to_dict(),
        }


def _matcher_info(matcher, declarative_rule):
    if isinstance(matcher, Rule):
        return MatcherInfo(
            name=matcher.name,
            mime=matcher.mime,
            extension=matcher.extension,
            qualname='rule:' + matcher.name,
            declarative=True,
        )
    cls = matcher if isinstance(matcher, type) else type(matcher)
    return MatcherInfo(
        name=cls.__name__,
        mime=getattr(cls, 'MIME', None),
        extension=getattr(cls, 'EXTENSION', None),
        qualname=cls.__module__ + '.' + cls.__name__,
        declarative=declarative_rule is not None,
    )


_FULL_BYTE_MASK = (1 << 256) - 1
_CONSTRAINT_MASK_CACHE = {}


def _constraint_mask(constraint):
    """Return a 256-bit set of byte values accepted by *constraint*."""
    cached = _CONSTRAINT_MASK_CACHE.get(constraint)
    if cached is not None:
        return cached
    bits = 0
    for value in range(256):
        if constraint.matches(value):
            bits |= 1 << value
    _CONSTRAINT_MASK_CACHE[constraint] = bits
    return bits


def _constraints_mask(constraints):
    bits = _FULL_BYTE_MASK
    for constraint in constraints:
        bits &= _constraint_mask(constraint)
    return bits


def _first_value(bits):
    """Return the lowest byte value in a 256-bit set, or ``None``."""
    if not bits:
        return None
    return (bits & -bits).bit_length() - 1


def _group_constraints(constraints):
    grouped = {}
    for constraint in constraints:
        grouped.setdefault(constraint.offset, []).append(constraint)
    return grouped


def _branch_satisfiable(branch_rule):
    if (branch_rule.max_length is not None and
            branch_rule.required_length > branch_rule.max_length):
        return False
    grouped = _group_constraints(branch_rule.constraints)
    return all(_constraints_mask(constraints)
               for constraints in grouped.values())


def _constraints_imply(source_constraints, target):
    source_mask = _constraints_mask(source_constraints)
    if not source_mask:
        return True
    return not (source_mask & ~_constraint_mask(target))


class _Box(namedtuple('_Box', 'domains lo hi')):
    """Product set over byte offsets and buffer length."""

    __slots__ = ()


_BOX_CACHE = {}


def _branch_box(branch_rule):
    cached = _BOX_CACHE.get(branch_rule)
    if cached is not None or branch_rule in _BOX_CACHE:
        return cached
    if not _branch_satisfiable(branch_rule):
        _BOX_CACHE[branch_rule] = None
        return None
    domains = {}
    grouped = _group_constraints(branch_rule.constraints)
    for offset, constraints in grouped.items():
        bits = _constraints_mask(constraints)
        if bits != _FULL_BYTE_MASK:
            domains[offset] = bits
    box = _Box(domains, branch_rule.required_length, branch_rule.max_length)
    _BOX_CACHE[branch_rule] = box
    return box


def _length_intersect(left_lo, left_hi, right_lo, right_hi):
    lo = max(left_lo, right_lo)
    if left_hi is None:
        hi = right_hi
    elif right_hi is None:
        hi = left_hi
    else:
        hi = min(left_hi, right_hi)
    if hi is not None and lo > hi:
        return None
    return lo, hi


def _length_subset(left_lo, left_hi, right_lo, right_hi):
    if left_lo < right_lo:
        return False
    if right_hi is not None:
        if left_hi is None or left_hi > right_hi:
            return False
    return True


def _length_difference(left_lo, left_hi, right_lo, right_hi):
    intervals = []
    if left_lo < right_lo:
        upper = right_lo - 1
        if left_hi is not None:
            upper = min(upper, left_hi)
        if left_lo <= upper:
            intervals.append((left_lo, upper))
    if right_hi is not None:
        lower = max(left_lo, right_hi + 1)
        if left_hi is None or lower <= left_hi:
            intervals.append((lower, left_hi))
    return intervals


def _box_subset(left, right):
    if not _length_subset(left.lo, left.hi, right.lo, right.hi):
        return False
    dimensions = set(left.domains) | set(right.domains)
    for offset in dimensions:
        left_domain = left.domains.get(offset, _FULL_BYTE_MASK)
        right_domain = right.domains.get(offset, _FULL_BYTE_MASK)
        if left_domain & ~right_domain:
            return False
    return True


def _box_intersects(left, right):
    if _length_intersect(left.lo, left.hi,
                         right.lo, right.hi) is None:
        return False
    dimensions = set(left.domains) | set(right.domains)
    for offset in dimensions:
        left_domain = left.domains.get(offset, _FULL_BYTE_MASK)
        right_domain = right.domains.get(offset, _FULL_BYTE_MASK)
        if not (left_domain & right_domain):
            return False
    return True


def _box_subtract(left, right):
    """Return a disjoint partition of ``left - right`` as boxes."""
    dimensions = sorted(set(left.domains) | set(right.domains))
    parts = []

    for index, offset in enumerate(dimensions):
        left_domain = left.domains.get(offset, _FULL_BYTE_MASK)
        right_domain = right.domains.get(offset, _FULL_BYTE_MASK)
        difference = left_domain & ~right_domain
        if not difference:
            continue

        domains = {}
        valid = True
        for position, dimension in enumerate(dimensions):
            if position < index:
                domain = left.domains.get(dimension, _FULL_BYTE_MASK)
            elif position == index:
                domain = difference
            else:
                domain = (left.domains.get(dimension, _FULL_BYTE_MASK) &
                          right.domains.get(dimension, _FULL_BYTE_MASK))
            if not domain:
                valid = False
                break
            if domain != _FULL_BYTE_MASK:
                domains[dimension] = domain
        if not valid:
            continue

        overlap = _length_intersect(left.lo, left.hi, right.lo, right.hi)
        if overlap is None:
            continue
        parts.append(_Box(domains, overlap[0], overlap[1]))

    for interval in _length_difference(left.lo, left.hi,
                                       right.lo, right.hi):
        domains = {offset: domain for offset, domain
                   in left.domains.items()}
        parts.append(_Box(domains, interval[0], interval[1]))

    return parts


def _box_covered(box, boxes, budget):
    """Return True/False for cover, or None when the search budget ends."""
    if budget[0] <= 0:
        return None
    budget[0] -= 1

    for candidate in boxes:
        if _box_subset(box, candidate):
            return True

    for index, candidate in enumerate(boxes):
        if not _box_intersects(box, candidate):
            continue
        remaining = boxes[:index] + boxes[index + 1:]
        parts = _box_subtract(box, candidate)
        if not parts:
            return False
        unknown = False
        for part in parts:
            status = _box_covered(part, remaining, budget)
            if status is False:
                return False
            if status is None:
                unknown = True
        if unknown:
            return None
        return True
    return False


def _branch_subset(left, right):
    if not _branch_satisfiable(left):
        return True
    if not _branch_satisfiable(right):
        return False

    if left.required_length < right.required_length:
        return False
    if right.max_length is not None:
        if left.max_length is None or left.max_length > right.max_length:
            return False

    for constraint in right.constraints:
        if not _constraints_imply(left.constraints_at(constraint.offset),
                                  constraint):
            return False
    return True


def _rule_subset(left, right):
    if left.is_empty:
        return True
    right_boxes = []
    for right_branch in right.alternatives:
        box = _branch_box(right_branch)
        if box is not None:
            right_boxes.append(box)

    for left_branch in left.alternatives:
        left_box = _branch_box(left_branch)
        if left_box is None:
            continue
        if not any(_branch_subset(left_branch, right_branch)
                   for right_branch in right.alternatives):
            # A single alternative is already an exact box test.  Multiple
            # alternatives may jointly cover one branch even though none does
            # it alone; use a bounded box-cover search for that case.
            if len(right.alternatives) < 2 or len(right_boxes) > 16:
                return False
            dimensions = set(left_box.domains)
            for box in right_boxes:
                dimensions.update(box.domains)
            if len(dimensions) > 24:
                return False
            if _box_covered(left_box, right_boxes, [500]) is not True:
                return False
    return True


def _merge_witness(left, right):
    if not _branch_satisfiable(left) or not _branch_satisfiable(right):
        return None

    length = max(left.required_length, right.required_length)
    maxima = [bound for bound in (left.max_length, right.max_length)
              if bound is not None]
    if maxima and length > min(maxima):
        return None

    grouped = _group_constraints(left.constraints + right.constraints)
    witness = bytearray(length)
    for offset in sorted(grouped):
        if offset >= length:
            return None
        value = _first_value(_constraints_mask(grouped[offset]))
        if value is None:
            return None
        witness[offset] = value

    overlap_offsets = tuple(sorted(
        set(left.offsets) & set(right.offsets)))
    return bytes(witness), overlap_offsets


def _best_intersection(left, right):
    candidates = []
    for left_branch in left.alternatives:
        for right_branch in right.alternatives:
            merged = _merge_witness(left_branch, right_branch)
            if merged is not None:
                candidates.append(merged)
    if not candidates:
        return None
    return min(candidates, key=lambda item: (len(item[0]), item[0]))


def _resolve_matcher(target, declarative_rule):
    if isinstance(target, Rule):
        matcher = declarative_rule.matcher
    else:
        matcher = target
    if isinstance(matcher, type):
        try:
            matcher = matcher()
        except Exception:
            return None
    if matcher is not None and callable(getattr(matcher, 'match', None)):
        return matcher
    return None


def _check_witness(matcher, witness):
    try:
        return bool(matcher.match(bytearray(witness))), None
    except Exception as exc:  # matcher bugs must be reported, not hidden
        return False, '{0}: {1}'.format(type(exc).__name__, exc)


def analyze_pair(left, right, verify=True):
    """Analyse whether *left* and *right* can match the same bytes.

    Args:
        left: matcher instance, matcher class or :class:`Rule`.
        right: matcher instance, matcher class or :class:`Rule`.
        verify: feed a found witness through the actual matcher objects.

    Returns:
        :class:`PairAnalysis`.  ``status`` is ``intersects``, ``disjoint`` or
        ``unprovable``.  A non-empty ``witness`` is the shortest byte string
        found across all alternative pairs.
    """
    left_rule = rule_for(left)
    right_rule = rule_for(right)
    left_info = _matcher_info(left, left_rule)
    right_info = _matcher_info(right, right_rule)

    if ((left_rule is not None and left_rule.is_empty) or
            (right_rule is not None and right_rule.is_empty)):
        left_subset_right = (_rule_subset(left_rule, right_rule)
                             if left_rule is not None and
                             right_rule is not None else None)
        right_subset_left = (_rule_subset(right_rule, left_rule)
                             if left_rule is not None and
                             right_rule is not None else None)
        if left_rule is not None and left_rule.is_empty:
            left_subset_right = True
            if right_rule is None:
                right_subset_left = None
        if right_rule is not None and right_rule.is_empty:
            right_subset_left = True
            if left_rule is None:
                left_subset_right = None
        return PairAnalysis(
            a=left_info,
            b=right_info,
            status=STATUS_DISJOINT,
            witness=None,
            witness_length=None,
            overlap_offsets=(),
            a_subset_b=left_subset_right,
            b_subset_a=right_subset_left,
            relation='disjoint',
            verification=(),
            manual_review=False,
            reason='one declarative rule matches no bytes; the intersection '
                   'is empty',
        )

    if left_rule is None or right_rule is None:
        problems = []
        if left_rule is None:
            problems.append('{0}: {1}'.format(
                left_info.qualname, unprovable_reason(left)))
        if right_rule is None:
            problems.append('{0}: {1}'.format(
                right_info.qualname, unprovable_reason(right)))
        return PairAnalysis(
            a=left_info,
            b=right_info,
            status=STATUS_UNPROVABLE,
            witness=None,
            witness_length=None,
            overlap_offsets=(),
            a_subset_b=None,
            b_subset_a=None,
            relation='unknown',
            verification=(),
            manual_review=True,
            reason='; '.join(problems),
        )

    left_subset_right = _rule_subset(left_rule, right_rule)
    right_subset_left = _rule_subset(right_rule, left_rule)
    best = _best_intersection(left_rule, right_rule)

    verification = ()
    manual_review = False
    reasons = []

    if best is None:
        status = STATUS_DISJOINT
        witness = None
        witness_length = None
        overlap_offsets = ()
        relation = 'disjoint'
        reasons.append('no pair of declarative alternatives is satisfiable')
    else:
        status = STATUS_INTERSECTS
        witness, overlap_offsets = best
        witness_length = len(witness)
        if left_subset_right and right_subset_left:
            relation = 'equivalent'
        elif left_subset_right:
            relation = 'a_subset_b'
        elif right_subset_left:
            relation = 'b_subset_a'
        else:
            relation = 'overlapping'
        reasons.append('shortest witness is {0} byte(s)'.format(
            witness_length))

        if not (left_rule.matches(witness) and right_rule.matches(witness)):
            manual_review = True
            reasons.append('witness does not satisfy its declarative rules')

        if verify:
            checks = []
            for label, target, target_rule in (
                    ('a', left, left_rule), ('b', right, right_rule)):
                matcher = _resolve_matcher(target, target_rule)
                if matcher is None:
                    continue
                matched, error = _check_witness(matcher, witness)
                checks.append(WitnessCheck(
                    label=label,
                    matcher=(target_rule.name
                             if isinstance(target, Rule)
                             else _matcher_info(target, target_rule).qualname),
                    matched=matched,
                    error=error,
                ))
            verification = tuple(checks)
            failed = [check for check in checks if not check.matched]
            if failed:
                manual_review = True
                reasons.append('witness failed actual matcher check: ' +
                               ', '.join(check.matcher
                                         for check in failed))

    return PairAnalysis(
        a=left_info,
        b=right_info,
        status=status,
        witness=witness,
        witness_length=witness_length,
        overlap_offsets=overlap_offsets,
        a_subset_b=left_subset_right,
        b_subset_a=right_subset_left,
        relation=relation,
        verification=verification,
        manual_review=manual_review,
        reason='; '.join(reasons),
    )


def intersection(left, right, verify=True):
    """Alias of :func:`analyze_pair` emphasising the intersection result."""
    return analyze_pair(left, right, verify=verify)


def intersect(left, right, verify=True):
    """Alias of :func:`analyze_pair`."""
    return analyze_pair(left, right, verify=verify)


def containment(left, right, verify=True):
    """Alias of :func:`analyze_pair` emphasising containment fields."""
    return analyze_pair(left, right, verify=verify)


def contains(superset, subset, verify=True):
    """Return whether *superset* provably contains *subset*.

    ``None`` means the relation is unprovable.  ``superset`` contains
    ``subset`` when every byte string matching ``subset`` also matches
    ``superset``.
    """
    result = analyze_pair(superset, subset, verify=verify)
    if result.status == STATUS_UNPROVABLE:
        return None
    return result.b_subset_a


def overlap_witness(left, right, verify=True):
    """Return the shortest common witness, or ``None``.

    ``None`` is also returned for an unprovable pair; use
    :func:`analyze_pair` when the distinction matters.
    """
    return analyze_pair(left, right, verify=verify).witness


def analyze_all(matchers=None, verify=True, include_disjoint=True):
    """Analyse every unordered pair of *matchers*."""
    matchers = tuple(TYPES if matchers is None else matchers)
    analyses = []
    for index, left in enumerate(matchers):
        for right in matchers[index + 1:]:
            pair = analyze_pair(left, right, verify=verify)
            if include_disjoint or pair.status != STATUS_DISJOINT:
                analyses.append(pair)
    return tuple(analyses)


def manual_review_rules(matchers=None):
    """List matchers that cannot be analysed and therefore need review."""
    matchers = tuple(TYPES if matchers is None else matchers)
    reviews = []
    for matcher in matchers:
        if rule_for(matcher) is not None:
            continue
        info = _matcher_info(matcher, None)
        reviews.append(ManualReviewRule(
            name=info.name,
            mime=info.mime,
            extension=info.extension,
            qualname=info.qualname,
            reason=unprovable_reason(matcher),
        ))
    return tuple(reviews)


def manual_review_pairs(analyses):
    """Filter pair analyses that require human review."""
    return tuple(pair for pair in analyses if pair.manual_review)


def audit(matchers=None, verify=True):
    """Build a complete preflight ambiguity report."""
    matchers = tuple(TYPES if matchers is None else matchers)
    pairs = analyze_all(matchers, verify=verify, include_disjoint=True)
    overlaps = tuple(pair for pair in pairs
                     if pair.status == STATUS_INTERSECTS)
    disjoint = tuple(pair for pair in pairs
                     if pair.status == STATUS_DISJOINT)
    unprovable = tuple(pair for pair in pairs
                       if pair.status == STATUS_UNPROVABLE)
    review_pairs = manual_review_pairs(pairs)
    all_verified = all(pair.witness_verified is True for pair in overlaps)
    return AuditReport(
        pairs=pairs,
        overlaps=overlaps,
        disjoint=disjoint,
        unprovable=unprovable,
        manual_review_rules=manual_review_rules(matchers),
        manual_review_pairs=review_pairs,
        all_overlap_witnesses_verified=all_verified,
    )


class Router(object):
    """Route uploads without using matcher order.

    Pair analyses are computed lazily by default.  Pass ``precompute=True``
    when the caller wants the full ambiguity matrix in advance; either way the
    same analysis results are consulted during routing.
    """

    def __init__(self, matchers=None, verify=True, precompute=False):
        self.matchers = tuple(TYPES if matchers is None else matchers)
        self.verify = verify
        self._index = {}
        if precompute:
            self._precompute()

    def _precompute(self):
        for index, left in enumerate(self.matchers):
            for right in self.matchers[index + 1:]:
                self._pair(left, right)

    def _pair(self, left, right):
        key = (id(left), id(right))
        pair = self._index.get(key)
        if pair is None:
            pair = analyze_pair(left, right, verify=self.verify)
            self._index[key] = pair
        return pair

    @property
    def analyses(self):
        return tuple(self._index.values())

    def audit(self):
        self._precompute()
        pairs = self.analyses
        overlaps = tuple(pair for pair in pairs
                         if pair.status == STATUS_INTERSECTS)
        disjoint = tuple(pair for pair in pairs
                         if pair.status == STATUS_DISJOINT)
        unprovable = tuple(pair for pair in pairs
                           if pair.status == STATUS_UNPROVABLE)
        return AuditReport(
            pairs=pairs,
            overlaps=overlaps,
            disjoint=disjoint,
            unprovable=unprovable,
            manual_review_rules=manual_review_rules(self.matchers),
            manual_review_pairs=manual_review_pairs(pairs),
            all_overlap_witnesses_verified=all(
                pair.witness_verified is True for pair in overlaps),
        )

    def route(self, obj):
        """Evaluate all matchers and return an order-independent result.

        Ambiguity is preserved as a set of all hits.  No matcher is selected
        merely because it appears earlier in ``TYPES``.
        """
        matches = match_all(obj, self.matchers)
        if not matches:
            return RoutingResult(
                status=ROUTE_NO_MATCH,
                matches=(),
                selected=None,
                pairs=(),
                order_independent=True,
                manual_review=(),
            )

        pairs = []
        for index, left in enumerate(matches):
            for right in matches[index + 1:]:
                pairs.append(self._pair(left, right))
        pairs = tuple(pairs)

        if len(matches) == 1:
            status = ROUTE_MATCHED
            selected = matches[0]
        else:
            status = ROUTE_AMBIGUOUS
            selected = None

        # A real upload that hits a pair declared disjoint is a modelling
        # bug, not permission to pick one type.  Keep it for manual review.
        review = tuple(pair for pair in pairs
                       if pair.manual_review or
                       pair.status == STATUS_DISJOINT)
        return RoutingResult(
            status=status,
            matches=tuple(matches),
            selected=selected,
            pairs=pairs,
            order_independent=True,
            manual_review=review,
        )


def route(obj, matchers=None, verify=True):
    """Convenience wrapper around :class:`Router`."""
    return Router(matchers=matchers, verify=verify).route(obj)


def route_strict(obj, matchers=None, verify=True):
    """Return the unique match or raise :class:`AmbiguousMatchError`."""
    result = route(obj, matchers=matchers, verify=verify)
    if result.status == ROUTE_AMBIGUOUS:
        raise AmbiguousMatchError(result)
    return result.selected


def exhaustive_verify(left, right, max_length=3, bit_width=3,
                      check_containment=True):
    """Compare symbolic analysis with exhaustive small-width enumeration.

    The universe contains every byte string of length ``0..max_length`` over
    the alphabet ``0..(2**bit_width - 1)``.  This is intended for tests and
    for validating rule packs whose witnesses fit that universe.
    """
    if not isinstance(left, Rule) or not isinstance(right, Rule):
        raise TypeError('exhaustive_verify requires two declarative Rules')
    alphabet = tuple(range(1 << bit_width))
    symbolic = analyze_pair(left, right, verify=False)

    errors = []
    universe_size = 0
    common_witness = None
    reachable_witness = None
    if symbolic.witness is not None:
        witness = symbolic.witness
        if (len(witness) <= max_length and
                all(value < (1 << bit_width) for value in bytearray(witness))):
            reachable_witness = witness

    for length in range(max_length + 1):
        for values in itertools.product(alphabet, repeat=length):
            universe_size += 1
            buf = bytes(bytearray(values))
            matches_left = left.matches(buf)
            matches_right = right.matches(buf)
            if matches_left and matches_right and common_witness is None:
                common_witness = buf
            if (check_containment and symbolic.a_subset_b and matches_left
                    and not matches_right):
                errors.append('a_subset_b claim falsified by {0!r}'.format(buf))
            if (check_containment and symbolic.b_subset_a and matches_right
                    and not matches_left):
                errors.append('b_subset_a claim falsified by {0!r}'.format(buf))

    if symbolic.status == STATUS_DISJOINT and common_witness is not None:
        errors.append(
            'disjoint claim falsified by common witness {0!r}'.format(
                common_witness))
    elif symbolic.status == STATUS_INTERSECTS:
        witness = symbolic.witness
        if not (left.matches(witness) and right.matches(witness)):
            errors.append('symbolic witness does not satisfy both rules')
        if reachable_witness is not None and common_witness is None:
            errors.append('reachable symbolic witness missing from universe')

    return ExhaustiveResult(
        ok=not errors,
        errors=tuple(errors),
        universe_size=universe_size,
        common_witness=common_witness,
        symbolic=symbolic,
    )


__all__ = [
    'STATUS_INTERSECTS', 'STATUS_DISJOINT', 'STATUS_UNPROVABLE',
    'ROUTE_NO_MATCH', 'ROUTE_MATCHED', 'ROUTE_AMBIGUOUS',
    'MatcherInfo', 'WitnessCheck', 'ManualReviewRule', 'PairAnalysis',
    'RoutingResult', 'AmbiguousMatchError', 'AuditReport', 'ExhaustiveResult',
    'analyze_pair', 'intersection', 'intersect', 'containment', 'contains',
    'overlap_witness', 'analyze_all', 'manual_review_rules',
    'manual_review_pairs', 'audit', 'Router', 'route', 'route_strict',
    'exhaustive_verify',
]
