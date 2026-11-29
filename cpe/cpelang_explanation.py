#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""Irreducible, three-valued explanations for CPE Language matches.

The CPE Language evaluator historically answers only ``True`` or ``False``.
This module keeps the individual reasons for a match, removes reasons that are
not needed, and reports every remaining alternative.  Conditions use strong
Kleene three-valued logic: an uncollected attribute is ``UNKNOWN`` and is
neither true nor false.
"""

from __future__ import absolute_import

from dataclasses import dataclass, field
from itertools import product
from xml.dom import minidom, Node

from .cpeset2_3 import CPESet2_3
from .cpe2_3_fs import CPE2_3_FS
from .cpe2_3_uri import CPE2_3_URI
from .cpe2_3_wfn import CPE2_3_WFN


TRUE = "true"
FALSE = "false"
UNKNOWN = "unknown"
TRUTH_VALUES = (TRUE, FALSE, UNKNOWN)

ROLE_PRODUCT = "product"
ROLE_ENVIRONMENT = "environment"
ROLE_UNKNOWN = "unknown"


def as_truth(value):
    """Coerce a Python or textual truth value to the three-valued form."""

    if value is None:
        return UNKNOWN
    if value is True:
        return TRUE
    if value is False:
        return FALSE
    if isinstance(value, int):
        if value == 1:
            return TRUE
        if value == 0:
            return FALSE
    if isinstance(value, str):
        text = value.strip().lower()
        if text in (TRUE, "t", "1", "yes"):
            return TRUE
        if text in (FALSE, "f", "0", "no"):
            return FALSE
        if text in (UNKNOWN, "u", "none", "null", ""):
            return UNKNOWN
    raise ValueError("invalid truth value: {0!r}".format(value))


def truth_not(value):
    """Strong Kleene negation."""

    value = as_truth(value)
    if value == TRUE:
        return FALSE
    if value == FALSE:
        return TRUE
    return UNKNOWN


def truth_and(values):
    """Strong Kleene conjunction."""

    result = TRUE
    for value in values:
        value = as_truth(value)
        if value == FALSE:
            return FALSE
        if value == UNKNOWN:
            result = UNKNOWN
    return result


def truth_or(values):
    """Strong Kleene disjunction."""

    result = FALSE
    for value in values:
        value = as_truth(value)
        if value == TRUE:
            return TRUE
        if value == UNKNOWN:
            result = UNKNOWN
    return result


@dataclass(frozen=True)
class ExplainLimits:
    """Hard bounds for explanation generation and verification.

    A result that reaches one of these bounds is explicitly marked incomplete;
    a truncated explanation list is never presented as exhaustive.
    """

    max_conditions: int = 256
    max_explanations: int = 128
    max_literals: int = 64
    max_terms: int = 20000
    max_work: int = 250000
    max_assignments: int = 100000
    max_counterexamples: int = 5

    def to_dict(self):
        return {
            "max_conditions": self.max_conditions,
            "max_explanations": self.max_explanations,
            "max_literals": self.max_literals,
            "max_terms": self.max_terms,
            "max_work": self.max_work,
            "max_assignments": self.max_assignments,
            "max_counterexamples": self.max_counterexamples,
        }


@dataclass(frozen=True)
class ExplanationLiteral:
    """One condition constraint in an explanation."""

    condition_id: str
    expected: bool
    role: str
    cpe_name: str = None
    occurrence_ids: tuple = field(default_factory=tuple)

    @property
    def negated(self):
        return not self.expected

    @property
    def condition(self):
        return self.condition_id

    @property
    def truth(self):
        return TRUE if self.expected else FALSE

    @property
    def value(self):
        return self.truth

    @property
    def operator(self):
        return "=" if self.expected else "!="

    def matches(self, values):
        return as_truth(values.get(self.condition_id)) == self.truth

    def to_dict(self):
        return {
            "condition_id": self.condition_id,
            "condition": self.cpe_name or self.condition_id,
            "expected": self.truth,
            "negated": self.negated,
            "role": self.role,
            "cpe_name": self.cpe_name,
            "occurrence_ids": list(self.occurrence_ids),
        }

    def as_dict(self):
        return self.to_dict()

    def __str__(self):
        display = self.cpe_name or self.condition_id
        if self.expected:
            return display
        return "NOT({0})".format(display)


@dataclass(frozen=True)
class MatchExplanation:
    """One irreducible conjunction that is sufficient for the match."""

    literals: tuple = field(default_factory=tuple)
    index: int = 0

    @property
    def conditions(self):
        return self.literals

    @property
    def product_conditions(self):
        return tuple(lit for lit in self.literals if lit.role == ROLE_PRODUCT)

    @property
    def environment_conditions(self):
        return tuple(
            lit for lit in self.literals if lit.role == ROLE_ENVIRONMENT)

    @property
    def role_groups(self):
        return {
            ROLE_PRODUCT: self.product_conditions,
            ROLE_ENVIRONMENT: self.environment_conditions,
            ROLE_UNKNOWN: self.unknown_conditions,
        }

    @property
    def unknown_conditions(self):
        return tuple(lit for lit in self.literals if lit.role == ROLE_UNKNOWN)

    @property
    def is_tautology(self):
        return not self.literals

    def matches(self, values):
        return all(lit.matches(values) for lit in self.literals)

    def to_dict(self):
        return {
            "index": self.index,
            "literals": [lit.to_dict() for lit in self.literals],
            "product_conditions": [
                lit.to_dict() for lit in self.product_conditions],
            "environment_conditions": [
                lit.to_dict() for lit in self.environment_conditions],
        }

    def as_dict(self):
        return self.to_dict()

    def __str__(self):
        if not self.literals:
            return "TRUE"
        return " AND ".join(str(lit) for lit in self.literals)


@dataclass(frozen=True)
class ConditionMapping:
    """Mapping from one source condition occurrence to explanation literals."""

    occurrence_id: str
    condition_id: str
    expression_path: str
    tag: str
    role: str
    cpe_name: str
    observed: str
    explanation_indices: tuple = field(default_factory=tuple)
    expected_values: tuple = field(default_factory=tuple)

    @property
    def used(self):
        return bool(self.explanation_indices)

    @property
    def disposition(self):
        if self.used:
            return "used"
        if self.observed == UNKNOWN:
            return "unknown-not-required"
        return "not-required"

    def to_dict(self):
        return {
            "occurrence_id": self.occurrence_id,
            "condition_id": self.condition_id,
            "expression_path": self.expression_path,
            "tag": self.tag,
            "role": self.role,
            "cpe_name": self.cpe_name,
            "observed": self.observed,
            "explanation_indices": list(self.explanation_indices),
            "expected_values": list(self.expected_values),
            "disposition": self.disposition,
        }

    def as_dict(self):
        return self.to_dict()


@dataclass(frozen=True)
class IncompleteExplanation:
    """Bounded description of work that was intentionally not completed."""

    reason: str
    message: str
    limit_name: str = None
    limit_value: int = None
    observed_value: int = None
    partial_explanations: int = 0

    def to_dict(self):
        return {
            "reason": self.reason,
            "message": self.message,
            "limit_name": self.limit_name,
            "limit_value": self.limit_value,
            "observed_value": self.observed_value,
            "partial_explanations": self.partial_explanations,
        }

    def as_dict(self):
        return self.to_dict()

    def __str__(self):
        return self.message


@dataclass(frozen=True)
class VerificationReport:
    """Result of finite-domain coverage and irreducibility checks."""

    status: str
    domain_mode: str
    atom_count: int
    assignments_checked: int = 0
    irreducibility_assignments_checked: int = 0
    coverage_ok: bool = None
    irreducible: bool = None
    unknown_preserved: bool = None
    coverage_counterexamples: tuple = field(default_factory=tuple)
    irreducibility_counterexamples: tuple = field(default_factory=tuple)
    reason: str = None

    @property
    def complete(self):
        return self.status == "complete"

    def to_dict(self):
        return {
            "status": self.status,
            "domain_mode": self.domain_mode,
            "atom_count": self.atom_count,
            "assignments_checked": self.assignments_checked,
            "irreducibility_assignments_checked": (
                self.irreducibility_assignments_checked),
            "coverage_ok": self.coverage_ok,
            "irreducible": self.irreducible,
            "unknown_preserved": self.unknown_preserved,
            "coverage_counterexamples": list(self.coverage_counterexamples),
            "irreducibility_counterexamples": list(
                self.irreducibility_counterexamples),
            "reason": self.reason,
        }

    def as_dict(self):
        return self.to_dict()


@dataclass(frozen=True)
class ExplanationResult:
    """Bounded explanation result returned by the CPE evaluator."""

    truth: str
    matched: bool
    explanations: tuple
    condition_map: tuple
    verification: VerificationReport = None
    incomplete: IncompleteExplanation = None
    limits: ExplainLimits = field(default_factory=ExplainLimits)

    @property
    def complete(self):
        return self.incomplete is None

    @property
    def status(self):
        if self.incomplete is not None:
            return "incomplete"
        if self.verification is not None and (
                self.verification.coverage_ok is False or
                self.verification.irreducible is False or
                self.verification.unknown_preserved is False):
            return "failed"
        return "complete"

    @property
    def coverage_ok(self):
        return None if self.verification is None else self.verification.coverage_ok

    @property
    def irreducible(self):
        if self.verification is None:
            return None
        return self.verification.irreducible

    @property
    def unknown_preserved(self):
        if self.verification is None:
            return None
        return self.verification.unknown_preserved

    @property
    def condition_map_by_id(self):
        return dict((item.condition_id, item) for item in self.condition_map)

    @property
    def mapping(self):
        return self.condition_map

    @property
    def explanation_count(self):
        return len(self.explanations)

    def to_dict(self):
        return {
            "truth": self.truth,
            "matched": self.matched,
            "status": self.status,
            "explanations": [item.to_dict() for item in self.explanations],
            "condition_map": [item.to_dict() for item in self.condition_map],
            "verification": (
                None if self.verification is None else self.verification.to_dict()),
            "incomplete": (
                None if self.incomplete is None else self.incomplete.to_dict()),
            "limits": self.limits.to_dict(),
        }

    def as_dict(self):
        return self.to_dict()

    def __str__(self):
        if self.incomplete is not None:
            return "{0}: {1}".format(self.status, self.incomplete.message)
        if not self.matched:
            return "{0}: no match".format(self.status)
        return "{0}: {1}".format(
            self.status,
            " OR ".join("({0})".format(item) for item in self.explanations))


@dataclass(frozen=True)
class _Atom:
    key: str
    cpe_name: str = None
    role: str = ROLE_UNKNOWN
    kind: str = "fact"


@dataclass(frozen=True)
class _Node:
    uid: int
    op: str
    children: tuple = field(default_factory=tuple)
    atom: _Atom = None
    value: str = None


@dataclass(frozen=True)
class _Occurrence:
    occurrence_id: str
    atom: _Atom
    expression_path: str
    tag: str
    cpe_name: str
    observed: str


class _LimitExceeded(Exception):
    def __init__(self, reason, limit_name, limit_value, observed_value):
        super().__init__(reason)
        self.reason = reason
        self.limit_name = limit_name
        self.limit_value = limit_value
        self.observed_value = observed_value


def _coerce_limits(value):
    if value is None:
        return ExplainLimits()
    if isinstance(value, ExplainLimits):
        return value
    if isinstance(value, dict):
        return ExplainLimits(**value)
    raise TypeError("limits must be ExplainLimits, a mapping, or None")


def _element_children(node):
    return [
        child for child in node.childNodes
        if child.nodeType == Node.ELEMENT_NODE]


def _local_name(name):
    return name.split(":", 1)[-1]


def _child_paths(node, parent_path):
    counts = {}
    result = []
    for child in _element_children(node):
        name = _local_name(child.nodeName)
        index = counts.get(name, 0)
        counts[name] = index + 1
        result.append((child, "{0}/{1}[{2}]".format(parent_path, name, index)))
    return result


def _unbind_name(name):
    try:
        fs = CPE2_3_FS(name)
    except Exception:
        try:
            uri = CPE2_3_URI(name)
        except Exception:
            return CPE2_3_WFN(name)
        return CPE2_3_WFN(uri.as_wfn())
    return CPE2_3_WFN(fs.as_wfn())


def _canonical_wfn(wfn):
    if hasattr(wfn, "as_wfn"):
        value = wfn.as_wfn()
    else:
        value = str(wfn)
    return value.lower()


def _cpe_role(wfn):
    try:
        part = wfn.get_attribute_values("part")[0]
    except Exception:
        return ROLE_UNKNOWN
    part = part.strip('"').lower()
    if part == "a":
        return ROLE_PRODUCT
    if part in ("o", "h"):
        return ROLE_ENVIRONMENT
    return ROLE_UNKNOWN


def _lookup_override(mapping, occurrence_id, expression_path, cpe_name, key):
    if not mapping:
        return None, False
    candidates = (occurrence_id, expression_path, cpe_name, key)
    for candidate in candidates:
        if candidate is None:
            continue
        if candidate in mapping:
            return mapping[candidate], True
        text = str(candidate)
        if text in mapping:
            return mapping[text], True
    return None, False


def _fact_truth(cpeset, wfn):
    if cpeset is None:
        return UNKNOWN
    names = list(cpeset)
    if not names:
        return UNKNOWN

    saw_unknown = False
    for name in names:
        if not isinstance(name, CPE2_3_WFN):
            try:
                if hasattr(name, "as_wfn"):
                    name = _unbind_name(name.as_wfn())
                else:
                    name = _unbind_name(str(name))
            except Exception:
                saw_unknown = True
                continue

        relations = [
            relation for _attribute, relation in CPESet2_3.compare_wfns(wfn, name)]
        if all(relation in (CPESet2_3.LOGICAL_VALUE_SUPERSET,
                            CPESet2_3.LOGICAL_VALUE_EQUAL)
               for relation in relations):
            return TRUE
        if any(relation == CPESet2_3.LOGICAL_VALUE_DISJOINT
               for relation in relations):
            continue
        saw_unknown = True

    return UNKNOWN if saw_unknown else FALSE


class _Parser(object):
    def __init__(self, cpeset, condition_values, roles, limits):
        self.cpeset = cpeset
        self.condition_values = condition_values or {}
        self.roles = roles or {}
        self.limits = limits
        self.next_uid = 0
        self.next_occurrence = 0
        self.atoms = {}
        self.occurrences = []

    def _uid(self):
        value = self.next_uid
        self.next_uid += 1
        return value

    def _const(self, value):
        return _Node(self._uid(), "const", value=value)

    def _atom_node(self, node, path):
        tag = _local_name(node.nodeName)
        occurrence_id = "c{0}".format(self.next_occurrence)
        self.next_occurrence += 1
        if self.next_occurrence > self.limits.max_conditions:
            raise _LimitExceeded(
                "source expression has too many condition occurrences",
                "max_conditions", self.limits.max_conditions,
                self.next_occurrence)

        if tag == "fact-ref":
            cpe_name = node.getAttribute("name")
            try:
                wfn = _unbind_name(cpe_name)
                key = _canonical_wfn(wfn)
                inferred_role = _cpe_role(wfn)
            except Exception:
                key = "unparsed:{0}".format(cpe_name.lower())
                inferred_role = ROLE_UNKNOWN
            kind = "fact"
        elif tag == "check-fact-ref":
            check_system = node.getAttribute("check-system")
            check_id = node.getAttribute("check-id")
            cpe_name = node.getAttribute("name")
            key = "check:{0}:{1}".format(check_system, check_id)
            inferred_role = ROLE_UNKNOWN
            kind = "check"
        else:
            cpe_name = node.getAttribute("name")
            key = "unsupported:{0}:{1}".format(tag, path)
            inferred_role = ROLE_UNKNOWN
            kind = "unsupported"

        value_override, has_value = _lookup_override(
            self.condition_values, occurrence_id, path, cpe_name, key)
        role_override, has_role = _lookup_override(
            self.roles, occurrence_id, path, cpe_name, key)
        role_attr = node.getAttribute("role")
        role = (role_override if has_role else
                role_attr if role_attr else inferred_role)

        if has_value:
            observed = as_truth(value_override)
        elif kind == "fact":
            observed = _fact_truth(self.cpeset, _unbind_name(cpe_name))
        else:
            observed = UNKNOWN

        atom = _Atom(key=key, cpe_name=cpe_name, role=role, kind=kind)
        self.atoms[key] = atom
        self.occurrences.append(_Occurrence(
            occurrence_id=occurrence_id,
            atom=atom,
            expression_path=path,
            tag=tag,
            cpe_name=cpe_name,
            observed=observed))
        return _Node(self._uid(), "atom", atom=atom)

    def parse(self, node, path="root", inherited_negate=False):
        if node.nodeType == Node.DOCUMENT_NODE:
            children = _element_children(node)
            if not children:
                return self._const(FALSE)
            return self.parse(children[0], _local_name(children[0].nodeName) +
                              "[0]", inherited_negate)

        tag = _local_name(node.nodeName)
        child_paths = _child_paths(node, path)
        negate = inherited_negate
        if tag == "logical-test":
            negate = inherited_negate or (
                node.getAttribute("negate").upper() == "TRUE")

        if tag in ("fact-ref", "check-fact-ref"):
            atom_node = self._atom_node(node, path)
            return _Node(self._uid(), "not", children=(atom_node,)) if negate \
                else atom_node

        if tag == "logical-test":
            children = [self.parse(child, child_path)
                        for child, child_path in child_paths]
            if not children:
                result = self._const(FALSE)
            else:
                operator = node.getAttribute("operator").upper() or "AND"
                op = "or" if operator == "OR" else "and"
                result = _Node(self._uid(), op, children=tuple(children))
            return _Node(self._uid(), "not", children=(result,)) if negate \
                else result

        if tag == "platform":
            children = [self.parse(child, child_path)
                        for child, child_path in child_paths
                        if _local_name(child.nodeName) == "logical-test"]
            if not children:
                result = self._const(FALSE)
            elif len(children) == 1:
                result = children[0]
            else:
                result = _Node(self._uid(), "or", children=tuple(children))
            return _Node(self._uid(), "not", children=(result,)) if negate \
                else result

        if tag == "platform-specification":
            children = []
            for child, child_path in child_paths:
                child_tag = _local_name(child.nodeName)
                if child_tag in ("platform", "logical-test"):
                    children.append(self.parse(child, child_path))
            if not children:
                result = self._const(FALSE)
            elif len(children) == 1:
                result = children[0]
            else:
                result = _Node(self._uid(), "or", children=tuple(children))
            return _Node(self._uid(), "not", children=(result,)) if negate \
                else result

        return self._atom_node(node, path)


def _eval_node(node, values):
    if node.op == "const":
        return node.value
    if node.op == "atom":
        return as_truth(values.get(node.atom.key))
    if node.op == "not":
        return truth_not(_eval_node(node.children[0], values))
    if node.op == "and":
        return truth_and(_eval_node(child, values) for child in node.children)
    if node.op == "or":
        return truth_or(_eval_node(child, values) for child in node.children)
    return UNKNOWN


def _term_add(terms, term):
    if any(existing <= term for existing in terms):
        return terms
    terms[:] = [existing for existing in terms if not term < existing]
    terms.append(term)
    return terms


class _TermGenerator(object):
    def __init__(self, limits):
        self.limits = limits
        self.work = 0
        self.cache = {}

    def _tick(self, observed=None):
        self.work += 1
        if self.work > self.limits.max_work:
            raise _LimitExceeded(
                "explanation expansion exceeded the work bound",
                "max_work", self.limits.max_work, self.work)
        if observed is not None and observed > self.limits.max_terms:
            raise _LimitExceeded(
                "explanation expansion exceeded the term bound",
                "max_terms", self.limits.max_terms, observed)

    def _union(self, groups):
        merged = []
        for group in groups:
            for term in group:
                self._tick()
                _term_add(merged, term)
                if frozenset() in merged:
                    return [frozenset()]
                if len(merged) > self.limits.max_explanations * 4:
                    raise _LimitExceeded(
                        "too many intermediate explanation terms",
                        "max_explanations", self.limits.max_explanations,
                        len(merged))
        return merged

    def _and(self, groups):
        merged = [frozenset()]
        produced = 0
        for group in groups:
            if not group:
                return []
            next_terms = []
            for left in merged:
                for right in group:
                    self._tick()
                    produced += 1
                    if produced > self.limits.max_terms:
                        raise _LimitExceeded(
                            "AND expansion exceeded the term bound",
                            "max_terms", self.limits.max_terms, produced)
                    combined = dict(left)
                    conflict = False
                    for key, expected in right:
                        previous = combined.get(key)
                        if previous is not None and previous != expected:
                            conflict = True
                            break
                        combined[key] = expected
                    if conflict:
                        continue
                    if len(combined) > self.limits.max_literals:
                        raise _LimitExceeded(
                            "explanation exceeded the literal bound",
                            "max_literals", self.limits.max_literals,
                            len(combined))
                    term = frozenset(combined.items())
                    _term_add(next_terms, term)
            merged = next_terms
        return merged

    def generate(self, node, negated=False):
        cache_key = (node.uid, negated)
        if cache_key in self.cache:
            return self.cache[cache_key]

        self._tick()
        if node.op == "const":
            value = truth_not(node.value) if negated else node.value
            result = [frozenset()] if value == TRUE else []
        elif node.op == "atom":
            result = [frozenset(((node.atom.key, not negated),))]
        elif node.op == "not":
            result = self.generate(node.children[0], not negated)
        elif node.op == "and":
            if negated:
                result = self._union([
                    self.generate(child, True) for child in node.children])
            else:
                result = self._and([
                    self.generate(child, False) for child in node.children])
        elif node.op == "or":
            if negated:
                result = self._and([
                    self.generate(child, True) for child in node.children])
            else:
                result = self._union([
                    self.generate(child, False) for child in node.children])
        else:
            result = []

        self.cache[cache_key] = result
        return result


class _Minimizer(object):
    def __init__(self, root, observed, limits):
        self.root = root
        self.observed = observed
        self.limits = limits
        self.work = 0
        self._sufficiency_cache = {}

    def _sufficient(self, term):
        cached = self._sufficiency_cache.get(term)
        if cached is not None:
            return cached
        values = dict((key, TRUE if expected else FALSE)
                      for key, expected in term)
        result = _eval_node(self.root, values) == TRUE
        self._sufficiency_cache[term] = result
        return result

    def _tick(self):
        self.work += 1
        if self.work > self.limits.max_work:
            raise _LimitExceeded(
                "irreducible explanation search exceeded the work bound",
                "max_work", self.limits.max_work, self.work)

    def minimize(self, term):
        term = frozenset(term)
        if not self._sufficient(term):
            return []

        unknown_literals = frozenset(
            (key, expected) for key, expected in term
            if self.observed.get(key, UNKNOWN) == UNKNOWN)
        if unknown_literals:
            reduced = term - unknown_literals
            self._tick()
            if not self._sufficient(reduced):
                return []
            term = reduced

        pending = [term]
        seen = set()
        minimal = []
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            self._tick()

            removable = []
            for literal in sorted(current):
                reduced = current - frozenset((literal,))
                self._tick()
                if self._sufficient(reduced):
                    removable.append(literal)

            if not removable:
                if current not in minimal:
                    minimal.append(current)
                if len(minimal) > self.limits.max_explanations * 4:
                    raise _LimitExceeded(
                        "too many irreducible alternatives",
                        "max_explanations", self.limits.max_explanations,
                        len(minimal))
                continue

            for literal in removable:
                pending.append(current - frozenset((literal,)))

        return list(minimal)


def _make_explanations(terms, atoms, occurrences, limits):
    result = []
    for index, term in enumerate(sorted(terms, key=lambda item: (
            len(item), tuple(sorted(item)))), 1):
        literals = []
        for key, expected in sorted(term):
            atom = atoms[key]
            occurrence_ids = tuple(
                occ.occurrence_id for occ in occurrences
                if occ.atom.key == key)
            literals.append(ExplanationLiteral(
                condition_id=key,
                expected=expected,
                role=atom.role,
                cpe_name=atom.cpe_name,
                occurrence_ids=occurrence_ids))
        literals.sort(key=lambda lit: (
            0 if lit.role == ROLE_PRODUCT else
            1 if lit.role == ROLE_ENVIRONMENT else 2,
            lit.condition_id, not lit.expected))
        result.append(MatchExplanation(tuple(literals), index=index))

    result.sort(key=lambda item: (
        len(item.literals),
        tuple((lit.role, lit.condition_id, lit.expected)
              for lit in item.literals)))
    return [MatchExplanation(item.literals, index=index)
            for index, item in enumerate(result)]


def _condition_map(explanations, occurrences):
    mapped = []
    for occurrence in occurrences:
        indices = []
        expected_values = set()
        for explanation in explanations:
            for literal in explanation.literals:
                if literal.condition_id == occurrence.atom.key:
                    indices.append(explanation.index)
                    expected_values.add(literal.truth)
        mapped.append(ConditionMapping(
            occurrence_id=occurrence.occurrence_id,
            condition_id=occurrence.atom.key,
            expression_path=occurrence.expression_path,
            tag=occurrence.tag,
            role=occurrence.atom.role,
            cpe_name=occurrence.cpe_name,
            observed=occurrence.observed,
            explanation_indices=tuple(sorted(set(indices))),
            expected_values=tuple(sorted(expected_values))))
    return tuple(mapped)


def _domain_size(domains):
    size = 1
    for domain in domains:
        size *= len(domain)
    return size


def _verify(root, explanations, atoms, observed, limits, expected_match=True):
    keys = sorted(atoms)
    if not expected_match:
        return VerificationReport(
            status="complete",
            domain_mode="not-matched",
            atom_count=len(keys),
            assignments_checked=0,
            coverage_ok=True,
            irreducible=True,
            unknown_preserved=True,
            reason="expression is not definitely true for the collected values")

    coverage_domains = []
    for key in keys:
        status = observed.get(key, UNKNOWN)
        if status == TRUE:
            coverage_domains.append((TRUE,))
        elif status == FALSE:
            coverage_domains.append((FALSE,))
        else:
            coverage_domains.append((TRUE, FALSE, UNKNOWN))

    coverage_count = _domain_size(coverage_domains)
    checks = []
    for explanation in explanations:
        term_values = dict(
            (literal.condition_id, literal.truth)
            for literal in explanation.literals)
        sufficiency_domains = []
        for key in keys:
            if key in term_values:
                sufficiency_domains.append((term_values[key],))
            else:
                sufficiency_domains.append((UNKNOWN,))
        checks.append(("sufficient", explanation, None, sufficiency_domains))

        for literal in explanation.literals:
            removal_domains = []
            for key in keys:
                if key == literal.condition_id:
                    removal_domains.append((TRUE, FALSE, UNKNOWN))
                elif key in term_values:
                    removal_domains.append((term_values[key],))
                else:
                    removal_domains.append((UNKNOWN,))
            checks.append(
                ("removal", explanation, literal, removal_domains))

    irreducibility_count = sum(
        _domain_size(item[3]) for item in checks)
    if (coverage_count > limits.max_assignments or
            irreducibility_count > limits.max_assignments):
        return VerificationReport(
            status="incomplete",
            domain_mode="observed-coverage-plus-local-irreducibility",
            atom_count=len(keys),
            assignments_checked=0,
            coverage_ok=None,
            irreducible=None,
            unknown_preserved=None,
            reason=("verification needs {0} coverage and {1} "
                    "irreducibility assignments; limit is {2}").format(
                        coverage_count, irreducibility_count,
                        limits.max_assignments))

    coverage_failures = []
    irreducibility_failures = []
    unknown_failures = []
    checked = 0

    for values_tuple in product(*coverage_domains):
        checked += 1
        values = dict(zip(keys, values_tuple))
        formula_truth = _eval_node(root, values)
        matching_indices = [
            explanation.index for explanation in explanations
            if explanation.matches(values)]

        if formula_truth == TRUE and not matching_indices:
            if len(coverage_failures) < limits.max_counterexamples:
                coverage_failures.append({
                    "values": values,
                    "formula": formula_truth,
                })

    irreducibility_checked = 0
    for kind, explanation, literal, domains in checks:
        reduced = tuple(
            item for item in explanation.literals if item != literal)
        witness = None
        for values_tuple in product(*domains):
            irreducibility_checked += 1
            values = dict(zip(keys, values_tuple))
            if kind == "sufficient":
                if not explanation.matches(values):
                    continue
            elif not all(item.matches(values) for item in reduced):
                continue
            formula_truth = _eval_node(root, values)
            if formula_truth != TRUE:
                witness = values
                break

        if witness is not None and kind == "sufficient":
            if len(irreducibility_failures) < limits.max_counterexamples:
                irreducibility_failures.append({
                    "reason": "explanation is not sufficient",
                    "explanation_index": explanation.index,
                    "values": witness,
                    "formula": _eval_node(root, witness),
                })
        elif witness is None and kind == "removal":
            irreducibility_failures.append({
                "reason": "literal can be removed",
                "explanation_index": explanation.index,
                "literal": literal.to_dict(),
            })

    for explanation in explanations:

        for literal in explanation.literals:
            actual = observed.get(literal.condition_id, UNKNOWN)
            if actual == UNKNOWN:
                unknown_failures.append({
                    "explanation_index": explanation.index,
                    "literal": literal.to_dict(),
                    "observed": actual,
                })

    return VerificationReport(
        status="complete",
        domain_mode="observed-coverage-plus-local-irreducibility",
        atom_count=len(keys),
        assignments_checked=checked,
        irreducibility_assignments_checked=irreducibility_checked,
        coverage_ok=not coverage_failures,
        irreducible=not irreducibility_failures,
        unknown_preserved=not unknown_failures,
        coverage_counterexamples=tuple(coverage_failures),
        irreducibility_counterexamples=tuple(
            irreducibility_failures[:limits.max_counterexamples]),
        reason=None)


def _result_from_document(document, cpeset=None, condition_values=None,
                          roles=None, limits=None, verify=True):
    limits = _coerce_limits(limits)
    parser = _Parser(cpeset, condition_values, roles, limits)
    try:
        root = parser.parse(document)
    except _LimitExceeded as error:
        incomplete = IncompleteExplanation(
            reason=error.reason,
            message=("{0}; no exhaustive explanation is claimed").format(
                error.reason),
            limit_name=error.limit_name,
            limit_value=error.limit_value,
            observed_value=error.observed_value)
        return ExplanationResult(
            truth=UNKNOWN, matched=False, explanations=(),
            condition_map=_condition_map((), parser.occurrences),
            incomplete=incomplete, limits=limits)

    observed_values = {}
    for occurrence in parser.occurrences:
        observed_values[occurrence.atom.key] = occurrence.observed

    truth = _eval_node(root, observed_values)
    if truth != TRUE:
        report = None
        if verify:
            report = _verify(
                root, (), parser.atoms, observed_values, limits,
                expected_match=False)
        return ExplanationResult(
            truth=truth, matched=False, explanations=(),
            condition_map=_condition_map((), parser.occurrences),
            verification=report, limits=limits)

    terms = []
    incomplete = None
    generator = _TermGenerator(limits)
    try:
        terms = generator.generate(root)
    except _LimitExceeded as error:
        incomplete = IncompleteExplanation(
            reason=error.reason,
            message=("{0}; returned explanations are a bounded, "
                     "possibly non-exhaustive prefix").format(error.reason),
            limit_name=error.limit_name,
            limit_value=error.limit_value,
            observed_value=error.observed_value)

    minimized = []
    if terms and incomplete is None:
        minimizer = _Minimizer(root, observed_values, limits)
        try:
            for term in terms:
                minimized.extend(minimizer.minimize(term))
        except _LimitExceeded as error:
            incomplete = IncompleteExplanation(
                reason=error.reason,
                message=("{0}; returned explanations are a bounded, "
                         "possibly non-exhaustive prefix").format(error.reason),
                limit_name=error.limit_name,
                limit_value=error.limit_value,
                observed_value=error.observed_value)
            minimized = []

    if incomplete is not None:
        raw = terms[:limits.max_explanations]
        chunks = []
        for term in raw:
            if all(observed_values.get(key, UNKNOWN) ==
                   (TRUE if expected else FALSE)
                   for key, expected in term):
                chunks.append(frozenset(term))
        minimal = []
        for term in chunks:
            _term_add(minimal, term)
        explanations = _make_explanations(
            minimal[:limits.max_explanations], parser.atoms,
            parser.occurrences, limits)
        incomplete = IncompleteExplanation(
            reason=incomplete.reason,
            message=incomplete.message,
            limit_name=incomplete.limit_name,
            limit_value=incomplete.limit_value,
            observed_value=incomplete.observed_value,
            partial_explanations=len(explanations))
        return ExplanationResult(
            truth=truth,
            matched=(truth == TRUE),
            explanations=tuple(explanations),
            condition_map=_condition_map(explanations, parser.occurrences),
            verification=None,
            incomplete=incomplete,
            limits=limits)

    minimal = []
    for term in minimized:
        if all(observed_values.get(key, UNKNOWN) ==
               (TRUE if expected else FALSE)
               for key, expected in term):
            _term_add(minimal, term)
    if truth != TRUE:
        minimal = []

    if len(minimal) > limits.max_explanations:
        total_explanations = len(minimal)
        minimal = minimal[:limits.max_explanations]
        incomplete = IncompleteExplanation(
            reason="too many irreducible explanations",
            message=("result capped at {0} explanations; no exhaustive "
                     "explanation is claimed").format(limits.max_explanations),
            limit_name="max_explanations",
            limit_value=limits.max_explanations,
            observed_value=total_explanations,
            partial_explanations=len(minimal))

    explanations = _make_explanations(
        minimal, parser.atoms, parser.occurrences, limits)
    condition_map = _condition_map(explanations, parser.occurrences)

    report = None
    if incomplete is None and verify:
        report = _verify(
            root, explanations, parser.atoms, observed_values, limits,
            expected_match=(truth == TRUE))
        if report.status != "complete":
            incomplete = IncompleteExplanation(
                reason=report.reason,
                message=(report.reason + "; explanation generation is "
                         "complete, but numerical verification is incomplete"),
                limit_name="max_assignments",
                limit_value=limits.max_assignments,
                observed_value=report.atom_count,
                partial_explanations=len(explanations))

    return ExplanationResult(
        truth=truth,
        matched=(truth == TRUE),
        explanations=tuple(explanations),
        condition_map=condition_map,
        verification=report,
        incomplete=incomplete,
        limits=limits)


def explain_document(document, cpeset=None, condition_values=None, roles=None,
                     limits=None, verify=True):
    """Explain a parsed CPE Language document or element."""

    return _result_from_document(
        document, cpeset=cpeset, condition_values=condition_values,
        roles=roles, limits=limits, verify=verify)


def explain_cpe_language(expression, cpeset=None, is_file=False, is_json=False,
                         condition_values=None, roles=None, limits=None,
                         verify=True):
    """Explain a CPE Language XML/JSON expression.

    ``condition_values`` and ``roles`` may be keyed by source occurrence id
    (``c0``, ``c1``, ...), expression path, CPE name, or canonical condition
    id.  An explicit value of ``None`` or ``"unknown"`` preserves an
    uncollected attribute.
    """

    if hasattr(expression, "document"):
        expression = expression.document
    if isinstance(expression, (minidom.Document, minidom.Element)):
        return explain_document(
            expression, cpeset=cpeset, condition_values=condition_values,
            roles=roles, limits=limits, verify=verify)

    if is_json:
        from .cpelang2_3 import CPELanguage2_3
        language = CPELanguage2_3(expression, isFile=is_file, isJSON=True)
        return explain_document(
            language.document, cpeset=cpeset,
            condition_values=condition_values, roles=roles,
            limits=limits, verify=verify)

    if is_file:
        with open(expression) as stream:
            document = minidom.parse(stream)
    else:
        document = minidom.parseString(expression)
    return explain_document(
        document, cpeset=cpeset, condition_values=condition_values,
        roles=roles, limits=limits, verify=verify)


def explain_expression(expression, cpeset=None, **kwargs):
    """Alias for :func:`explain_cpe_language`."""

    return explain_cpe_language(expression, cpeset=cpeset, **kwargs)


def explain_language_match(expression, cpeset=None, **kwargs):
    """Alias for :func:`explain_cpe_language`."""

    return explain_cpe_language(expression, cpeset=cpeset, **kwargs)


Explanation = MatchExplanation
ExplanationLimits = ExplainLimits


__all__ = [
    "TRUE", "FALSE", "UNKNOWN", "ROLE_PRODUCT", "ROLE_ENVIRONMENT",
    "ROLE_UNKNOWN", "ExplainLimits", "ExplanationLiteral",
    "MatchExplanation", "Explanation", "ExplanationLimits",
    "ConditionMapping", "IncompleteExplanation",
    "VerificationReport", "ExplanationResult", "explain_document",
    "explain_cpe_language", "explain_expression", "explain_language_match",
]
