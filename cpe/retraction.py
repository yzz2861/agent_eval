#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""
This file is part of cpe package.

Provenance-aware review of CPE matches after an inventory fact has been
retracted (for example, because an asset record was attributed to the wrong
machine).

The module deliberately does not delete every alert that happened to use a
retracted record.  Instead each CPE match keeps the set of records that
support it and the set of records that are counter-evidence for it.  Alerts
are re-evaluated as three-valued propositions:

* ``TRUE``  - the alert still holds,
* ``FALSE`` - the alert is refuted, and
* ``UNKNOWN`` - there is not enough trustworthy evidence to decide.

The implementation is an incremental truth-maintenance layer on top of the
existing :class:`cpe.cpeset2_3.CPESet2_3` matching relation.  Conclusions are
never rewritten in place: every retraction or restoration appends an
immutable revision to :attr:`FactRetractionReview.history`.
"""

from __future__ import unicode_literals

import itertools
import json
from collections import OrderedDict
from xml.dom import minidom

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .cpelang2_3 import CPELanguage2_3
from .cpeset2_3 import CPESet2_3


# Truth values used by the evaluator.  They are strings so that reports are
# directly JSON serialisable and easy to compare in tests.
TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"

# Public alert statuses.
STATUS_HOLDS = "holds"
STATUS_UNKNOWN = "unknown"
STATUS_REFUTED = "refuted"

# Convenience aliases for callers that use short status names.
HOLDS = STATUS_HOLDS
INDETERMINATE = STATUS_UNKNOWN
REFUTED = STATUS_REFUTED

_STATUS_BY_VALUE = {
    TRUE: STATUS_HOLDS,
    FALSE: STATUS_REFUTED,
    UNKNOWN: STATUS_UNKNOWN,
}

_RELATION_BY_VALUE = {
    CPESet2_3.LOGICAL_VALUE_SUPERSET: "superset",
    CPESet2_3.LOGICAL_VALUE_SUBSET: "subset",
    CPESet2_3.LOGICAL_VALUE_EQUAL: "equal",
    CPESet2_3.LOGICAL_VALUE_DISJOINT: "disjoint",
    CPESet2_3.LOGICAL_VALUE_UNDEFINED: "undefined",
}


def _fact_id(record_id):
    return "record:{0}".format(record_id)


def _coverage_id(promise_id):
    return "coverage:{0}".format(promise_id)


def _missing_coverage_id(condition_key):
    return "coverage-missing:{0}".format(condition_key)


def _fact_sort_key(fact):
    """Order record facts before coverage facts for stable minimal reasons."""

    fact = str(fact)
    if fact.startswith("record:"):
        rank = 0
    elif fact.startswith("coverage-missing:"):
        rank = 1
    elif fact.startswith("coverage:"):
        rank = 2
    else:
        rank = 3
    return (rank, fact)


def _minimize_sets(sets, limit=256):
    """Return inclusion-minimal sets, deterministically ordered.

    Proof alternatives are represented as sets of fact identifiers.  A set
    that is a superset of another set can never be the *minimal* reason, so it
    is discarded.
    """

    unique = []
    seen = set()
    for item in sets:
        frozen = frozenset(item)
        if frozen in seen:
            continue
        seen.add(frozen)
        unique.append(frozen)

    minimal = []
    for item in unique:
        if any(other < item for other in unique):
            continue
        minimal.append(item)

    minimal.sort(key=lambda item: (
        len(item),
        tuple(_fact_sort_key(x) for x in sorted(item, key=_fact_sort_key))))
    return tuple(minimal[:limit])


def _union_sets(groups, limit=256):
    merged = []
    for group in groups:
        merged.extend(group)
    return _minimize_sets(merged, limit=limit)


def _cross_union(groups, limit=256):
    """Cartesian product of support alternatives, then minimise."""

    groups = tuple(groups)
    if not groups:
        return (frozenset(),)

    combinations = []
    for combination in itertools.product(*groups):
        combinations.append(frozenset().union(*combination))
        # Small inventories are the intended use case.  Keep a generous cap
        # so an adversarial expression cannot make a report explode.
        if len(combinations) >= limit * 8:
            break
    return _minimize_sets(combinations, limit=limit)


def _coerce_wfn(cpe):
    """Convert a CPE name in any supported style to a canonical WFN."""

    if isinstance(cpe, CPE):
        wfn_text = cpe.as_wfn()
    elif isinstance(cpe, CPE2_3_WFN):
        wfn_text = cpe.as_wfn()
    elif isinstance(cpe, str):
        try:
            wfn = CPELanguage2_3._unbind(cpe)
        except Exception as exc:
            raise ValueError("Invalid CPE name {0!r}: {1}".format(cpe, exc))
        wfn_text = wfn.as_wfn()
    else:
        raise TypeError("CPE name must be a string or CPE object")

    return CPE2_3_WFN(wfn_text)


def _is_cpe_string(value):
    if not isinstance(value, str):
        return False
    value = value.strip().lower()
    return value.startswith("cpe:") or value.startswith("wfn:")


class InventoryRecord(object):
    """One asset-collection record used as CPE matching evidence."""

    __slots__ = ("record_id", "cpe", "wfn", "retracted",
                 "retraction_reason", "version", "metadata")

    def __init__(self, record_id, cpe, metadata=None):
        self.record_id = record_id
        self.cpe = cpe.as_wfn() if isinstance(cpe, CPE) else cpe
        self.wfn = _coerce_wfn(cpe)
        self.retracted = False
        self.retraction_reason = None
        self.version = 0
        self.metadata = dict(metadata or {})

    def retract(self, reason=""):
        if self.retracted:
            raise ValueError("record {0!r} is already retracted".format(
                self.record_id))
        self.retracted = True
        self.retraction_reason = reason
        self.version += 1

    def restore(self, reason=""):
        if not self.retracted:
            raise ValueError("record {0!r} is not retracted".format(
                self.record_id))
        self.retracted = False
        self.retraction_reason = reason or None
        self.version += 1

    def as_dict(self):
        return {
            "record_id": self.record_id,
            "cpe": self.cpe,
            "wfn": self.wfn.as_wfn(),
            "retracted": self.retracted,
            "retraction_reason": self.retraction_reason,
            "version": self.version,
            "metadata": dict(self.metadata),
        }


class Inventory(object):
    """Small ordered inventory container used by the review API."""

    def __init__(self, records=None):
        self._records = OrderedDict()
        for record_id, cpe in _iter_inventory(records):
            self.add(record_id, cpe)

    def add(self, record_id, cpe, metadata=None):
        if record_id in self._records:
            raise ValueError("record {0!r} already exists".format(record_id))
        record = InventoryRecord(record_id, cpe, metadata=metadata)
        self._records[record_id] = record
        return record

    def items(self):
        return tuple((record_id, record.cpe)
                     for record_id, record in self._records.items())

    def keys(self):
        return tuple(self._records.keys())

    def values(self):
        return tuple(self._records.values())

    def get(self, record_id, default=None):
        return self._records.get(record_id, default)

    @property
    def retracted_ids(self):
        return tuple(record_id for record_id, record in self._records.items()
                     if record.retracted)

    def __getitem__(self, record_id):
        return self._records[record_id]

    def __iter__(self):
        return iter(self.items())

    def __len__(self):
        return len(self._records)

    def __repr__(self):
        return "Inventory({0!r})".format(self.items())


class CoveragePromise(object):
    """A promise that the inventory is complete for a scope.

    A negative conclusion ("no asset matches this CPE") is only justified by
    absence when a coverage promise covers the CPE and none of the records in
    the promise has been retracted.  Retracting a covered record invalidates
    the promise; that is why a negated branch must check coverage as well as
    the match itself.
    """

    __slots__ = ("promise_id", "record_ids", "scope", "conditions",
                 "description", "revoked")

    def __init__(self, promise_id, record_ids=None, scope=None,
                 conditions=None, description=""):
        self.promise_id = promise_id
        if record_ids in (None, "all", "*"):
            self.record_ids = None
        elif isinstance(record_ids, str):
            self.record_ids = frozenset((record_ids,))
        else:
            self.record_ids = frozenset(record_ids)
        self.scope = scope
        self.conditions = _normalize_coverage_conditions(conditions)
        self.description = description
        self.revoked = False

    def covers_condition(self, condition_key):
        return self.conditions is None or condition_key in self.conditions

    def relevant_record_ids(self, all_record_ids):
        if self.record_ids is None:
            return frozenset(all_record_ids)
        return self.record_ids

    def invalidated_by(self, records):
        if self.revoked:
            return tuple()
        relevant = self.relevant_record_ids(records.keys())
        invalid = []
        for record_id in relevant:
            record = records.get(record_id)
            if record is not None and record.retracted:
                invalid.append(record_id)
        return tuple(sorted(invalid, key=lambda value: str(value)))

    def is_valid(self, records):
        return not self.revoked and not self.invalidated_by(records)

    def as_dict(self):
        return {
            "promise_id": self.promise_id,
            "record_ids": None if self.record_ids is None else sorted(
                self.record_ids, key=lambda value: str(value)),
            "scope": self.scope,
            "conditions": None if self.conditions is None else sorted(self.conditions),
            "description": self.description,
            "revoked": self.revoked,
        }


class MatchEvidence(object):
    """Evidence produced by comparing one inventory record with one CPE."""

    __slots__ = ("record_id", "cpe", "relation", "relation_detail",
                 "matched", "counter", "active", "version")

    def __init__(self, record, relation, relation_detail, matched, counter):
        self.record_id = record.record_id
        self.cpe = record.cpe
        self.relation = relation
        self.relation_detail = tuple(relation_detail)
        self.matched = matched
        self.counter = counter
        self.active = not record.retracted
        self.version = record.version

    def as_dict(self):
        return {
            "record_id": self.record_id,
            "cpe": self.cpe,
            "relation": self.relation,
            "relation_detail": dict(self.relation_detail),
            "matched": self.matched,
            "counter": self.counter,
            "active": self.active,
            "version": self.version,
        }


class CPEMatchEvidence(object):
    """Support and counter-evidence for a single CPE match fact."""

    __slots__ = ("condition_key", "condition", "supporting", "counter",
                 "ambiguous", "retracted", "coverage_support",
                 "coverage_invalid", "coverage_missing", "coverage_revoked",
                 "coverage_epoch", "record_versions", "value")

    def __init__(self, condition):
        self.condition_key = condition.key()
        self.condition = condition
        self.supporting = tuple()
        self.counter = tuple()
        self.ambiguous = tuple()
        self.retracted = tuple()
        self.coverage_support = tuple()
        self.coverage_invalid = tuple()
        self.coverage_missing = True
        self.coverage_revoked = tuple()
        self.coverage_epoch = 0
        self.record_versions = tuple()
        self.value = UNKNOWN

    @property
    def supporting_ids(self):
        return tuple(item.record_id for item in self.supporting)

    @property
    def supporting_records(self):
        return self.supporting_ids

    @property
    def support(self):
        return self.supporting

    @property
    def counter_ids(self):
        return tuple(item.record_id for item in self.counter)

    @property
    def counter_records(self):
        return self.counter_ids

    @property
    def counter_evidence(self):
        return self.counter

    @property
    def retracted_ids(self):
        return tuple(item.record_id for item in self.retracted)

    @property
    def retracted_records(self):
        return self.retracted_ids

    @property
    def ambiguous_ids(self):
        return tuple(item.record_id for item in self.ambiguous)

    @property
    def ambiguous_records(self):
        return self.ambiguous_ids

    def as_dict(self):
        return {
            "condition": self.condition_key,
            "cpe": self.condition.cpe.as_wfn(),
            "value": self.value,
            "supporting_records": list(self.supporting_ids),
            "counter_records": list(self.counter_ids),
            "ambiguous_records": list(self.ambiguous_ids),
            "retracted_records": list(self.retracted_ids),
            "coverage_support": list(self.coverage_support),
            "coverage_invalid": list(self.coverage_invalid),
            "coverage_missing": self.coverage_missing,
            "supporting": [item.as_dict() for item in self.supporting],
            "counter_evidence": [item.as_dict() for item in self.counter],
            "retracted_evidence": [item.as_dict() for item in self.retracted],
        }


class Outcome(object):
    """Three-valued evaluation result with minimal support alternatives."""

    __slots__ = ("value", "true_support", "false_support", "blockers",
                 "code", "fact_explanations", "details")

    def __init__(self, value, true_support=(), false_support=(), blockers=(),
                 code="", fact_explanations=None, details=None):
        self.value = value
        self.true_support = tuple(true_support)
        self.false_support = tuple(false_support)
        self.blockers = tuple(blockers)
        self.code = code
        self.fact_explanations = dict(fact_explanations or {})
        self.details = dict(details or {})

    def support_for(self, value):
        if value == TRUE:
            return self.true_support
        if value == FALSE:
            return self.false_support
        return self.blockers

    def minimal_support(self):
        alternatives = self.support_for(self.value)
        return alternatives[0] if alternatives else frozenset()


class Reason(object):
    """The minimal explanation for an alert's current status."""

    __slots__ = ("code", "facts", "explanation", "status", "details")

    def __init__(self, code, facts, explanation, status, details=None):
        self.code = code
        self.facts = tuple(sorted(facts, key=_fact_sort_key))
        self.explanation = explanation
        self.status = status
        self.details = dict(details or {})

    @property
    def minimal_facts(self):
        return self.facts

    @property
    def minimal(self):
        return self.facts

    def as_dict(self):
        return {
            "code": self.code,
            "facts": list(self.facts),
            "status": self.status,
            "explanation": self.explanation,
            "details": _json_safe(self.details),
        }

    def __str__(self):
        return "{0} ({1}): {2}".format(
            self.status, self.code, self.explanation)


class Condition(object):
    """Boolean condition over CPE fact-refs.

    Conditions can be built directly, parsed from CPE Language XML, or parsed
    from NVD-style JSON configuration nodes.  Conditions are immutable and
    hashable by :meth:`key`, which is what lets several advisories share one
    expression and one evaluation cache entry.
    """

    FACT = "fact"
    AND = "and"
    OR = "or"
    NOT = "not"
    UNKNOWN = "unsupported"

    __slots__ = ("kind", "cpe", "children", "source", "_key")

    def __init__(self, kind, cpe=None, children=(), source=None):
        self.kind = kind
        self.cpe = cpe
        self.children = tuple(children)
        self.source = source
        self._key = None

    @classmethod
    def fact(cls, cpe):
        return cls(cls.FACT, cpe=_coerce_wfn(cpe), source=cpe)

    @classmethod
    def all_of(cls, *children):
        children = _flatten_children(children)
        return cls(cls.AND, children=tuple(_coerce_condition(c) for c in children))

    @classmethod
    def any_of(cls, *children):
        children = _flatten_children(children)
        return cls(cls.OR, children=tuple(_coerce_condition(c) for c in children))

    @classmethod
    def not_(cls, child):
        child = _coerce_condition(child)
        if child.kind == cls.NOT:
            return child.children[0]
        return cls(cls.NOT, children=(child,))

    @classmethod
    def unsupported(cls, source=None):
        return cls(cls.UNKNOWN, source=source)

    def key(self):
        if self._key is None:
            if self.kind == self.FACT:
                self._key = "fact({0})".format(self.cpe.as_wfn())
            elif self.kind == self.NOT:
                self._key = "not({0})".format(self.children[0].key())
            elif self.kind == self.UNKNOWN:
                self._key = "unsupported({0})".format(self.source or "")
            else:
                child_keys = sorted(child.key() for child in self.children)
                self._key = "{0}({1})".format(self.kind, ",".join(child_keys))
        return self._key

    def atoms(self):
        result = []
        seen = set()

        def visit(node):
            if node.kind == self.FACT:
                key = node.key()
                if key not in seen:
                    seen.add(key)
                    result.append(node)
                return
            for child in node.children:
                visit(child)

        visit(self)
        return tuple(result)

    def atom_keys(self):
        return tuple(node.key() for node in self.atoms())

    @classmethod
    def parse(cls, expression, is_file=False, is_json=False):
        if isinstance(expression, Condition):
            return expression
        if isinstance(expression, CPE):
            return cls.fact(expression)

        if is_file:
            if is_json or str(expression).lower().endswith(".json"):
                with open(expression, "r") as handle:
                    return cls.from_nvd(json.load(handle))
            return cls.from_xml(expression, is_file=True)

        if isinstance(expression, (list, tuple, dict)):
            return cls.from_nvd(expression)

        if isinstance(expression, str):
            stripped = expression.strip()
            if is_json or stripped[:1] in ("[", "{"):
                try:
                    return cls.from_nvd(json.loads(stripped))
                except (TypeError, ValueError):
                    if is_json:
                        raise
            if stripped.startswith("<"):
                return cls.from_xml(stripped)
            if _is_cpe_string(stripped):
                return cls.fact(stripped)
            # A bare path is a convenient fallback.
            try:
                return cls.from_xml(stripped, is_file=True)
            except (IOError, OSError):
                pass

        raise ValueError("Unsupported CPE condition expression: {0!r}".format(expression))

    @classmethod
    def from_xml(cls, expression, is_file=False):
        if is_file:
            document = minidom.parse(expression)
        else:
            document = minidom.parseString(expression)
        return cls._from_dom(document.documentElement)

    @classmethod
    def _from_dom(cls, node):
        name = node.nodeName.split(":")[-1]

        if name == "platform-specification":
            platforms = [child for child in node.childNodes
                         if child.nodeType == child.ELEMENT_NODE and
                         child.nodeName.split(":")[-1] == "platform"]
            if len(platforms) == 1:
                return cls._from_dom(platforms[0])
            if platforms:
                return cls.any_of(*[cls._from_dom(child) for child in platforms])
            return cls.any_of(*[cls._from_dom(child) for child in node.childNodes
                                if child.nodeType == child.ELEMENT_NODE])

        if name == "platform":
            tests = [child for child in node.childNodes
                     if child.nodeType == child.ELEMENT_NODE and
                     child.nodeName.split(":")[-1] == "logical-test"]
            if len(tests) == 1:
                return cls._from_dom(tests[0])
            if tests:
                return cls.any_of(*[cls._from_dom(child) for child in tests])
            facts = [child for child in node.childNodes
                     if child.nodeType == child.ELEMENT_NODE and
                     child.nodeName.split(":")[-1] == "fact-ref"]
            if facts:
                return cls.any_of(*[cls._from_dom(child) for child in facts])
            return cls.unsupported(node.toxml())

        if name == "logical-test":
            children = []
            for child in node.childNodes:
                if child.nodeType != child.ELEMENT_NODE:
                    continue
                child_name = child.nodeName.split(":")[-1]
                if child_name in ("logical-test", "fact-ref", "check-fact-ref"):
                    children.append(cls._from_dom(child))

            operator = (node.getAttribute("operator") or "AND").upper()
            if operator == "AND":
                result = cls.all_of(*children)
            elif operator == "OR":
                result = cls.any_of(*children)
            else:
                result = cls.unsupported(node.toxml())

            negate = (node.getAttribute("negate") or "FALSE").upper()
            if negate == "TRUE":
                result = cls.not_(result)
            return result

        if name == "fact-ref":
            cpe_name = node.getAttribute("name")
            if not cpe_name:
                return cls.unsupported(node.toxml())
            return cls.fact(cpe_name)

        # OVAL/OCIL checks and unknown extension elements cannot be validated
        # locally.  Keep them as an explicit UNKNOWN rather than guessing.
        return cls.unsupported(node.toxml())

    @classmethod
    def from_nvd(cls, data):
        if isinstance(data, str):
            data = json.loads(data)

        def convert(node):
            if isinstance(node, list):
                children = [convert(item) for item in node]
                if not children:
                    return cls.any_of()
                if len(children) == 1:
                    return children[0]
                return cls.any_of(*children)

            if not isinstance(node, dict):
                return cls.unsupported(repr(node))

            children = [convert(item) for item in (node.get("children") or [])]
            for match in (node.get("cpe_match") or []):
                if not isinstance(match, dict):
                    continue
                cpe_name = (match.get("cpe23Uri") or match.get("cpe23uri") or
                            match.get("cpe22Uri") or match.get("cpe"))
                if not cpe_name:
                    children.append(cls.unsupported(repr(match)))
                    continue
                fact = cls.fact(cpe_name)
                vulnerable = match.get("vulnerable", True)
                if vulnerable is False or str(vulnerable).lower() == "false":
                    fact = cls.not_(fact)
                children.append(fact)

            operator = (node.get("operator") or "OR").upper()
            if operator == "AND":
                return cls.all_of(*children)
            if operator == "OR":
                return cls.any_of(*children)
            return cls.unsupported(repr(node))

        return convert(data)

    def __repr__(self):
        return "Condition({0!r})".format(self.key())

    def __str__(self):
        return self.key()

    def __eq__(self, other):
        return isinstance(other, Condition) and self.key() == other.key()

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(self.key())


def _normalize_coverage_conditions(conditions):
    if conditions is None:
        return None
    if isinstance(conditions, (str, Condition)):
        conditions = [conditions]
    keys = []
    for item in conditions:
        if isinstance(item, Condition):
            keys.extend(item.atom_keys())
        elif isinstance(item, str):
            if _is_cpe_string(item):
                keys.append(Condition.fact(item).key())
            else:
                keys.append(item)
        else:
            raise TypeError("Invalid coverage condition {0!r}".format(item))
    return frozenset(keys)


def _flatten_children(children):
    if len(children) == 1 and isinstance(children[0], (list, tuple)):
        return tuple(children[0])
    return tuple(children)


def _coerce_condition(value):
    if isinstance(value, Condition):
        return value
    if isinstance(value, (list, tuple)):
        return Condition.all_of(*value)
    if isinstance(value, (dict,)):
        return Condition.from_nvd(value)
    if isinstance(value, str):
        return Condition.parse(value)
    raise TypeError("Cannot coerce {0!r} to a Condition".format(value))


class AlertAssessment(object):
    """Immutable-looking assessment of one advisory at one revision."""

    __slots__ = ("advisory_id", "expression_id", "status", "value", "reason",
                 "support", "counter_evidence", "cpe_matches", "revision",
                 "previous_status", "previous_reason", "changed")

    def __init__(self, advisory_id, expression_id, status, value, reason,
                 support, counter_evidence, cpe_matches, revision,
                 previous_status=None, previous_reason=None, changed=True):
        self.advisory_id = advisory_id
        self.expression_id = expression_id
        self.status = status
        self.value = value
        self.reason = reason
        self.support = frozenset(support)
        self.counter_evidence = OrderedDict(counter_evidence)
        self.cpe_matches = tuple(cpe_matches)
        self.revision = revision
        self.previous_status = previous_status
        self.previous_reason = previous_reason
        self.changed = changed

    @property
    def minimal_reason(self):
        return self.reason

    def match_for(self, condition_key):
        for evidence in self.cpe_matches:
            if evidence.condition_key == condition_key:
                return evidence
        return None

    def to_dict(self):
        return {
            "advisory_id": self.advisory_id,
            "expression_id": self.expression_id,
            "status": self.status,
            "value": self.value,
            "reason": self.reason.as_dict(),
            "support": sorted(self.support, key=_fact_sort_key),
            "counter_evidence": OrderedDict(
                (key, list(value)) for key, value in self.counter_evidence.items()),
            "cpe_matches": [evidence.as_dict() for evidence in self.cpe_matches],
            "revision": self.revision,
            "previous_status": self.previous_status,
            "previous_reason": (None if self.previous_reason is None
                                else self.previous_reason.as_dict()),
            "changed": self.changed,
        }

    def comparison_key(self):
        return (
            self.value,
            self.reason.code,
            self.reason.facts,
            tuple(sorted(self.support, key=_fact_sort_key)),
            tuple(
                (evidence.condition_key, evidence.value,
                 tuple(sorted(evidence.supporting_ids, key=lambda value: str(value))),
                 tuple(sorted(evidence.counter_ids, key=lambda value: str(value))),
                 tuple(sorted(evidence.retracted_ids, key=lambda value: str(value))),
                 tuple(evidence.coverage_support),
                 tuple(evidence.coverage_invalid),
                 tuple(evidence.coverage_revoked),
                 evidence.coverage_missing)
                for evidence in self.cpe_matches),
        )


class Revision(object):
    """An append-only snapshot of all conclusions after one action."""

    __slots__ = ("revision", "action", "affected_records", "reason",
                 "assessments")

    def __init__(self, revision, action, affected_records, reason, assessments):
        self.revision = revision
        self.action = action
        self.affected_records = tuple(affected_records)
        self.reason = reason
        # Values are immutable assessments; the mapping itself is copied so
        # later revisions cannot mutate an old conclusion.
        self.assessments = dict(assessments)

    def as_dict(self):
        return {
            "revision": self.revision,
            "action": self.action,
            "affected_records": list(self.affected_records),
            "reason": self.reason,
            "changed_advisories": list(self.changed_advisories),
            "assessments": OrderedDict(
                (key, value.to_dict()) for key, value in self.assessments.items()),
        }

    @property
    def changed_assessments(self):
        return tuple(value for value in self.assessments.values()
                     if value.changed)

    @property
    def changed_advisories(self):
        return tuple(value.advisory_id for value in self.changed_assessments)


class ComparisonEntry(object):
    """One advisory's incremental-versus-full-recompute comparison."""

    __slots__ = ("advisory_id", "incremental", "full", "same", "differences")

    def __init__(self, advisory_id, incremental, full):
        self.advisory_id = advisory_id
        self.incremental = incremental
        self.full = full
        self.same = incremental.comparison_key() == full.comparison_key()
        self.differences = tuple()
        if not self.same:
            self.differences = _diff_comparison_keys(
                incremental.comparison_key(), full.comparison_key())

    @property
    def incremental_status(self):
        return self.incremental.status

    @property
    def full_status(self):
        return self.full.status

    @property
    def incremental_facts(self):
        return self.incremental.reason.facts

    @property
    def full_facts(self):
        return self.full.reason.facts

    def as_dict(self):
        return {
            "advisory_id": self.advisory_id,
            "same": self.same,
            "incremental_status": self.incremental_status,
            "full_status": self.full_status,
            "incremental_reason": self.incremental.reason.as_dict(),
            "full_reason": self.full.reason.as_dict(),
            "incremental_facts": list(self.incremental_facts),
            "full_facts": list(self.full_facts),
            "differences": list(self.differences),
        }


class IncrementalComparison(object):
    """Comparison of the live incremental result with a full recomputation."""

    __slots__ = ("entries", "recomputed_atoms", "total_atoms", "revision")

    def __init__(self, entries, recomputed_atoms, total_atoms, revision):
        self.entries = tuple(entries)
        self.recomputed_atoms = recomputed_atoms
        self.total_atoms = total_atoms
        self.revision = revision

    @property
    def all_match(self):
        return all(entry.same for entry in self.entries)

    @property
    def mismatches(self):
        return tuple(entry for entry in self.entries if not entry.same)

    def __bool__(self):
        return self.all_match

    def __nonzero__(self):
        return self.all_match

    def to_dict(self):
        return {
            "all_match": self.all_match,
            "revision": self.revision,
            "recomputed_atoms": self.recomputed_atoms,
            "total_atoms": self.total_atoms,
            "entries": [entry.as_dict() for entry in self.entries],
        }

    def to_text(self):
        lines = [
            "incremental vs full recompute: {0}".format(
                "MATCH" if self.all_match else "MISMATCH"),
            "atoms recomputed: {0}/{1}".format(
                self.recomputed_atoms, self.total_atoms),
        ]
        for entry in self.entries:
            lines.append("  {0}: {1} (incremental={2}, full={3}, facts={4})".format(
                entry.advisory_id,
                "same" if entry.same else "DIFFERENT",
                entry.incremental_status,
                entry.full_status,
                ",".join(entry.incremental_facts) or "<empty>"))
        return "\n".join(lines)


class RetractionReport(object):
    """Report for all advisories, including minimal reasons and evidence."""

    __slots__ = ("review", "assessments", "comparison")

    def __init__(self, review, comparison=None):
        self.review = review
        self.assessments = OrderedDict(review._assessments)
        self.comparison = comparison

    @property
    def revision(self):
        return self.review.revision

    @property
    def entries(self):
        return tuple(self.assessments.values())

    @property
    def advisories(self):
        return self.assessments

    @property
    def statuses(self):
        return OrderedDict(
            (advisory_id, assessment.status)
            for advisory_id, assessment in self.assessments.items())

    def __getitem__(self, advisory_id):
        return self.assessments[advisory_id]

    def __len__(self):
        return len(self.assessments)

    def to_dict(self, include_evidence=True):
        advisories = OrderedDict()
        for advisory_id, assessment in self.assessments.items():
            data = assessment.to_dict()
            if not include_evidence:
                data.pop("cpe_matches", None)
                data.pop("counter_evidence", None)
            advisories[advisory_id] = data

        summary = {STATUS_HOLDS: 0, STATUS_UNKNOWN: 0, STATUS_REFUTED: 0}
        for assessment in self.assessments.values():
            summary[assessment.status] += 1

        result = {
            "revision": self.revision,
            "summary": summary,
            "advisories": advisories,
        }
        if hasattr(self.review, "retracted_records"):
            result["retracted_records"] = list(self.review.retracted_records)
        if hasattr(self.review, "coverage_promises"):
            result["coverage_promises"] = OrderedDict(
                (promise_id, promise.as_dict())
                for promise_id, promise in self.review.coverage_promises.items())
        if self.comparison is not None:
            result["incremental_comparison"] = self.comparison.to_dict()
        return result

    def to_text(self):
        lines = ["revision {0}".format(self.revision)]
        for advisory_id, assessment in self.assessments.items():
            lines.append("{0}: {1} | {2}".format(
                advisory_id, assessment.status, assessment.reason))
        if self.comparison is not None:
            lines.append(self.comparison.to_text())
        return "\n".join(lines)

    def __str__(self):
        return self.to_text()


class FactRetractionReview(object):
    """Review CPE matching conclusions after inventory facts are retracted.

    The review keeps:

    * one :class:`InventoryRecord` per asset record,
    * one :class:`CPEMatchEvidence` per distinct CPE fact, containing its
      supporting records and counter-evidence records,
    * zero or more :class:`CoveragePromise` objects used to justify negative
      (absence-based) conclusions,
    * an append-only :class:`Revision` history.

    A retraction never directly deletes an advisory.  It removes the
    retracted record from the support side of each match and then re-evaluates
    the shared conditions.  Alerts with independent support therefore remain
    true.  Negative branches only remain true when a still-valid coverage
    promise supports their absence conclusion.
    """

    def __init__(self, inventory=None, expressions=None, advisories=None,
                 coverage=None, closed_world=False, max_sets=256):
        self._records = OrderedDict()
        self._promises = OrderedDict()
        self._conditions = OrderedDict()
        self._condition_aliases = {}
        self._condition_keys = {}
        self._advisories = OrderedDict()
        self._advisory_expression_ids = OrderedDict()

        self._atom_conditions = {}
        self._conditions_by_atom = {}
        self._atom_evidence = {}
        self._outcome_cache = {}
        self._dirty_atoms = set()
        self._dirty_evidence = set()
        self._dirty_conditions = set()

        self._assessments = OrderedDict()
        self._revision = 0
        self._history = []
        self._initialized = False
        self._max_sets = max_sets
        self._coverage_epoch = 0
        self._last_recomputed_atoms = 0
        self._recompute_counter = 0
        self._last_revision = None

        if closed_world and not coverage:
            coverage = [CoveragePromise(
                "inventory", None,
                description="closed-world inventory coverage")]

        for record_id, cpe in _iter_inventory(inventory):
            self.add_inventory_record(record_id, cpe, commit=False)

        for expression_id, expression in _iter_mapping(expressions):
            self.add_expression(expression_id, expression, commit=False)

        for item in _iter_coverage(coverage):
            if isinstance(item, CoveragePromise):
                self.add_coverage(item, commit=False)
            else:
                self.add_coverage(**item)

        for advisory_id, expression in _iter_advisories(advisories):
            self.add_advisory(advisory_id, expression, commit=False)

        self.evaluate()

    ####################
    #  PUBLIC STATE    #
    ####################

    @property
    def revision(self):
        return self._revision

    @property
    def history(self):
        return tuple(self._history)

    @property
    def last_revision(self):
        return self._last_revision

    @property
    def revisions(self):
        return tuple(self._history)

    @property
    def records(self):
        return OrderedDict(self._records)

    @property
    def retracted_records(self):
        return tuple(record_id for record_id, record in self._records.items()
                     if record.retracted)

    @property
    def advisories(self):
        return OrderedDict(self._advisories)

    @property
    def alerts(self):
        return self.advisories

    @property
    def expressions(self):
        return OrderedDict(self._conditions)

    @property
    def coverage_promises(self):
        return OrderedDict(self._promises)

    def assessment(self, advisory_id):
        return self._assessments[advisory_id]

    def status(self, advisory_id):
        return self._assessments[advisory_id].status

    def assessment_at(self, revision, advisory_id):
        for item in self._history:
            if item.revision == revision:
                return item.assessments.get(advisory_id)
        raise KeyError("unknown revision {0!r}".format(revision))

    def history_for(self, advisory_id):
        return tuple(
            (item.revision, item.action, item.assessments.get(advisory_id))
            for item in self._history)

    def record_history(self, record_id):
        record = self._records[record_id]
        return tuple(
            item for item in self._history
            if record_id in item.affected_records)

    def match_evidence(self, expression_or_advisory):
        expression_id = self._resolve_expression_or_advisory(expression_or_advisory)
        condition = self._conditions[expression_id]
        self._evaluate_all()
        return tuple(self._atom_evidence[key] for key in condition.atom_keys())

    ####################
    #  CONSTRUCTION    #
    ####################

    def add_inventory_record(self, record_id, cpe, metadata=None, commit=True):
        if record_id in self._records:
            raise ValueError("record {0!r} already exists".format(record_id))
        record = InventoryRecord(record_id, cpe, metadata=metadata)
        self._records[record_id] = record
        self._mark_all_dirty()
        if commit and self._initialized:
            self._last_revision = self._commit(
                "add_inventory_record", (record_id,), "inventory record added")
        return record

    def add_expression(self, expression_id, expression, is_file=False,
                       is_json=False, commit=True):
        condition = Condition.parse(expression, is_file=is_file, is_json=is_json)
        key = condition.key()

        if key in self._condition_keys:
            canonical_id = self._condition_keys[key]
            self._condition_aliases[expression_id] = canonical_id
            return canonical_id

        self._conditions[expression_id] = condition
        self._condition_keys[key] = expression_id
        self._condition_aliases[expression_id] = expression_id

        for atom in condition.atoms():
            atom_key = atom.key()
            self._atom_conditions[atom_key] = atom
            self._conditions_by_atom.setdefault(atom_key, set()).add(key)
            self._dirty_atoms.add(atom_key)

        self._dirty_conditions.add(key)
        if commit and self._initialized:
            self._last_revision = self._commit(
                "add_expression", (), "expression added")
        return expression_id

    def add_advisory(self, advisory_id, expression, commit=True):
        if advisory_id in self._advisories:
            raise ValueError("advisory {0!r} already exists".format(advisory_id))

        if (isinstance(expression, str) and
                (expression in self._conditions or
                 expression in self._condition_aliases)):
            expression_id = self._resolve_expression_id(expression)
        else:
            expression_id = self.add_expression(
                "{0}:expression".format(advisory_id), expression, commit=False)

        self._advisories[advisory_id] = expression_id
        self._advisory_expression_ids[advisory_id] = expression_id
        condition = self._conditions[expression_id]
        for key in condition.atom_keys():
            self._dirty_atoms.add(key)
        self._dirty_conditions.add(condition.key())

        if commit and self._initialized:
            self._last_revision = self._commit(
                "add_advisory", (), "advisory added")
        return advisory_id

    add_alert = add_advisory
    register_advisory = add_advisory

    def add_coverage(self, promise_id, record_ids=None, scope=None,
                     conditions=None, description="", commit=True):
        if isinstance(promise_id, CoveragePromise):
            promise = promise_id
            if promise.promise_id in self._promises:
                raise ValueError("coverage promise {0!r} already exists".format(
                    promise.promise_id))
        else:
            if promise_id in self._promises:
                raise ValueError("coverage promise {0!r} already exists".format(
                    promise_id))
            condition_keys = self._resolve_coverage_conditions(conditions)
            promise = CoveragePromise(
                promise_id, record_ids=record_ids, scope=scope,
                conditions=condition_keys, description=description)

        self._promises[promise.promise_id] = promise
        self._coverage_epoch += 1
        self._mark_all_dirty()
        if commit and self._initialized:
            self._last_revision = self._commit(
                "add_coverage", (), "coverage promise added")
        return promise

    def _resolve_coverage_conditions(self, conditions):
        if conditions is None:
            return None
        if isinstance(conditions, Condition):
            return tuple(sorted(set(conditions.atom_keys())))
        if isinstance(conditions, str):
            conditions = [conditions]

        keys = []
        for item in conditions:
            if isinstance(item, Condition):
                keys.extend(item.atom_keys())
            elif isinstance(item, str):
                if item in self._conditions or item in self._condition_aliases:
                    expression_id = self._resolve_expression_id(item)
                    keys.extend(self._conditions[expression_id].atom_keys())
                elif item.startswith("fact("):
                    keys.append(item)
                elif _is_cpe_string(item):
                    keys.append(Condition.fact(item).key())
                else:
                    keys.append(item)
            else:
                raise TypeError("Invalid coverage condition {0!r}".format(item))
        return tuple(sorted(set(keys)))

    ####################
    #  RETRACTION      #
    ####################

    def retract(self, record_id, reason=""):
        record = self._get_record(record_id)
        if record.retracted:
            raise ValueError("record {0!r} is already retracted".format(record_id))
        record.retract(reason)
        self._mark_record_dirty(record_id)
        if self._initialized:
            return self._commit("retract", (record_id,), reason)
        return None

    def retract_many(self, record_ids, reason=""):
        ids = _dedupe(record_ids)
        if not ids:
            return None
        for record_id in ids:
            record = self._get_record(record_id)
            if record.retracted:
                raise ValueError("record {0!r} is already retracted".format(
                    record_id))
        for record_id in ids:
            self._records[record_id].retract(reason)
            self._mark_record_dirty(record_id)
        if self._initialized:
            return self._commit("batch_retract", ids, reason)
        return None

    def restore(self, record_id, reason=""):
        record = self._get_record(record_id)
        if not record.retracted:
            raise ValueError("record {0!r} is not retracted".format(record_id))
        record.restore(reason)
        self._mark_record_dirty(record_id)
        if self._initialized:
            return self._commit("restore", (record_id,), reason)
        return None

    def restore_many(self, record_ids, reason=""):
        ids = _dedupe(record_ids)
        if not ids:
            return None
        for record_id in ids:
            record = self._get_record(record_id)
            if not record.retracted:
                raise ValueError("record {0!r} is not retracted".format(
                    record_id))
        for record_id in ids:
            self._records[record_id].restore(reason)
            self._mark_record_dirty(record_id)
        if self._initialized:
            return self._commit("batch_restore", ids, reason)
        return None

    def preview_retract(self, record_ids, reason=""):
        """Return the report a retraction *would* produce, without committing."""

        if isinstance(record_ids, str):
            record_ids = [record_ids]
        ids = _dedupe(record_ids)
        for record_id in ids:
            record = self._get_record(record_id)
            if record.retracted:
                raise ValueError("record {0!r} is already retracted".format(
                    record_id))
        return self._preview_record_state(ids, retract=True, reason=reason)

    def preview_restore(self, record_ids, reason=""):
        """Return the report a restoration *would* produce, without committing."""

        if isinstance(record_ids, str):
            record_ids = [record_ids]
        ids = _dedupe(record_ids)
        for record_id in ids:
            record = self._get_record(record_id)
            if not record.retracted:
                raise ValueError("record {0!r} is not retracted".format(
                    record_id))
        return self._preview_record_state(ids, retract=False, reason=reason)

    preview_withdraw = preview_retract
    preview_reinstate = preview_restore

    # Common aliases used by callers.
    withdraw = retract
    withdraw_many = retract_many
    reinstate = restore
    reinstate_many = restore_many
    retract_fact = retract
    retract_facts = retract_many
    restore_fact = restore
    restore_facts = restore_many

    def revoke_coverage(self, promise_id, reason=""):
        promise = self._promises.get(promise_id)
        if promise is None:
            raise KeyError(promise_id)
        if promise.revoked:
            raise ValueError("coverage promise {0!r} is already revoked".format(
                promise_id))
        promise.revoked = True
        self._coverage_epoch += 1
        self._mark_all_dirty()
        if self._initialized:
            return self._commit("revoke_coverage", (), reason)
        return None

    def reinstate_coverage(self, promise_id, reason=""):
        promise = self._promises.get(promise_id)
        if promise is None:
            raise KeyError(promise_id)
        if not promise.revoked:
            raise ValueError("coverage promise {0!r} is not revoked".format(
                promise_id))
        promise.revoked = False
        self._coverage_epoch += 1
        self._mark_all_dirty()
        if self._initialized:
            return self._commit("reinstate_coverage", (), reason)
        return None

    ####################
    #  EVALUATION      #
    ####################

    def evaluate(self):
        if not self._initialized:
            self._initialized = True
            self._commit("initial", (), "initial evaluation")
        elif self._dirty_atoms or self._dirty_evidence or self._dirty_conditions:
            self._commit("evaluate", (), "re-evaluation")
        return self.report()

    def full_recompute(self):
        """Recompute all conclusions from the current inventory.

        This intentionally returns a report instead of appending a revision;
        it is the reference answer used by
        :meth:`compare_incremental_with_full`.
        """

        saved = self._save_caches()
        try:
            self._clear_caches_for_full_recompute()
            self._evaluate_all()
            full_assessments = self._build_assessments(previous=None)
            return RetractionReport(_ReportView(self, full_assessments))
        finally:
            self._restore_caches(saved)

    def compare_incremental_with_full(self):
        """Compare the live incremental result with a full recomputation."""

        self._evaluate_all()
        incremental = OrderedDict(self._assessments)
        recomputed_atoms = self._last_recomputed_atoms
        total_atoms = len(self._all_atom_keys())

        saved = self._save_caches()
        try:
            self._clear_caches_for_full_recompute()
            self._evaluate_all()
            full = self._build_assessments(previous=None)
        finally:
            self._restore_caches(saved)

        entries = []
        for advisory_id in self._advisories:
            inc = incremental.get(advisory_id)
            ref = full.get(advisory_id)
            if inc is None or ref is None:
                continue
            entries.append(ComparisonEntry(advisory_id, inc, ref))

        return IncrementalComparison(
            entries, recomputed_atoms, total_atoms, self._revision)

    def assert_incremental_matches_full(self):
        comparison = self.compare_incremental_with_full()
        if not comparison.all_match:
            raise AssertionError(comparison.to_text())
        return comparison

    def verify_incremental(self):
        return self.compare_incremental_with_full().all_match

    def report(self, compare=False):
        comparison = self.compare_incremental_with_full() if compare else None
        return RetractionReport(self, comparison=comparison)

    def __len__(self):
        return len(self._advisories)

    ####################
    #  INTERNALS       #
    ####################

    def _get_record(self, record_id):
        try:
            return self._records[record_id]
        except KeyError:
            raise KeyError("unknown inventory record {0!r}".format(record_id))

    def _preview_record_state(self, record_ids, retract, reason):
        saved_records = {}
        for record_id in record_ids:
            record = self._records[record_id]
            saved_records[record_id] = (
                record.retracted, record.retraction_reason, record.version)

        saved_caches = self._save_caches()
        saved_revision = self._revision
        try:
            for record_id in record_ids:
                record = self._records[record_id]
                if retract:
                    record.retract(reason)
                else:
                    record.restore(reason)
                self._mark_record_dirty(record_id)
            self._evaluate_all()
            assessments = self._build_assessments(previous=self._assessments)
            return RetractionReport(_ReportView(self, assessments))
        finally:
            for record_id, state in saved_records.items():
                record = self._records[record_id]
                record.retracted, record.retraction_reason, record.version = state
            self._restore_caches(saved_caches)
            self._revision = saved_revision

    def _resolve_expression_id(self, expression_id):
        if expression_id in self._conditions:
            return expression_id
        if expression_id in self._condition_aliases:
            return self._condition_aliases[expression_id]
        raise KeyError("unknown expression {0!r}".format(expression_id))

    def _resolve_expression_or_advisory(self, value):
        if value in self._advisories:
            return self._advisories[value]
        return self._resolve_expression_id(value)

    def _mark_all_dirty(self):
        self._dirty_atoms.update(self._all_atom_keys())
        self._dirty_conditions.update(
            condition.key() for condition in self._conditions.values())

    def _mark_record_dirty(self, record_id):
        for condition_key, evidence in self._atom_evidence.items():
            status_relevant = (record_id in evidence.supporting_ids or
                               record_id in evidence.counter_ids or
                               record_id in evidence.retracted_ids)
            relevant = status_relevant
            if not relevant:
                for promise in self._promises.values():
                    if (promise.covers_condition(condition_key) and
                            record_id in promise.relevant_record_ids(self._records.keys())):
                        relevant = True
                        break
            if relevant:
                self._mark_atom_dirty(condition_key)
            elif record_id in evidence.ambiguous_ids:
                # Ambiguous records neither support nor refute the fact.  A
                # retraction only changes the stored provenance, not the truth
                # value, so refresh evidence without invalidating the outcome.
                # Replacing the evidence (rather than mutating it in place)
                # keeps old revisions immutable.
                self._dirty_evidence.add(condition_key)

        # Conditions that have not been evaluated yet will pick up the new
        # record state naturally; conditions that were evaluated and contain
        # the record are covered above.

    def _mark_atom_dirty(self, condition_key):
        self._dirty_atoms.add(condition_key)
        for expression_key in self._conditions_by_atom.get(condition_key, ()):
            self._dirty_conditions.add(expression_key)

    def _all_atom_keys(self):
        keys = set()
        for condition in self._conditions.values():
            keys.update(condition.atom_keys())
        return keys

    def _evaluate_all(self):
        while self._dirty_evidence:
            atom_key = next(iter(self._dirty_evidence))
            self._evaluate_atom(atom_key)

        while self._dirty_atoms:
            atom_key = next(iter(self._dirty_atoms))
            self._evaluate_atom(atom_key)

        for condition_key in list(self._dirty_conditions):
            self._evaluate_condition(condition_key)

    def _evaluate_atom(self, condition_key):
        condition = self._atom_conditions.get(condition_key)
        if condition is None:
            # Coverage expressions can name an atom that is not part of any
            # advisory; remember it so evidence remains inspectable.
            condition = Condition.fact(condition_key[len("fact("):-1])
            self._atom_conditions[condition_key] = condition

        evidence = CPEMatchEvidence(condition)
        supporting = []
        counter = []
        ambiguous = []
        retracted = []

        for record in self._records.values():
            relation_value, detail = _record_relation(record, condition)
            relation = _RELATION_BY_VALUE.get(relation_value, "undefined")
            matched = relation_value == CPESet2_3.LOGICAL_VALUE_SUPERSET
            is_counter = relation_value == CPESet2_3.LOGICAL_VALUE_DISJOINT
            item = MatchEvidence(record, relation, detail, matched, is_counter)
            if record.retracted:
                if matched:
                    retracted.append(item)
            elif matched:
                supporting.append(item)
            elif is_counter:
                counter.append(item)
            else:
                ambiguous.append(item)

        valid_coverage = []
        invalid_coverage = []
        revoked_coverage = []
        for promise in self._promises.values():
            if not promise.covers_condition(condition_key):
                continue
            if promise.revoked:
                revoked_coverage.append(promise.promise_id)
            elif promise.is_valid(self._records):
                valid_coverage.append(promise.promise_id)
            else:
                invalid_coverage.append(promise.promise_id)

        evidence.supporting = tuple(sorted(
            supporting, key=lambda item: str(item.record_id)))
        evidence.counter = tuple(sorted(
            counter, key=lambda item: str(item.record_id)))
        evidence.ambiguous = tuple(sorted(
            ambiguous, key=lambda item: str(item.record_id)))
        evidence.retracted = tuple(sorted(
            retracted, key=lambda item: str(item.record_id)))
        evidence.coverage_support = tuple(sorted(valid_coverage))
        evidence.coverage_invalid = tuple(sorted(invalid_coverage))
        evidence.coverage_revoked = tuple(sorted(revoked_coverage))
        evidence.coverage_missing = not (
            evidence.coverage_support or evidence.coverage_invalid or
            evidence.coverage_revoked)
        evidence.coverage_epoch = self._coverage_epoch

        if evidence.supporting:
            evidence.value = TRUE
        elif evidence.coverage_support:
            evidence.value = FALSE
        else:
            evidence.value = UNKNOWN

        relevant_ids = set(evidence.supporting_ids)
        relevant_ids.update(evidence.counter_ids)
        relevant_ids.update(evidence.retracted_ids)
        for promise in self._promises.values():
            if promise.covers_condition(condition_key):
                relevant_ids.update(promise.relevant_record_ids(self._records.keys()))
        evidence.record_versions = tuple(sorted(
            ((record_id, self._records[record_id].version)
             for record_id in relevant_ids if record_id in self._records),
            key=lambda item: str(item[0])))

        self._atom_evidence[condition_key] = evidence
        self._dirty_atoms.discard(condition_key)
        self._dirty_evidence.discard(condition_key)
        self._recompute_counter += 1
        return evidence

    def _evaluate_condition(self, condition_key):
        if condition_key in self._outcome_cache and condition_key not in self._dirty_conditions:
            return self._outcome_cache[condition_key]

        condition = self._conditions.get(condition_key)
        if condition is None:
            for expression in self._conditions.values():
                if expression.key() == condition_key:
                    condition = expression
                    break
        if condition is None:
            raise KeyError("unknown condition {0!r}".format(condition_key))

        memo = {}

        def visit(node):
            key = node.key()
            if key in memo:
                return memo[key]

            if node.kind == Condition.FACT:
                evidence = self._atom_evidence.get(key)
                if evidence is None:
                    evidence = self._evaluate_atom(key)
                result = _outcome_for_atom(evidence)
            elif node.kind == Condition.UNKNOWN:
                fact = "unsupported:{0}".format(node.source or key)
                result = Outcome(
                    UNKNOWN, blockers=((fact,),), code="UNSUPPORTED_CHECK",
                    fact_explanations={fact: "the expression contains an unsupported check"},
                    details={"condition": key})
            elif node.kind == Condition.NOT:
                child = visit(node.children[0])
                if child.value == TRUE:
                    result = Outcome(
                        FALSE, true_support=(), false_support=child.true_support,
                        code="NEGATED_REFUTED",
                        fact_explanations=dict(child.fact_explanations),
                        details={"condition": key, "child": child.code})
                elif child.value == FALSE:
                    result = Outcome(
                        TRUE, true_support=child.false_support, false_support=(),
                        code="NEGATED_HOLDS",
                        fact_explanations=dict(child.fact_explanations),
                        details={"condition": key, "child": child.code})
                else:
                    result = Outcome(
                        UNKNOWN, blockers=child.blockers, code="NEGATED_UNKNOWN",
                        fact_explanations=dict(child.fact_explanations),
                        details={"condition": key, "child": child.code})
            else:
                child_results = [visit(child) for child in node.children]
                if node.kind == Condition.AND:
                    result = _evaluate_and(key, child_results, self._max_sets)
                elif node.kind == Condition.OR:
                    result = _evaluate_or(key, child_results, self._max_sets)
                else:
                    fact = "unsupported:{0}".format(key)
                    result = Outcome(
                        UNKNOWN, blockers=((fact,),), code="UNSUPPORTED_CHECK",
                        fact_explanations={fact: "unsupported condition kind"},
                        details={"condition": key})

            memo[key] = result
            return result

        result = visit(condition)
        self._outcome_cache[condition_key] = result
        self._dirty_conditions.discard(condition_key)
        return result

    def _build_assessments(self, previous=None):
        previous = previous or {}
        assessments = OrderedDict()

        for advisory_id, expression_id in self._advisories.items():
            condition = self._conditions[expression_id]
            outcome = self._evaluate_condition(condition.key())
            status = _STATUS_BY_VALUE[outcome.value]
            reason = _reason_from_outcome(outcome, status, self._max_sets)
            evidence = tuple(self._atom_evidence[key] for key in condition.atom_keys())
            counter_evidence = OrderedDict(
                (item.condition_key, item.counter_ids) for item in evidence)

            old = previous.get(advisory_id)
            changed = True
            previous_status = None
            previous_reason = None
            if old is not None:
                previous_status = old.status
                previous_reason = old.reason
                changed = (
                    old.value != outcome.value or
                    old.reason.code != reason.code or
                    old.reason.facts != reason.facts or
                    old.support != frozenset(reason.facts))

            assessment = AlertAssessment(
                advisory_id=advisory_id,
                expression_id=expression_id,
                status=status,
                value=outcome.value,
                reason=reason,
                support=reason.facts,
                counter_evidence=counter_evidence,
                cpe_matches=evidence,
                revision=self._revision + 1,
                previous_status=previous_status,
                previous_reason=previous_reason,
                changed=changed)
            assessments[advisory_id] = assessment

        return assessments

    def _commit(self, action, affected_records=(), reason=""):
        before = self._recompute_counter
        self._evaluate_all()
        self._last_recomputed_atoms = self._recompute_counter - before
        self._revision += 1
        assessments = self._build_assessments(previous=self._assessments)
        revision = Revision(
            revision=self._revision,
            action=action,
            affected_records=affected_records,
            reason=reason,
            assessments=assessments)
        self._history.append(revision)
        self._assessments = assessments
        self._last_revision = revision
        return revision

    def _save_caches(self):
        return {
            "atom_evidence": dict(self._atom_evidence),
            "outcome_cache": dict(self._outcome_cache),
            "dirty_atoms": set(self._dirty_atoms),
            "dirty_evidence": set(self._dirty_evidence),
            "dirty_conditions": set(self._dirty_conditions),
            "assessments": self._assessments,
        }

    def _restore_caches(self, saved):
        self._atom_evidence = saved["atom_evidence"]
        self._outcome_cache = saved["outcome_cache"]
        self._dirty_atoms = saved["dirty_atoms"]
        self._dirty_evidence = saved["dirty_evidence"]
        self._dirty_conditions = saved["dirty_conditions"]
        self._assessments = saved["assessments"]

    def _clear_caches_for_full_recompute(self):
        self._atom_evidence = {}
        self._outcome_cache = {}
        self._dirty_atoms = self._all_atom_keys()
        self._dirty_evidence = set()
        self._dirty_conditions = set(
            condition.key() for condition in self._conditions.values())


class _ReportView(object):
    """Minimal view used by :meth:`FactRetractionReview.full_recompute`."""

    def __init__(self, review, assessments):
        self._review = review
        self._assessments = assessments
        self.revision = review.revision
        self.comparison = None

    @property
    def retracted_records(self):
        return self._review.retracted_records

    @property
    def coverage_promises(self):
        return self._review.coverage_promises


def _record_relation(record, condition):
    source = record.wfn
    target = condition.cpe
    detail = []
    for attribute, relation in CPESet2_3.compare_wfns(source, target):
        detail.append((attribute, _RELATION_BY_VALUE.get(relation, "undefined")))

    if CPESet2_3.cpe_superset(source, target):
        return CPESet2_3.LOGICAL_VALUE_SUPERSET, detail
    if CPESet2_3.cpe_disjoint(source, target):
        return CPESet2_3.LOGICAL_VALUE_DISJOINT, detail
    if CPESet2_3.cpe_subset(source, target):
        return CPESet2_3.LOGICAL_VALUE_SUBSET, detail
    return CPESet2_3.LOGICAL_VALUE_UNDEFINED, detail


def _outcome_for_atom(evidence):
    cpe_text = evidence.condition.cpe.as_wfn()
    explanations = {}

    for item in evidence.supporting:
        explanations[_fact_id(item.record_id)] = (
            "record {0!r} matches {1}".format(item.record_id, cpe_text))

    for promise_id in evidence.coverage_support:
        explanations[_coverage_id(promise_id)] = (
            "coverage promise {0!r} certifies that no record matches {1}".format(
                promise_id, cpe_text))

    for item in evidence.retracted:
        explanations[_fact_id(item.record_id)] = (
            "record {0!r} was retracted but would match {1}; restoring it would "
            "restore support".format(item.record_id, cpe_text))

    for promise_id in evidence.coverage_invalid:
        explanations[_coverage_id(promise_id)] = (
            "coverage promise {0!r} is invalidated by a retracted record".format(
                promise_id))

    for promise_id in evidence.coverage_revoked:
        explanations[_coverage_id(promise_id)] = (
            "coverage promise {0!r} was explicitly revoked".format(promise_id))

    if evidence.coverage_missing:
        missing = _missing_coverage_id(evidence.condition_key)
        explanations[missing] = (
            "there is no coverage promise for {0}, so absence cannot be "
            "concluded".format(cpe_text))
    else:
        missing = None

    details = {
        "condition": evidence.condition_key,
        "supporting_records": list(evidence.supporting_ids),
        "counter_records": list(evidence.counter_ids),
        "retracted_records": list(evidence.retracted_ids),
        "coverage_support": list(evidence.coverage_support),
        "coverage_invalid": list(evidence.coverage_invalid),
        "coverage_revoked": list(evidence.coverage_revoked),
        "coverage_missing": evidence.coverage_missing,
    }

    true_support = tuple(
        frozenset((_fact_id(item.record_id),)) for item in evidence.supporting)
    false_support = tuple(
        frozenset((_coverage_id(promise_id),))
        for promise_id in evidence.coverage_support)

    blockers = []
    for item in evidence.retracted:
        blockers.append(frozenset((_fact_id(item.record_id),)))
    for promise_id in evidence.coverage_invalid:
        blockers.append(frozenset((_coverage_id(promise_id),)))
    for promise_id in evidence.coverage_revoked:
        blockers.append(frozenset((_coverage_id(promise_id),)))
    if missing is not None and not blockers:
        blockers.append(frozenset((missing,)))
    elif missing is not None:
        blockers.append(frozenset((missing,)))

    if true_support:
        value = TRUE
        code = "CPE_MATCH"
    elif false_support:
        value = FALSE
        code = "CPE_NO_MATCH_COVERED"
    else:
        value = UNKNOWN
        if evidence.retracted:
            code = "RETRACTED_SUPPORT"
        elif evidence.coverage_invalid:
            code = "COVERAGE_INVALIDATED"
        elif evidence.coverage_revoked:
            code = "COVERAGE_REVOKED"
        else:
            code = "COVERAGE_MISSING"

    evidence.value = value
    return Outcome(
        value=value,
        true_support=_minimize_sets(true_support),
        false_support=_minimize_sets(false_support),
        blockers=_minimize_sets(blockers),
        code=code,
        fact_explanations=explanations,
        details=details)


def _evaluate_and(key, children, max_sets=256):
    explanations = {}
    details = {"condition": key, "operator": "AND"}
    for child in children:
        explanations.update(child.fact_explanations)

    false_children = [child for child in children if child.value == FALSE]
    if false_children:
        false_support = _union_sets(
            [child.false_support for child in false_children], limit=max_sets)
        return Outcome(
            FALSE, false_support=false_support, code="AND_REFUTED",
            fact_explanations=explanations, details=details)

    unknown_children = [child for child in children if child.value == UNKNOWN]
    if unknown_children:
        blockers = _union_sets(
            [child.blockers for child in unknown_children], limit=max_sets)
        return Outcome(
            UNKNOWN, blockers=blockers, code="AND_UNKNOWN",
            fact_explanations=explanations, details=details)

    true_support = _cross_union(
        [child.true_support or (frozenset(),) for child in children],
        limit=max_sets)
    return Outcome(
        TRUE, true_support=true_support, code="AND_HOLDS",
        fact_explanations=explanations, details=details)


def _evaluate_or(key, children, max_sets=256):
    explanations = {}
    details = {"condition": key, "operator": "OR"}
    for child in children:
        explanations.update(child.fact_explanations)

    true_children = [child for child in children if child.value == TRUE]
    if true_children:
        true_support = _union_sets(
            [child.true_support for child in true_children], limit=max_sets)
        return Outcome(
            TRUE, true_support=true_support, code="OR_HOLDS",
            fact_explanations=explanations, details=details)

    unknown_children = [child for child in children if child.value == UNKNOWN]
    if unknown_children:
        blockers = _union_sets(
            [child.blockers for child in unknown_children], limit=max_sets)
        return Outcome(
            UNKNOWN, blockers=blockers, code="OR_UNKNOWN",
            fact_explanations=explanations, details=details)

    false_support = _cross_union(
        [child.false_support or (frozenset(),) for child in children],
        limit=max_sets)
    return Outcome(
        FALSE, false_support=false_support, code="OR_REFUTED",
        fact_explanations=explanations, details=details)


def _reason_from_outcome(outcome, status, max_sets=256):
    alternatives = _minimize_sets(outcome.support_for(outcome.value), limit=max_sets)
    minimal = alternatives[0] if alternatives else frozenset()
    explanation = "; ".join(
        outcome.fact_explanations.get(fact, fact)
        for fact in sorted(minimal, key=_fact_sort_key))
    if not explanation:
        explanation = outcome.code

    details = dict(outcome.details)
    if outcome.value == UNKNOWN and len(alternatives) > 1:
        details["blocker_alternatives"] = [
            sorted(item, key=_fact_sort_key) for item in alternatives]

    return Reason(
        code=outcome.code,
        facts=minimal,
        explanation=explanation,
        status=status,
        details=details)


def _diff_comparison_keys(incremental, full, limit=12):
    names = ("value", "reason_code", "reason_facts", "support", "match_evidence")
    differences = []
    for index, name in enumerate(names):
        left = incremental[index] if index < len(incremental) else None
        right = full[index] if index < len(full) else None
        if left != right:
            differences.append({
                "field": name,
                "incremental": _json_safe(left),
                "full": _json_safe(right),
            })
        if len(differences) >= limit:
            break
    return tuple(differences)


def _json_safe(value):
    if isinstance(value, dict):
        return OrderedDict((str(key), _json_safe(item)) for key, item in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(item) for item in value]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def _dedupe(values):
    if isinstance(values, str):
        values = [values]
    result = []
    seen = set()
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _iter_mapping(value):
    if value is None:
        return ()
    if isinstance(value, dict):
        return tuple(value.items())
    result = []
    for item in value:
        if isinstance(item, dict):
            expression_id = item.get("expression_id", item.get("id"))
            expression = item.get(
                "expression", item.get("condition", item.get("value")))
            if expression_id is None or expression is None:
                raise ValueError("expression dictionary needs expression_id/id and expression/condition")
            result.append((expression_id, expression))
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            result.append((item[0], item[1]))
        else:
            raise ValueError("invalid expression: {0!r}".format(item))
    return tuple(result)


def _iter_inventory(inventory):
    if inventory is None:
        return ()
    if isinstance(inventory, Inventory):
        return inventory.items()
    if hasattr(inventory, "K") and not isinstance(inventory, dict):
        # Accept a CPESet as a convenience; record identifiers are indices.
        return tuple(enumerate(inventory.K))
    if isinstance(inventory, dict):
        return tuple(inventory.items())
    result = []
    for index, item in enumerate(inventory):
        if isinstance(item, InventoryRecord):
            result.append((item.record_id, item.cpe))
        elif isinstance(item, CPE):
            result.append((index, item))
        elif isinstance(item, dict):
            record_id = item.get("record_id", item.get("asset_id", item.get("id")))
            if record_id is None:
                raise ValueError("inventory record dictionary needs record_id/id")
            result.append((record_id, item.get("cpe", item.get("cpe_name"))))
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            result.append((item[0], item[1]))
        else:
            raise ValueError("invalid inventory record: {0!r}".format(item))
    return tuple(result)


def _iter_coverage(coverage):
    if coverage is None:
        return ()
    if isinstance(coverage, CoveragePromise):
        return (coverage,)
    if isinstance(coverage, dict):
        result = []
        for promise_id, value in coverage.items():
            if isinstance(value, dict):
                item = dict(value)
                item.setdefault("promise_id", promise_id)
            else:
                item = {"promise_id": promise_id, "record_ids": value}
            result.append(item)
        return tuple(result)
    return tuple(coverage)


def _iter_advisories(advisories):
    if advisories is None:
        return ()
    if isinstance(advisories, dict):
        return tuple(advisories.items())
    result = []
    for item in advisories:
        if isinstance(item, dict):
            advisory_id = item.get("advisory_id", item.get("alert_id", item.get("id")))
            if advisory_id is None:
                raise ValueError("advisory dictionary needs advisory_id/id")
            result.append((advisory_id, item.get(
                "expression", item.get("condition", item.get("expr")))))
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            result.append((item[0], item[1]))
        else:
            raise ValueError("invalid advisory: {0!r}".format(item))
    return tuple(result)


# Descriptive aliases.  They make the intent clear without changing the
# behaviour of the canonical class.
RetractionReview = FactRetractionReview
FactReview = FactRetractionReview
ProvenanceReview = FactRetractionReview
RetractionLedger = FactRetractionReview
Review = FactRetractionReview
CPECondition = Condition
ConditionExpression = Condition
Alert = AlertAssessment
AlertReport = RetractionReport
SupportEvidence = CPEMatchEvidence


__all__ = [
    "TRUE", "FALSE", "UNKNOWN",
    "STATUS_HOLDS", "STATUS_UNKNOWN", "STATUS_REFUTED",
    "HOLDS", "INDETERMINATE", "REFUTED",
    "Inventory", "InventoryRecord", "CoveragePromise", "MatchEvidence",
    "CPEMatchEvidence", "SupportEvidence", "Condition", "CPECondition",
    "ConditionExpression", "Outcome", "Reason", "AlertAssessment", "Alert",
    "Revision", "RetractionReport", "AlertReport",
    "ComparisonEntry", "IncrementalComparison", "FactRetractionReview",
    "RetractionReview", "FactReview", "ProvenanceReview",
    "RetractionLedger", "Review",
]
