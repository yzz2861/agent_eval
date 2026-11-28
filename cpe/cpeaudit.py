#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""
This file is part of cpe package.

This module implements a reverse evaluation (audit) of CPE Language 2.3
expressions against a partial set of known CPE Names.

Instead of answering only "does the expression match this set of names?"
(see CPELanguage2_3.language_match), the audit works backwards: given the
records available so far, it computes which conclusions are still
attainable and the minimal additional material (fact-refs to confirm)
required to establish each of them.

The audit keeps multiple candidate evidence sets when they exist, shares
logically shared subexpressions so repeated branches are evaluated only
once, and reserves one item of every minimal evidence set as the
on-site supplementary check.
"""

from .comp.cpecomp import CPEComponent
from .comp.cpecomp2_3_wfn import CPEComponent2_3_WFN
from .cpeset2_3 import CPESet2_3
from .cpelang2_3 import CPELanguage2_3


class EvidenceItem(object):
    """
    Audit information about a single fact-ref (leaf) of the expression.

    - name: bound name of the fact-ref.
    - wfn: WFN unbound from name (None for external checks).
    - unknown_fields: attributes with logical values (ANY/NA) or
      unquoted wildcards; records alone cannot settle them conclusively.
    - candidates: known records already matching the fact-ref. All of
      them are kept, so a fact-ref with unknown fields may show several
      candidate records.
    """

    def __init__(self, name, wfn, unknown_fields, candidates):
        self.name = name
        self.wfn = wfn
        self.unknown_fields = tuple(unknown_fields)
        self.candidates = tuple(candidates)

    @property
    def satisfied(self):
        """
        Returns True if some known record already matches the fact-ref.

        :rtype: boolean
        """

        return len(self.candidates) > 0

    def __repr__(self):
        return "EvidenceItem({0!r}, satisfied={1})".format(
            self.name, self.satisfied)


class EvidencePlan(object):
    """
    Minimal material required to establish one conclusion.

    Exactly one item of the plan is reserved as the on-site supplementary
    check (onsite); the remaining items (documentary) can be pulled from
    records. The item with most unknown fields is reserved for the
    on-site check, since records cannot settle it conclusively.
    """

    def __init__(self, items, items_info):
        self.items = tuple(sorted(items))
        onsite = None
        if self.items:
            onsite = max(
                self.items,
                key=lambda n: (len(items_info[n].unknown_fields), n))
        self.onsite = onsite
        self.documentary = tuple(n for n in self.items if n != onsite)

    def __repr__(self):
        return "EvidencePlan(documentary={0!r}, onsite={1!r})".format(
            self.documentary, self.onsite)


class AuditReport(object):
    """
    Result of a reverse evaluation of a CPE Language expression.

    - conclusion: True/False if the expression is already decided by the
      known records, None while it remains undetermined.
    - established: EvidenceItem objects of fact-refs already satisfied,
      each keeping every candidate record.
    - open_items: EvidenceItem objects of fact-refs not yet matched.
    """

    def __init__(self, conclusion, established, open_items, sat, refute,
                 items_info):
        self.conclusion = conclusion
        self.established = tuple(established)
        self.open_items = tuple(open_items)
        self._sat = sat
        self._refute = refute
        self._items_info = items_info

    @property
    def determined(self):
        """
        Returns True if the known records already decide the expression.

        :rtype: boolean
        """

        return self.conclusion is not None

    def material(self, conclusion=True):
        """
        Returns the minimal material (list of EvidencePlan) needed to
        establish the requested conclusion, or an empty list if the
        conclusion is already decided or cannot be reached.

        :param boolean conclusion: conclusion to establish (True for
            "the expression holds", False for "it does not hold").
        :returns: minimal-cardinality candidate evidence plans; several
            plans are returned when alternative minimal sets exist.
        :rtype: list of EvidencePlan
        """

        sets = self._sat if conclusion else self._refute
        sets = [s for s in sets if s]
        if not sets:
            return []

        min_card = min(len(s) for s in sets)
        plans = []
        for s in sorted(sets, key=lambda s: (len(s), sorted(s))):
            if len(s) != min_card:
                continue
            plans.append(EvidencePlan(s, self._items_info))
        return plans


class _Node(object):
    """
    Internal node of the expression DAG. Structurally equal subtrees
    (shared subexpressions) map to the same node.
    """

    def __init__(self, key, kind, name=None, children=(), negate=False):
        self.key = key
        self.kind = kind
        self.name = name
        self.children = tuple(children)
        self.negate = negate


class CPEAudit2_3(object):
    """
    Reverse evaluation of CPE Language 2.3 expressions against a partial
    set of known CPE Names.
    """

    ###############
    #  CONSTANTS  #
    ###############

    #: Version of CPE Language audited
    VERSION = "2.3"

    # Tags of the CPE Language XML infoset
    _TAG_ROOT = '#document'
    _TAG_PLATSPEC = 'cpe:platform-specification'
    _TAG_PLATFORM = 'cpe:platform'
    _TAG_LOGITEST = 'cpe:logical-test'
    _TAG_CPE = 'cpe:fact-ref'
    _TAG_CHECK_CPE = 'check-fact-ref'

    _ATT_NAME = 'name'
    _ATT_OP = 'operator'
    _ATT_NEGATE = 'negate'
    _ATT_OP_AND = 'AND'
    _ATT_NEGATE_TRUE = 'TRUE'

    #: Safety cap on candidate evidence sets kept per node
    _MAX_SETS = 256

    ###################
    #  CLASS METHODS  #
    ###################

    @classmethod
    def _minimize(cls, sets):
        """
        Removes every set that is a proper superset of another set in the
        collection, keeping the minimal candidate evidence sets.

        :param sets: iterable of frozensets of fact-ref names
        :returns: subsumption-minimal frozenset of frozensets
        :rtype: frozenset
        """

        sets = frozenset(sets)
        result = []
        for s in sets:
            dominated = any((other < s) for other in sets)
            if not dominated:
                result.append(s)
        return frozenset(result)

    @classmethod
    def _product(cls, list_of_sets):
        """
        Combines evidence sets of every child (AND semantics): each
        resulting set is the union of one set per child.

        :param list list_of_sets: list of frozensets of frozensets
        :returns: minimized combined evidence sets
        :rtype: frozenset
        """

        acc = frozenset([frozenset()])
        for sets in list_of_sets:
            if not sets:
                return frozenset()
            combined = set()
            for a in acc:
                for b in sets:
                    combined.add(a | b)
            acc = cls._minimize(combined)
            if len(acc) > cls._MAX_SETS:
                # Keep the smallest candidate sets only
                acc = frozenset(sorted(acc, key=lambda s: (len(s), sorted(s)))
                                [:cls._MAX_SETS])
        return acc

    ####################
    #  OBJECT METHODS  #
    ####################

    def __init__(self, expression, isFile=False, isJSON=False):
        """
        Creates an audit over a CPE Language 2.3 expression.

        :param string expression: XML/JSON content or path to file
        :param boolean isFile: indicates whether expression is a file path
        :param boolean isJSON: indicates whether expression is JSON
        :returns: None
        """

        self._lang = CPELanguage2_3(expression, isFile=isFile, isJSON=isJSON)
        self._nodes = {}
        self._root = self._build(self._lang.document)
        if self._root is None:
            errmsg = "No logical-test found in expression"
            raise ValueError(errmsg)
        self._tf_cache = {}

    def _build(self, dom):
        """
        Builds the expression DAG from the DOM tree, mapping structurally
        equal subtrees (shared subexpressions) to the same node.

        :param dom: DOM node of the expression
        :returns: root _Node or None if no logical-test is found
        :rtype: _Node
        """

        if dom.nodeName in (CPEAudit2_3._TAG_ROOT,
                            CPEAudit2_3._TAG_PLATSPEC,
                            CPEAudit2_3._TAG_PLATFORM):
            for node in dom.childNodes:
                if node.nodeName in (CPEAudit2_3._TAG_PLATSPEC,
                                     CPEAudit2_3._TAG_PLATFORM,
                                     CPEAudit2_3._TAG_LOGITEST):
                    return self._build(node)
            return None

        if dom.nodeName == CPEAudit2_3._TAG_CPE:
            name = dom.getAttribute(CPEAudit2_3._ATT_NAME)
            key = ('leaf', name)
            if key not in self._nodes:
                self._nodes[key] = _Node(key, 'leaf', name=name)
            return self._nodes[key]

        if dom.nodeName == CPEAudit2_3._TAG_CHECK_CPE:
            # External check (OVAL, OCIL...): treated as an open leaf
            # that can only be settled by running the check on-site.
            name = "check:{0}:{1}".format(
                dom.getAttribute('check-system'),
                dom.getAttribute('check-id'))
            key = ('leaf', name)
            if key not in self._nodes:
                self._nodes[key] = _Node(key, 'leaf', name=name)
            return self._nodes[key]

        if dom.nodeName == CPEAudit2_3._TAG_LOGITEST:
            operator = dom.getAttribute(CPEAudit2_3._ATT_OP).upper()
            negate = (dom.getAttribute(CPEAudit2_3._ATT_NEGATE).upper() ==
                      CPEAudit2_3._ATT_NEGATE_TRUE)
            children = []
            for node in dom.childNodes:
                if node.nodeName.find("#") == 0:
                    continue
                child = self._build(node)
                if child is not None:
                    children.append(child)
            # Sort children keys so that structurally equal logical
            # tests share a single node regardless of child order
            key = ('logitest', operator, negate,
                   tuple(sorted(c.key for c in children)))
            if key not in self._nodes:
                ordered = [self._nodes[('leaf', k[1]) if k[0] == 'leaf'
                                       else k] for k in key[3]]
                self._nodes[key] = _Node(key, 'logitest',
                                         children=ordered, negate=negate)
                self._nodes[key].operator = operator
            return self._nodes[key]

        return None

    def _eval_leaf(self, node, known):
        """
        Evaluates a leaf against the known records, building its
        EvidenceItem with every candidate record and its unknown fields.

        :param _Node node: leaf node to evaluate
        :param list known: list of known CPE Names as CPE2_3_WFN
        :returns: evidence item of the leaf
        :rtype: EvidenceItem
        """

        if node.name.startswith("check:"):
            return EvidenceItem(node.name, None, ('(external check)',), ())

        wfn = CPELanguage2_3._unbind(node.name)
        candidates = [n.as_wfn() for n in known
                      if CPESet2_3.cpe_superset(wfn, n)]

        unknown_fields = []
        for att in CPEComponent.CPE_COMP_KEYS_EXTENDED:
            value = wfn.get_attribute_values(att)[0]
            if value.find('"') > -1:
                value = value[1:-1]
                if CPESet2_3._contains_wildcards(value):
                    unknown_fields.append(att)
            elif value in (CPEComponent2_3_WFN.VALUE_ANY,
                           CPEComponent2_3_WFN.VALUE_NA):
                unknown_fields.append(att)

        return EvidenceItem(node.name, wfn, unknown_fields, candidates)

    def _tf(self, node, satisfied):
        """
        Computes the minimal evidence sets that make node True (sat) and
        the minimal evidence sets that make node False (refute), given
        the leaves already satisfied by the known records. Shared
        subexpressions are computed once thanks to the DAG and the cache.

        :param _Node node: node to analyze
        :param dict satisfied: leaf name -> boolean
        :returns: pair (sat, refute) of frozensets of frozensets of
            fact-ref names
        :rtype: tuple
        """

        cached = self._tf_cache.get(node.key)
        if cached is not None:
            return cached

        if node.kind == 'leaf':
            if satisfied[node.name]:
                # Already established: no material needed to make it
                # True, and it can no longer be made False
                result = (frozenset([frozenset()]), frozenset())
            else:
                leaf = frozenset([node.name])
                result = (frozenset([leaf]), frozenset([leaf]))
        else:
            child_tf = [self._tf(c, satisfied) for c in node.children]
            sats = [tf[0] for tf in child_tf]
            refs = [tf[1] for tf in child_tf]
            if node.operator == CPEAudit2_3._ATT_OP_AND:
                sat = CPEAudit2_3._product(sats)
                ref = CPEAudit2_3._minimize(set().union(*refs))
            else:
                sat = CPEAudit2_3._minimize(set().union(*sats))
                ref = CPEAudit2_3._product(refs)
            result = (sat, ref)

        if node.negate:
            result = (result[1], result[0])

        self._tf_cache[node.key] = result
        return result

    def reverse_evaluate(self, cpeset):
        """
        Reverse-evaluates the expression against the known records and
        returns an audit report with the conclusion and, for every
        attainable conclusion, the minimal material required to
        establish it (see AuditReport.material).

        :param cpeset: CPESet2_3 or iterable of bound CPE Names with the
            records available so far
        :returns: audit report
        :rtype: AuditReport
        """

        if isinstance(cpeset, CPESet2_3):
            known = list(cpeset.K)
        else:
            known = [CPELanguage2_3._unbind(name) for name in cpeset]

        items = {}
        satisfied = {}
        for node in self._nodes.values():
            if node.kind != 'leaf':
                continue
            item = self._eval_leaf(node, known)
            items[node.name] = item
            satisfied[node.name] = item.satisfied

        self._tf_cache = {}
        sat, refute = self._tf(self._root, satisfied)

        if frozenset() in sat:
            conclusion = True
        elif frozenset() in refute:
            conclusion = False
        else:
            conclusion = None

        return AuditReport(
            conclusion,
            [i for i in items.values() if i.satisfied],
            [i for i in items.values() if not i.satisfied],
            sat, refute, items)


if __name__ == "__main__":
    import doctest
    doctest.testmod()
