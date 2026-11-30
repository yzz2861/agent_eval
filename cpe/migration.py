#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Offline review of caller-provided CPE name migrations.

The reviewer never changes CPE names by itself.  It parses the caller's
mapping, compares each deprecated name with its replacement, and records
whether the migration is lossless, broadens the represented product range,
or needs human review.
"""

from collections import OrderedDict
from copy import deepcopy

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .comp.cpecomp import CPEComponent
from .comp.cpecomp2_3_wfn import CPEComponent2_3_WFN
from .cpeset2_3 import CPESet2_3


class CPEMigrationReview(object):
    """Build an offline migration review from caller-provided mappings."""

    LOSSLESS = "lossless"
    SCOPE_EXPANDED = "scope_expanded"
    MANUAL_REVIEW = "manual_review"
    FORMAT_FS = "FS"
    FORMAT_WFN = "WFN"
    FORMAT_URI = "URI"
    FORMAT_LEGACY = "legacy"
    FORMAT_UNKNOWN = "unknown"

    CATEGORIES = (LOSSLESS, SCOPE_EXPANDED, MANUAL_REVIEW)

    _OLD_KEYS = ("old_cpe", "deprecated_cpe", "source_cpe", "from")
    _NEW_KEYS = ("new_cpe", "replacement_cpe", "target_cpe", "to")
    _SOURCE_KEYS = ("sources", "source_refs", "provenance", "evidence",
                    "source", "source_ref", "reference")
    _CONSTRAINT_KEYS = ("original_constraints", "constraints",
                        "qualifiers", "limits")

    def __init__(self, mappings):
        self.records = []
        self.groups = OrderedDict(
            (category, OrderedDict()) for category in self.CATEGORIES)
        self.retained_old_names = OrderedDict()
        self.merged_mappings = OrderedDict()
        self.backreferences = OrderedDict()

        for index, mapping in enumerate(mappings):
            record = self._build_record(mapping, index)
            self.records.append(record)
            self._index_record(record)

    def as_dict(self):
        """Return a serializable representation of the review."""

        return {
            "summary": self.summary,
            "categories": OrderedDict(
                (category, list(self.groups[category].values()))
                for category in self.CATEGORIES),
            "retained_old_names": self.retained_old_names,
            "backreferences": self.backreferences,
            "merged_mappings": self.merged_mappings,
        }

    @property
    def summary(self):
        """Return counts and a concrete retained-name example."""

        result = OrderedDict()
        for category in self.CATEGORIES:
            result[category] = sum(
                len(group["records"])
                for group in self.groups[category].values())

        if self.retained_old_names:
            old_name, item = next(iter(self.retained_old_names.items()))
            result["retained_old_name_example"] = deepcopy(item)
            result["retained_old_name_example"]["old_cpe"] = old_name

        return result

    def _build_record(self, mapping, index):
        if isinstance(mapping, Mapping):
            mapping = mapping.as_dict()

        if isinstance(mapping, dict):
            old_name = self._first_value(mapping, self._OLD_KEYS)
            new_name = self._first_value(mapping, self._NEW_KEYS)
            sources = self._collect_sources(mapping)
            constraints = self._collect_constraints(mapping)
            original = deepcopy(mapping)
        elif isinstance(mapping, (tuple, list)) and len(mapping) >= 2:
            old_name, new_name = mapping[0], mapping[1]
            sources = self._as_list(mapping[2]) if len(mapping) > 2 else []
            constraints = self._as_list(mapping[3]) if len(mapping) > 3 else []
            original = {
                "old_cpe": old_name,
                "new_cpe": new_name,
                "sources": sources,
                "original_constraints": constraints,
            }
        else:
            raise ValueError("Invalid mapping at index {0}".format(index))

        if not old_name or not new_name:
            raise ValueError("Mapping at index {0} needs old and new CPE".format(
                index))

        old_cpe = CPE(old_name)
        new_cpe = CPE(new_name)
        old_version = self._input_version(old_name, old_cpe)
        new_version = self._input_version(new_name, new_cpe)
        record_id = self._record_id(index)
        old_format = self._input_format(old_name)
        new_format = self._input_format(new_name)

        try:
            old_wfn = self._as_wfn(old_cpe)
            new_wfn = self._as_wfn(new_cpe)
        except TypeError as error:
            return OrderedDict((
                ("id", record_id),
                ("old_cpe", old_name),
                ("new_cpe", new_name),
                ("old_version", old_version),
                ("new_version", new_version),
                ("old_format", old_format),
                ("new_format", new_format),
                ("old_wfn", None),
                ("new_wfn", None),
                ("original_constraints", constraints),
                ("sources", sources),
                ("category", self.MANUAL_REVIEW),
                ("set_relation", "wfn_conversion_failed"),
                ("changed_attributes", []),
                ("retain_old_name", True),
                ("review_note", str(error)),
                ("original_mapping", original),
            ))

        constraints = constraints or self._infer_constraints(old_wfn)
        category, changed_attributes, relation = self._classify(
            old_wfn, new_wfn)

        return OrderedDict((
            ("id", record_id),
            ("old_cpe", old_name),
            ("new_cpe", new_name),
            ("old_version", old_version),
            ("new_version", new_version),
            ("old_format", old_format),
            ("new_format", new_format),
            ("old_wfn", old_wfn.cpe_str),
            ("new_wfn", new_wfn.cpe_str),
            ("original_constraints", constraints),
            ("sources", sources),
            ("category", category),
            ("set_relation", relation),
            ("changed_attributes", changed_attributes),
            ("retain_old_name", category != self.LOSSLESS),
            ("review_note", None),
            ("original_mapping", original),
        ))

    def _classify(self, old_wfn, new_wfn):
        changed = []
        relations = {}

        for attribute in CPEComponent.CPE_COMP_KEYS_EXTENDED:
            old_value = self._attribute_value(old_wfn, attribute)
            new_value = self._attribute_value(new_wfn, attribute)
            if old_value != new_value:
                changed.append(attribute)
                relations[attribute] = self._attribute_relation(
                    old_value, new_value)

        if not changed:
            return self.LOSSLESS, changed, "equal"

        relation_values = list(relations.values())
        if all(relation == CPESet2_3.LOGICAL_VALUE_EQUAL
               for relation in relation_values):
            return self.LOSSLESS, changed, "equal"

        if (relation_values and
                all(relation in (CPESet2_3.LOGICAL_VALUE_SUBSET,
                                 CPESet2_3.LOGICAL_VALUE_EQUAL)
                    for relation in relation_values) and
                CPESet2_3.LOGICAL_VALUE_SUBSET in relation_values):
            return self.SCOPE_EXPANDED, changed, "proper_subset"

        if CPESet2_3.LOGICAL_VALUE_UNDEFINED in relation_values:
            relation = "undefined"
        elif CPESet2_3.LOGICAL_VALUE_DISJOINT in relation_values:
            relation = "disjoint"
        elif CPESet2_3.LOGICAL_VALUE_SUPERSET in relation_values:
            relation = "replacement_narrower"
        else:
            relation = "overlap_or_narrowing"

        return self.MANUAL_REVIEW, changed, relation

    def _attribute_relation(self, old_value, new_value):
        relation = CPESet2_3._compare(old_value, new_value)
        if relation != CPESet2_3.LOGICAL_VALUE_UNDEFINED:
            return relation

        reverse_relation = CPESet2_3._compare(new_value, old_value)
        if reverse_relation == CPESet2_3.LOGICAL_VALUE_SUPERSET:
            return CPESet2_3.LOGICAL_VALUE_SUBSET
        if reverse_relation == CPESet2_3.LOGICAL_VALUE_SUBSET:
            return CPESet2_3.LOGICAL_VALUE_SUPERSET
        return reverse_relation

    def _index_record(self, record):
        old_name = record["old_cpe"]
        new_name = record["new_cpe"]
        category = record["category"]
        group_key = self._group_key(record)

        group = self.groups[category].setdefault(group_key, OrderedDict((
            ("key", group_key),
            ("old_version", record["old_version"]),
            ("new_versions", []),
            ("original_constraints", deepcopy(record["original_constraints"])),
            ("category", category),
            ("records", []),
        )))
        group["records"].append(deepcopy(record))
        if record["new_version"] not in group["new_versions"]:
            group["new_versions"].append(record["new_version"])

        if category != self.LOSSLESS:
            retained = self.retained_old_names.setdefault(old_name, OrderedDict((
                ("new_cpes", []),
                ("sources", []),
                ("reasons", []),
            )))
            if new_name not in retained["new_cpes"]:
                retained["new_cpes"].append(new_name)
            self._extend_unique(retained["sources"], record["sources"])
            reason = "{0}:{1}".format(category, record["set_relation"])
            if reason not in retained["reasons"]:
                retained["reasons"].append(reason)

        merged = self.merged_mappings.setdefault(new_name, OrderedDict((
            ("old_cpes", []),
            ("sources", []),
            ("records", []),
        )))
        if old_name not in merged["old_cpes"]:
            merged["old_cpes"].append(old_name)
        self._extend_unique(merged["sources"], record["sources"])
        merged["records"].append(record["id"])

        for source in record["sources"]:
            refs = self.backreferences.setdefault(source, [])
            if record["id"] not in refs:
                refs.append(record["id"])

    def _group_key(self, record):
        constraints = tuple(record["original_constraints"])
        return (record["old_version"], constraints)

    def _as_wfn(self, cpe):
        if cpe.VERSION == CPE.VERSION_2_3 and isinstance(cpe, CPE2_3_WFN):
            return cpe
        return CPE2_3_WFN(cpe.as_wfn())

    def _input_version(self, cpe_name, parsed_cpe):
        if cpe_name.startswith("cpe:2.3:") or cpe_name.startswith("wfn:"):
            return CPE.VERSION_2_3
        if cpe_name.startswith("cpe:///") or cpe_name.startswith("cpe://"):
            return CPE.VERSION_1_1
        if cpe_name.startswith("cpe:/"):
            if parsed_cpe.VERSION == CPE.VERSION_2_3:
                return CPE.VERSION_2_3
            return CPE.VERSION_2_2
        return parsed_cpe.VERSION

    def _input_format(self, cpe_name):
        if cpe_name.startswith("cpe:2.3:"):
            return self.FORMAT_FS
        if cpe_name.startswith("wfn:"):
            return self.FORMAT_WFN
        if cpe_name.startswith("cpe:///") or cpe_name.startswith("cpe://"):
            return self.FORMAT_LEGACY
        if cpe_name.startswith("cpe:/"):
            return self.FORMAT_URI
        return self.FORMAT_UNKNOWN

    def _infer_constraints(self, wfn):
        constraints = []
        for attribute in CPEComponent.CPE_COMP_KEYS_EXTENDED:
            value = self._attribute_value(wfn, attribute)
            if value != CPEComponent2_3_WFN.VALUE_ANY:
                constraints.append("{0}={1}".format(attribute, value))
        return constraints

    def _attribute_value(self, wfn, attribute):
        value = wfn.get_attribute_values(attribute)[0]
        if value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        return value

    def _first_value(self, mapping, keys):
        for key in keys:
            if key in mapping:
                return mapping[key]
        return None

    def _collect_sources(self, mapping):
        sources = []
        for key in self._SOURCE_KEYS:
            if key in mapping:
                self._extend_unique(sources, self._as_list(mapping[key]))
        return sources

    def _collect_constraints(self, mapping):
        constraints = []
        for key in self._CONSTRAINT_KEYS:
            if key in mapping:
                self._extend_unique(
                    constraints, self._as_list(mapping[key]))
        return constraints

    def _as_list(self, value):
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return list(value)
        return [value]

    def _extend_unique(self, target, values):
        for value in values:
            if value not in target:
                target.append(value)

    def _record_id(self, index):
        return "migration-{0:04d}".format(index + 1)


class Mapping(object):
    """Small input wrapper for a caller-provided CPE migration mapping."""

    def __init__(self, old_cpe, new_cpe, sources=None,
                 original_constraints=None):
        self.old_cpe = old_cpe
        self.new_cpe = new_cpe
        self.sources = sources or []
        self.original_constraints = original_constraints or []

    def as_dict(self):
        return OrderedDict((
            ("old_cpe", self.old_cpe),
            ("new_cpe", self.new_cpe),
            ("sources", self.sources),
            ("original_constraints", self.original_constraints),
        ))


def review_mappings(mappings):
    """Review caller-provided mappings without performing a table rewrite."""

    return CPEMigrationReview(mappings)
