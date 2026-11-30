"""
Explain CVSS3 to CVSS4 report migrations without treating changed scores as changed risk.

CVSS3 and CVSS4 scores are produced by different formulas and different metric definitions.
Consequently, a numeric difference (or a numeric coincidence) between a CVSS3 score and a
CVSS4 score is not, by itself, evidence that the risk changed.

This module intentionally does not guess that similarly named metrics are equivalent. The caller
must supply every metric correspondence that should be used. Metrics without an explicit
correspondence are reported as unmapped: new CVSS4 metrics are tracked separately from CVSS3
fields whose semantics are no longer available in the comparison.
"""

from __future__ import unicode_literals

try:
    from collections.abc import Mapping
except ImportError:  # pragma: no cover - Python 2 compatibility
    from collections import Mapping

from .constants3 import METRICS_ABBREVIATIONS as CVSS3_METRIC_NAMES
from .constants3 import METRICS_VALUE_NAMES as CVSS3_VALUE_NAMES
from .constants4 import METRICS as CVSS4_METRIC_CODES
from .constants4 import METRICS_ABBREVIATIONS as CVSS4_METRIC_NAMES
from .constants4 import METRICS_VALUE_NAMES as CVSS4_VALUE_NAMES
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import CVSSMigrationError

CVSS3_METRIC_CODES = list(CVSS3_METRIC_NAMES)
CVSS4_METRIC_CODE_SET = frozenset(CVSS4_METRIC_CODES)
CVSS3_METRIC_CODE_SET = frozenset(CVSS3_METRIC_CODES)

SEVERITY_RANK = {
    "None": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

CROSS_VERSION_REASON = (
    "CVSS3 and CVSS4 use different scoring formulas and metric definitions; "
    "a score difference or coincidence caused by migrating versions is not a risk change."
)

VALUE_NOT_COMPARABLE_REASON = (
    "The caller did not provide a value correspondence for this metric value, so no "
    "change or non-change is inferred."
)


def _value_description(version, metric, value):
    names = CVSS3_VALUE_NAMES if version == 3 else CVSS4_VALUE_NAMES
    return names.get(metric, {}).get(value)


def _metric_semantics_changed(metric):
    if metric not in CVSS3_METRIC_CODE_SET or metric not in CVSS4_METRIC_CODE_SET:
        return False
    name_changed = CVSS3_METRIC_NAMES[metric] != CVSS4_METRIC_NAMES[metric]
    values_changed = dict(CVSS3_VALUE_NAMES[metric]) != dict(CVSS4_VALUE_NAMES[metric])
    return name_changed or values_changed


class MetricCorrespondence(object):
    """
    An explicit, caller-owned mapping from one CVSS3 metric to one CVSS4 metric.

    Args:
        source (str): CVSS3 metric abbreviation, for example ``C``.
        target (str): CVSS4 metric abbreviation, for example ``VC``.
        values (dict): optional mapping of CVSS3 metric values to CVSS4 metric values. When it
            is omitted, equal value codes are compared as equal only if the value code exists
            in both metric definitions. Otherwise the value needs an explicit mapping.
        value_map (dict): alias for ``values``.

    A correspondence is a statement made by the caller. This class never derives an additional
    correspondence from metric names, descriptions, or score output.
    """

    def __init__(self, source, target, values=None, value_map=None):
        if values is not None and value_map is not None:
            raise CVSSMigrationError("Specify either values or value_map, not both")
        if values is None:
            values = value_map

        self.source = str(source).upper()
        self.target = str(target).upper()

        if self.source not in CVSS3_METRIC_CODE_SET:
            raise CVSSMigrationError(
                'Unknown CVSS3 metric "{0}" in correspondence'.format(self.source)
            )
        if self.target not in CVSS4_METRIC_CODE_SET:
            raise CVSSMigrationError(
                'Unknown CVSS4 metric "{0}" in correspondence'.format(self.target)
            )

        if values is not None:
            if not isinstance(values, Mapping):
                raise CVSSMigrationError("Metric correspondence values must be a mapping")
            normalized_values = {}
            for source_value, target_value in values.items():
                source_value = str(source_value).upper()
                target_value = str(target_value).upper()
                if source_value not in CVSS3_VALUE_NAMES[self.source]:
                    raise CVSSMigrationError(
                        'Unknown CVSS3 value "{0}" for metric "{1}"'.format(
                            source_value, self.source
                        )
                    )
                if target_value not in CVSS4_VALUE_NAMES[self.target]:
                    raise CVSSMigrationError(
                        'Unknown CVSS4 value "{0}" for metric "{1}"'.format(
                            target_value, self.target
                        )
                    )
                normalized_values[source_value] = target_value
            values = normalized_values

        self.values = values

    def as_dict(self):
        return {
            "source": self.source,
            "target": self.target,
            "values": None if self.values is None else dict(self.values),
        }

    def __repr__(self):
        return "MetricCorrespondence({0!r}, {1!r}, values={2!r})".format(
            self.source, self.target, self.values
        )


def _coerce_correspondence(item):
    if isinstance(item, MetricCorrespondence):
        return item

    if isinstance(item, Mapping):
        if "source" in item or "from" in item:
            source = item.get("source", item.get("from"))
            target = item.get("target", item.get("to"))
            values = item.get("values", item.get("value_map"))
            return MetricCorrespondence(source, target, values=values)
        if len(item) == 1:
            source, target = next(iter(item.items()))
            return MetricCorrespondence(source, target)

    if isinstance(item, (list, tuple)):
        if len(item) == 2:
            return MetricCorrespondence(item[0], item[1])
        if len(item) == 3:
            return MetricCorrespondence(item[0], item[1], values=item[2])

    raise CVSSMigrationError(
        "Metric correspondences must be MetricCorrespondence objects, (source, target) pairs, "
        "(source, target, values) triples, or mappings"
    )


def _coerce_correspondences(correspondences):
    if correspondences is None:
        raise CVSSMigrationError(
            "Metric correspondences are required; this interface never infers them"
        )

    if isinstance(correspondences, MetricCorrespondence):
        items = [correspondences]
    elif isinstance(correspondences, Mapping):
        if "source" in correspondences or "from" in correspondences:
            items = [correspondences]
        else:
            items = []
            for source, target in correspondences.items():
                if isinstance(target, Mapping):
                    target_metric = target.get("target", target.get("to"))
                    values = target.get("values", target.get("value_map"))
                    items.append(MetricCorrespondence(source, target_metric, values=values))
                else:
                    items.append(MetricCorrespondence(source, target))
    else:
        items = list(correspondences)

    result = [_coerce_correspondence(item) for item in items]

    seen_sources = set()
    seen_targets = set()
    for correspondence in result:
        if correspondence.source in seen_sources:
            raise CVSSMigrationError(
                'Duplicate CVSS3 metric "{0}" in correspondences'.format(correspondence.source)
            )
        if correspondence.target in seen_targets:
            raise CVSSMigrationError(
                'Duplicate CVSS4 metric "{0}" in correspondences'.format(correspondence.target)
            )
        seen_sources.add(correspondence.source)
        seen_targets.add(correspondence.target)

    return result


def _coerce_report(value, item_id, role):
    expected_class = CVSS3 if role == "source" else CVSS4
    expected_name = "CVSS3" if role == "source" else "CVSS4"

    if isinstance(value, expected_class):
        return value
    if not isinstance(value, str):
        raise CVSSMigrationError(
            'Report "{0}" must be a {1} object or vector string'.format(item_id, expected_name)
        )
    try:
        return expected_class(value)
    except Exception as exc:
        raise CVSSMigrationError(
            'Cannot parse {0} report "{1}": {2}'.format(expected_name, item_id, exc)
        )


def _coerce_reports(reports, role):
    if reports is None:
        return {}

    if isinstance(reports, Mapping):
        pairs = list(reports.items())
    elif isinstance(reports, (list, tuple)):
        pairs = []
        for entry in reports:
            if isinstance(entry, Mapping):
                item_id = entry.get("id", entry.get("cve", entry.get("key")))
                value = entry.get("vector", entry.get(role))
                if item_id is None or value is None:
                    raise CVSSMigrationError(
                        "Each report entry needs an id and a vector or {0} value".format(role)
                    )
                pairs.append((item_id, value))
            elif isinstance(entry, (list, tuple)) and len(entry) == 2:
                pairs.append((entry[0], entry[1]))
            else:
                raise CVSSMigrationError(
                    "Report entries must be id/vector pairs or mappings with id and vector"
                )
    else:
        raise CVSSMigrationError("Reports must be a mapping or a list of report entries")

    result = {}
    for item_id, value in pairs:
        if item_id in result:
            raise CVSSMigrationError('Duplicate report id "{0}"'.format(item_id))
        result[item_id] = _coerce_report(value, item_id, role)
    return result


def _version_of(cvss_object):
    if isinstance(cvss_object, CVSS3):
        return "3.{0}".format(cvss_object.minor_version)
    return "4.0"


def _base_score(cvss_object):
    return float(cvss_object.scores()[0])


def _base_severity(cvss_object):
    if isinstance(cvss_object, CVSS4):
        return cvss_object.severity
    return cvss_object.severities()[0]


def _approval_required(score, severity, approval_line):
    if approval_line is None:
        return None
    if isinstance(approval_line, Mapping):
        if "severity" in approval_line:
            approval_line = approval_line["severity"]
        elif "score" in approval_line:
            approval_line = approval_line["score"]
        else:
            raise CVSSMigrationError(
                'Approval line mapping must contain either "score" or "severity"'
            )
    if isinstance(approval_line, str):
        normalized = approval_line.strip().capitalize()
        if normalized not in SEVERITY_RANK:
            raise CVSSMigrationError('Unknown approval severity "{0}"'.format(approval_line))
        return SEVERITY_RANK[severity] >= SEVERITY_RANK[normalized]
    return score >= float(approval_line)


def _approval_line_value(approval_line):
    if isinstance(approval_line, Mapping):
        return approval_line.get("severity", approval_line.get("score"))
    return approval_line


def _compare_value(correspondence, source_value, target_value):
    if correspondence.values is None:
        if source_value in CVSS4_VALUE_NAMES[correspondence.target]:
            return source_value, "exact_value_code"
        return None, "explicit_value_mapping_required"
    if source_value not in correspondence.values:
        return None, "source_value_not_mapped"
    return correspondence.values[source_value], "explicit_value_map"


def _compare_metrics(source, target, correspondences):
    source_metrics = source.original_metrics
    target_metrics = target.original_metrics

    comparisons = []
    changes = []
    incomplete = []

    for correspondence in correspondences:
        source_value = source_metrics.get(correspondence.source)
        target_value = target_metrics.get(correspondence.target)
        record = {
            "source_metric": correspondence.source,
            "target_metric": correspondence.target,
            "source_value": source_value,
            "target_value": target_value,
            "source_description": _value_description(3, correspondence.source, source_value),
            "target_description": _value_description(4, correspondence.target, target_value),
            "comparable": False,
            "changed": None,
            "value_mapping": None,
        }

        if source_value is None:
            record["status"] = "source_metric_missing"
            record["reason"] = "The CVSS3 report does not contain this metric."
        elif target_value is None:
            record["status"] = "target_metric_missing"
            record["reason"] = "The CVSS4 report does not contain this metric."
        else:
            expected_target_value, mapping_type = _compare_value(
                correspondence, source_value, target_value
            )
            record["value_mapping"] = mapping_type
            if expected_target_value is None:
                record["status"] = "value_not_comparable"
                record["reason"] = VALUE_NOT_COMPARABLE_REASON
            else:
                record["comparable"] = True
                record["changed"] = expected_target_value != target_value
                record["status"] = "changed" if record["changed"] else "unchanged"
                record["reason"] = (
                    "The target value differs from the caller-declared source equivalent."
                    if record["changed"]
                    else "The target value matches the caller-declared source equivalent."
                )

        comparisons.append(record)
        if record["comparable"]:
            if record["changed"]:
                changes.append(record)
        else:
            incomplete.append(record)

    return comparisons, changes, incomplete


def _unmapped_metrics(metrics, mapped_metrics, other_version_codes, version):
    result = []
    for metric in metrics:
        if metric in mapped_metrics:
            continue
        if metric in other_version_codes:
            reason = "no_explicit_correspondence"
        elif version == 4:
            reason = "new_in_target_version"
        else:
            reason = "removed_in_target_version"
        result.append(
            {
                "metric": metric,
                "value": metrics[metric],
                "description": _value_description(version, metric, metrics[metric]),
                "reason": reason,
                "semantics_changed": _metric_semantics_changed(metric),
            }
        )
    return result


def _explain_item(item_id, source, target, correspondences, approval_line):
    source_score = _base_score(source)
    target_score = _base_score(target)
    source_severity = _base_severity(source)
    target_severity = _base_severity(target)
    raw_delta = float(target_score - source_score)

    comparisons, changes, incomplete = _compare_metrics(source, target, correspondences)
    mapped_source = {item.source for item in correspondences}
    mapped_target = {item.target for item in correspondences}
    all_lost_semantics = _unmapped_metrics(
        source.original_metrics, mapped_source, CVSS4_METRIC_CODE_SET, 3
    )
    all_unmapped_target = _unmapped_metrics(
        target.original_metrics, mapped_target, CVSS3_METRIC_CODE_SET, 4
    )
    lost_semantics = all_lost_semantics
    removed_metrics = [
        entry for entry in all_lost_semantics if entry["reason"] == "removed_in_target_version"
    ]
    added_metrics = [
        entry for entry in all_unmapped_target if entry["reason"] == "new_in_target_version"
    ]
    unmapped_target_metrics = all_unmapped_target
    unmapped_existing_target_metrics = [
        entry for entry in all_unmapped_target if entry["reason"] == "no_explicit_correspondence"
    ]

    source_approval = _approval_required(source_score, source_severity, approval_line)
    target_approval = _approval_required(target_score, target_severity, approval_line)
    if source_approval is None or target_approval is None:
        approval_crossed = None
    else:
        approval_crossed = source_approval != target_approval

    severity_changed = source_severity != target_severity
    score_comparable = False
    risk_change = None

    explanations = [CROSS_VERSION_REASON]
    if raw_delta == 0:
        explanations.append(
            "The two base scores are numerically identical, but equal numbers produced by "
            "different CVSS versions are not comparable."
        )
    else:
        explanations.append(
            "The raw base-score delta is {0:+.1f}, but it is a migration artifact, not a "
            "risk-change signal.".format(raw_delta)
        )

    if changes:
        explanations.append(
            "Explicitly mapped metrics changed: {0}.".format(
                ", ".join(
                    "{0}:{1}->{2}:{3}".format(
                        item["source_metric"],
                        item["source_value"],
                        item["target_metric"],
                        item["target_value"],
                    )
                    for item in changes
                )
            )
        )
    if lost_semantics:
        explanations.append(
            "No explicit correspondence covers CVSS3 field(s) {0}; their semantics are not "
            "carried into the comparison.".format(
                ", ".join(item["metric"] for item in lost_semantics)
            )
        )
    if added_metrics:
        explanations.append(
            "CVSS4 field(s) {0} are new in the target version and have no source field.".format(
                ", ".join(item["metric"] for item in added_metrics)
            )
        )
    if unmapped_existing_target_metrics:
        explanations.append(
            "CVSS4 field(s) {0} exist in both schemas but have no explicit correspondence, "
            "so they were not compared.".format(
                ", ".join(item["metric"] for item in unmapped_existing_target_metrics)
            )
        )
    if approval_crossed is False and changes:
        explanations.append(
            "Metric values changed, but both reports remain on the same side of the approval "
            "line ({0}); the approval decision did not cross.".format(
                _approval_line_value(approval_line)
            )
        )
    elif approval_crossed is True:
        explanations.append(
            "The approval decision crosses the configured line ({0}). Review the change on "
            "its own merits; do not infer it from the raw score delta.".format(
                _approval_line_value(approval_line)
            )
        )

    return {
        "id": item_id,
        "status": "explained",
        "source": {
            "version": _version_of(source),
            "vector": source.vector,
            "clean_vector": source.clean_vector(),
            "score": source_score,
            "severity": source_severity,
            "metrics": dict(source.original_metrics),
        },
        "target": {
            "version": _version_of(target),
            "vector": target.vector,
            "clean_vector": target.clean_vector(),
            "score": target_score,
            "severity": target_severity,
            "metrics": dict(target.original_metrics),
        },
        "score_comparison": {
            "comparable": score_comparable,
            "source_score": source_score,
            "target_score": target_score,
            "raw_delta": raw_delta,
            "delta_meaning": "not_a_risk_change",
            "reason": CROSS_VERSION_REASON,
        },
        "risk_change": risk_change,
        "metric_comparisons": comparisons,
        "metric_changes": changes,
        "incomplete_metric_comparisons": incomplete,
        "added_metrics": added_metrics,
        "removed_metrics": removed_metrics,
        "lost_semantics": lost_semantics,
        "unmapped_target_metrics": unmapped_target_metrics,
        "unmapped_source_metrics": lost_semantics,
        "conclusion": {
            "source_severity": source_severity,
            "target_severity": target_severity,
            "severity_changed": severity_changed,
            "approval_line": _approval_line_value(approval_line),
            "source_approval_required": source_approval,
            "target_approval_required": target_approval,
            "approval_crossed": approval_crossed,
        },
        "explanations": explanations,
    }


def _missing_item(item_id, status, other_role):
    return {
        "id": item_id,
        "status": status,
        "source": None,
        "target": None,
        "score_comparison": {
            "comparable": False,
            "source_score": None,
            "target_score": None,
            "raw_delta": None,
            "delta_meaning": "not_a_risk_change",
            "reason": CROSS_VERSION_REASON,
        },
        "risk_change": None,
        "metric_comparisons": [],
        "metric_changes": [],
        "incomplete_metric_comparisons": [],
        "added_metrics": [],
        "removed_metrics": [],
        "lost_semantics": [],
        "unmapped_target_metrics": [],
        "unmapped_source_metrics": [],
        "conclusion": {
            "source_severity": None,
            "target_severity": None,
            "severity_changed": None,
            "approval_line": None,
            "source_approval_required": None,
            "target_approval_required": None,
            "approval_crossed": None,
        },
        "explanations": [
            "No {0} report was supplied for this id; no migration comparison is possible.".format(
                other_role
            )
        ],
    }


def _summary(items):
    explained = [item for item in items if item["status"] == "explained"]
    changes = [item for item in explained if item["metric_changes"]]
    approval_unchanged = [
        item for item in changes if item["conclusion"]["approval_crossed"] is False
    ]
    added_codes = []
    removed_codes = []
    unmapped_target_codes = []
    lost_codes = []
    for item in explained:
        for entry in item["added_metrics"]:
            if entry["metric"] not in added_codes:
                added_codes.append(entry["metric"])
        for entry in item["removed_metrics"]:
            if entry["metric"] not in removed_codes:
                removed_codes.append(entry["metric"])
        for entry in item["unmapped_target_metrics"]:
            if entry["metric"] not in unmapped_target_codes:
                unmapped_target_codes.append(entry["metric"])
        for entry in item["lost_semantics"]:
            if entry["metric"] not in lost_codes:
                lost_codes.append(entry["metric"])

    return {
        "total": len(items),
        "explained": len(explained),
        "missing_source": sum(1 for item in items if item["status"] == "missing_source"),
        "missing_target": sum(1 for item in items if item["status"] == "missing_target"),
        "items_with_metric_changes": len(changes),
        "approval_line_crossings": sum(
            1 for item in explained if item["conclusion"]["approval_crossed"] is True
        ),
        "approval_unchanged_with_metric_changes": len(approval_unchanged),
        "scores_comparable": 0,
        "scores_incomparable": len(explained),
        "added_metric_codes": added_codes,
        "removed_metric_codes": removed_codes,
        "unmapped_target_metric_codes": unmapped_target_codes,
        "lost_semantic_codes": lost_codes,
    }


def explain_batch_migration(
    old_reports, new_reports, correspondences, approval_line=None, metric_correspondences=None
):
    """
    Explain a batch of CVSS3 reports migrated to CVSS4 reports.

    Args:
        old_reports: mapping of report id to CVSS3 object or vector string, or a list of
            ``(id, vector)`` pairs / ``{"id": ..., "vector": ...}`` mappings.
        new_reports: mapping of report id to CVSS4 object or vector string, or a list in the
            same shape as ``old_reports``.
        correspondences: explicit metric correspondences. Accepts ``MetricCorrespondence``
            objects, ``(source, target)`` pairs, ``(source, target, values)`` triples, a mapping
            such as ``{"C": "VC"}``, or mappings with ``source``/``target``/``values`` keys.
            There is no implicit default: omitted fields are reported as unmapped.
        approval_line: optional numeric score threshold or severity name used to decide whether
            approval is required. A mapping with ``score`` or ``severity`` is also accepted.
        metric_correspondences: alias for ``correspondences``.

    Returns:
        dict: a JSON-serializable batch explanation with per-item comparisons and a summary.

    The returned ``score_comparison.comparable`` is always false for CVSS3 to CVSS4 migration,
    including when the two numeric scores are exactly equal. ``risk_change`` is therefore
    ``None``; only explicit metric-level changes are reported.
    """
    if correspondences is None and metric_correspondences is not None:
        correspondences = metric_correspondences
    elif correspondences is not None and metric_correspondences is not None:
        raise CVSSMigrationError(
            "Specify either correspondences or metric_correspondences, not both"
        )

    correspondences = _coerce_correspondences(correspondences)
    old_by_id = _coerce_reports(old_reports, "source")
    new_by_id = _coerce_reports(new_reports, "target")

    item_ids = list(old_by_id)
    item_ids.extend(item_id for item_id in new_by_id if item_id not in old_by_id)

    items = []
    for item_id in item_ids:
        source = old_by_id.get(item_id)
        target = new_by_id.get(item_id)
        if source is None:
            items.append(_missing_item(item_id, "missing_source", "CVSS3"))
        elif target is None:
            items.append(_missing_item(item_id, "missing_target", "CVSS4"))
        else:
            items.append(_explain_item(item_id, source, target, correspondences, approval_line))

    added_in_schema = [
        metric for metric in CVSS4_METRIC_CODES if metric not in CVSS3_METRIC_CODE_SET
    ]
    removed_in_schema = [
        metric for metric in CVSS3_METRIC_CODES if metric not in CVSS4_METRIC_CODE_SET
    ]
    semantics_changed = [
        metric for metric in CVSS3_METRIC_CODES if _metric_semantics_changed(metric)
    ]

    return {
        "source_version": "3.x",
        "target_version": "4.0",
        "scores_comparable_across_versions": False,
        "correspondences": [item.as_dict() for item in correspondences],
        "schema_delta": {
            "added_metrics": added_in_schema,
            "removed_metrics": removed_in_schema,
            "semantics_changed_metrics": semantics_changed,
        },
        "items": items,
        "summary": _summary(items),
    }


class BatchMigration(object):
    """
    Reusable batch migration explainer with a fixed correspondence set and approval line.

    Example::

        migration = BatchMigration(
            correspondences=[("C", "VC"), ("I", "VI"), ("A", "VA")],
            approval_line=7.0,
        )
        report = migration.explain(old_reports, new_reports)
    """

    def __init__(self, correspondences, approval_line=None):
        self.correspondences = _coerce_correspondences(correspondences)
        self.approval_line = approval_line

    def explain(self, old_reports, new_reports):
        return explain_batch_migration(
            old_reports,
            new_reports,
            correspondences=self.correspondences,
            approval_line=self.approval_line,
        )


BatchMigrationExplainer = BatchMigration


def demo_batch_migration(approval_line=7.0):
    """
    Return a batch explanation containing the two migration cases from the documentation.

    Case 1: two numerically identical base scores (7.1) that remain incomparable because they
    come from different CVSS versions.

    Case 2: an explicitly mapped metric changes value, but both reports stay below the
    configured approval line, so the approval conclusion does not cross.
    """
    correspondences = [
        MetricCorrespondence("AV", "AV"),
        MetricCorrespondence("AC", "AC"),
        MetricCorrespondence("PR", "PR"),
        MetricCorrespondence("UI", "UI", values={"N": "N", "R": "P"}),
        MetricCorrespondence("C", "VC", values={"H": "H", "L": "L", "N": "N"}),
        MetricCorrespondence("I", "VI", values={"H": "H", "L": "L", "N": "N"}),
        MetricCorrespondence("A", "VA", values={"H": "H", "L": "L", "N": "N"}),
    ]

    old_reports = [
        {
            "id": "same-score-not-comparable",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        },
        {
            "id": "metric-change-no-approval-crossing",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        },
    ]
    new_reports = [
        {
            "id": "same-score-not-comparable",
            "vector": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N"),
        },
        {
            "id": "metric-change-no-approval-crossing",
            "vector": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"),
        },
    ]

    return explain_batch_migration(
        old_reports, new_reports, correspondences, approval_line=approval_line
    )
