"""
Computation certificates for CVSS 4.0 base-score calculations.

A certificate captures the macro-vector classification, the lookup-table rows
that were used, the severity distances, the interpolation inputs and the final
rounding.  :func:`validate_certificate` recomputes those steps from the
original vector using this module's own implementation.  It deliberately does
not import or call :class:`cvss.cvss4.CVSS4`, so validation is not a disguised
call to the scoring function.

The public API is intentionally small:

* ``CVSS4(vector).certificate()`` creates a JSON-serialisable certificate.
* ``validate_certificate(certificate, vector)`` returns a structured report.
* ``verify_certificate`` is an alias for ``validate_certificate``.
"""

from __future__ import unicode_literals

import math
from decimal import ROUND_HALF_UP
from decimal import Decimal as D

try:
    from collections import OrderedDict
except ImportError:
    # noinspection PyUnresolvedReferences
    from ordereddict import OrderedDict

from .constants4 import (
    CVSS_LOOKUP_GLOBAL,
    EPSILON,
    MAX_COMPOSED,
    MAX_SEVERITY,
    METRICS_MANDATORY,
    METRICS_VALUE_NAMES,
)
from .exceptions import CVSS4CertificateInvalid


CERTIFICATE_SCHEMA = "cvss4-calculation-certificate"
CERTIFICATE_VERSION = "1.0"
CVSS4_VERSION = "4.0"
CERTIFICATE_ALGORITHM = "macrovector-lookup-interpolation-v1"

# Metrics which are relevant to the base score, after modified metrics and
# explicit defaults have been resolved.  MSI/MSA are included because EQ4 uses
# them directly in the specification.
CERTIFICATE_METRICS = [
    "AV",
    "AC",
    "AT",
    "PR",
    "UI",
    "VC",
    "VI",
    "VA",
    "SC",
    "SI",
    "SA",
    "E",
    "CR",
    "IR",
    "AR",
    "MSI",
    "MSA",
]

IMPACT_METRICS = ["VC", "VI", "VA", "SC", "SI", "SA"]

# This order mirrors cvss.cvss4.CVSS4.compute_base_score().  It is kept here
# explicitly so a certificate records all distance inputs in a stable order.
DISTANCE_METRICS = [
    "AV",
    "PR",
    "UI",
    "AC",
    "AT",
    "VC",
    "VI",
    "VA",
    "SC",
    "SI",
    "SA",
    "CR",
    "IR",
    "AR",
]

DISTANCE_LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

_STEP_LABELS = {
    "schema": "certificate schema",
    "version": "certificate version",
    "cvss_version": "CVSS version identity",
    "algorithm": "certificate algorithm identity",
    "vector": "vector binding",
    "effective_metrics": "effective metric resolution",
    "zero_impact": "zero-impact classification",
    "early_exit": "zero-impact early exit",
    "macro_vector": "macro-vector classification",
    "lookup_table": "lookup-table access",
    "distance": "severity-distance evaluation",
    "interpolation": "interpolation",
    "rounding": "final rounding",
    "base_score": "final score",
    "severity": "severity classification",
}


class _MalformedVector(ValueError):
    pass


def _split_vector(vector):
    if not isinstance(vector, str):
        try:
            string_types = (str, unicode)  # noqa: F821 - Python 2 compatibility
        except NameError:
            string_types = (str,)
        if not isinstance(vector, string_types):
            raise _MalformedVector("CVSS4 vector must be a string")

    if vector == "":
        raise _MalformedVector("Malformed CVSS4 vector, vector is empty")
    if vector.endswith("/"):
        raise _MalformedVector('Malformed CVSS4 vector, trailing "/"')
    if not vector.startswith("CVSS:4.0/"):
        raise _MalformedVector(
            'Malformed CVSS4 vector "{0}" is missing mandatory prefix '
            "or uses unsupported CVSS version".format(vector)
        )
    return vector.split("/")[1:]


def _parse_vector(vector):
    metrics = OrderedDict()
    for field in _split_vector(vector):
        if field == "":
            raise _MalformedVector('Empty field in CVSS4 vector "{0}"'.format(vector))
        try:
            metric, value = field.split(":")
        except ValueError:
            raise _MalformedVector('Malformed CVSS4 field "{0}"'.format(field))
        if metric in metrics:
            raise _MalformedVector('Duplicate metric "{0}"'.format(metric))
        if metric not in METRICS_VALUE_NAMES:
            raise _MalformedVector('Invalid metric key in CVSS4 vector "{0}"'.format(field))
        if value not in METRICS_VALUE_NAMES[metric]:
            raise _MalformedVector('Invalid metric value in CVSS4 vector "{0}"'.format(field))
        metrics[metric] = value

    missing = [metric for metric in METRICS_MANDATORY if metric not in metrics]
    if missing:
        raise _MalformedVector('Missing mandatory metrics "{0}"'.format(", ".join(missing)))
    return metrics


def _add_missing_optional(metrics):
    metrics = OrderedDict(metrics)
    for abbreviation in [
        "MAV",
        "MAC",
        "MAT",
        "MPR",
        "MUI",
        "MVC",
        "MVI",
        "MVA",
        "MSC",
        "MSI",
        "MSA",
    ]:
        if abbreviation not in metrics or metrics[abbreviation] == "X":
            metrics[abbreviation] = metrics[abbreviation[1:]]
    for abbreviation in ["S", "AU", "R", "V", "RE", "U", "E", "CR", "IR", "AR"]:
        if abbreviation not in metrics:
            metrics[abbreviation] = "X"
    return metrics


def _m(metrics, metric):
    selected = metrics.get(metric)
    if metric == "E" and selected == "X":
        return "A"
    if metric == "CR" and selected == "X":
        return "H"
    if metric == "IR" and selected == "X":
        return "H"
    if metric == "AR" and selected == "X":
        return "H"
    if "M" + metric in metrics:
        modified_selected = metrics["M" + metric]
        if modified_selected != "X":
            return modified_selected
    return selected


def _effective_metrics(metrics):
    effective = OrderedDict()
    for metric in CERTIFICATE_METRICS:
        effective[metric] = _m(metrics, metric)
    return effective


def _macro_vector(metrics):
    eq1 = "None"
    eq2 = "None"
    eq3 = "None"
    eq4 = "None"
    eq5 = "None"
    eq6 = "None"

    if metrics["AV"] == "N" and metrics["PR"] == "N" and metrics["UI"] == "N":
        eq1 = "0"
    elif (
        (metrics["AV"] == "N" or metrics["PR"] == "N" or metrics["UI"] == "N")
        and not (metrics["AV"] == "N" and metrics["PR"] == "N" and metrics["UI"] == "N")
        and not metrics["AV"] == "P"
    ):
        eq1 = "1"
    elif metrics["AV"] == "P" or not (
        metrics["AV"] == "N" or metrics["PR"] == "N" or metrics["UI"] == "N"
    ):
        eq1 = "2"

    if metrics["AC"] == "L" and metrics["AT"] == "N":
        eq2 = "0"
    elif not (metrics["AC"] == "L" and metrics["AT"] == "N"):
        eq2 = "1"

    if metrics["VC"] == "H" and metrics["VI"] == "H":
        eq3 = "0"
    elif not (metrics["VC"] == "H" and metrics["VI"] == "H") and (
        metrics["VC"] == "H" or metrics["VI"] == "H" or metrics["VA"] == "H"
    ):
        eq3 = "1"
    elif not (metrics["VC"] == "H" or metrics["VI"] == "H" or metrics["VA"] == "H"):
        eq3 = "2"

    if metrics["MSI"] == "S" or metrics["MSA"] == "S":
        eq4 = "0"
    elif not (metrics["MSI"] == "S" or metrics["MSA"] == "S") and (
        metrics["SC"] == "H" or metrics["SI"] == "H" or metrics["SA"] == "H"
    ):
        eq4 = "1"
    elif not (metrics["MSI"] == "S" or metrics["MSA"] == "S") and not (
        metrics["SC"] == "H" or metrics["SI"] == "H" or metrics["SA"] == "H"
    ):
        eq4 = "2"

    if metrics["E"] == "A":
        eq5 = "0"
    elif metrics["E"] == "P":
        eq5 = "1"
    elif metrics["E"] == "U":
        eq5 = "2"

    if (
        (metrics["CR"] == "H" and metrics["VC"] == "H")
        or (metrics["IR"] == "H" and metrics["VI"] == "H")
        or (metrics["AR"] == "H" and metrics["VA"] == "H")
    ):
        eq6 = "0"
    elif not (
        (metrics["CR"] == "H" and metrics["VC"] == "H")
        or (metrics["IR"] == "H" and metrics["VI"] == "H")
        or (metrics["AR"] == "H" and metrics["VA"] == "H")
    ):
        eq6 = "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _extract_value_metric(metric, string):
    extracted_index = string.index(metric) + len(metric) + 1
    extracted = string[extracted_index:]
    if "/" in extracted:
        return extracted[: extracted.index("/")]
    return extracted


def _number_or_none(value):
    if isinstance(value, float) and math.isnan(value):
        return None
    return value


def _lookup_entry(key):
    if key in CVSS_LOOKUP_GLOBAL:
        return OrderedDict([("key", key), ("present", True), ("value", CVSS_LOOKUP_GLOBAL[key])])
    return OrderedDict([("key", key), ("present", False), ("value", None)])


def _lookup_or_nan(key):
    return CVSS_LOOKUP_GLOBAL.get(key, float("nan"))


def _join_macro(values):
    return "".join(str(value) for value in values)


def _next_lower_lookup(macro):
    eq1_val = int(macro[0])
    eq2_val = int(macro[1])
    eq3_val = int(macro[2])
    eq4_val = int(macro[3])
    eq5_val = int(macro[4])
    eq6_val = int(macro[5])

    eq1_key = _join_macro([eq1_val + 1, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val])
    eq2_key = _join_macro([eq1_val, eq2_val + 1, eq3_val, eq4_val, eq5_val, eq6_val])
    eq4_key = _join_macro([eq1_val, eq2_val, eq3_val, eq4_val + 1, eq5_val, eq6_val])
    eq5_key = _join_macro([eq1_val, eq2_val, eq3_val, eq4_val, eq5_val + 1, eq6_val])

    eq3eq6_branches = []
    if eq3_val == 1 and eq6_val == 1:
        key = _join_macro([eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val])
        eq3eq6_branches.append(_lookup_entry(key))
        eq3eq6_value = _lookup_or_nan(key)
    elif eq3_val == 0 and eq6_val == 1:
        key = _join_macro([eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val])
        eq3eq6_branches.append(_lookup_entry(key))
        eq3eq6_value = _lookup_or_nan(key)
    elif eq3_val == 1 and eq6_val == 0:
        key = _join_macro([eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1])
        eq3eq6_branches.append(_lookup_entry(key))
        eq3eq6_value = _lookup_or_nan(key)
    elif eq3_val == 0 and eq6_val == 0:
        left_key = _join_macro([eq1_val, eq2_val, eq3_val, eq4_val, eq5_val, eq6_val + 1])
        right_key = _join_macro([eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val])
        eq3eq6_branches.append(_lookup_entry(left_key))
        eq3eq6_branches.append(_lookup_entry(right_key))
        eq3eq6_value = max(_lookup_or_nan(left_key), _lookup_or_nan(right_key))
    else:
        key = _join_macro([eq1_val, eq2_val, eq3_val + 1, eq4_val, eq5_val, eq6_val + 1])
        eq3eq6_branches.append(_lookup_entry(key))
        eq3eq6_value = _lookup_or_nan(key)

    return OrderedDict(
        [
            ("eq1", _lookup_entry(eq1_key)),
            ("eq2", _lookup_entry(eq2_key)),
            (
                "eq3eq6",
                OrderedDict(
                    [
                        ("branches", eq3eq6_branches),
                        ("value", _number_or_none(eq3eq6_value)),
                    ]
                ),
            ),
            ("eq4", _lookup_entry(eq4_key)),
            ("eq5", _lookup_entry(eq5_key)),
        ]
    ), {
        "eq1": _lookup_or_nan(eq1_key),
        "eq2": _lookup_or_nan(eq2_key),
        "eq3eq6": eq3eq6_value,
        "eq4": _lookup_or_nan(eq4_key),
        "eq5": _lookup_or_nan(eq5_key),
    }


def _max_composed(macro):
    return OrderedDict(
        [
            ("eq1", list(MAX_COMPOSED["eq1"][macro[0]])),
            ("eq2", list(MAX_COMPOSED["eq2"][macro[1]])),
            ("eq3eq6", list(MAX_COMPOSED["eq3"][macro[2]][macro[5]])),
            ("eq4", list(MAX_COMPOSED["eq4"][macro[3]])),
            ("eq5", list(MAX_COMPOSED["eq5"][macro[4]])),
        ]
    )


def _max_vectors(composed):
    vectors = []
    for eq1_max in composed["eq1"]:
        for eq2_max in composed["eq2"]:
            for eq3_eq6_max in composed["eq3eq6"]:
                for eq4_max in composed["eq4"]:
                    for eq5_max in composed["eq5"]:
                        vectors.append(eq1_max + eq2_max + eq3_eq6_max + eq4_max + eq5_max)
    return vectors


def _evaluate_max_vectors(metrics, vectors):
    evaluations = []
    selected_index = None
    selected_vector = None
    selected_distances = None

    for index, max_vector in enumerate(vectors):
        distances = OrderedDict()
        negative_metrics = []
        for metric in DISTANCE_METRICS:
            distance = DISTANCE_LEVELS[metric][metrics[metric]] - DISTANCE_LEVELS[metric][
                _extract_value_metric(metric, max_vector)
            ]
            distances[metric] = distance
            if distance < 0:
                negative_metrics.append(metric)

        selected = selected_index is None and not negative_metrics
        if selected:
            selected_index = index
            selected_vector = max_vector
            selected_distances = distances

        evaluations.append(
            OrderedDict(
                [
                    ("index", index),
                    ("vector", max_vector),
                    ("distances", distances),
                    ("negative_metrics", negative_metrics),
                    ("selected", selected),
                ]
            )
        )
        if selected:
            break

    if selected_index is None:
        # Match the kernel's behaviour for the theoretical case where every
        # candidate has a negative distance: the last evaluated candidate is
        # the one whose distances are used.
        fallback = True
        selected_index = len(vectors) - 1
        selected_vector = vectors[-1]
        selected_distances = evaluations[-1]["distances"]
    else:
        fallback = False

    return evaluations, selected_index, selected_vector, selected_distances, fallback


def _severity_for_score(score):
    if score == 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def _final_rounding(value):
    return float(D(value + EPSILON).quantize(D("0.1"), rounding=ROUND_HALF_UP))


def build_expected_certificate(vector):
    """
    Recompute the complete certificate from *vector* without using CVSS4's
    scoring implementation.

    This function is used by the validator.  It is not part of the public API;
    callers should normally use :func:`validate_certificate`.
    """
    metrics = _add_missing_optional(_parse_vector(vector))
    effective = _effective_metrics(metrics)
    macro = _macro_vector(effective)

    certificate = OrderedDict()
    certificate["schema"] = CERTIFICATE_SCHEMA
    certificate["version"] = CERTIFICATE_VERSION
    certificate["cvss_version"] = CVSS4_VERSION
    certificate["algorithm"] = CERTIFICATE_ALGORITHM
    certificate["vector"] = vector
    certificate["effective_metrics"] = effective
    certificate["macro_vector"] = OrderedDict(
        [
            ("eq1", macro[0]),
            ("eq2", macro[1]),
            ("eq3", macro[2]),
            ("eq4", macro[3]),
            ("eq5", macro[4]),
            ("eq6", macro[5]),
            ("value", macro),
        ]
    )

    zero_impact = all(effective[metric] == "N" for metric in IMPACT_METRICS)
    certificate["zero_impact"] = zero_impact
    if zero_impact:
        certificate["early_exit"] = OrderedDict(
            [
                ("reason", "all_impact_metrics_none"),
                ("metrics", list(IMPACT_METRICS)),
            ]
        )
        certificate["lookup_table"] = None
        certificate["distance"] = None
        certificate["interpolation"] = None
        certificate["rounding"] = OrderedDict(
            [
                ("method", "early_exit"),
                ("value_before_clamp", 0.0),
                ("value_after_clamp", 0.0),
                ("epsilon", None),
                ("rounded_score", 0.0),
                ("base_score", 0.0),
            ]
        )
        certificate["base_score"] = 0.0
        certificate["severity"] = "None"
        return certificate

    certificate["early_exit"] = None
    current_value = CVSS_LOOKUP_GLOBAL[macro]
    next_lower_lookup, next_lower_scores = _next_lower_lookup(macro)
    certificate["lookup_table"] = OrderedDict(
        [
            (
                "current",
                OrderedDict([("key", macro), ("value", current_value)]),
            ),
            ("next_lower", next_lower_lookup),
        ]
    )

    composed = _max_composed(macro)
    vectors = _max_vectors(composed)
    evaluations, selected_index, selected_vector, selected_distances, fallback = (
        _evaluate_max_vectors(effective, vectors)
    )

    severity_eq1 = (
        selected_distances["AV"] + selected_distances["PR"] + selected_distances["UI"]
    )
    severity_eq2 = selected_distances["AC"] + selected_distances["AT"]
    severity_eq3eq6 = (
        selected_distances["VC"]
        + selected_distances["VI"]
        + selected_distances["VA"]
        + selected_distances["CR"]
        + selected_distances["IR"]
        + selected_distances["AR"]
    )
    severity_eq4 = (
        selected_distances["SC"] + selected_distances["SI"] + selected_distances["SA"]
    )

    certificate["distance"] = OrderedDict(
        [
            ("max_composed", composed),
            ("max_vectors", vectors),
            ("evaluations", evaluations),
            (
                "selected",
                OrderedDict(
                    [
                        ("index", selected_index),
                        ("vector", selected_vector),
                        ("distances", selected_distances),
                        ("fallback", fallback),
                    ]
                ),
            ),
            (
                "severity",
                OrderedDict(
                    [
                        ("eq1", severity_eq1),
                        ("eq2", severity_eq2),
                        ("eq3eq6", severity_eq3eq6),
                        ("eq4", severity_eq4),
                    ]
                ),
            ),
        ]
    )

    eq1_val = int(macro[0])
    eq2_val = int(macro[1])
    eq3_val = int(macro[2])
    eq4_val = int(macro[3])
    eq5_val = int(macro[4])
    eq6_val = int(macro[5])

    max_severity_table = OrderedDict(
        [
            ("eq1", MAX_SEVERITY["eq1"][eq1_val]),
            ("eq2", MAX_SEVERITY["eq2"][eq2_val]),
            ("eq3eq6", MAX_SEVERITY["eq3eq6"][eq3_val][eq6_val]),
            ("eq4", MAX_SEVERITY["eq4"][eq4_val]),
            ("eq5", MAX_SEVERITY["eq5"][eq5_val]),
        ]
    )
    step = 0.1
    max_severity = OrderedDict(
        (name, value * step) for name, value in max_severity_table.items()
    )

    available_distance = OrderedDict(
        [
            ("eq1", current_value - next_lower_scores["eq1"]),
            ("eq2", current_value - next_lower_scores["eq2"]),
            ("eq3eq6", current_value - next_lower_scores["eq3eq6"]),
            ("eq4", current_value - next_lower_scores["eq4"]),
            ("eq5", current_value - next_lower_scores["eq5"]),
        ]
    )

    percent_to_next = OrderedDict()
    normalized_severity = OrderedDict()
    severity_values = {
        "eq1": severity_eq1,
        "eq2": severity_eq2,
        "eq3eq6": severity_eq3eq6,
        "eq4": severity_eq4,
        "eq5": 0,
    }
    n_existing_lower = 0
    for name in ["eq1", "eq2", "eq3eq6", "eq4", "eq5"]:
        distance = available_distance[name]
        applicable = isinstance(distance, (float, int)) and distance >= 0
        if applicable:
            n_existing_lower += 1
            if name == "eq5":
                percent = 0
            else:
                percent = severity_values[name] / max_severity[name]
            percent_to_next[name] = percent
            normalized_severity[name] = distance * percent
        else:
            percent_to_next[name] = None
            normalized_severity[name] = None
        available_distance[name] = _number_or_none(distance)

    normalized_sum = 0
    for name in ["eq1", "eq2", "eq3eq6", "eq4", "eq5"]:
        normalized_sum += normalized_severity[name] or 0
    mean_distance = 0 if n_existing_lower == 0 else normalized_sum / n_existing_lower

    certificate["interpolation"] = OrderedDict(
        [
            ("step", step),
            ("max_severity_table", max_severity_table),
            ("max_severity", max_severity),
            ("available_distance", available_distance),
            ("percent_to_next", percent_to_next),
            ("normalized_severity", normalized_severity),
            ("n_existing_lower", n_existing_lower),
            ("mean_distance", mean_distance),
        ]
    )

    value_before_clamp = current_value - mean_distance
    value_after_clamp = max(0.0, value_before_clamp)
    value_after_clamp = min(10.0, value_after_clamp)
    rounded_score = _final_rounding(value_after_clamp)

    certificate["rounding"] = OrderedDict(
        [
            ("method", "round_half_up_0.1"),
            ("value_before_clamp", value_before_clamp),
            ("value_after_clamp", value_after_clamp),
            ("epsilon", EPSILON),
            ("rounded_score", rounded_score),
            ("base_score", rounded_score),
        ]
    )
    certificate["base_score"] = rounded_score
    certificate["severity"] = _severity_for_score(rounded_score)
    return certificate


def _step_for_path(path):
    root = path.split(".", 1)[0].split("[", 1)[0]
    return _STEP_LABELS.get(root, "certificate field")


def _display(value):
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "list of {0} item(s)".format(len(value))
    return repr(value)


def _values_equal(expected, actual):
    if isinstance(expected, bool) or isinstance(actual, bool):
        return type(expected) is type(actual) and expected == actual
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        if isinstance(expected, float) and math.isnan(expected):
            return isinstance(actual, float) and math.isnan(actual)
        if isinstance(actual, float) and math.isnan(actual):
            return False
        difference = abs(expected - actual)
        tolerance = max(1e-12, 1e-12 * max(abs(expected), abs(actual)))
        return difference <= tolerance
    return expected == actual


def _error(path, expected, actual, kind):
    step = _step_for_path(path)
    if kind == "missing":
        message = "{0} field is missing at {1} (expected {2})".format(
            step, path, _display(expected)
        )
    elif kind == "unexpected":
        message = "{0} has an unexpected field at {1} (value {2})".format(
            step, path, _display(actual)
        )
    elif kind == "type":
        message = "{0} type mismatch at {1}: expected {2}, found {3}".format(
            step, path, _display(expected), _display(actual)
        )
    else:
        message = "{0} mismatch at {1}: expected {2}, found {3}".format(
            step, path, _display(expected), _display(actual)
        )
    return OrderedDict(
        [
            ("path", path),
            ("step", step),
            ("kind", kind),
            (
                "expected",
                expected if not isinstance(expected, (dict, list)) else _display(expected),
            ),
            ("actual", actual if not isinstance(actual, (dict, list)) else _display(actual)),
            ("message", message),
        ]
    )


def _diff(path, expected, actual, errors, counter):
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            errors.append(_error(path, expected, actual, "type"))
            return
        for key in expected:
            child_path = "{0}.{1}".format(path, key) if path else key
            if key not in actual:
                errors.append(_error(child_path, expected[key], None, "missing"))
            else:
                _diff(child_path, expected[key], actual[key], errors, counter)
        return

    if isinstance(expected, list):
        if not isinstance(actual, list):
            errors.append(_error(path, expected, actual, "type"))
            return
        common = min(len(expected), len(actual))
        for index in range(common):
            _diff("{0}[{1}]".format(path, index), expected[index], actual[index], errors, counter)
        if len(actual) < len(expected):
            for index in range(common, len(expected)):
                errors.append(
                    _error("{0}[{1}]".format(path, index), expected[index], None, "missing")
                )
        elif len(actual) > len(expected):
            for index in range(common, len(actual)):
                errors.append(
                    _error("{0}[{1}]".format(path, index), None, actual[index], "unexpected")
                )
        return

    counter[0] += 1
    if not _values_equal(expected, actual):
        kind = "mismatch"
        if type(expected) is not type(actual) and not (
            isinstance(expected, (int, float)) and isinstance(actual, (int, float))
        ):
            kind = "type"
        errors.append(_error(path, expected, actual, kind))


def validate_certificate(certificate, vector, raise_on_error=False):
    """
    Validate a CVSS4 calculation certificate against the original vector.

    Args:
        certificate (dict): certificate produced by ``CVSS4.certificate()``.
        vector (str): original CVSS4 vector string that the certificate binds to.
        raise_on_error (bool): when true, raise ``CVSS4CertificateInvalid``
            instead of only returning an invalid report.

    Returns:
        dict: report with ``valid``, ``errors`` and per-step diagnostic paths.
    """
    errors = []
    checked = [0]
    expected = None

    if not isinstance(certificate, dict):
        errors.append(_error("certificate", expected, certificate, "type"))
    else:
        try:
            expected = build_expected_certificate(vector)
        except Exception as exc:  # pragma: no cover - exercised by malformed vectors
            errors.append(
                OrderedDict(
                    [
                        ("path", "vector"),
                        ("step", "vector parsing"),
                        ("kind", "invalid_vector"),
                        ("expected", "a valid CVSS:4.0 vector"),
                        ("actual", str(exc)),
                        ("message", "vector could not be parsed: {0}".format(exc)),
                    ]
                )
            )
        if expected is not None:
            _diff("", expected, certificate, errors, checked)

    valid = not errors
    report = OrderedDict(
        [
            ("valid", valid),
            ("is_valid", valid),
            (
                "certificate_schema",
                certificate.get("schema") if isinstance(certificate, dict) else None,
            ),
            (
                "certificate_version",
                certificate.get("version") if isinstance(certificate, dict) else None,
            ),
            ("expected_base_score", expected.get("base_score") if expected else None),
            (
                "actual_base_score",
                certificate.get("base_score") if isinstance(certificate, dict) else None,
            ),
            ("checked_fields", checked[0]),
            ("error_count", len(errors)),
            ("errors", errors),
        ]
    )
    if raise_on_error and not valid:
        raise CVSS4CertificateInvalid(report)
    return report


verify_certificate = validate_certificate
