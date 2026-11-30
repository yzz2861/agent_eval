"""
Offline evaluation of CVSS vectors with explicitly missing metrics.

The regular :class:`cvss.CVSS2`, :class:`cvss.CVSS3`, and :class:`cvss.CVSS4`
constructors intentionally require a complete base vector.  Incoming vendor data
is not always complete, though.  This module provides a separate entry point
which enumerates the caller-approved completions of a partial vector, computes
their scores, and returns the minimum and maximum together with a complete
vector for each bound.  A missing metric is never silently interpreted as its
lowest-impact value.
"""

from __future__ import unicode_literals

import copy
from itertools import product

from .constants2 import (
    METRICS_ABBREVIATIONS as METRICS_ORDER_2,
    METRICS_MANDATORY as METRICS_MANDATORY_2,
    METRICS_VALUES as METRICS_VALUES_2,
)
from .constants3 import (
    METRICS_ABBREVIATIONS as METRICS_ORDER_3,
    METRICS_MANDATORY as METRICS_MANDATORY_3,
    METRICS_VALUES as METRICS_VALUES_3,
)
from .constants4 import (
    METRICS_ABBREVIATIONS as METRICS_ORDER_4,
    METRICS_MANDATORY as METRICS_MANDATORY_4,
    METRICS_VALUE_NAMES as METRICS_VALUES_4,
)
from .cvss2 import CVSS2
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import (
    CVSS2MalformedError,
    CVSS3MalformedError,
    CVSS4MalformedError,
    CVSSError,
)


class _AttributeDict(dict):
    """Dictionary whose keys can also be read as attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class EvaluationBound(_AttributeDict):
    """One side (minimum or maximum) of a partial-vector evaluation."""

    def __init__(self, score, scores, severity, severities, vector, metrics):
        super(EvaluationBound, self).__init__(
            score=score,
            scores=scores,
            severity=severity,
            severities=severities,
            vector=vector,
            metrics=metrics,
        )


class MissingMetricEvaluation(_AttributeDict):
    """Result returned by :func:`evaluate_missing`.

    ``minimum`` and ``maximum`` are :class:`EvaluationBound` instances when at
    least one legal completion exists.  If there is no legal completion, both
    are ``None`` and ``empty`` is ``True``; this is an ordinary result rather
    than an exception so callers can distinguish "not acceptable from the
    supplied choices" from malformed input.
    """

    def __init__(
        self,
        vector,
        version,
        missing_metrics,
        minimum=None,
        maximum=None,
        combination_count=0,
        reason=None,
        bounds=None,
        min_scores=None,
        max_scores=None,
    ):
        empty = minimum is None or maximum is None
        version_string = "2.0" if version == 2 else str(version)
        if min_scores is None and minimum is not None:
            min_scores = minimum.scores
        if max_scores is None and maximum is not None:
            max_scores = maximum.scores
        super(MissingMetricEvaluation, self).__init__(
            vector=vector,
            version=version,
            version_string=version_string,
            cvss_version=version_string,
            missing_metrics=list(missing_metrics),
            missing=list(missing_metrics),
            empty=empty,
            valid=not empty,
            no_valid_combinations=empty,
            combination_count=combination_count,
            valid_combinations=combination_count,
            minimum=minimum,
            maximum=maximum,
            min=minimum,
            max=maximum,
            min_score=None if minimum is None else minimum.score,
            max_score=None if maximum is None else maximum.score,
            min_scores=min_scores,
            max_scores=max_scores,
            min_severity=None if minimum is None else minimum.severity,
            max_severity=None if maximum is None else maximum.severity,
            min_vector=None if minimum is None else minimum.vector,
            max_vector=None if maximum is None else maximum.vector,
            reason=reason,
            bounds=bounds,
            score_bounds=bounds,
        )

    @property
    def ok(self):
        return not self.empty

    def as_dict(self):
        """Return a plain, recursively converted dictionary."""

        def plain(value):
            if isinstance(value, dict):
                return dict((key, plain(item)) for key, item in value.items())
            if isinstance(value, tuple):
                return tuple(plain(item) for item in value)
            if isinstance(value, list):
                return [plain(item) for item in value]
            return value

        return plain(self)


class OfflineEvaluator(object):
    """Small reusable wrapper around :func:`evaluate_missing`."""

    def __init__(self, version=None, allowed=None):
        self.version = version
        self.allowed = allowed

    def evaluate(self, vector, allowed=None, version=None):
        if allowed is None:
            allowed = self.allowed
        if version is None:
            version = self.version
        return evaluate_missing(vector, allowed=allowed, version=version)

    __call__ = evaluate


MissingMetricEvaluator = OfflineEvaluator
PartialVectorEvaluator = OfflineEvaluator


class _VersionSpec(object):
    def __init__(self, version, metrics_order, mandatory, values, prefix, cvss_class, malformed):
        self.version = version
        self.metrics_order = list(metrics_order)
        self.mandatory = list(mandatory)
        self.values = values
        self.prefix = prefix
        self.cvss_class = cvss_class
        self.malformed = malformed

    def labels(self):
        return list(self.metrics_order)

    def allowed_values(self, metric):
        return list(self.values[metric].keys())

    def vector_from_metrics(self, metrics):
        fields = []
        for metric in self.metrics_order:
            if metric in metrics:
                fields.append("{0}:{1}".format(metric, metrics[metric]))
        body = "/".join(fields)
        if self.prefix is None:
            return body
        return self.prefix + body


_SPECS = {
    2: _VersionSpec(
        2, METRICS_ORDER_2, METRICS_MANDATORY_2, METRICS_VALUES_2, None, CVSS2, CVSS2MalformedError
    ),
    3.0: _VersionSpec(
        3.0,
        METRICS_ORDER_3,
        METRICS_MANDATORY_3,
        METRICS_VALUES_3,
        "CVSS:3.0/",
        CVSS3,
        CVSS3MalformedError,
    ),
    3.1: _VersionSpec(
        3.1,
        METRICS_ORDER_3,
        METRICS_MANDATORY_3,
        METRICS_VALUES_3,
        "CVSS:3.1/",
        CVSS3,
        CVSS3MalformedError,
    ),
    4.0: _VersionSpec(
        4.0,
        METRICS_ORDER_4,
        METRICS_MANDATORY_4,
        METRICS_VALUES_4,
        "CVSS:4.0/",
        CVSS4,
        CVSS4MalformedError,
    ),
}


def _version_from_vector(vector):
    if vector.startswith("CVSS:3.0/"):
        return 3.0
    if vector.startswith("CVSS:3.1/"):
        return 3.1
    if vector.startswith("CVSS:4.0/"):
        return 4.0
    return None


def _normalize_version(version, vector):
    vector_version = _version_from_vector(vector)
    if version is None:
        return vector_version if vector_version is not None else 2

    original = version
    generic_three = False
    if isinstance(version, str):
        version = version.strip()
        if version.upper().startswith("CVSS:"):
            version = version.split(":", 1)[1]
        generic_three = version == "3"
    elif isinstance(version, int) and version == 3:
        generic_three = True
    try:
        version = float(version)
    except (TypeError, ValueError):
        raise CVSSError('Unknown CVSS version: "{0}"'.format(original))

    if version == 2.0:
        return 2
    if version == 4.0:
        return 4.0
    if version == 3.0:
        if generic_three and vector_version in (3.0, 3.1):
            return vector_version
        return 3.0
    if version == 3.1:
        return 3.1
    raise CVSSError('Unknown CVSS version: "{0}"'.format(original))


def _parse_partial(vector, spec):
    """Validate a vector without requiring all mandatory metrics to be present."""
    if spec.version == 2:
        parsed = CVSS2.__new__(CVSS2)
        parsed.vector = vector
        parsed.metrics = {}
        parsed.parse_vector()
        return copy.copy(parsed.metrics)

    if spec.version in (3.0, 3.1):
        parsed = CVSS3.__new__(CVSS3)
        parsed.vector = vector
        parsed.minor_version = None
        parsed.metrics = {}
        parsed.parse_vector()
        expected_minor = 0 if spec.version == 3.0 else 1
        if parsed.minor_version != expected_minor:
            raise CVSS3MalformedError(
                'CVSS3 vector "{0}" does not match requested version {1}'.format(
                    vector, spec.version
                )
            )
        return copy.copy(parsed.metrics)

    parsed = CVSS4.__new__(CVSS4)
    parsed.vector = vector
    parsed.metrics = {}
    parsed.parse_vector()
    return copy.copy(parsed.metrics)


def _value_list(value):
    if isinstance(value, str):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _normalize_restrictions(allowed, spec):
    restrictions = {}
    for metric, values in allowed.items():
        if metric not in spec.values:
            raise CVSSError(
                'Unknown metric "{0}" for CVSS version {1}'.format(metric, spec.version)
            )
        normalized = []
        for value in _value_list(values):
            if value not in spec.values[metric]:
                raise CVSSError(
                    'Unknown value "{0}" for metric "{1}" in CVSS version {2}'.format(
                        value, metric, spec.version
                    )
                )
            if value not in normalized:
                normalized.append(value)
        restrictions[metric] = normalized
    return restrictions


def _completion_metrics(parsed, restrictions, spec):
    """Yield metric dictionaries satisfying parsed values and restrictions."""
    if isinstance(restrictions, (list, tuple, set)):
        for item in restrictions:
            for metrics in _completion_metrics(parsed, item, spec):
                yield metrics
        return

    if not isinstance(restrictions, dict):
        raise CVSSError("Allowed combinations must be a mapping or a sequence of mappings")

    for metric, allowed_values in restrictions.items():
        if metric in parsed and parsed[metric] not in allowed_values:
            return

    choose = []
    for metric in spec.metrics_order:
        if metric in parsed:
            continue
        if metric in spec.mandatory or metric in restrictions:
            choose.append(metric)

    choices = []
    for metric in choose:
        values = restrictions.get(metric, spec.allowed_values(metric))
        if not values:
            return
        choices.append(values)

    for selected in product(*choices):
        metrics = copy.copy(parsed)
        metrics.update(dict(zip(choose, selected)))
        yield metrics


def _allowed_restrictions(allowed, spec):
    """Normalize the public ``allowed`` argument into restriction mappings."""
    if allowed is None:
        return [{}]

    if isinstance(allowed, dict):
        if not allowed:
            return []
        return [_normalize_restrictions(allowed, spec)]

    if isinstance(allowed, str):
        allowed = [allowed]

    try:
        items = list(allowed)
    except TypeError:
        raise CVSSError("Allowed combinations must be a mapping or a sequence of mappings")

    if not items:
        return []

    restrictions = []
    for item in items:
        if isinstance(item, dict):
            restrictions.append(_normalize_restrictions(item, spec))
        elif isinstance(item, str):
            restrictions.append(_normalize_restrictions(_parse_partial(item, spec), spec))
        else:
            raise CVSSError(
                "Allowed combinations must contain vectors or metric mappings"
            )
    return restrictions


def _bound(cvss_object):
    scores = cvss_object.scores()
    severities = cvss_object.severities()
    metrics = copy.copy(getattr(cvss_object, "metrics", {}))
    return EvaluationBound(
        score=scores[0],
        scores=scores,
        severity=severities[0],
        severities=severities,
        vector=cvss_object.clean_vector(),
        metrics=metrics,
    )


def _component_bound(bound, index):
    return EvaluationBound(
        score=bound.scores[index],
        scores=bound.scores,
        severity=bound.severities[index],
        severities=bound.severities,
        vector=bound.vector,
        metrics=bound.metrics,
    )


def _complete_result(vector, version, cvss_object):
    bound = _bound(cvss_object)
    bounds = {}
    for index, label in enumerate(("base", "temporal", "environmental")):
        if index < len(bound.scores) and bound.scores[index] is not None:
            component = _component_bound(bound, index)
            bounds[label] = {"minimum": component, "maximum": component}
    min_scores = tuple(
        bounds[label]["minimum"].score if label in bounds else None
        for label in ("base", "temporal", "environmental")
    )
    max_scores = tuple(
        bounds[label]["maximum"].score if label in bounds else None
        for label in ("base", "temporal", "environmental")
    )
    return MissingMetricEvaluation(
        vector=vector,
        version=version,
        missing_metrics=[],
        minimum=bound,
        maximum=bound,
        combination_count=1,
        bounds=bounds,
        min_scores=min_scores,
        max_scores=max_scores,
    )


def evaluate_missing(vector, allowed=None, version=None, **kwargs):
    """Evaluate the score range of a CVSS vector with missing metrics.

    This is an offline evaluation helper: it does not modify or relax the
    regular CVSS constructors.  Complete vectors are handed to the normal
    constructor and therefore retain the historical validation and exception
    behaviour.  Partial vectors are validated field by field, then all legal
    completions are enumerated and scored.

    Args:
        vector (str): A complete or partial CVSS2/3/4 vector.
        allowed (dict or sequence): Caller-approved completions.  A mapping
            restricts metric abbreviations to one or more values.  A sequence
            contains one mapping (or vector string) per allowed combination.
            ``None`` means every specification value is allowed for a missing
            metric.  An empty sequence explicitly means no combination is
            acceptable.  A metric omitted from the mapping is unrestricted.
        version: CVSS version (``2``, ``3.0``, ``3.1``, or ``4.0``).  It may
            also be inferred from the vector prefix; bare CVSS2 vectors default
            to version 2.
        **kwargs: Compatibility aliases for ``allowed`` and ``version``.

    Returns:
        MissingMetricEvaluation: Structured result.  ``empty`` is true when no
        legal completion exists.  Otherwise ``minimum`` and ``maximum`` each
        contain a score and a complete vector that can be passed back to the
        matching CVSS constructor.

    Raises:
        CVSSError: For an unknown version, invalid allowed metric/value, or a
            malformed (as opposed to merely incomplete) vector.  Version
            specific malformed exceptions are preserved.
    """
    declared_missing = None
    for key in ("missing_metrics", "missing"):
        if key in kwargs:
            declared_missing = kwargs.pop(key)
            break

    if allowed is None:
        for key in (
            "allowed_combinations",
            "combinations",
            "allowed_values",
            "metric_values",
            "allowed_metrics",
        ):
            if key in kwargs:
                allowed = kwargs.pop(key)
                break
    if version is None:
        for key in ("cvss_version", "spec_version"):
            if key in kwargs:
                version = kwargs.pop(key)
                break
    if kwargs:
        raise TypeError("Unexpected keyword argument(s): {0}".format(", ".join(sorted(kwargs))))

    # Also accept the (vector, version, allowed) positional ordering.
    def looks_like_version(value):
        if isinstance(value, (int, float)):
            return True
        if isinstance(value, str):
            value = value.strip().upper()
            if value.startswith("CVSS:"):
                value = value.split(":", 1)[1]
            return value in ("2", "2.0", "3", "3.0", "3.1", "4", "4.0")
        return False

    if looks_like_version(allowed) and not looks_like_version(version):
        allowed, version = version, allowed

    normalized_version = _normalize_version(version, vector)
    spec = _SPECS[normalized_version]
    parsed = _parse_partial(vector, spec)

    missing = [metric for metric in spec.mandatory if metric not in parsed]
    if declared_missing is not None:
        if isinstance(declared_missing, str):
            declared_missing = [declared_missing]
        declared_missing = list(declared_missing)
        for metric in declared_missing:
            if metric not in spec.values:
                raise CVSSError(
                    'Unknown missing metric "{0}" for CVSS version {1}'.format(
                        metric, normalized_version
                    )
                )
        for metric in declared_missing:
            if metric not in missing:
                missing.append(metric)
    if not missing:
        # Complete input deliberately keeps the old constructor validation path.
        return _complete_result(vector, normalized_version, spec.cvss_class(vector))

    restriction_sets = _allowed_restrictions(allowed, spec)
    if not restriction_sets:
        return MissingMetricEvaluation(
            vector=vector,
            version=normalized_version,
            missing_metrics=missing,
            reason="No caller-approved combination exists",
        )

    if declared_missing:
        for restrictions in restriction_sets:
            for metric in declared_missing:
                if metric not in parsed and metric not in restrictions:
                    restrictions[metric] = spec.allowed_values(metric)

    best_min = None
    best_max = None
    component_min = {}
    component_max = {}
    seen = set()
    count = 0

    for restrictions in restriction_sets:
        for metrics in _completion_metrics(parsed, restrictions, spec):
            completed_vector = spec.vector_from_metrics(metrics)
            if completed_vector in seen:
                continue
            seen.add(completed_vector)
            cvss_object = spec.cvss_class(completed_vector)
            bound = _bound(cvss_object)
            count += 1

            if best_min is None or bound.score < best_min.score or (
                bound.score == best_min.score and bound.vector < best_min.vector
            ):
                best_min = bound
            if best_max is None or bound.score > best_max.score or (
                bound.score == best_max.score and bound.vector < best_max.vector
            ):
                best_max = bound

            for index, score in enumerate(bound.scores):
                if score is None:
                    continue
                component_bound = _component_bound(bound, index)
                current_min = component_min.get(index)
                current_max = component_max.get(index)
                if current_min is None or score < current_min.score or (
                    score == current_min.score and component_bound.vector < current_min.vector
                ):
                    component_min[index] = component_bound
                if current_max is None or score > current_max.score or (
                    score == current_max.score and component_bound.vector < current_max.vector
                ):
                    component_max[index] = component_bound

    if count == 0:
        return MissingMetricEvaluation(
            vector=vector,
            version=normalized_version,
            missing_metrics=missing,
            reason="No legal completion satisfies the supplied vector and allowed values",
        )

    bounds = {}
    for index, label in enumerate(("base", "temporal", "environmental")):
        if index in component_min:
            bounds[label] = {
                "minimum": component_min[index],
                "maximum": component_max[index],
            }

    min_scores = tuple(
        bounds[label]["minimum"].score if label in bounds else None
        for label in ("base", "temporal", "environmental")
    )
    max_scores = tuple(
        bounds[label]["maximum"].score if label in bounds else None
        for label in ("base", "temporal", "environmental")
    )

    return MissingMetricEvaluation(
        vector=vector,
        version=normalized_version,
        missing_metrics=missing,
        minimum=best_min,
        maximum=best_max,
        combination_count=count,
        bounds=bounds,
        min_scores=min_scores,
        max_scores=max_scores,
    )


# Natural spellings used by different callers.
evaluate_missing_metrics = evaluate_missing
evaluate = evaluate_missing
evaluate_vector = evaluate_missing
evaluate_bounds = evaluate_missing
evaluate_partial = evaluate_missing
evaluate_partial_vector = evaluate_missing
evaluate_offline = evaluate_missing
offline_evaluate = evaluate_missing
missing_metric_bounds = evaluate_missing
partial_score_bounds = evaluate_missing
score_bounds = evaluate_missing
compute_score_bounds = evaluate_missing
