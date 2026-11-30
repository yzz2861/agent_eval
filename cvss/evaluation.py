"""Compatibility import for the offline partial-vector evaluation API."""

from .offline import (  # noqa: F401
    EvaluationBound,
    MissingMetricEvaluator,
    MissingMetricEvaluation,
    OfflineEvaluator,
    PartialVectorEvaluator,
    compute_score_bounds,
    evaluate,
    evaluate_bounds,
    evaluate_missing,
    evaluate_missing_metrics,
    evaluate_offline,
    evaluate_partial,
    evaluate_partial_vector,
    evaluate_vector,
    missing_metric_bounds,
    offline_evaluate,
    partial_score_bounds,
    score_bounds,
)
