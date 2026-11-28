"""Compatibility exports for source watermark and completeness tracking."""

from sigma.matching.completeness import (
    CompletenessAssessment,
    CompletenessTracker,
    CorrelationAssessment,
    OutageInterval,
    SourceStatus,
)

__all__ = [
    "CompletenessAssessment",
    "CompletenessTracker",
    "CorrelationAssessment",
    "OutageInterval",
    "SourceStatus",
]
