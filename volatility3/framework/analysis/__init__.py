"""Framework level analysis helpers for forensic backends.

This package hosts reusable, plugin-independent building blocks.  The
mappingaudit module combines VAD records, known module ranges and page
acquisition facts to classify executable mappings without ever promoting
unacquired pages to a hidden-code verdict.
"""

from volatility3.framework.analysis.mappingaudit import (
    MappingFinding,
    MappingRisk,
    ModuleRange,
    ProtectionFact,
    VadRecord,
    audit_mappings,
    review_findings,
)

__all__ = [
    "MappingFinding",
    "MappingRisk",
    "ModuleRange",
    "ProtectionFact",
    "VadRecord",
    "audit_mappings",
    "review_findings",
]
