# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Repository-maintainer helpers for delegation removal analysis."""

from tuf.ngclient.delegation import (
    DelegationBasis,
    DelegationEdge,
    DelegationRemovalAnalysis,
    DelegationRemovalReport,
    ReachedRole,
    TargetLookupResult,
    TargetLookupTrace,
    TargetRemovalResult,
    TargetsMetadataStore,
    analyze_delegation_removal,
    analyze_removal,
    analyze_role_removal,
    load_target_paths,
    report_to_json,
    simulate_delegation_removal,
)

__all__ = [
    "DelegationBasis",
    "DelegationEdge",
    "DelegationRemovalAnalysis",
    "DelegationRemovalReport",
    "ReachedRole",
    "TargetLookupResult",
    "TargetLookupTrace",
    "TargetRemovalResult",
    "TargetsMetadataStore",
    "analyze_delegation_removal",
    "analyze_removal",
    "analyze_role_removal",
    "load_target_paths",
    "report_to_json",
    "simulate_delegation_removal",
]
