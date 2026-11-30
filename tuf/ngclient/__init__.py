# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient._internal.target_lookup import TargetLookupTrace
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.delegation import (
    DelegationBasis,
    DelegationEdge,
    DelegationRemovalAnalysis,
    DelegationRemovalReport,
    ReachedRole,
    TargetLookupResult,
    TargetRemovalResult,
    TargetsMetadataStore,
    analyze_delegation_removal,
    analyze_removal,
    analyze_role_removal,
    load_target_paths,
    report_to_json,
    simulate_delegation_removal,
)
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [
    "DelegationBasis",
    "DelegationEdge",
    "DelegationRemovalAnalysis",
    "DelegationRemovalReport",
    "FetcherInterface",
    "ReachedRole",
    "TargetFile",
    "TargetLookupResult",
    "TargetLookupTrace",
    "TargetRemovalResult",
    "TargetsMetadataStore",
    "Updater",
    "UpdaterConfig",
    "Urllib3Fetcher",
    "analyze_delegation_removal",
    "analyze_removal",
    "analyze_role_removal",
    "load_target_paths",
    "report_to_json",
    "simulate_delegation_removal",
]
