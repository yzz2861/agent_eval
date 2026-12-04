"""Compatibility module for the multi-site cron confluence API.

The canonical implementation lives in :mod:`croniter.multisite`; this module
re-exports its public API so ``from croniter.multi_site import ...`` keeps
working for callers that use the underscore spelling.
"""

from .multisite import (
    BatchScheduler,
    CronMerger,
    LocatedOccurrence,
    MultiSiteCronMerger,
    MultiSiteConfluence,
    MultiSiteCronMerge,
    MultiSiteMerger,
    MultiSiteScheduler,
    OccurrenceNotFoundError,
    SiteConfig,
    SiteOccurrence,
    UnknownSiteError,
    UtcBatch,
    build_occurrence_id,
    collision_map,
    group_into_batches,
    merge_multi_site,
    merge_multi_site_crons,
    merge_sites,
    parse_occurrence_id,
)

__all__ = [
    "BatchScheduler",
    "CronMerger",
    "LocatedOccurrence",
    "MultiSiteCronMerger",
    "MultiSiteConfluence",
    "MultiSiteCronMerge",
    "MultiSiteMerger",
    "MultiSiteScheduler",
    "OccurrenceNotFoundError",
    "SiteConfig",
    "SiteOccurrence",
    "UnknownSiteError",
    "UtcBatch",
    "build_occurrence_id",
    "collision_map",
    "group_into_batches",
    "merge_multi_site",
    "merge_multi_site_crons",
    "merge_sites",
    "parse_occurrence_id",
]
