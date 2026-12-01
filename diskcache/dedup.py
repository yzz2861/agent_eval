"""Explicit content-addressed deduplication for :class:`diskcache.Cache`.

Enable deduplication with either of::

    from diskcache import Cache
    cache = Cache(directory, dedup=True)

    from diskcache import DedupCache
    cache = DedupCache(directory)

    from diskcache import Cache, DedupDisk
    cache = Cache(directory, disk=DedupDisk)

Identical file-backed values (same decoding mode and same bytes) share one
blob on disk. Each Cache key keeps its own expiration, tag and metadata; a
reference-count table in ``cache.db`` drives blob lifetime across overwrite,
eviction, clear, rollback and concurrent first-writers.
"""

from .core import (
    BLOB_DIRECTORY,
    ContentDedupCache,
    ContentDedupDisk,
    DeduplicatingCache,
    DeduplicatingDisk,
    DedupCache,
    DedupDisk,
    content_digest,
    dedup_blob_filename,
    publish_content,
)

__all__ = [
    'BLOB_DIRECTORY',
    'ContentDedupCache',
    'ContentDedupDisk',
    'DeduplicatingCache',
    'DeduplicatingDisk',
    'DedupCache',
    'DedupDisk',
    'content_digest',
    'dedup_blob_filename',
    'publish_content',
]
