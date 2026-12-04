.. change::
    :tags: feature, cache

    Added :class:`.CompositeRegion`, an explicit two-tier cache region
    that composes a process-local region (for example
    ``dogpile.cache.memory``) with a shared backing region (for example
    ``dogpile.cache.dbm`` on a shared file).  The composite provides
    version-aware backfill that never lets a stale snapshot overwrite
    a newer entry, pass-through invalidation and deletion to both
    tiers, creator locking at a single configurable layer (defaulting
    to the shared backing tier), and a configurable stale-value rule
    for temporary backing read failures (``stale_policy="stale"`` with
    optional ``stale_max_age``).  The ``make_composite_region`` factory
    and the ``CompositeCacheRegion`` / ``TwoLevelCacheRegion`` aliases
    are exported from ``dogpile.cache``.
