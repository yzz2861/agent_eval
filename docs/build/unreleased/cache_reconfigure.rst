.. change::
    :tags: feature, cache

    Added online reconfiguration of the region-level default expiration
    policy through :meth:`.CacheRegion.reconfigure` (also available via
    :meth:`.CacheRegion.configure` and assigning
    :attr:`.CacheRegion.expiration_time`).  Cached values now persist the
    expiration policy and configuration generation under which they were
    published.  When the region default changes, both the retained policy of
    an existing value and the new default participate in deciding whether a
    request regenerates the value.  Explicit per-call policies, including
    those pinned by ``cache_on_arguments``, remain authoritative.

    Added :class:`.CacheValueStatus` and :meth:`.CacheRegion.get_value_status`
    so callers can distinguish natural expiration from manual region
    invalidation, including soft versus hard invalidation.  The cached-value
    metadata returned by :meth:`.CacheRegion.get_value_metadata` can also be
    annotated with this information.
