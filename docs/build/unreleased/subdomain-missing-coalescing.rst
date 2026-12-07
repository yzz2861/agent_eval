.. change::
    :tags: feature, cache

    Added ``dogpile.cache.missing`` with
    :class:`dogpile.cache.missing.SubdomainMissingCoordinator` and
    :class:`dogpile.cache.missing.MissingReason`.  Related keys in one
    subdomain share one cached probe, while each real key keeps its own
    explicit missing reason.  Dependency-directed wake invalidates only the
    real keys bound to a changed contract item, and exceptions from probes or
    creators propagate without being registered as business misses.
