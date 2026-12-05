.. change::
    :tags: feature, general

    Added generation commit tickets to :class:`.CacheRegion`. A ticket
    records the exact value generation sent to the backend, allowing a retry
    to determine whether an ambiguous write was not published, was
    published, or was superseded by a newer value.
