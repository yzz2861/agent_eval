.. change::
    :tags: feature, region

    Added explicit creator version binding to the multi-key generation
    path.  :meth:`.CacheRegion.get_or_create_multi` now accepts a
    ``creator_version`` parameter which is bound to the metadata of each
    newly generated value, and the new
    :meth:`.CacheRegion.get_multi_generation_source` method reports, for
    each key, which creator version generated the cached value,
    distinguishing values taken over by the requested definition from
    values still being written by an older generator.  Cached values from
    other versions remain reusable by normal reads.
