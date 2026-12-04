.. change::
    :tags: feature, cache

    Added a staged-preview API to :class:`.CacheRegion`:
    :meth:`.CacheRegion.stage` stores a preview value behind an optional
    acceptance token and returns a :class:`.StagedValue` handle,
    :meth:`.CacheRegion.get_staged` lets the originating request read the
    preview, and :meth:`.CacheRegion.confirm` promotes the preview into
    the public cache after the local validation receipt arrives.

    Ordinary :meth:`.CacheRegion.get` consumers continue to read only the
    confirmed cache.  Confirmation is fenced by the token and the
    per-key staging generation, so a late receipt for an older preview
    after a competing creator staged a newer one is rejected.  Pending
    staging is also cleared by :meth:`.CacheRegion.invalidate` and
    :meth:`.CacheRegion.delete` / :meth:`.CacheRegion.delete_multi`, and
    confirmation re-checks the region invalidation timestamp.
