.. change::
    :tags: feature, proxy

    Added :class:`.ReadBudget` and the ``read_budget`` parameter to
    :meth:`.CacheRegion.get_multi` (along with
    :meth:`.CacheRegion.get_multi_budgeted` and the
    :class:`.BatchReadResult` return type) for cooperative read budgets
    on cache-region batch probes.  A proxy that splits keys into groups
    charges one budget unit for each group it actually reads; when the
    budget is exhausted the unprobed keys are handed back via
    :attr:`.ReadBudget.remaining_keys` (and
    :attr:`.BatchReadResult.remaining_keys`), while the hits already
    produced are preserved and the monitor count matches the real
    underlying reads.
