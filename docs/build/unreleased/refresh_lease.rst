.. change::
    :tags: feature, cache

    Added explicitly releasable, fenced refresh leases for
    :paramref:`.CacheRegion.async_creation_runner`.  A worker that is still
    computing after its lease has expired can no longer overwrite a value
    produced by a newer worker; the rejected write exposes a reason via
    :attr:`.RefreshWriteResult.reason` and
    :meth:`.CacheRegion.refresh_lease_rejection`.  Lease expiration is
    independent of cached-value freshness, so the previous value remains
    readable according to its own creation time.  Leases are acquired with
    :meth:`.CacheRegion.acquire_refresh_lease`, may be renewed with
    :meth:`.RefreshLease.renew`, taken over after expiration, and explicitly
    returned with :meth:`.RefreshLease.release`.
