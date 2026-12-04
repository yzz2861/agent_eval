.. change::
    :tags: feature, core

    Added a per-call wait strategy to the dogpile lock and
    :meth:`.CacheRegion.get_or_create`.  Callers that find an expired
    value may now pass ``wait_strategy="wait"`` to block until the
    in-progress creation for the same key finishes and then return the
    newly created value, while the default ``"return_stale"``
    behavior is unchanged; a single creator per key is still elected.
    Waits may be customized and cancelled by configuring a
    :paramref:`.CacheRegion.wait_scheduler` callable, such as the one
    produced by the new :func:`dogpile.polling_wait_scheduler`
    function, together with a per-call ``cancel_event``; a
    cancelled wait raises :class:`dogpile.WaitCancelled`.  Both
    :class:`dogpile.Lock` and :class:`.CacheRegion` also accept an
    injectable ``time_fn`` clock.
