Add :class:`~.falcon.ResourceErrorStrategy` and :class:`~.falcon.ErrorSource`
for resource-level error conversion. Resources may now map exceptions, scoped
to the phase that raised them (such as media parsing or the responder), to
resource-specific :class:`~.falcon.HTTPError` categories. Unmatched exceptions
fall back to the global error handlers, and an optional reporter records each
match or fallback together with the request correlation identifier.
