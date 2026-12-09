class Empty(Exception):
    """Exception raised when an operation is attempted on an empty queue."""
    pass


class Full(Exception):
    """Exception raised when an attempt is made to add an item to a full
       container."""
    pass


class StaleTokenError(Exception):
    """Exception raised when a claim token is no longer valid.

    A claim token becomes stale when the lease on a task expired (or was
    released) and the task has been reclaimed by another consumer, or when
    the task has already been finalized.  This is intentionally an
    exception (and not a ``None`` return) so a late submission with an old
    claim credential is distinguishable from an unknown item.
    """
    pass
