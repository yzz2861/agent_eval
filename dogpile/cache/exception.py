"""Exception classes for dogpile.cache."""


class DogpileCacheException(Exception):
    """Base Exception for dogpile.cache exceptions to inherit from."""


class RegionAlreadyConfigured(DogpileCacheException):
    """CacheRegion instance is already configured."""


class RegionNotConfigured(DogpileCacheException):
    """CacheRegion instance has not been configured."""


class ValidationError(DogpileCacheException):
    """Error validating a value or option."""


class PluginNotFound(DogpileCacheException):
    """The specified plugin could not be found.

    .. versionadded:: 0.6.4

    """


class RefreshLeaseRejected(DogpileCacheException):
    """Base exception for a rejected refresh lease operation.

    A refresh lease is a fenced write credential.  Once it has expired,
    was released, or a newer worker has taken it over, the lease may no
    longer write a value back to the cache.

    .. versionadded:: 1.5.2

    """

    def __init__(
        self,
        reason: str,
        *,
        key: object | None = None,
        generation: int | None = None,
        current_generation: int | None = None,
        code: str | None = None,
    ):
        super().__init__(reason)
        self.reason = reason
        self.rejection_reason = reason
        self.key = key
        self.generation = generation
        self.current_generation = current_generation
        self.code = code
        self.reason_code = code
        self.expired = True


class RefreshLeaseExpired(RefreshLeaseRejected):
    """The refresh lease is no longer valid for writing back a value.

    .. versionadded:: 1.5.2

    """


class RefreshLeaseUnavailable(RefreshLeaseRejected):
    """A refresh lease is currently held by another worker.

    .. versionadded:: 1.5.2

    """


RefreshTokenRejected = RefreshLeaseRejected
RefreshTokenExpired = RefreshLeaseExpired
RefreshTokenUnavailable = RefreshLeaseUnavailable
LeaseRejected = RefreshLeaseRejected
LeaseExpired = RefreshLeaseExpired
StaleRefreshLease = RefreshLeaseExpired
StaleCacheWrite = RefreshLeaseExpired
RefreshLeaseStale = RefreshLeaseExpired
