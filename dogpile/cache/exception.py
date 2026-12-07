"""Exception classes for dogpile.cache."""

from collections.abc import Sequence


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


class CacheKeyGroupError(DogpileCacheException):
    """A coherent cache key group operation failed."""


class CacheKeyGroupWriteError(CacheKeyGroupError):
    """A coherent cache key group could not be published.

    The exception reports which keys had already been written before the
    failure.  Those values are rolled back before the original exception is
    raised.

    """

    def __init__(
        self,
        group: str,
        generation: str,
        written_keys: Sequence[str],
        original: Exception,
    ):
        self.group = group
        self.generation = generation
        self.written_keys = written_keys
        self.original = original
        super().__init__(
            "Cache key group %r generation %r failed at backend write; "
            "rolled back %d key(s): %s"
            % (group, generation, len(written_keys), original)
        )
