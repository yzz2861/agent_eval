"""Exception classes for dogpile.cache."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .api import GenerationCommitResult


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


class GenerationCommitError(DogpileCacheException):
    """Raised when a cache commit may have completed despite an error."""

    def __init__(self, result: GenerationCommitResult):
        self.result = result
        super().__init__(
            "Error while committing cache generation; "
            f"commit status is {result.status.value}"
        )
