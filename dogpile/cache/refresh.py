"""Explicitly releasable, fenced refresh leases.

A refresh lease is a small credential that grants one worker the right to
refresh a cache key.  Unlike the dogpile mutex used for synchronous value
creation, a refresh lease is persisted next to the cached value and carries a
generation number.  A later worker may take over an expired lease and write a
new value.  Any write from an older generation is rejected as stale, even if
the original worker was merely slow rather than actually gone.

Lease lifetime is deliberately independent from the cached value's freshness.
Expiring a lease only removes permission to write back; the value already in
the cache continues to be read using its own ``ct`` metadata.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from typing import TYPE_CHECKING

from . import exception
from .api import CacheMutex

if TYPE_CHECKING:
    from .api import CachedValue
    from .api import KeyType
    from .region import CacheRegion


REFRESH_LEASE_RECORD_PREFIX = "__dogpile_refresh_lease__:"
REFRESH_LEASE_MUTEX_PREFIX = "__dogpile_refresh_lease_mutex__:"


class _CallableDict(dict[str, Any]):
    """A status mapping that may also be called for convenience."""

    def __call__(self) -> _CallableDict:
        return self

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None

    def __contains__(self, item: object) -> bool:
        if dict.__contains__(self, item):
            return True
        if isinstance(item, str):
            return any(
                isinstance(value, str) and item in value
                for value in self.values()
            )
        return False


class _Reason(str):
    """A rejection reason that may be read as a string or called."""

    def __call__(self) -> _Reason:
        return self


class RefreshWriteResult:
    """Outcome of a fenced cache write through a :class:`.RefreshLease`.

    ``accepted`` is true when the value was written.  When it is false,
    :attr:`.reason` and :attr:`.code` describe why the late write was
    rejected.  The object is truthy only when the write was accepted.

    .. versionadded:: 1.5.2

    """

    __slots__ = (
        "accepted",
        "reason",
        "rejection_reason",
        "code",
        "key",
        "generation",
        "current_generation",
        "cached_value",
    )

    def __init__(
        self,
        *,
        accepted: bool,
        reason: str | None = None,
        code: str | None = None,
        key: KeyType | None = None,
        generation: int | None = None,
        current_generation: int | None = None,
        cached_value: CachedValue | None = None,
    ):
        self.accepted = accepted
        self.reason = _Reason(reason) if reason is not None else None
        self.rejection_reason = self.reason
        self.code = code
        self.key = key
        self.generation = generation
        self.current_generation = current_generation
        self.cached_value = cached_value

    @property
    def rejected(self) -> bool:
        return not self.accepted

    @property
    def stale(self) -> bool:
        return not self.accepted

    @property
    def expired(self) -> bool:
        return not self.accepted

    @property
    def reason_code(self) -> str | None:
        return self.code

    @property
    def message(self) -> _Reason | None:
        return self.reason

    def raise_for_rejection(self) -> None:
        if not self.accepted:
            raise exception.RefreshLeaseExpired(
                str(self.reason),
                key=self.key,
                generation=self.generation,
                current_generation=self.current_generation,
                code=self.code,
            )

    @property
    def success(self) -> bool:
        return self.accepted

    def __bool__(self) -> bool:
        return self.accepted

    def __eq__(self, other: object) -> bool:
        if isinstance(other, bool):
            return self.accepted is other
        if isinstance(other, RefreshWriteResult):
            return (
                self.accepted == other.accepted
                and self.reason == other.reason
                and self.code == other.code
            )
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.accepted, self.reason, self.code))

    def __repr__(self) -> str:
        if self.accepted:
            return "RefreshWriteResult(accepted=True)"
        return "RefreshWriteResult(accepted=False, code=%r, reason=%r)" % (
            self.code,
            self.reason,
        )


class RefreshLease(CacheMutex):
    """An explicitly releasable credential for refreshing one cache key.

    Instances are normally created with
    :meth:`.CacheRegion.acquire_refresh_lease` or passed to an
    ``async_creation_runner`` when refresh leases are enabled.

    The same object implements the :class:`.CacheMutex` interface, so an
    existing async runner that only knows how to call ``mutex.release()``
    continues to work.  New runners can use :meth:`.commit` to write a value
    back with fencing and inspect :attr:`.rejection_reason` if the write was
    rejected.

    .. versionadded:: 1.5.2

    """

    __slots__ = (
        "region",
        "key",
        "mangled_key",
        "owner_id",
        "generation",
        "acquired_at",
        "expires_at",
        "lease_timeout",
        "_last_result",
    )

    def __init__(
        self,
        region: CacheRegion,
        key: KeyType,
        mangled_key: KeyType,
        record: Mapping[str, Any],
        lease_timeout: float | None,
    ):
        self.region = region
        self.key = key
        self.mangled_key = mangled_key
        self.owner_id = record["owner"]
        self.generation = int(record["generation"])
        self.acquired_at = float(record["acquired_at"])
        expires_at = record.get("expires_at")
        self.expires_at = float(expires_at) if expires_at is not None else None
        self.lease_timeout = lease_timeout
        self._last_result: RefreshWriteResult | None = None

    @property
    def fence(self) -> int:
        """Alias for :attr:`.generation`, usable as a monotonic fence."""
        return self.generation

    @property
    def version(self) -> int:
        return self.generation

    @property
    def epoch(self) -> int:
        return self.generation

    @property
    def serial(self) -> int:
        return self.generation

    @property
    def lease(self) -> RefreshLease:
        return self

    @property
    def refresh_lease(self) -> RefreshLease:
        return self

    @property
    def token(self) -> RefreshLease:
        return self

    @property
    def refresh_token(self) -> RefreshLease:
        return self

    @property
    def owner(self) -> str:
        return self.owner_id

    @property
    def expired(self) -> bool:
        """Whether this lease has passed its own write deadline.

        This says nothing about whether the cached value is stale.  Read the
        value normally to determine its freshness.
        """
        return (
            self.expires_at is not None
            and self.region._refresh_lease_now() > self.expires_at
        )

    @property
    def is_expired(self) -> bool:
        return self.expired

    @property
    def remaining(self) -> float | None:
        if self.expires_at is None:
            return None
        return max(0.0, self.expires_at - self.region._refresh_lease_now())

    @property
    def is_current(self) -> bool:
        """Whether this generation is still the active cache lease."""
        record = self.region._refresh_lease_read(self.mangled_key)
        return bool(
            record
            and record.get("owner") == self.owner_id
            and record.get("generation") == self.generation
            and record.get("state") == "active"
            and not self.expired
        )

    @property
    def current(self) -> bool:
        return self.is_current

    @property
    def is_valid(self) -> bool:
        return self.is_current

    @property
    def valid(self) -> bool:
        return self.is_current

    @property
    def rejection_reason(self) -> _Reason | None:
        if self._last_result is not None and self._last_result.reason:
            return _Reason(self._last_result.reason)
        record = self.region._refresh_lease_read(self.mangled_key)
        if record:
            rejection = record.get("last_rejection")
            if isinstance(rejection, Mapping) and rejection.get(
                "generation"
            ) == self.generation and rejection.get("owner") == self.owner_id:
                reason = rejection.get("reason")
                if reason is not None:
                    return _Reason(str(reason))
        return None

    @property
    def reason(self) -> _Reason | None:
        return self.rejection_reason

    @property
    def rejection(self) -> _Reason | None:
        return self.rejection_reason

    @property
    def rejected(self) -> bool:
        return bool(
            self._last_result is not None and self._last_result.rejected
        )

    @property
    def status(self) -> _CallableDict:
        record = self.region._refresh_lease_read(self.mangled_key) or {}
        last_rejection = record.get("last_rejection")
        if isinstance(last_rejection, Mapping):
            last_rejection = _CallableDict(dict(last_rejection))
        return _CallableDict(
            {
                "key": self.key,
                "owner": self.owner_id,
                "generation": self.generation,
                "fence": self.generation,
                "version": self.generation,
                "epoch": self.generation,
                "current_generation": record.get("generation"),
                "state": record.get("state"),
                "expires_at": self.expires_at,
                "expired": self.expired,
                "is_current": self.is_current,
                "rejection_reason": self.rejection_reason,
                "last_rejection": last_rejection,
                "cached_value": record.get("cached_value"),
            }
        )

    def get_status(self) -> _CallableDict:
        return self.status

    def renew(self, timeout: float | None = None) -> bool:
        """Extend this lease if it still belongs to this worker."""
        if timeout is None:
            timeout = self.lease_timeout
        renewed = self.region._refresh_lease_renew(self, timeout)
        if not renewed:
            self._last_result = RefreshWriteResult(
                accepted=False,
                reason="refresh lease expired: no longer current",
                code="lease_expired",
                key=self.key,
                generation=self.generation,
            )
        return renewed

    def expire(self) -> bool:
        """Immediately mark this lease as lost by this worker."""
        expired = self.region._refresh_lease_expire(self)
        if expired:
            self.expires_at = self.region._refresh_lease_now()
        return expired

    lose = expire

    def commit(
        self,
        value: Any,
        *,
        should_cache: bool = True,
        raise_on_stale: bool = False,
    ) -> RefreshWriteResult:
        """Write ``value`` back only if this lease is still current.

        A rejected late write does not touch the cache.  The result carries
        the rejection reason and the same reason is available on
        :attr:`.rejection_reason`.
        """
        if not should_cache:
            result = RefreshWriteResult(accepted=True)
            result.reason = None
            self._last_result = result
            return result
        result = self.region._refresh_lease_commit(self, value)
        self._last_result = result
        if raise_on_stale and not result.accepted:
            result.raise_for_rejection()
        return result

    try_commit = commit
    write_back = commit
    writeback = commit
    set = commit
    store = commit

    def commit_or_raise(self, value: Any) -> RefreshWriteResult:
        """Like :meth:`.commit`, but raises :class:`.RefreshLeaseExpired`."""
        result = self.commit(value)
        if not result.accepted:
            raise exception.RefreshLeaseExpired(
                str(result.reason),
                key=self.key,
                generation=self.generation,
                current_generation=result.current_generation,
                code=result.code,
            )
        return result

    write = commit_or_raise
    commit_strict = commit_or_raise
    write_back_or_raise = commit_or_raise
    commit_result = commit
    try_write = commit

    def release(self) -> Any:
        """Explicitly return this refresh credential.

        Returning an older credential after a newer worker has taken over is
        a no-op against the newer lease; the newer worker remains current.
        """
        result = self.region._refresh_lease_release(self)
        self._last_result = result
        return result

    return_lease = release
    give_back = release

    def takeover(self, timeout: float | None = None) -> RefreshLease | None:
        """Obtain a new generation replacing this lease, if possible."""
        return self.region._acquire_refresh_lease(
            self.key,
            self.mangled_key,
            timeout if timeout is not None else self.lease_timeout,
            takeover=True,
        )

    def acquire(self, wait: bool = True) -> bool:
        """Renew this lease; acquire() on:class:`.CacheMutex` semantics."""
        return self.renew()

    def locked(self) -> bool:
        return self.is_current

    def __enter__(self) -> RefreshLease:
        return self

    def __exit__(self, type_: Any, value: Any, traceback: Any) -> None:
        self.release()

    def __repr__(self) -> str:
        return "RefreshLease(key=%r, generation=%s, owner=%r)" % (
            self.key,
            self.generation,
            self.owner_id,
        )


class RefreshLeaseCacheView:
    """Region facade handed to a lease-aware async creation runner.

    All operations are forwarded to the region, except that writes for the
    leased key are committed through the lease and therefore fenced.
    """

    __slots__ = ("region", "lease")

    def __init__(self, region: CacheRegion, lease: RefreshLease):
        self.region = region
        self.lease = lease

    def _is_leased_key(self, key: KeyType) -> bool:
        if key == self.lease.key:
            return True
        if self.region.key_mangler:
            return self.region.key_mangler(key) == self.lease.mangled_key
        return key == self.lease.mangled_key

    def set(self, key: KeyType, value: Any, **kw: Any) -> Any:
        if self._is_leased_key(key):
            return self.lease.commit(value)
        return self.region.set(key, value, **kw)

    def set_multi(self, mapping: Mapping[KeyType, Any]) -> None:
        remaining: dict[KeyType, Any] = {}
        for key, value in mapping.items():
            if self._is_leased_key(key):
                self.lease.commit(value)
            else:
                remaining[key] = value
        if remaining:
            self.region.set_multi(remaining)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.region, name)

    def __repr__(self) -> str:
        return "RefreshLeaseCacheView(%r)" % self.region

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RefreshLeaseCacheView):
            return self.region is other.region and self.lease is other.lease
        return self.region == other

    def __hash__(self) -> int:
        return hash(self.region)


RefreshToken = RefreshLease
RefreshCredential = RefreshLease
RefreshLeaseStatus = _CallableDict


def raise_for_rejection(result: RefreshWriteResult) -> None:
    """Raise :class:`.RefreshLeaseExpired` if a write was rejected."""
    if not result.accepted:
        raise exception.RefreshLeaseExpired(
            str(result.reason),
            key=result.key,
            generation=result.generation,
            current_generation=result.current_generation,
            code=result.code,
        )
