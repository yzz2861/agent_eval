"""
Explicit capture of cross-region dependency views.

When a :meth:`~dogpile.cache.region.CacheRegion.get_or_create` creator reads
another cache region (for example a conversion table or a reference data
region), the final value can only be explained if the exact revision of the
borrowed dependency is recorded at read time.  This module provides the
explicit entry point for that kind of provenance capture:

.. code-block:: python

    with capture_dependencies(name="metric-run") as dependencies:
        def create_metric():
            table = dependencies.borrow(
                conversion_region,
                "conversion_table",
                creator=load_conversion_table,
                fallback=DEFAULT_CONVERSION_TABLE,
            )
            return compute_metric(table)

        metric = metric_region.get_or_create("metric", create_metric)

    record = dependencies.get("conversion_table")
    assert record is not None
    assert record.status is DependencyStatus.USED
    assert record.revision == record.borrowed_revision
    print(dependencies.explain())

The capture is observational only: it calls the regular public region APIs
(including :meth:`~dogpile.cache.region.CacheRegion.get_or_create`) and never
participates in the dogpile lock, so the existing locking and regeneration
behavior is unchanged.

Each :class:`DependencyRecord` tracks the borrowed value, an optional fallback
value, the revision that was actually used, and one of three terminal states:

* :attr:`DependencyStatus.NOT_READ` - the dependency was declared but never
  resolved by a read;
* :attr:`DependencyStatus.FETCH_FAILED` - the read was attempted and failed;
* :attr:`DependencyStatus.USED` - a borrowed or fallback value was consumed by
  the outer computation.

.. versionadded:: 1.6.0
"""

from __future__ import annotations

import contextvars
import enum
import threading
import time
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any
from typing import TYPE_CHECKING

from .api import CachedValue
from .api import KeyType
from .api import ValuePayload
from .exception import DogpileCacheException

if TYPE_CHECKING:
    from .region import CacheRegion


class DependencyFetchError(DogpileCacheException):
    """A dependency read did not produce a cached value."""


class DependencyStatus(str, enum.Enum):
    """Lifecycle state of a captured dependency."""

    NOT_READ = "not_read"
    """The dependency was registered but no successful read resolved it."""

    FETCH_FAILED = "fetch_failed"
    """The read was attempted and raised or returned no value."""

    USED = "used"
    """A borrowed value or a fallback value was consumed."""

    UNREAD = "not_read"
    """Alias for :attr:`NOT_READ`."""

    FAILED = "fetch_failed"
    """Alias for :attr:`FETCH_FAILED`."""


class _Unset:
    """Sentinel for arguments where ``None`` is a meaningful value."""

    def __repr__(self) -> str:
        return "<unset>"


_UNSET: Any = _Unset()

#: The capture active for the current execution context, if any.
_ACTIVE_CAPTURE: contextvars.ContextVar[DependencyCapture | None] = (
    contextvars.ContextVar("dogpile_dependency_capture", default=None)
)


def current_capture() -> DependencyCapture | None:
    """Return the :class:`DependencyCapture` active in this context.

    A capture becomes active while it is used as a context manager::

        with capture_dependencies() as dependencies:
            assert current_capture() is dependencies

    Creators invoked through
    :meth:`CacheRegion.get_or_create_with_dependencies
    <dogpile.cache.region.CacheRegion.get_or_create_with_dependencies>` can
    use this to record nested reads without closing over the capture.

    .. versionadded:: 1.6.0
    """
    return _ACTIVE_CAPTURE.get()


def _revision_from_metadata(
    metadata: Mapping[str, Any] | None,
) -> Any:
    if metadata is None:
        return None
    return metadata.get("ct")


def _region_label(region: CacheRegion | None) -> str:
    if region is None:
        return "<region>"
    name = getattr(region, "name", None)
    return str(name) if name else f"region-{id(region):x}"


class DependencyRecord:
    """One captured dependency slot.

    A record is created by :meth:`DependencyCapture.declare` or by the first
    :meth:`DependencyCapture.borrow` / :meth:`DependencyCapture.track` call
    for a named dependency.  The revision and metadata captured on a
    successful read are snapshotted, so a later update of the inner region
    does not change what the outer result actually used.

    .. versionadded:: 1.6.0
    """

    def __init__(
        self,
        *,
        name: str,
        region: CacheRegion | None = None,
        key: KeyType | None = None,
        fallback: Any = _UNSET,
        fallback_revision: Any = None,
    ) -> None:
        self.name = name
        """Stable label of the dependency within its view."""

        self.region = region
        """The source :class:`~dogpile.cache.region.CacheRegion`, if given."""

        self.region_name: str = _region_label(region)
        """Name of the source region, captured for reporting."""

        self.key: KeyType | None = key
        """The key read from the source region."""

        self.status: DependencyStatus = DependencyStatus.NOT_READ
        """Current terminal/current state of the dependency."""

        self.borrowed: Any = None
        """The value borrowed from the source region at read time."""

        self.borrowed_revision: Any = None
        """Revision token of the borrowed value as read."""

        self.borrowed_metadata: dict[str, Any] | None = None
        """Snapshot of the cached value metadata at read time."""

        self.fallback: Any = None if fallback is _UNSET else fallback
        """Fallback value registered for this dependency, if any."""

        self.fallback_provided: bool = fallback is not _UNSET
        """Whether a fallback value was supplied."""

        self.fallback_revision: Any = fallback_revision
        """Revision token associated with the fallback value."""

        self.used_value: Any = None
        """The value actually consumed by the outer computation."""

        self.used_source: str | None = None
        """Where :attr:`used_value` came from: ``borrowed``,
        ``fallback`` or ``explicit``."""

        self.revision: Any = None
        """Revision of the value actually used; this is the pinning point."""

        self.error: BaseException | None = None
        """Exception captured when the borrowed read failed, if any."""

        self.error_type: str | None = None
        """Class name of :attr:`error`, for reports that stay serializable."""

        self.attempts: int = 0
        """Number of read attempts made for this dependency."""

        self.read_at: float | None = None
        """``time.time()`` stamp of the last attempted read."""

        self.resolved_at: float | None = None
        """``time.time()`` stamp when the record reached its final state."""

        self.notes: list[str] = []
        """Additional human-readable observations."""

        self._lock = threading.RLock()

    def record_borrow(
        self,
        value: Any,
        revision: Any = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Store a successful borrowed read and pin its revision."""
        with self._lock:
            self.attempts += 1
            self.read_at = time.time()
            self.borrowed = value
            self.borrowed_revision = revision
            self.borrowed_metadata = (
                dict(metadata) if metadata is not None else None
            )

    def record_failure(self, error: BaseException) -> None:
        """Record a failed read attempt without changing fallback state."""
        with self._lock:
            self.attempts += 1
            self.read_at = time.time()
            self.error = error
            self.error_type = type(error).__name__
            if self.status is not DependencyStatus.USED:
                self.status = DependencyStatus.FETCH_FAILED

    def mark_used(
        self,
        value: Any = _UNSET,
        *,
        source: str = "borrowed",
        revision: Any = _UNSET,
    ) -> None:
        """Mark the dependency as consumed by the outer computation."""
        with self._lock:
            if value is _UNSET:
                value = (
                    self.borrowed if source == "borrowed" else self.fallback
                )
            self.used_value = value
            self.used_source = source
            if revision is _UNSET:
                if source == "fallback":
                    revision = self.fallback_revision
                elif source == "explicit":
                    revision = None
                else:
                    revision = self.borrowed_revision
            self.revision = revision
            self.status = DependencyStatus.USED
            self.resolved_at = time.time()

    @property
    def used_fallback(self) -> bool:
        """True when the consumed value was the registered fallback."""
        return self.used_source == "fallback"

    def explain(self) -> str:
        """Return one human-readable line preserving the used revision."""
        with self._lock:
            target = f"region={self.region_name}"
            if self.key is not None:
                target += f" key={self.key!r}"
            if self.status is DependencyStatus.USED:
                source = "fallback" if self.used_fallback else self.used_source
                line = (
                    f"[{self.status.value}] {self.name} ({target}): "
                    f"used {source} value revision={self.revision!r}"
                )
                if self.error_type is not None and self.used_fallback:
                    line += (
                        f"; borrowed fetch failed: {self.error_type}: "
                        f"{self.error}"
                    )
                return line
            if self.status is DependencyStatus.FETCH_FAILED:
                return (
                    f"[{self.status.value}] {self.name} ({target}): "
                    f"read failed after {self.attempts} attempt(s): "
                    f"{self.error_type}: {self.error}"
                )
            fallback = (
                ", fallback registered" if self.fallback_provided else ""
            )
            return (
                f"[{self.status.value}] {self.name} ({target}): "
                f"never read{fallback}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly-ish snapshot of the record."""
        with self._lock:
            return {
                "name": self.name,
                "region": self.region_name,
                "key": self.key,
                "status": self.status.value,
                "borrowed_revision": self.borrowed_revision,
                "revision": self.revision,
                "used_source": self.used_source,
                "used_fallback": self.used_fallback,
                "fallback_provided": self.fallback_provided,
                "fallback_revision": self.fallback_revision,
                "error_type": self.error_type,
                "error": str(self.error) if self.error is not None else None,
                "attempts": self.attempts,
                "borrowed": self.borrowed,
                "fallback": self.fallback if self.fallback_provided else None,
                "used_value": self.used_value,
                "metadata": self.borrowed_metadata,
                "notes": list(self.notes),
            }

    def __repr__(self) -> str:
        return (
            f"<DependencyRecord {self.name!r} "
            f"status={self.status.value!r} revision={self.revision!r}>"
        )


class DependencyView:
    """Read-only collection of :class:`DependencyRecord` objects.

    The view is the "dependency view" captured for one outer cache
    operation.  It supports lookup by name, filtering by status and a text
    explanation that keeps the revision actually used for every dependency.

    .. versionadded:: 1.6.0
    """

    def __init__(
        self,
        records: Sequence[DependencyRecord] | None = None,
        *,
        name: str | None = None,
    ) -> None:
        self.name = name
        """Optional name of the captured outer operation."""
        self._records: list[DependencyRecord] = list(records or [])

    @property
    def records(self) -> list[DependencyRecord]:
        """The captured records in capture order."""
        return list(self._records)

    def __iter__(self):
        return iter(self._records)

    def __len__(self) -> int:
        return len(self._records)

    def __getitem__(self, index: int | str) -> DependencyRecord:
        if isinstance(index, str):
            record = self.get(index)
            if record is None:
                raise KeyError(index)
            return record
        return self._records[index]

    def get(self, name: str) -> DependencyRecord | None:
        """Return the record with the given ``name`` or ``None``."""
        for record in self._records:
            if record.name == name:
                return record
        return None

    def for_region(
        self, region: CacheRegion | str, key: KeyType | None = None
    ) -> list[DependencyRecord]:
        """Return records sourced from ``region`` (and optionally ``key``)."""
        region_name = (
            _region_label(region) if not isinstance(region, str) else region
        )
        result = [
            record
            for record in self._records
            if record.region_name == region_name
        ]
        if key is not None:
            result = [record for record in result if record.key == key]
        return result

    def with_status(
        self, status: DependencyStatus | str
    ) -> list[DependencyRecord]:
        """Return records whose status equals ``status``."""
        target = DependencyStatus(status)
        return [record for record in self._records if record.status is target]

    @property
    def unread(self) -> list[DependencyRecord]:
        """Records still in :attr:`DependencyStatus.NOT_READ`."""
        return self.with_status(DependencyStatus.NOT_READ)

    @property
    def failed(self) -> list[DependencyRecord]:
        """Records in :attr:`DependencyStatus.FETCH_FAILED`."""
        return self.with_status(DependencyStatus.FETCH_FAILED)

    @property
    def used(self) -> list[DependencyRecord]:
        """Records in :attr:`DependencyStatus.USED`."""
        return self.with_status(DependencyStatus.USED)

    @property
    def status_counts(self) -> dict[str, int]:
        """Number of records in each status."""
        counts = {status.value: 0 for status in DependencyStatus}
        for record in self._records:
            counts[record.status.value] += 1
        return counts

    def explain(self) -> str:
        """Build the human- and model-readable explanation of the view.

        Every used line records the exact pinned revision, so an inner value
        updated after the read cannot change the reported revision.
        """
        if not self._records:
            title = (
                f"Dependency view {self.name!r}"
                if self.name
                else "Dependency view"
            )
            return f"{title}: no dependencies captured"
        title = (
            f"Dependency view {self.name!r}: "
            f"{len(self._records)} dependency(ies) "
            f"{self.status_counts}"
            if self.name
            else f"Dependency view: {len(self._records)} dependency(ies) "
            f"{self.status_counts}"
        )
        return "\n".join(
            [title, *(record.explain() for record in self._records)]
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the whole view as a dictionary of record dictionaries."""
        return {
            "name": self.name,
            "status_counts": self.status_counts,
            "records": [record.to_dict() for record in self._records],
        }

    def __str__(self) -> str:
        return self.explain()

    def __repr__(self) -> str:
        return (
            f"<DependencyView name={self.name!r} records={len(self._records)}>"
        )


class DependencyCapture(DependencyView):
    """Mutable capture session that records dependency reads.

    Use :func:`capture_dependencies` or
    :meth:`CacheRegion.capture_dependencies
    <dogpile.cache.region.CacheRegion.capture_dependencies>` to create one,
    then call :meth:`borrow` (or :meth:`track`) from inside the outer
    creator.  The capture also works as a context manager and publishes
    itself through :func:`current_capture` while active.

    .. versionadded:: 1.6.0
    """

    def __init__(self, *, name: str | None = None) -> None:
        super().__init__(name=name)
        self._records: list[DependencyRecord] = []
        self._by_name: dict[str, DependencyRecord] = {}
        self._lock = threading.RLock()
        self._token: contextvars.Token[DependencyCapture | None] | None = None

    def __enter__(self) -> DependencyCapture:
        self._token = _ACTIVE_CAPTURE.set(self)
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if self._token is not None:
            _ACTIVE_CAPTURE.reset(self._token)
            self._token = None
        return False

    @property
    def view(self) -> DependencyView:
        """A :class:`DependencyView` over the records captured so far."""
        with self._lock:
            return DependencyView(list(self._records), name=self.name)

    def report(self) -> DependencyView:
        """Return the :class:`DependencyView` for this capture."""
        return self.view

    def _default_name(
        self, region: CacheRegion | None, key: KeyType | None
    ) -> str:
        return f"{_region_label(region)}:{key!r}"

    def _record_for(
        self,
        region: CacheRegion | None,
        key: KeyType | None,
        name: str | None,
        *,
        fallback: Any = _UNSET,
        fallback_revision: Any = None,
    ) -> DependencyRecord:
        record_name = name or self._default_name(region, key)
        with self._lock:
            record = self._by_name.get(record_name)
            if record is None:
                record = DependencyRecord(
                    name=record_name,
                    region=region,
                    key=key,
                    fallback=fallback,
                    fallback_revision=fallback_revision,
                )
                self._records.append(record)
                self._by_name[record_name] = record
            else:
                if region is not None:
                    record.region = region
                    record.region_name = _region_label(region)
                if key is not None:
                    record.key = key
                if fallback is not _UNSET:
                    record.fallback = fallback
                    record.fallback_provided = True
                if fallback_revision is not None:
                    record.fallback_revision = fallback_revision
            return record

    def declare(
        self,
        name: str,
        *,
        region: CacheRegion | None = None,
        key: KeyType | None = None,
        fallback: Any = _UNSET,
        fallback_revision: Any = None,
    ) -> DependencyRecord:
        """Register an expected dependency without reading it yet.

        A declared record that is never resolved stays in
        :attr:`DependencyStatus.NOT_READ`, which makes "未读取" observable
        in the final view.
        """
        return self._record_for(
            region,
            key,
            name,
            fallback=fallback,
            fallback_revision=fallback_revision,
        )

    def use(
        self,
        record: DependencyRecord | str,
        value: Any = _UNSET,
        *,
        source: str = "explicit",
        revision: Any = _UNSET,
    ) -> DependencyRecord:
        """Mark a captured record as actually consumed."""
        target = self._resolve_record(record)
        target.mark_used(value, source=source, revision=revision)
        return target

    def _resolve_record(
        self, record: DependencyRecord | str
    ) -> DependencyRecord:
        if isinstance(record, DependencyRecord):
            return record
        found = self.get(record)
        if found is None:
            raise KeyError(f"unknown dependency record: {record!r}")
        return found

    def borrow(
        self,
        region: CacheRegion,
        key: KeyType,
        *,
        name: str | None = None,
        creator: Callable[..., ValuePayload] | None = None,
        creator_args: tuple[tuple[Any, ...], Mapping[str, Any]] | None = None,
        expiration_time: float | None = None,
        should_cache_fn: Callable[[Any], bool] | None = None,
        ignore_expiration: bool = False,
        fallback: Any = _UNSET,
        fallback_revision: Any = None,
        revision: Any = None,
        use_fallback: bool = True,
        mark_used: bool = True,
    ) -> Any:
        """Read a dependency from ``region`` and record the borrowed revision.

        When ``creator`` is given, the read is performed through
        :meth:`CacheRegion.get_or_create` (the normal dogpile lock path);
        otherwise :meth:`CacheRegion.get_value_metadata` is used so the
        cached metadata (including the creation timestamp revision) is
        snapshotted.

        On success the borrowed value and its pinned revision are stored and
        the record is marked :attr:`DependencyStatus.USED`.  On failure the
        error is recorded as :attr:`DependencyStatus.FETCH_FAILED`; when a
        ``fallback`` was supplied and ``use_fallback`` is true, the fallback
        is returned and recorded as the used value.  Without a fallback the
        original exception is re-raised after recording.
        """
        record = self._record_for(
            region,
            key,
            name,
            fallback=fallback,
            fallback_revision=fallback_revision,
        )
        try:
            metadata: Mapping[str, Any] | None
            if creator is not None:
                value = region.get_or_create(
                    key,
                    creator,
                    expiration_time=expiration_time,
                    should_cache_fn=should_cache_fn,
                    creator_args=creator_args,
                )
                cached = region.get_value_metadata(key, ignore_expiration=True)
                metadata = cached.metadata if cached is not None else None
            else:
                cached = region.get_value_metadata(
                    key,
                    expiration_time=expiration_time,
                    ignore_expiration=ignore_expiration,
                )
                if cached is None:
                    raise DependencyFetchError(
                        f"no readable dependency value for "
                        f"region={record.region_name!r} key={key!r}"
                    )
                value = cached.payload
                metadata = cached.metadata
            pinned_revision = (
                revision
                if revision is not None
                else _revision_from_metadata(metadata)
            )
            record.record_borrow(value, pinned_revision, metadata)
            if mark_used:
                record.mark_used(
                    value, source="borrowed", revision=pinned_revision
                )
            return value
        except Exception as error:
            record.record_failure(error)
            if record.fallback_provided and use_fallback:
                record.mark_used(
                    record.fallback,
                    source="fallback",
                    revision=(
                        fallback_revision
                        if fallback_revision is not None
                        else record.fallback_revision
                    ),
                )
                return record.fallback
            raise

    def track(
        self,
        name: str,
        fn: Callable[[], Any],
        *,
        region: CacheRegion | None = None,
        key: KeyType | None = None,
        fallback: Any = _UNSET,
        fallback_revision: Any = None,
        revision: Any = None,
        use_fallback: bool = True,
        mark_used: bool = True,
    ) -> Any:
        """Track an arbitrary dependency read performed by ``fn``.

        ``fn`` typically wraps a cross-region call that the capture does not
        issue itself.  A returned :class:`~dogpile.cache.api.CachedValue` is
        unwrapped and its metadata revision is pinned automatically.
        """
        record = self._record_for(
            region,
            key,
            name,
            fallback=fallback,
            fallback_revision=fallback_revision,
        )
        try:
            result = fn()
            metadata: Mapping[str, Any] | None = None
            if isinstance(result, CachedValue):
                value = result.payload
                metadata = result.metadata
            else:
                value = result
            pinned_revision = (
                revision
                if revision is not None
                else _revision_from_metadata(metadata)
            )
            record.record_borrow(value, pinned_revision, metadata)
            if mark_used:
                record.mark_used(
                    value, source="borrowed", revision=pinned_revision
                )
            return value
        except Exception as error:
            record.record_failure(error)
            if record.fallback_provided and use_fallback:
                record.mark_used(
                    record.fallback,
                    source="fallback",
                    revision=(
                        fallback_revision
                        if fallback_revision is not None
                        else record.fallback_revision
                    ),
                )
                return record.fallback
            raise


def capture_dependencies(*, name: str | None = None) -> DependencyCapture:
    """Create an explicit :class:`DependencyCapture` context manager.

    Example::

        with capture_dependencies(name="metric-run") as dependencies:
            ...

    The same object is available after the block as a
    :class:`DependencyView` (it subclasses it); call ``dependencies.view``
    or ``dependencies.explain()`` for the report.

    .. versionadded:: 1.6.0
    """
    return DependencyCapture(name=name)


class DependencyResult:
    """Result of
    :meth:`CacheRegion.get_or_create_with_dependencies
    <dogpile.cache.region.CacheRegion.get_or_create_with_dependencies>`.

    It behaves like a ``(value, view)`` tuple for convenience while also
    exposing :attr:`value`, :attr:`view` and :attr:`explanation`.

    .. versionadded:: 1.6.0
    """

    def __init__(
        self, value: ValuePayload, capture: DependencyCapture
    ) -> None:
        self.value = value
        """The value returned by the outer ``get_or_create`` call."""

        self.capture = capture
        """The capture that recorded the dependency view."""

        self._view: DependencyView = capture.view

    @property
    def view(self) -> DependencyView:
        """The captured :class:`DependencyView`."""
        return self._view

    @property
    def explanation(self) -> str:
        """Textual explanation preserving the actually used revisions."""
        return self.view.explain()

    def __iter__(self):
        yield self.value
        yield self.view

    def __repr__(self) -> str:
        return (
            f"<DependencyResult value={self.value!r} "
            f"records={len(self.view)}>"
        )
