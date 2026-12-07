"""Explicit, batch-scoped access to external snapshots.

A :class:`BatchContext` is the consistency boundary for one batch of work.
Pass it to :meth:`marshmallow.Schema.load` with ``batch_context=...``, or use
it as a context manager. Fields, validators, and pre/post-processing hooks can
then call :meth:`BatchContext.snapshot` or :meth:`BatchContext.resolve`.

Each named snapshot is loaded at most once for the lifetime of the context.
The cached value remains fixed even when the external source is replaced while
the batch is still processing. A new :class:`BatchContext` gets an independent
cache and can query the source again. Closing a context invalidates it.
"""

from __future__ import annotations

import contextlib
import contextvars
import sys
import threading
import typing
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass

if sys.version_info >= (3, 11):
    from typing import Self
else:
    from typing_extensions import Self

from marshmallow.constants import missing
from marshmallow.exceptions import MarshmallowError, ValidationError
from marshmallow.utils import get_value

if typing.TYPE_CHECKING:
    from types import TracebackType

SnapshotLoader = Callable[[], typing.Any]
DiagnosticStage = typing.Literal["fetch", "lookup"]

_CURRENT_BATCH: contextvars.ContextVar[BatchContext | None] = contextvars.ContextVar(
    "marshmallow_batch_context",
    default=None,
)


class BatchContextError(MarshmallowError):
    """Base class for errors caused by batch context lifecycle or lookups."""


class BatchContextClosedError(BatchContextError):
    """Raised when a closed batch context is used."""


class SnapshotUnavailableError(ValidationError, BatchContextError):
    """Raised when a snapshot or a value inside it cannot be resolved.

    It is also a :class:`~marshmallow.exceptions.ValidationError`, so the
    normal schema pipeline can attach the diagnostic to the current field or
    collect it as a schema-level error.
    """

    def __init__(
        self,
        message: str,
        *,
        diagnostic: SnapshotDiagnostic,
    ) -> None:
        super().__init__(message)
        self.diagnostic = diagnostic


@dataclass(frozen=True, slots=True)
class SnapshotDiagnostic:
    """Structured information about an unavailable snapshot value.

    :param batch_id: Identifier of the batch context that attempted the lookup.
    :param snapshot: Logical name of the external snapshot.
    :param stage: Whether loading the snapshot or looking up a key failed.
    :param message: Human-readable diagnostic message.
    :param key: Key requested inside a mapping-like snapshot, if applicable.
    :param error_type: Type name of an exception raised by a snapshot loader.
    :param cause: String representation of an exception raised by a loader.
    :param available_keys: Sample of keys available in a mapping-like snapshot.
    """

    batch_id: str
    snapshot: str
    stage: DiagnosticStage
    message: str
    key: str | None = None
    error_type: str | None = None
    cause: str | None = None
    available_keys: tuple[str, ...] | None = None


@dataclass(slots=True)
class _SnapshotEntry:
    value: typing.Any = None
    error: SnapshotUnavailableError | None = None


class BatchContext(contextlib.AbstractContextManager["BatchContext"]):
    """Cache external snapshots for one explicit processing batch.

    Example usage::

        device_source = DeviceCodeDictionary()
        with BatchContext(
            name="2026-12-08-device-batch-1",
            sources={"device_codes": device_source.snapshot},
        ) as batch:
            schema.load(record, batch_context=batch)

    :param name: Stable identifier used in diagnostics. A random identifier is
        generated when omitted.
    :param sources: Mapping of snapshot names to zero-argument loader callables.
        Loaders may also be supplied to :meth:`snapshot` or :meth:`resolve`.
    """

    def __init__(
        self,
        *,
        name: str | None = None,
        sources: Mapping[str, SnapshotLoader] | None = None,
    ) -> None:
        self.batch_id = name or f"batch-{uuid.uuid4().hex[:12]}"
        self._sources: dict[str, SnapshotLoader] = {}
        self._entries: dict[str, _SnapshotEntry] = {}
        self._diagnostics: list[SnapshotDiagnostic] = []
        self._lock = threading.RLock()
        self._closed = False
        self._token: contextvars.Token[BatchContext | None] | None = None

        for snapshot_name, loader in (sources or {}).items():
            self.register_source(snapshot_name, loader)

    @property
    def closed(self) -> bool:
        """Whether this context has been closed and can no longer be used."""
        return self._closed

    @property
    def diagnostics(self) -> tuple[SnapshotDiagnostic, ...]:
        """Diagnostics recorded for failed snapshot fetches and key lookups."""
        with self._lock:
            return tuple(self._diagnostics)

    def register_source(self, snapshot_name: str, loader: SnapshotLoader) -> None:
        """Register a loader for a named snapshot.

        A source cannot be registered after the batch context is closed.
        """
        if not isinstance(snapshot_name, str) or not snapshot_name:
            raise TypeError("snapshot name must be a non-empty string")
        if not callable(loader):
            raise TypeError("snapshot loader must be callable")
        with self._lock:
            self._ensure_open_locked()
            self._sources[snapshot_name] = loader

    def ensure_open(self) -> None:
        """Raise :class:`BatchContextClosedError` if this context is closed."""
        with self._lock:
            self._ensure_open_locked()

    def close(self) -> None:
        """Close the batch and release its cached snapshot entries.

        Diagnostics remain available through :attr:`diagnostics`. Closing an
        already closed context is a no-op.
        """
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._entries.clear()

    def __enter__(self) -> Self:
        self.ensure_open()
        self._token = _CURRENT_BATCH.set(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            self.close()
        finally:
            if self._token is not None:
                _CURRENT_BATCH.reset(self._token)
                self._token = None

    @classmethod
    def current(cls, default: BatchContext | None = None) -> BatchContext | None:
        """Return the batch context active in the current context variable."""
        return _CURRENT_BATCH.get(default)

    @classmethod
    def require_current(cls) -> BatchContext:
        """Return the active batch context or raise :class:`BatchContextError`."""
        context = cls.current()
        if context is None:
            raise BatchContextError(
                "No active BatchContext. Pass batch_context=... to Schema.load "
                "or use BatchContext as a context manager."
            )
        context.ensure_open()
        return context

    def snapshot(
        self,
        snapshot_name: str,
        loader: SnapshotLoader | None = None,
    ) -> typing.Any:
        """Return the named snapshot, loading it at most once for this batch.

        The first call may pass a zero-argument ``loader``. Later calls can omit
        it if a loader was registered in the constructor or on the first call.
        A failed load is also memoized so a batch does not repeatedly query an
        unavailable source; a new batch uses a new cache and retries.
        """
        if not isinstance(snapshot_name, str) or not snapshot_name:
            raise TypeError("snapshot name must be a non-empty string")

        with self._lock:
            self._ensure_open_locked()
            entry = self._entries.get(snapshot_name)
            if entry is not None:
                if entry.error is not None:
                    raise entry.error
                return entry.value

            active_loader = loader or self._sources.get(snapshot_name)
            if active_loader is None:
                diagnostic = self._record_diagnostic_locked(
                    SnapshotDiagnostic(
                        batch_id=self.batch_id,
                        snapshot=snapshot_name,
                        stage="fetch",
                        message=(
                            f"Batch {self.batch_id!r} has no loader registered "
                            f"for snapshot {snapshot_name!r}."
                        ),
                    )
                )
                error = SnapshotUnavailableError(
                    diagnostic.message, diagnostic=diagnostic
                )
                self._entries[snapshot_name] = _SnapshotEntry(error=error)
                raise error

            try:
                value = active_loader()
            except Exception as exc:
                diagnostic = self._record_diagnostic_locked(
                    SnapshotDiagnostic(
                        batch_id=self.batch_id,
                        snapshot=snapshot_name,
                        stage="fetch",
                        message=(
                            f"Batch {self.batch_id!r} could not load snapshot "
                            f"{snapshot_name!r}: {type(exc).__name__}: {exc}"
                        ),
                        error_type=type(exc).__name__,
                        cause=repr(exc),
                    )
                )
                error = SnapshotUnavailableError(
                    diagnostic.message, diagnostic=diagnostic
                )
                self._entries[snapshot_name] = _SnapshotEntry(error=error)
                raise error from exc

            self._entries[snapshot_name] = _SnapshotEntry(value=value)
            return value

    def resolve(
        self,
        snapshot_name: str,
        key: str,
        loader: SnapshotLoader | None = None,
        *,
        default: typing.Any = missing,
    ) -> typing.Any:
        """Resolve ``key`` from a mapping/object snapshot.

        Uses :func:`marshmallow.utils.get_value`, so mapping keys, attributes,
        and dot-delimited paths are supported. If ``default`` is omitted and
        the key is absent, a :class:`SnapshotUnavailableError` with a useful
        diagnostic is raised. If ``default`` is provided, it is returned for a
        missing key without recording a lookup diagnostic.
        """
        snapshot = self.snapshot(snapshot_name, loader)
        if default is not missing:
            return get_value(snapshot, key, default)

        path_parts = key.split(".")
        parent = snapshot
        for path_part in path_parts[:-1]:
            parent = get_value(parent, path_part, missing)
            if parent is missing:
                break
        value = (
            get_value(parent, path_parts[-1], missing)
            if parent is not missing
            else missing
        )
        if value is not missing:
            return value

        lookup_parent = parent if parent is not missing else snapshot
        available_keys = _available_keys(lookup_parent)
        sample_keys = available_keys[:10] if available_keys is not None else ()
        if available_keys is None:
            key_description = "is not a mapping or attribute-bearing snapshot"
        elif not available_keys:
            key_description = "the mapping contains no keys"
        else:
            key_description = (
                f"available keys ({len(available_keys)}): "
                f"{', '.join(sample_keys)}"
                + (" ..." if len(available_keys) > len(sample_keys) else "")
            )
        message = (
            f"Batch {self.batch_id!r} could not resolve key {key!r} from "
            f"snapshot {snapshot_name!r}; {key_description}."
        )
        with self._lock:
            diagnostic = self._record_diagnostic_locked(
                SnapshotDiagnostic(
                    batch_id=self.batch_id,
                    snapshot=snapshot_name,
                    stage="lookup",
                    message=message,
                    key=key,
                    available_keys=(
                        available_keys[:50] if available_keys is not None else None
                    ),
                )
            )
        raise SnapshotUnavailableError(message, diagnostic=diagnostic)

    def _ensure_open_locked(self) -> None:
        if self._closed:
            raise BatchContextClosedError(
                f"Batch context {self.batch_id!r} is closed. Create a new "
                "BatchContext for another batch; a closed context cannot be reused."
            )

    def _record_diagnostic_locked(
        self, diagnostic: SnapshotDiagnostic
    ) -> SnapshotDiagnostic:
        self._diagnostics.append(diagnostic)
        return diagnostic


@contextlib.contextmanager
def bind_batch_context(
    context: BatchContext | None,
) -> Iterator[BatchContext | None]:
    """Bind a batch context to the current context variable for a load operation."""
    if context is None:
        yield None
        return
    if not isinstance(context, BatchContext):
        raise TypeError(
            "batch_context must be a BatchContext instance or None, got "
            f"{type(context).__name__}."
        )
    context.ensure_open()
    token = _CURRENT_BATCH.set(context)
    try:
        yield context
    finally:
        _CURRENT_BATCH.reset(token)


def _available_keys(snapshot: typing.Any) -> tuple[str, ...] | None:
    if isinstance(snapshot, Mapping):
        return tuple(str(key) for key in snapshot)
    keys = getattr(snapshot, "keys", None)
    if callable(keys):
        return tuple(str(key) for key in keys())
    return None
