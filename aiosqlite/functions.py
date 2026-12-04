# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Declarative registration of user-defined aggregate and window functions.

``aiosqlite`` runs the underlying :mod:`sqlite3` connection on a single
background worker thread.  Every registration and every callback therefore
has to be coordinated through the connection's work queue; callers never
need to touch the thread-bound ``sqlite3.Connection`` themselves.

The :class:`FunctionRegistry` keeps one versioned declaration per
``(kind, name)`` pair.  Replacing a declaration while a cursor is still
reading batches is coordinated with SQLite's own statement lifetime:
the new definition is only installed on the worker thread once the
statement using the previous definition has reached a safe boundary,
while the already-open cursor keeps evaluating the old version.  New
cursors prepared after the swap observe the new version.

Callbacks are wrapped so that failures raised by the caller's function
class are reported with the registered function name attached, instead
of SQLite's generic "user-defined ... method raised error" message.

:meta private:
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import weakref
from dataclasses import dataclass
from functools import partial
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Tuple,
    Union,
)

if TYPE_CHECKING:
    from .core import Connection

LOG = logging.getLogger("aiosqlite.functions")

WINDOW = "window"
AGGREGATE = "aggregate"
FUNCTION = "function"

_STATEFUL_KINDS = (AGGREGATE, WINDOW)


class FunctionInvocationError(sqlite3.OperationalError):
    """A user-defined function callback raised an exception.

    The message always contains the registered function name so that the
    failing declaration can be identified even though SQLite reports a
    generic error for exceptions escaping a callback.  The original
    exception is chained as ``__cause__`` and also available as
    :attr:`original_error`.
    """

    def __init__(
        self,
        name: str,
        kind: str,
        method: str,
        original: BaseException,
    ) -> None:
        self.function_name = name
        self.kind = kind
        self.method = method
        self.original_error = original
        super().__init__(
            f"{kind} function {name!r} failed while calling {method}(): "
            f"{type(original).__name__}: {original}"
        )


@dataclass
class _CallbackFailure:
    name: str
    kind: str
    method: str
    error: BaseException


@dataclass(frozen=True)
class FunctionSpec:
    """Declarative description of a function to register on a connection."""

    kind: str
    name: str
    num_params: int
    implementation: Any
    deterministic: bool = False


FunctionDeclaration = Union[
    FunctionSpec,
    Tuple[str, str, int, Any],
    Tuple[str, str, int, Any, bool],
    Dict[str, Any],
]


class FunctionHandle:
    """Handle for one registered version of a named function.

    Returned by :meth:`FunctionRegistry.register` and the
    ``register_aggregate`` / ``register_window_function`` connection
    helpers.  Use :meth:`replace` to install a new definition (the old
    version stays pinned by cursors that are still reading) and
    :meth:`unregister` to remove the name.  Handles are also async
    context managers that unregister on exit.
    """

    def __init__(
        self,
        registry: "FunctionRegistry",
        *,
        kind: str,
        name: str,
        num_params: int,
        implementation: Any,
        version: int,
        deterministic: bool,
    ) -> None:
        self._registry = registry
        self.kind = kind
        self.name = name
        self.num_params = num_params
        self.implementation = implementation
        self.version = version
        self.deterministic = deterministic
        self.applied = False
        self.unloaded = False
        self._wrapper: Optional[type] = None

    async def replace(
        self,
        implementation: Any,
        *,
        num_params: Optional[int] = None,
        deterministic: Optional[bool] = None,
    ) -> "FunctionHandle":
        """Register a new version of this function and return its handle."""
        return await self._registry.register(
            self.kind,
            self.name,
            self.num_params if num_params is None else num_params,
            implementation,
            deterministic=(
                self.deterministic if deterministic is None else deterministic
            ),
        )

    async def unregister(self) -> None:
        """Remove this function name from the connection."""
        await self._registry.unregister(self.name, self.kind)

    async def __aenter__(self) -> "FunctionHandle":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.unregister()

    def __repr__(self) -> str:
        return (
            f"<FunctionHandle {self.kind} {self.name!r} "
            f"version={self.version} applied={self.applied}>"
        )


def _build_recording_class(
    registry: "FunctionRegistry",
    *,
    kind: str,
    name: str,
    implementation: Any,
) -> type:
    """Build the class actually handed to ``sqlite3``.

    SQLite instantiates the registered class once per aggregate/window
    context on the worker thread.  The wrapper owns the caller's
    declaration instance and records any failure so the connection's
    work-job boundary can annotate the surfaced SQLite error with the
    function name.
    """

    class _RecordingFunction:
        def __init__(self) -> None:
            try:
                if isinstance(implementation, type):
                    self._impl = implementation()
                else:
                    self._impl = implementation
            except Exception as exc:  # noqa: BLE001
                registry.record_failure(name, kind, "__init__", exc)
                raise

        def _invoke(self, method: str, *args: Any) -> Any:
            try:
                return getattr(self._impl, method)(*args)
            except Exception as exc:  # noqa: BLE001
                registry.record_failure(name, kind, method, exc)
                raise

        def step(self, *args: Any) -> Any:
            return self._invoke("step", *args)

        def finalize(self) -> Any:
            return self._invoke("finalize")

    if kind == WINDOW:

        class _RecordingWindow(_RecordingFunction):
            def value(self) -> Any:
                return self._invoke("value")

            def inverse(self, *args: Any) -> Any:
                return self._invoke("inverse", *args)

        _RecordingWindow.__name__ = f"_AiosqliteWindow_{name}"
        return _RecordingWindow

    _RecordingFunction.__name__ = f"_AiosqliteAggregate_{name}"
    return _RecordingFunction


def _coerce_spec(spec: FunctionDeclaration) -> FunctionSpec:
    if isinstance(spec, FunctionSpec):
        return spec
    if isinstance(spec, dict):
        try:
            implementation = spec["implementation"]
        except KeyError:
            implementation = spec.get("func", spec.get("class"))
        return FunctionSpec(
            kind=str(spec.get("kind", WINDOW)),
            name=str(spec["name"]),
            num_params=int(spec.get("num_params", spec.get("narg", 0))),
            implementation=implementation,
            deterministic=bool(spec.get("deterministic", False)),
        )
    if isinstance(spec, (tuple, list)):
        if len(spec) < 4:
            raise TypeError(
                "function declaration tuple must be "
                "(kind, name, num_params, implementation[, deterministic])"
            )
        kind, name, num_params, implementation = spec[:4]
        deterministic = bool(spec[4]) if len(spec) > 4 else False
        return FunctionSpec(
            kind=str(kind),
            name=str(name),
            num_params=int(num_params),
            implementation=implementation,
            deterministic=deterministic,
        )
    raise TypeError(f"unsupported function declaration: {spec!r}")


class FunctionRegistry:
    """Versioned registry of window and aggregate functions for one
    :class:`~aiosqlite.Connection`.

    Instances are normally accessed as ``connection.functions``; the
    ``create_aggregate`` / ``create_window_function`` connection methods
    are thin coroutine wrappers around this registry.  The registry is
    also an async context manager that unloads all declarations on exit.
    """

    def __init__(self, connection: "Connection") -> None:
        self._connection_ref = weakref.ref(connection)
        self._versions: Dict[Tuple[str, str], FunctionHandle] = {}
        self._pending: Dict[Tuple[str, str], FunctionHandle] = {}
        self._failure: Optional[_CallbackFailure] = None

    @property
    def _connection(self) -> "Connection":
        connection = self._connection_ref()
        if connection is None:
            raise ValueError("aiosqlite connection is no longer active")
        return connection

    # -- callback failure slot (touched only on the worker thread) ------

    def record_failure(
        self, name: str, kind: str, method: str, error: BaseException
    ) -> None:
        self._failure = _CallbackFailure(name, kind, method, error)

    def clear_failure(self) -> None:
        self._failure = None

    def take_failure(self) -> Optional[_CallbackFailure]:
        failure = self._failure
        self._failure = None
        return failure

    def wrap_plain_callback(
        self, name: str, func: Callable[..., Any]
    ) -> Callable[..., Any]:
        """Wrap a plain scalar function so callback errors keep its name."""

        registry = self

        def wrapped(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                registry.record_failure(name, FUNCTION, "__call__", exc)
                raise

        return wrapped

    # -- public asynchronous API ---------------------------------------

    async def register(
        self,
        kind: str,
        name: str,
        num_params: int,
        implementation: Any,
        *,
        deterministic: bool = False,
    ) -> FunctionHandle:
        """Register (or replace) a function of ``kind`` and return its handle."""
        if kind not in _STATEFUL_KINDS:
            raise ValueError(f"unsupported function kind: {kind!r}")
        if not isinstance(name, str) or not name:
            raise ValueError("function name must be a non-empty string")
        if not callable(implementation):
            raise TypeError(
                f"function {name!r} implementation must be a class or callable"
            )
        return await self._connection._execute(  # type: ignore[attr-defined]
            self._register_job,
            kind,
            name,
            int(num_params),
            implementation,
            deterministic,
        )

    async def register_aggregate(
        self,
        name: str,
        num_params: int,
        aggregate_class: Any,
        *,
        deterministic: bool = False,
    ) -> FunctionHandle:
        """Register a user-defined aggregate class."""
        return await self.register(
            AGGREGATE,
            name,
            num_params,
            aggregate_class,
            deterministic=deterministic,
        )

    async def register_window_function(
        self,
        name: str,
        num_params: int,
        window_class: Any,
        *,
        deterministic: bool = False,
    ) -> FunctionHandle:
        """Register a user-defined window function class."""
        return await self.register(
            WINDOW,
            name,
            num_params,
            window_class,
            deterministic=deterministic,
        )

    async def unregister(self, name: str, kind: Optional[str] = None) -> int:
        """Remove the named function(s); returns the number removed."""
        return await self._connection._execute(  # type: ignore[attr-defined]
            self._unregister_job,
            name,
            kind,
        )

    async def declare(
        self, specifications: Iterable[FunctionDeclaration]
    ) -> List[FunctionHandle]:
        """Register a batch of declarative function specifications."""
        handles: List[FunctionHandle] = []
        for specification in specifications:
            spec = _coerce_spec(specification)
            if spec.kind == WINDOW:
                handles.append(
                    await self.register_window_function(
                        spec.name,
                        spec.num_params,
                        spec.implementation,
                        deterministic=spec.deterministic,
                    )
                )
            else:
                handles.append(
                    await self.register_aggregate(
                        spec.name,
                        spec.num_params,
                        spec.implementation,
                        deterministic=spec.deterministic,
                    )
                )
        return handles

    async def close(self) -> None:
        """Drop all registry bookkeeping (SQLite registrations die with conn)."""
        await self._connection._execute(self._close_job)  # type: ignore[attr-defined]

    def enqueue_registration(
        self,
        kind: str,
        name: str,
        num_params: int,
        implementation: Any,
        deterministic: bool = False,
    ) -> None:
        """Enqueue a registration without awaiting it.

        Used by the decorator-style entry points so a declaration made
        while a test/body is executing is queued ahead of the first query
        job that follows it.  Registration errors are retrieved from the
        internal future and logged rather than lost.
        """
        job = partial(
            self._register_job,
            kind,
            name,
            int(num_params),
            implementation,
            deterministic,
        )
        connection = self._connection
        guarded = connection._guard_worker_job(job)  # type: ignore[attr-defined]

        future: Optional[asyncio.Future] = None
        try:
            loop = asyncio.get_running_loop()
            future = loop.create_future()

            def _report_registration_failure(done: asyncio.Future) -> None:
                if not done.cancelled() and done.exception() is not None:
                    LOG.warning(
                        "declarative %s function %r registration failed",
                        kind,
                        name,
                        exc_info=done.exception(),
                    )

            future.add_done_callback(_report_registration_failure)
        except RuntimeError:
            future = None

        connection._tx.put_nowait((future, guarded))  # type: ignore[attr-defined]

    async def __aenter__(self) -> "FunctionRegistry":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    # -- worker-thread jobs --------------------------------------------

    def _register_job(
        self,
        kind: str,
        name: str,
        num_params: int,
        implementation: Any,
        deterministic: bool,
    ) -> FunctionHandle:
        key = (kind, name)
        previous = self._versions.get(key)
        handle = FunctionHandle(
            self,
            kind=kind,
            name=name,
            num_params=num_params,
            implementation=implementation,
            version=previous.version + 1 if previous is not None else 1,
            deterministic=deterministic,
        )
        wrapper = _build_recording_class(
            self, kind=kind, name=name, implementation=implementation
        )
        handle._wrapper = wrapper
        self._versions[key] = handle
        self._apply(handle, wrapper)
        return handle

    def _apply(self, handle: FunctionHandle, wrapper: Optional[type] = None) -> None:
        key = (handle.kind, handle.name)
        wrapper = wrapper if wrapper is not None else handle._wrapper
        raw_connection = self._connection._conn  # type: ignore[attr-defined]
        try:
            if handle.kind == WINDOW:
                create_window = getattr(raw_connection, "create_window_function", None)
                if create_window is None:
                    raise sqlite3.NotSupportedError(
                        "sqlite3.Connection.create_window_function requires "
                        "Python 3.10 or newer"
                    )
                create_window(handle.name, handle.num_params, wrapper)
            else:
                raw_connection.create_aggregate(handle.name, handle.num_params, wrapper)
        except sqlite3.Error as exc:
            if self._is_in_use_error(exc):
                # A prepared statement still references the previous
                # definition.  SQLite refuses the swap; keep the desired
                # version pending and retry at the next queue boundary.
                self._pending[key] = handle
                handle.applied = False
                return
            raise
        self._pending.pop(key, None)
        handle.applied = True

    def flush_pending(self) -> None:
        """Retry deferred swaps; called at worker-job boundaries."""
        if not self._pending:
            return
        for handle in list(self._pending.values()):
            try:
                self._apply(handle)
            except sqlite3.Error:
                # Still pinned by an open cursor/statement; retry later.
                continue

    def _unregister_job(self, name: str, kind: Optional[str]) -> int:
        keys = [
            key
            for key in list(self._versions)
            if key[1] == name and (kind is None or key[0] == kind)
        ]
        for key in keys:
            handle = self._versions.pop(key)
            handle.unloaded = True
            self._pending.pop(key, None)
            self._clear_registration(key, handle.num_params)
        return len(keys)

    def _close_job(self) -> None:
        for (kind, name), handle in list(self._versions.items()):
            handle.unloaded = True
            self._clear_registration((kind, name), handle.num_params)
        self._versions.clear()
        self._pending.clear()

    def _clear_registration(self, key: Tuple[str, str], num_params: int) -> None:
        kind, name = key
        raw_connection = self._connection._conn  # type: ignore[attr-defined]
        try:
            if kind == WINDOW:
                raw_connection.create_window_function(name, num_params, None)
            else:
                raw_connection.create_aggregate(name, num_params, None)
        except sqlite3.Error:
            # An active statement may pin the registration; the name is
            # already removed from the registry and connection close
            # releases the remaining SQLite state.
            pass

    @staticmethod
    def _is_in_use_error(exc: sqlite3.Error) -> bool:
        message = str(exc).lower()
        return (
            "locked" in message
            or "error creating function" in message
            or "error creating aggregate" in message
        )
