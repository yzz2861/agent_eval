from __future__ import annotations

import builtins
import collections.abc
import types
import typing
from dataclasses import dataclass


__all__ = [
    'AuthorizationScope',
    'ConsumptionPhase',
    'ConsumptionPhaseError',
    'HostMismatchError',
    'LazyResult',
    'Phase',
    'ResultBoundary',
    'ResultBoundaryClosed',
    'ResultBoundaryError',
    'ResultHandle',
    'UnsupportedResultType',
]


class ResultBoundaryError(RuntimeError):
    """Base error for the optional result boundary."""


class UnsupportedResultType(ResultBoundaryError, TypeError):
    """The result type was not explicitly authorized for lazy consumption."""


class ResultBoundaryClosed(ResultBoundaryError):
    """The boundary or the result handle has already been closed."""


class ConsumptionPhaseError(ResultBoundaryError):
    """The result is being consumed outside its owning phase."""


class HostMismatchError(ResultBoundaryClosed, ConsumptionPhaseError):
    """The result belongs to a host which is no longer active."""


Reader: typing.TypeAlias = typing.Callable[[typing.Any], typing.Any]
Closer: typing.TypeAlias = typing.Callable[[typing.Any], None]
AllowedTypes: typing.TypeAlias = (
    collections.abc.Iterable[type]
    | collections.abc.Mapping[
        type,
        Reader | tuple[Reader, Closer | None],
    ]
)


@dataclass(frozen=True)
class _Adapter:
    reader: Reader
    closer: Closer | None = None


def _next_value(result: typing.Any) -> typing.Any:
    return builtins.next(result)


def _close_generator(result: typing.Any) -> None:
    typing.cast(typing.Any, result).close()


def _default_adapters() -> tuple[tuple[type, _Adapter], ...]:
    next_adapter = _Adapter(_next_value)
    generator_adapter = _Adapter(_next_value, _close_generator)
    iterator_types: tuple[type, ...] = (
        type(iter(())),
        type(iter([])),
        type(iter({})),
        type(iter(frozenset())),
        type(iter('')),
        type(iter(b'')),
        type(iter(range(0))),
        type(iter({}.items())),
        type(iter({}.keys())),
        type(iter({}.values())),
        type(reversed([])),
        type(reversed(())),
        type(reversed(range(0))),
        map,
        filter,
        zip,
        enumerate,
    )
    return (
        (types.GeneratorType, generator_adapter),
        *((iterator_type, next_adapter) for iterator_type in iterator_types),
    )


_DEFAULT_ADAPTERS = _default_adapters()


class ConsumptionPhase:
    """An authorization scope in which lazy results may be consumed.

    A phase is created by :meth:`ResultBoundary.phase` and becomes active
    while it is used as a context manager.  A registered result records the
    phase which owns it; :meth:`ResultBoundary.next` refuses to advance the
    result once that phase is no longer the boundary's current phase.
    """

    __slots__ = (
        'active',
        'boundary',
        'host',
        'invalidated',
        'name',
        '_depth',
    )

    def __init__(
            self,
            boundary: ResultBoundary,
            name: str | None = None,
            host: typing.Any = None) -> None:
        self.boundary = boundary
        self.name = name
        self.host = host
        self.active = False
        self.invalidated = False
        self._depth = 0

    def __enter__(self) -> ConsumptionPhase:
        self.boundary._enter_phase(self)
        return self

    def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc: BaseException | None,
            traceback: types.TracebackType | None) -> typing.Literal[False]:
        self.boundary._exit_phase(self)
        return False

    def __repr__(self) -> str:
        return (
            f'<ConsumptionPhase {id(self):#x} name={self.name!r}'
            f' active={self.active!r}'
            f' invalidated={self.invalidated!r}>'
        )


@dataclass(eq=False)
class LazyResult:
    """A registered result which is consumed one value at a time."""

    boundary: ResultBoundary
    result: typing.Any
    scope: ConsumptionPhase
    host: typing.Any
    taken: int = 0
    exhausted: bool = False
    closed: bool = False
    close_reason: str | None = None

    @property
    def owner(self) -> ConsumptionPhase:
        """The phase which owns this result."""
        return self.scope

    @property
    def value(self) -> typing.Any:
        """The registered object itself; no protocol is executed."""
        return self.result

    def next(self) -> typing.Any:
        return self.boundary.next(self)

    def take(self) -> typing.Any:
        return self.boundary.next(self)

    def consume(self) -> typing.Any:
        return self.boundary.next(self)

    def close(self) -> None:
        self.boundary.close(self)

    def __iter__(self) -> LazyResult:
        return self

    def __next__(self) -> typing.Any:
        return self.boundary.next(self)

    def __repr__(self) -> str:
        return (
            f'<LazyResult type={type(self.result).__name__!r}'
            f' taken={self.taken} exhausted={self.exhausted!r}'
            f' closed={self.closed!r}>'
        )


class ResultBoundary:
    """Optional boundary for results produced by a restricted host call.

    Only exact, explicitly authorized result types are registered for lazy
    consumption.  Type checks are performed with ``type(result) is allowed``
    so that registering an object never executes its ``__iter__``,
    ``__next__``, ``__await__`` or other user protocol.
    """

    def __init__(
            self,
            host: typing.Any = None,
            *,
            allowed_types: AllowedTypes | None = None,
            default_types: bool = True) -> None:
        self.host = host
        self._closed = False
        self._adapters: list[tuple[type, _Adapter]] = []
        if default_types:
            self._adapters.extend(_DEFAULT_ADAPTERS)
        self._handles: list[LazyResult] = []
        self._phase_stack: list[ConsumptionPhase] = []
        self._ambient = ConsumptionPhase(
            self, name='<ambient>', host=self.host)
        self._ambient.active = True
        self._phase_stack.append(self._ambient)

        if allowed_types is not None:
            if isinstance(allowed_types, collections.abc.Mapping):
                for result_type, value in allowed_types.items():
                    if isinstance(value, tuple):
                        reader, closer = value
                    else:
                        reader, closer = value, None
                    self.register_type(
                        result_type, reader=reader, closer=closer)
            else:
                for result_type in allowed_types:
                    self.register_type(result_type)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def current_phase(self) -> ConsumptionPhase:
        """The phase which may currently register and consume results."""
        return self._phase_stack[-1]

    @property
    def open_handles(self) -> tuple[LazyResult, ...]:
        """Registered results which have not been closed or exhausted."""
        return tuple(self._handles)

    def __enter__(self) -> ResultBoundary:
        self._ensure_open()
        return self

    def __exit__(
            self,
            exc_type: type[BaseException] | None,
            exc: BaseException | None,
            traceback: types.TracebackType | None) -> typing.Literal[False]:
        self.close()
        return False

    def _ensure_open(self) -> None:
        if self._closed:
            raise ResultBoundaryClosed('the result boundary is closed')

    def _adapter_for(self, result: typing.Any) -> _Adapter | None:
        result_type = type(result)
        for allowed_type, adapter in self._adapters:
            if result_type is allowed_type:
                return adapter
        return None

    def register_type(
            self,
            result_type: type,
            *,
            reader: Reader = _next_value,
            closer: Closer | None = None) -> None:
        """Authorize an exact result type for lazy consumption."""
        self._ensure_open()
        if type(result_type) is not type:
            raise TypeError('result types must be plain classes')
        adapter = _Adapter(reader, closer)
        for index, (known_type, _) in enumerate(self._adapters):
            if known_type is result_type:
                self._adapters[index] = (known_type, adapter)
                return
        self._adapters.append((result_type, adapter))

    def is_lazy(self, result: typing.Any) -> bool:
        """Whether ``result`` is an authorized lazy result type."""
        return self._adapter_for(result) is not None

    def phase(self, name: str | None = None) -> ConsumptionPhase:
        """Create a consumption phase to be used as a context manager."""
        self._ensure_open()
        return ConsumptionPhase(self, name=name, host=self.host)

    def open_phase(self, name: str | None = None) -> ConsumptionPhase:
        return self.phase(name)

    def scope(self, name: str | None = None) -> ConsumptionPhase:
        """Alias for :meth:`phase`."""
        return self.phase(name)

    def authorization_scope(
            self,
            name: str | None = None) -> ConsumptionPhase:
        """Alias for :meth:`phase`."""
        return self.phase(name)

    def _enter_phase(self, phase: ConsumptionPhase) -> None:
        self._ensure_open()
        if phase.boundary is not self:
            raise ConsumptionPhaseError(
                'the phase belongs to another result boundary')
        if phase.invalidated or phase.host is not self.host:
            raise HostMismatchError(
                'the consumption phase belongs to another host')
        phase._depth += 1
        phase.active = True
        self._phase_stack.append(phase)

    def _exit_phase(self, phase: ConsumptionPhase) -> None:
        if phase._depth:
            phase._depth -= 1
        if not phase._depth:
            phase.active = False
        for index in range(len(self._phase_stack) - 1, -1, -1):
            if self._phase_stack[index] is phase:
                del self._phase_stack[index]
                break

    def _check_phase(
            self,
            scope: ConsumptionPhase,
            requested_scope: typing.Any) -> None:
        if requested_scope is not None and requested_scope is not scope:
            raise ConsumptionPhaseError(
                'the result is not owned by the requested phase')
        if scope.invalidated:
            raise HostMismatchError('the owning phase is no longer valid')
        if self.current_phase is not scope:
            raise ConsumptionPhaseError(
                'lazy results may only be consumed in their owning phase')

    def register(
            self,
            result: typing.Any,
            scope: typing.Any = None) -> LazyResult:
        """Register an authorized lazy result for its owning phase.

        Registration itself only inspects ``type(result)``.  Unsupported
        result types raise :class:`UnsupportedResultType` without touching
        the object's user protocols.
        """
        self._ensure_open()
        if self._adapter_for(result) is None:
            raise UnsupportedResultType(
                'result type is not registered for lazy consumption')
        if scope is None:
            phase = self.current_phase
        elif isinstance(scope, ConsumptionPhase):
            phase = scope
        else:
            raise TypeError('scope must be a ConsumptionPhase')
        if phase.boundary is not self:
            raise ConsumptionPhaseError(
                'the phase belongs to another result boundary')
        self._check_phase(phase, None)
        handle = LazyResult(
            boundary=self,
            result=result,
            scope=phase,
            host=self.host,
        )
        self._handles.append(handle)
        return handle

    def register_result(
            self,
            result: typing.Any,
            scope: typing.Any = None) -> typing.Any:
        """Register only authorized lazy results; pass everything else through.

        This is the hook used by the host integration.  Non-lazy results are
        completed work and are returned unchanged.  No user protocol is
        executed for either case.
        """
        self._ensure_open()
        if not self.is_lazy(result):
            return result
        return self.register(result, scope=scope)

    def next(
            self,
            handle: typing.Any,
            scope: typing.Any = None) -> typing.Any:
        """Return the next value, but only inside the owning phase."""
        self._ensure_open()
        if not isinstance(handle, LazyResult):
            raise TypeError('handle must be a LazyResult')
        if handle.boundary is not self:
            raise ResultBoundaryError(
                'the result belongs to another result boundary')
        if handle.host is not self.host:
            raise HostMismatchError(
                'the result belongs to another host')
        if handle.closed:
            raise ResultBoundaryClosed('the lazy result is closed')
        if handle.exhausted:
            raise StopIteration
        if scope is not None and not isinstance(scope, ConsumptionPhase):
            raise TypeError('scope must be a ConsumptionPhase')
        self._check_phase(handle.scope, scope)

        adapter = self._adapter_for(handle.result)
        if adapter is None:  # pragma: no cover - guarded by registration
            raise UnsupportedResultType(
                'the result type is no longer registered')
        try:
            value = adapter.reader(handle.result)
        except StopIteration:
            handle.exhausted = True
            self._remove_handle(handle)
            raise
        handle.taken += 1
        return value

    def take(
            self,
            handle: typing.Any,
            scope: typing.Any = None) -> typing.Any:
        return self.next(handle, scope)

    def consume(
            self,
            handle: typing.Any,
            scope: typing.Any = None) -> typing.Any:
        return self.next(handle, scope)

    def advance(
            self,
            handle: typing.Any,
            scope: typing.Any = None) -> typing.Any:
        return self.next(handle, scope)

    def _remove_handle(self, handle: LazyResult) -> None:
        for index, known_handle in enumerate(self._handles):
            if known_handle is handle:
                del self._handles[index]
                return

    def _close_handle(self, handle: LazyResult, reason: str) -> None:
        if handle.closed:
            return
        handle.closed = True
        handle.close_reason = reason
        self._remove_handle(handle)
        adapter = self._adapter_for(handle.result)
        if adapter is not None and adapter.closer is not None:
            adapter.closer(handle.result)

    def close(self, handle: typing.Any = None) -> None:
        """Close one lazy result, or the whole boundary and all its results."""
        if handle is not None:
            if not isinstance(handle, LazyResult):
                raise TypeError('handle must be a LazyResult')
            if handle.boundary is not self:
                raise ResultBoundaryError(
                    'the result belongs to another result boundary')
            self._close_handle(handle, 'closed')
            return
        if self._closed:
            return
        for known_handle in list(self._handles):
            self._close_handle(known_handle, 'boundary closed')
        self._closed = True
        for phase in self._phase_stack:
            phase.invalidated = True
        self._ambient.invalidated = True

    def switch_host(self, host: typing.Any) -> typing.Any:
        """Move to another host and invalidate every result of the old one."""
        self._ensure_open()
        if host is self.host:
            return host
        for known_handle in list(self._handles):
            self._close_handle(known_handle, 'host switched')
        for phase in self._phase_stack:
            phase.invalidated = True
        self._ambient.invalidated = True
        self.host = host
        self._ambient = ConsumptionPhase(
            self, name='<ambient>', host=self.host)
        self._ambient.active = True
        self._phase_stack = [self._ambient]
        return host

    def set_host(self, host: typing.Any) -> typing.Any:
        return self.switch_host(host)


Phase: typing.TypeAlias = ConsumptionPhase
AuthorizationScope: typing.TypeAlias = ConsumptionPhase
ResultHandle: typing.TypeAlias = LazyResult
