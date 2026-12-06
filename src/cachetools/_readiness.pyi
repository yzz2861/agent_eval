from collections.abc import Callable, Iterable, Iterator
from types import TracebackType
from typing import Any, Generic, Protocol, TypeVar

__all__ = (
    "CompositeSubscription",
    "Readiness",
    "ReadinessEvent",
    "ReadinessSubscription",
)

_KT = TypeVar("_KT")
_VT = TypeVar("_VT")
_TT = TypeVar("_TT")

class ReadinessEvent(Generic[_KT, _VT, _TT]):
    READY: str
    FAILURE: str
    DELETE: str
    EVICT: str
    EXPIRE: str
    kind: str
    key: _KT
    value: _VT | BaseException
    time: _TT
    source: Any

class _Subscription(Protocol[_KT, _VT, _TT]):
    def __and__(
        self, other: _Subscription[Any, Any, Any]
    ) -> CompositeSubscription[_KT, _VT, _TT]: ...

class ReadinessSubscription(_Subscription[_KT, _VT, _TT], Generic[_KT, _VT, _TT]):
    def __enter__(self) -> ReadinessSubscription[_KT, _VT, _TT]: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...
    def __iter__(self) -> Iterator[ReadinessEvent[_KT, _VT, _TT]]: ...
    def __and__(
        self, other: _Subscription[Any, Any, Any]
    ) -> CompositeSubscription[_KT, _VT | Any, _TT | Any]: ...
    def get(
        self, block: bool = True, timeout: float | None = None
    ) -> ReadinessEvent[_KT, _VT, _TT]: ...
    def wait(self, timeout: float | None = None) -> bool: ...
    def drain(self) -> list[ReadinessEvent[_KT, _VT, _TT]]: ...
    def close(self) -> None: ...

class CompositeSubscription(_Subscription[_KT, _VT, _TT], Generic[_KT, _VT, _TT]):
    def __enter__(self) -> CompositeSubscription[_KT, _VT, _TT]: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...
    def __iter__(self) -> Iterator[ReadinessEvent[_KT, _VT, _TT]]: ...
    def __and__(
        self, other: _Subscription[Any, Any, Any]
    ) -> CompositeSubscription[_KT, _VT | Any, _TT | Any]: ...
    def get(
        self, block: bool = True, timeout: float | None = None
    ) -> ReadinessEvent[_KT, _VT, _TT]: ...
    def wait(self, timeout: float | None = None) -> bool: ...
    def drain(self) -> list[ReadinessEvent[_KT, _VT, _TT]]: ...
    def close(self) -> None: ...

class Readiness(Generic[_KT, _VT, _TT]):
    _event_kind: str | None
    def __init__(
        self,
        cache: Any,
        timer: Callable[[], _TT] = ...,
    ) -> None: ...
    def subscribe(
        self,
        keys: Iterable[_KT],
        *,
        immediate: bool = True,
    ) -> ReadinessSubscription[_KT, _VT, _TT]: ...
    def fail(self, key: _KT, error: BaseException) -> None: ...
