import random
from collections.abc import Callable, Iterator, MutableMapping, Sequence
from contextlib import AbstractContextManager
from typing import (
    Any,
    Concatenate,
    Final,
    Generic,
    Literal,
    NamedTuple,
    ParamSpec,
    Protocol,
    TypeVar,
    overload,
    type_check_only,
)

__all__: Final = (
    "Cache",
    "CacheInfo",
    "FIFOCache",
    "IntervalIndex",
    "LFUCache",
    "LRUCache",
    "RangeIndex",
    "RRCache",
    "TLRUCache",
    "TTLCache",
    "cached",
    "cachedmethod",
)
__version__: str

_P = ParamSpec("_P")
_Q = ParamSpec("_Q")
_R = TypeVar("_R")
_S = TypeVar("_S")
_T = TypeVar("_T")
_KT = TypeVar("_KT")
_VT = TypeVar("_VT")
_TT = TypeVar("_TT", default=float)
_IT = TypeVar("_IT", default=Any)

class IntervalIndex(
    MutableMapping[_KT, tuple[tuple[_IT, _IT], ...]], Generic[_KT, _IT]
):
    def __init__(
        self,
        cache: MutableMapping[Any, Any] | MutableMapping[_KT, Any] | None = None,
    ) -> None: ...
    @property
    def cache(self) -> MutableMapping[Any, Any] | None: ...
    def install(self, cache: MutableMapping[Any, Any]) -> IntervalIndex[_KT, _IT]: ...
    def register(self, key: _KT, *ranges: Any) -> IntervalIndex[_KT, _IT]: ...
    add: Callable[..., IntervalIndex[_KT, _IT]]
    add_interval: Callable[..., IntervalIndex[_KT, _IT]]
    add_intervals: Callable[..., IntervalIndex[_KT, _IT]]
    add_range: Callable[..., IntervalIndex[_KT, _IT]]
    add_ranges: Callable[..., IntervalIndex[_KT, _IT]]
    set_intervals: Callable[..., IntervalIndex[_KT, _IT]]
    register_intervals: Callable[..., IntervalIndex[_KT, _IT]]
    def unregister(self, key: _KT, default: Any = None) -> Any: ...
    discard: Callable[[_KT], Any]
    remove: Callable[[_KT], Any]
    remove_interval: Callable[[_KT], Any]
    remove_intervals: Callable[[_KT], Any]
    remove_range: Callable[[_KT], Any]
    remove_ranges: Callable[[_KT], Any]
    unregister_intervals: Callable[[_KT], Any]
    def intervals(
        self, key: _KT, default: Any = None
    ) -> tuple[tuple[_IT, _IT], ...] | Any: ...
    ranges: Callable[..., tuple[tuple[_IT, _IT], ...] | Any]
    def get(
        self, key: _KT, default: Any = None
    ) -> tuple[tuple[_IT, _IT], ...] | Any: ...
    get_intervals: Callable[..., tuple[tuple[_IT, _IT], ...] | Any]
    def find(self, start: Any, stop: Any = None) -> list[_KT]: ...
    lookup: Callable[..., list[_KT]]
    match: Callable[..., list[_KT]]
    overlaps: Callable[..., list[_KT]]
    query: Callable[..., list[_KT]]
    affected: Callable[..., list[_KT]]
    find_keys: Callable[..., list[_KT]]
    matching_keys: Callable[..., list[_KT]]
    def find_point(self, point: Any) -> list[_KT]: ...
    contains_point: Callable[[Any], list[_KT]]
    def find_interval(self, start: Any, stop: Any) -> list[_KT]: ...
    overlaps_interval: Callable[[Any, Any], list[_KT]]
    def find_many(self, *ranges: Any) -> list[_KT]: ...
    find_ranges: Callable[..., list[_KT]]
    query_ranges: Callable[..., list[_KT]]
    def invalidate(self, start: Any, stop: Any = None) -> list[_KT]: ...
    invalidate_range: Callable[..., list[_KT]]
    invalidate_interval: Callable[..., list[_KT]]
    invalidate_ranges: Callable[..., list[_KT]]
    discard_range: Callable[..., list[_KT]]
    discard_interval: Callable[..., list[_KT]]
    expire_range: Callable[..., list[_KT]]
    expire_interval: Callable[..., list[_KT]]
    invalidate_many: Callable[..., list[_KT]]
    def clear(self) -> None: ...

RangeIndex = IntervalIndex

class Cache(MutableMapping[_KT, _VT]):
    def __init__(
        self,
        maxsize: float,
        getsizeof: Callable[[_VT], float] | None = None,
        *,
        index: bool
        | IntervalIndex[_KT]
        | Callable[[_KT, _VT], Any]
        | MutableMapping[_KT, Any]
        | None = None,
        interval_index: bool
        | IntervalIndex[_KT]
        | MutableMapping[_KT, Any]
        | None = None,
        range_index: bool | IntervalIndex[_KT] | MutableMapping[_KT, Any] | None = None,
    ) -> None: ...
    def __getitem__(self, key: _KT) -> _VT: ...
    def __setitem__(self, key: _KT, value: _VT) -> None: ...
    def __delitem__(self, key: _KT) -> None: ...
    def __missing__(self, key: _KT) -> _VT: ...
    def __iter__(self) -> Iterator[_KT]: ...
    def __len__(self) -> int: ...
    @overload
    def pop(self, key: _KT) -> _VT: ...
    @overload
    def pop(self, key: _KT, default: _VT | _T) -> _VT | _T: ...
    @overload
    def setdefault(
        self: Cache[_KT, _T | None], key: _KT, default: None = None
    ) -> _T | None: ...
    @overload
    def setdefault(self, key: _KT, default: _VT) -> _VT: ...
    @property
    def maxsize(self) -> float: ...
    @property
    def currsize(self) -> float: ...
    @property
    def interval_index(self) -> IntervalIndex[_KT]: ...
    @interval_index.setter
    def interval_index(
        self,
        index: bool
        | IntervalIndex[_KT]
        | Callable[[_KT, Any], Any]
        | MutableMapping[_KT, Any]
        | None,
    ) -> None: ...
    @property
    def range_index(self) -> IntervalIndex[_KT]: ...
    @range_index.setter
    def range_index(
        self,
        index: bool
        | IntervalIndex[_KT]
        | Callable[[_KT, Any], Any]
        | MutableMapping[_KT, Any]
        | None,
    ) -> None: ...
    @property
    def index(self) -> IntervalIndex[_KT]: ...
    @index.setter
    def index(
        self,
        index: bool
        | IntervalIndex[_KT]
        | Callable[[_KT, Any], Any]
        | MutableMapping[_KT, Any]
        | None,
    ) -> None: ...
    def register(self, key: _KT, *ranges: Any) -> IntervalIndex[_KT]: ...
    register_intervals: Callable[..., IntervalIndex[_KT]]
    add: Callable[..., IntervalIndex[_KT]]
    add_interval: Callable[..., IntervalIndex[_KT]]
    add_intervals: Callable[..., IntervalIndex[_KT]]
    add_range: Callable[..., IntervalIndex[_KT]]
    add_ranges: Callable[..., IntervalIndex[_KT]]
    set_intervals: Callable[..., IntervalIndex[_KT]]
    def unregister(self, key: _KT, default: Any = None) -> Any: ...
    discard: Callable[[_KT], Any]
    remove: Callable[[_KT], Any]
    remove_interval: Callable[[_KT], Any]
    remove_intervals: Callable[[_KT], Any]
    remove_range: Callable[[_KT], Any]
    remove_ranges: Callable[[_KT], Any]
    unregister_intervals: Callable[[_KT], Any]
    def intervals(
        self, key: _KT, default: Any = None
    ) -> tuple[tuple[Any, Any], ...] | Any: ...
    ranges: Callable[..., tuple[tuple[Any, Any], ...] | Any]
    get_intervals: Callable[..., tuple[tuple[Any, Any], ...] | Any]
    def lookup(self, start: Any, stop: Any = None) -> list[_KT]: ...
    find: Callable[..., list[_KT]]
    find_keys: Callable[..., list[_KT]]
    match: Callable[..., list[_KT]]
    matching_keys: Callable[..., list[_KT]]
    query: Callable[..., list[_KT]]
    def lookup_point(self, point: Any) -> list[_KT]: ...
    find_point: Callable[[Any], list[_KT]]
    contains_point: Callable[[Any], list[_KT]]
    def lookup_interval(self, start: Any, stop: Any) -> list[_KT]: ...
    find_interval: Callable[[Any, Any], list[_KT]]
    overlaps: Callable[[Any, Any], list[_KT]]
    overlaps_interval: Callable[[Any, Any], list[_KT]]
    def lookup_many(self, *ranges: Any) -> list[_KT]: ...
    find_many: Callable[..., list[_KT]]
    find_ranges: Callable[..., list[_KT]]
    lookup_ranges: Callable[..., list[_KT]]
    query_ranges: Callable[..., list[_KT]]
    def invalidate(self, start: Any, stop: Any = None) -> list[_KT]: ...
    invalidate_range: Callable[..., list[_KT]]
    invalidate_interval: Callable[..., list[_KT]]
    invalidate_ranges: Callable[..., list[_KT]]
    affected: Callable[..., list[_KT]]
    discard_range: Callable[..., list[_KT]]
    discard_interval: Callable[..., list[_KT]]
    expire_range: Callable[..., list[_KT]]
    expire_interval: Callable[..., list[_KT]]
    invalidate_many: Callable[..., list[_KT]]
    @staticmethod
    def getsizeof(value: _VT) -> float: ...

class FIFOCache(Cache[_KT, _VT]): ...
class LFUCache(Cache[_KT, _VT]): ...
class LRUCache(Cache[_KT, _VT]): ...

class RRCache(Cache[_KT, _VT]):
    def __init__(
        self,
        maxsize: float,
        choice: Callable[[Sequence[_KT]], _KT] = random.choice,
        getsizeof: Callable[[_VT], float] | None = None,
        *,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...
    @property
    def choice(self) -> Callable[[Sequence[_KT]], _KT]: ...

class _TimedCache(Cache[_KT, _VT], Generic[_KT, _VT, _TT]):
    def __init__(
        self,
        maxsize: float,
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
        *,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...

    class _Timer(AbstractContextManager[_T]):
        def __init__(self, timer: Callable[[], _T]) -> None: ...
        def __call__(self) -> _T: ...
        def __enter__(self) -> _T: ...
        def __exit__(self, *exc: object) -> None: ...
        def __getattr__(self, name: str) -> Any: ...

    @property
    def timer(self) -> _Timer[_TT]: ...

class TTLCache(_TimedCache[_KT, _VT, _TT]):
    @overload  # without timer, _TT takes its default
    def __init__(
        self,
        maxsize: float,
        ttl: float,
        *,
        getsizeof: Callable[[_VT], float] | None = None,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self,
        maxsize: float,
        ttl: Any,  # must be "addable" to _TT
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
        *,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...
    @property
    def ttl(self) -> Any: ...
    def expire(self, time: _TT | None = None) -> list[tuple[_KT, _VT]]: ...

class TLRUCache(_TimedCache[_KT, _VT, _TT]):
    @overload  # without timer, _TT takes its default
    def __init__(
        self,
        maxsize: float,
        ttu: Callable[[_KT, _VT, float], float],
        *,
        getsizeof: Callable[[_VT], float] | None = None,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...
    @overload
    def __init__(
        self,
        maxsize: float,
        ttu: Callable[[_KT, _VT, _TT], _TT],
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
        *,
        index: bool | IntervalIndex[_KT] | Callable[[_KT, _VT], Any] | None = None,
        interval_index: bool | IntervalIndex[_KT] | None = None,
        range_index: bool | IntervalIndex[_KT] | None = None,
    ) -> None: ...
    @property
    def ttu(self) -> Callable[[_KT, _VT, _TT], _TT]: ...
    def expire(self, time: _TT | None = None) -> list[tuple[_KT, _VT]]: ...

class CacheInfo(NamedTuple):
    hits: int
    misses: int
    maxsize: float | None
    currsize: float

@type_check_only
class _AbstractCondition(AbstractContextManager[Any], Protocol):
    def wait(self, timeout: float | None = None) -> bool: ...
    def wait_for(
        self, predicate: Callable[[], _T], timeout: float | None = None
    ) -> _T: ...
    def notify(self, n: int = 1) -> None: ...
    def notify_all(self) -> None: ...

@type_check_only
class _cached_wrapper(Generic[_P, _R]):
    __wrapped__: Callable[_P, _R]
    __name__: str
    __qualname__: str
    __doc__: str | None
    cache: MutableMapping[Any, Any]
    cache_key: Callable[..., Any] = ...
    cache_lock: AbstractContextManager[Any] | None = None
    cache_condition: _AbstractCondition | None = None
    @overload  # class access, e.g. Cls.method
    def __get__(
        self, obj: None, objtype: type | None = None
    ) -> _cached_wrapper[_P, _R]: ...
    @overload  # instance access binds the first parameter
    def __get__(
        self: _cached_wrapper[Concatenate[_S, _Q], _R],
        obj: _S,
        objtype: type | None = None,
    ) -> _cached_wrapper[_Q, _R]: ...
    @overload  # fallback, e.g. when wrapped by @staticmethod or @classmethod
    def __get__(
        self, obj: object, objtype: type | None = None
    ) -> _cached_wrapper[_P, _R]: ...
    def __call__(self, /, *args: _P.args, **kwargs: _P.kwargs) -> _R: ...
    def cache_clear(self) -> None: ...

@type_check_only
class _cached_wrapper_info(_cached_wrapper[_P, _R]):
    @overload
    def __get__(
        self, obj: None, objtype: type | None = None
    ) -> _cached_wrapper_info[_P, _R]: ...
    @overload
    def __get__(
        self: _cached_wrapper_info[Concatenate[_S, _Q], _R],
        obj: _S,
        objtype: type | None = None,
    ) -> _cached_wrapper_info[_Q, _R]: ...
    # Pyright cannot match the self-typed base overload.  Each return type is
    # the _cached_wrapper_info subtype of the corresponding base return type.
    @overload
    def __get__(  # pyright: ignore[reportIncompatibleMethodOverride]
        self, obj: object, objtype: type | None = None
    ) -> _cached_wrapper_info[_P, _R]: ...
    def cache_info(self) -> CacheInfo: ...

@overload
def cached(
    cache: MutableMapping[_KT, Any],
    key: Callable[..., _KT] = ...,
    lock: AbstractContextManager[Any] | None = None,
    condition: _AbstractCondition | None = None,
    *,
    info: Literal[True],
) -> Callable[[Callable[_P, _R]], _cached_wrapper_info[_P, _R]]: ...
@overload
def cached(
    cache: MutableMapping[_KT, Any],
    key: Callable[..., _KT] = ...,
    lock: AbstractContextManager[Any] | None = None,
    condition: _AbstractCondition | None = None,
    info: Literal[False] = ...,
) -> Callable[[Callable[_P, _R]], _cached_wrapper[_P, _R]]: ...
@overload
def cached(
    cache: MutableMapping[_KT, Any],
    key: Callable[..., _KT],
    lock: AbstractContextManager[Any] | None,
    condition: _AbstractCondition | None,
    info: Literal[True],
) -> Callable[[Callable[_P, _R]], _cached_wrapper_info[_P, _R]]: ...

@type_check_only
class _cachedmethod_unbound(Generic[_P, _R]):
    __wrapped__: Callable[Concatenate[Any, _P], _R]
    __name__: str
    __qualname__: str
    __doc__: str | None
    @overload
    def __get__(
        self, obj: None, objtype: type | None = None
    ) -> _cachedmethod_unbound[_P, _R]: ...
    @overload
    def __get__(
        self, obj: Any, objtype: type | None = None
    ) -> _cachedmethod_wrapper[_P, _R]: ...
    def __call__(self, obj: Any, /, *args: _P.args, **kwargs: _P.kwargs) -> _R: ...

@type_check_only
class _cachedmethod_wrapper(Generic[_P, _R]):
    __wrapped__: Callable[Concatenate[Any, _P], _R]
    __name__: str
    __qualname__: str
    __doc__: str | None
    cache: MutableMapping[Any, Any]
    cache_key: Callable[..., Any] = ...
    cache_lock: AbstractContextManager[Any] | None = None
    cache_condition: _AbstractCondition | None = None
    def __set_name__(self, owner: type, name: str) -> None: ...
    @overload
    def __get__(
        self, obj: None, objtype: type | None = None
    ) -> _cachedmethod_unbound[_P, _R]: ...
    @overload
    def __get__(
        self, obj: Any, objtype: type | None = None
    ) -> _cachedmethod_wrapper[_P, _R]: ...
    def __call__(self, /, *args: _P.args, **kwargs: _P.kwargs) -> _R: ...
    def cache_clear(self) -> None: ...

@type_check_only
class _cachedmethod_wrapper_info(_cachedmethod_wrapper[_P, _R]):
    @overload
    def __get__(
        self, obj: None, objtype: type | None = None
    ) -> _cachedmethod_unbound[_P, _R]: ...
    @overload
    def __get__(
        self, obj: Any, objtype: type | None = None
    ) -> _cachedmethod_wrapper_info[_P, _R]: ...
    def cache_info(self) -> CacheInfo: ...

@overload
def cachedmethod(
    cache: Callable[[Any], MutableMapping[_KT, Any]],
    key: Callable[..., _KT] = ...,
    lock: Callable[[Any], AbstractContextManager[Any]] | None = None,
    condition: Callable[[Any], _AbstractCondition] | None = None,
    *,
    info: Literal[True],
) -> Callable[
    [Callable[Concatenate[Any, _P], _R]], _cachedmethod_wrapper_info[_P, _R]
]: ...
@overload
def cachedmethod(
    cache: Callable[[Any], MutableMapping[_KT, Any]],
    key: Callable[..., _KT] = ...,
    lock: Callable[[Any], AbstractContextManager[Any]] | None = None,
    condition: Callable[[Any], _AbstractCondition] | None = None,
    info: Literal[False] = ...,
) -> Callable[[Callable[Concatenate[Any, _P], _R]], _cachedmethod_wrapper[_P, _R]]: ...
@overload
def cachedmethod(
    cache: Callable[[Any], MutableMapping[_KT, Any]],
    key: Callable[..., _KT],
    lock: Callable[[Any], AbstractContextManager[Any]] | None,
    condition: Callable[[Any], _AbstractCondition] | None,
    info: Literal[True],
) -> Callable[
    [Callable[Concatenate[Any, _P], _R]], _cachedmethod_wrapper_info[_P, _R]
]: ...
