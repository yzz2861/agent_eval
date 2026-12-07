import random
from collections.abc import Callable, Iterable, Iterator, MutableMapping, Sequence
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
    "LFUCache",
    "LRUCache",
    "RRCache",
    "TLRUCache",
    "TTLCache",
    "TransferResult",
    "cached",
    "cachedmethod",
    "migrate",
    "transfer",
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

class TransferResult(Generic[_KT, _VT]):
    source: Any
    destination: Any
    transferred: dict[_KT, _VT]
    retained: dict[_KT, _VT]
    expired: dict[_KT, _VT]
    rejected: dict[_KT, _VT]
    evicted: dict[Any, Any]
    def __init__(
        self,
        source: Any,
        destination: Any,
        transferred: dict[_KT, _VT],
        retained: dict[_KT, _VT],
        expired: dict[_KT, _VT],
        rejected: dict[_KT, _VT],
        evicted: dict[Any, Any],
    ) -> None: ...
    @property
    def accepted(self) -> dict[_KT, _VT]: ...
    @property
    def moved(self) -> dict[_KT, _VT]: ...
    @property
    def inserted(self) -> dict[_KT, _VT]: ...
    @property
    def migrated(self) -> dict[_KT, _VT]: ...
    @property
    def transferred_items(self) -> dict[_KT, _VT]: ...
    @property
    def kept(self) -> dict[_KT, _VT]: ...
    @property
    def retained_items(self) -> dict[_KT, _VT]: ...
    @property
    def capacity_rejected(self) -> dict[_KT, _VT]: ...
    @property
    def failed(self) -> dict[_KT, _VT]: ...
    @property
    def dropped(self) -> dict[_KT, _VT]: ...
    @property
    def declined(self) -> dict[_KT, _VT]: ...
    @property
    def rejected_items(self) -> dict[_KT, _VT]: ...
    @property
    def expired_items(self) -> dict[_KT, _VT]: ...
    @property
    def destination_evicted(self) -> dict[Any, Any]: ...
    @property
    def evicted_items(self) -> dict[Any, Any]: ...
    @property
    def source_retained(self) -> dict[_KT, _VT]: ...
    @property
    def transferred_keys(self) -> set[_KT]: ...
    @property
    def retained_keys(self) -> set[_KT]: ...
    @property
    def expired_keys(self) -> set[_KT]: ...
    @property
    def rejected_keys(self) -> set[_KT]: ...
    @property
    def evicted_keys(self) -> set[Any]: ...

TransferReport = TransferResult
TransferOutcome = TransferResult
MigrationResult = TransferResult
MigrationReport = TransferResult
MigrateResult = TransferResult
TransferSummary = TransferResult
MigrationOutcome = TransferResult

class Cache(MutableMapping[_KT, _VT]):
    def __init__(
        self, maxsize: float, getsizeof: Callable[[_VT], float] | None = None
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
    @staticmethod
    def getsizeof(value: _VT) -> float: ...
    def deadline(self, key: _KT) -> Any | None: ...
    def remaining(self, key: _KT, time: Any | None = None) -> Any | None: ...
    expiry = deadline
    expires = deadline
    time_left = remaining
    def transfer_to(
        self,
        destination: Cache[Any, Any],
        keys: Iterable[_KT] | None = None,
        *,
        remove: bool = True,
        recompute: bool = False,
        evict: bool = True,
        map_deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
        deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
    ) -> TransferResult[_KT, _VT]: ...
    def transfer_from(
        self,
        source: Cache[Any, Any],
        keys: Iterable[_KT] | None = None,
        *,
        remove: bool = True,
        recompute: bool = False,
        evict: bool = True,
        map_deadline: Callable[[Any, Any, Any, Any, Any], Any] | None = None,
        deadline: Callable[[Any, Any, Any, Any, Any], Any] | None = None,
    ) -> TransferResult[Any, Any]: ...
    transfer = transfer_to
    migrate_to = transfer_to
    migrate = transfer_to
    move_to = transfer_to
    move = transfer_to
    handover_to = transfer_to
    handover = transfer_to
    transfer_items = transfer_to
    migrate_items = transfer_to
    export_to = transfer_to
    export = transfer_to
    migrate_from = transfer_from
    move_from = transfer_from
    handover_from = transfer_from
    import_from = transfer_from
    absorb = transfer_from
    absorb_from = transfer_from

class FIFOCache(Cache[_KT, _VT]): ...
class LFUCache(Cache[_KT, _VT]): ...
class LRUCache(Cache[_KT, _VT]): ...

class RRCache(Cache[_KT, _VT]):
    def __init__(
        self,
        maxsize: float,
        choice: Callable[[Sequence[_KT]], _KT] = random.choice,
        getsizeof: Callable[[_VT], float] | None = None,
    ) -> None: ...
    @property
    def choice(self) -> Callable[[Sequence[_KT]], _KT]: ...

class _TimedCache(Cache[_KT, _VT], Generic[_KT, _VT, _TT]):
    def __init__(
        self,
        maxsize: float,
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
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
    ) -> None: ...
    @overload
    def __init__(
        self,
        maxsize: float,
        ttl: Any,  # must be "addable" to _TT
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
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
    ) -> None: ...
    @overload
    def __init__(
        self,
        maxsize: float,
        ttu: Callable[[_KT, _VT, _TT], _TT],
        timer: Callable[[], _TT],
        getsizeof: Callable[[_VT], float] | None = None,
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
def transfer(
    source: Cache[_KT, _VT],
    destination: Cache[Any, Any],
    keys: Iterable[_KT] | None = None,
    *,
    remove: bool = True,
    recompute: bool = False,
    evict: bool = True,
    map_deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
    deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
) -> TransferResult[_KT, _VT]: ...
def migrate(
    source: Cache[_KT, _VT],
    destination: Cache[Any, Any],
    keys: Iterable[_KT] | None = None,
    *,
    remove: bool = True,
    recompute: bool = False,
    evict: bool = True,
    map_deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
    deadline: Callable[[_KT, _VT, Any, Any, Any], Any] | None = None,
) -> TransferResult[_KT, _VT]: ...

move = transfer
handover = transfer
transfer_items = transfer
migrate_items = transfer
