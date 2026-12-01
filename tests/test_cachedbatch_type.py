from cachetools import (
    LRUCache,
    cached,
    cachedbatch,
    cachedbatchmethod,
    cachedmethod,
)


@cached(LRUCache(10), info=True)
def get_value(n: int) -> int:
    return n * 10


@cachedbatch(get_value)
def get_values(ns: list[int]) -> dict[int, int]:
    return {n: n * 10 for n in ns}


class CachedClient:
    def __init__(self) -> None:
        self.cache = LRUCache(10)

    @cachedmethod(lambda self: self.cache, info=True)
    def get_value(self, n: int) -> int:
        return n * 10

    @cachedbatchmethod(get_value)
    def get_values(self, ns: list[int]) -> dict[int, int]:
        return {n: n * 10 for n in ns}


result: list[int] = get_values([1])
method_result: list[int] = CachedClient().get_values([1])
info = get_values.cache_info()
method_info = CachedClient().get_values.cache_info()
