import asyncio
import collections

import pytest

import ijson
from ijson.multiplex import Route


JSON = b'''{
  "products": [
    {"id": 1, "price": {"amount": 10, "currency": "USD"}},
    {"id": 2, "price": {"amount": 20, "currency": "USD"}}
  ]
}'''

PRODUCTS = [
    {"id": 1, "price": {"amount": 10, "currency": "USD"}},
    {"id": 2, "price": {"amount": 20, "currency": "USD"}},
]
PRICES = [
    {"amount": 10, "currency": "USD"},
    {"amount": 20, "currency": "USD"},
]


class NonRewindableSyncReader:
    def __init__(self, data, chunk_size=7):
        self._chunks = collections.deque(
            data[i:i + chunk_size] for i in range(0, len(data), chunk_size)
        )
        self.reads = 0
        self.initial_chunk_count = len(self._chunks)

    def read(self, size):
        self.reads += 1
        remaining = size
        data = b""
        while remaining and self._chunks:
            chunk = self._chunks.popleft()
            if len(chunk) <= remaining:
                data += chunk
                remaining -= len(chunk)
            else:
                data += chunk[:remaining]
                self._chunks.appendleft(chunk[remaining:])
                remaining = 0
        if not data:
            return b""
        return data


class NonRewindableAsyncReader:
    def __init__(self, data, chunk_size=7):
        self._chunks = collections.deque(
            data[i:i + chunk_size] for i in range(0, len(data), chunk_size)
        )
        self.reads = 0

    async def read(self, size):
        self.reads += 1
        await asyncio.sleep(0)
        remaining = size
        data = b""
        while remaining and self._chunks:
            chunk = self._chunks.popleft()
            if len(chunk) <= remaining:
                data += chunk
                remaining -= len(chunk)
            else:
                data += chunk[:remaining]
                self._chunks.appendleft(chunk[remaining:])
                remaining = 0
        if not data:
            return b""
        return data


def test_multiplex_returns_ancestor_and_descendant_objects():
    products, prices = ijson.multiplex(
        JSON,
        Route("products.item", window=2),
        Route("products.item.price", window=2),
    )
    assert list(products) == PRODUCTS
    assert list(prices) == PRICES


def test_multiplex_parses_source_only_once():
    source = NonRewindableSyncReader(JSON)
    with ijson.multiplex(
        source,
        Route("products.item", window=2),
        Route("products.item.price", window=2),
        backend="python",
    ) as result:
        assert list(result[0]) == PRODUCTS
        assert list(result[1]) == PRICES
    assert source.reads == 3


def test_multiplex_window_limits_buffered_outputs():
    result = ijson.multiplex(
        NonRewindableSyncReader(JSON),
        Route("products.item", window=1),
        Route("products.item.price", window=1),
        backend="python",
    )
    try:
        assert result[0].window == 1
        assert result[1].window == 1
        assert result[0]._queue.qsize() <= 1
        assert result[1]._queue.qsize() <= 1
        assert next(result[0]) == PRODUCTS[0]
        assert next(result[1]) == PRICES[0]
        assert next(result[0]) == PRODUCTS[1]
        assert next(result[1]) == PRICES[1]
    finally:
        result.close()


def test_multiplex_closing_descendant_keeps_ancestor_complete_objects():
    source = NonRewindableSyncReader(JSON)
    result = ijson.multiplex(
        source,
        Route("products.item", window=2),
        "products.item.price",
        backend="python",
    )
    assert next(result[1]) == PRICES[0]
    result[1].close()
    assert list(result[0]) == PRODUCTS
    result.close()


def test_multiplex_accepts_route_dicts_and_map_type():
    result = ijson.multiplex(
        JSON,
        {"prefix": "products.item", "window": 2, "map_type": collections.OrderedDict},
        ("products.item.price", 2, collections.OrderedDict),
    )
    products, prices = result
    assert isinstance(next(products), collections.OrderedDict)
    assert isinstance(next(prices), collections.OrderedDict)


def test_multiplex_rejects_invalid_route_window():
    with pytest.raises(ValueError, match="positive integer"):
        Route("products.item", window=0)


def test_multiplex_requires_a_route():
    with pytest.raises(ValueError, match="at least one route"):
        ijson.multiplex(JSON)


def test_multiplex_propagates_sync_parser_errors():
    result = ijson.multiplex(b'{"products": ', "products.item", backend="python")
    with pytest.raises(ijson.IncompleteJSONError):
        next(result[0])


def test_multiplex_async_returns_ancestor_and_descendant_objects():
    async def run():
        result = ijson.multiplex_async(
            NonRewindableAsyncReader(JSON),
            Route("products.item", window=2),
            Route("products.item.price", window=2),
            backend="python",
        )
        assert [product async for product in result[0]] == PRODUCTS
        assert [price async for price in result[1]] == PRICES
        await result.aclose()

    asyncio.run(run())


def test_multiplex_async_window_limits_buffered_outputs():
    async def run():
        result = ijson.multiplex_async(
            NonRewindableAsyncReader(JSON),
            Route("products.item", window=1),
            Route("products.item.price", window=1),
            backend="python",
        )
        try:
            assert result[0].window == 1
            assert result[0]._queue.qsize() <= 1
            assert result[1]._queue.qsize() <= 1
            assert await anext(result[0]) == PRODUCTS[0]
            assert await anext(result[1]) == PRICES[0]
            assert await anext(result[0]) == PRODUCTS[1]
            assert await anext(result[1]) == PRICES[1]
        finally:
            await result.aclose()

    asyncio.run(run())


def test_multiplex_async_closing_descendant_keeps_ancestor_complete_objects():
    async def run():
        source = NonRewindableAsyncReader(JSON)
        result = ijson.multiplex_async(
            source,
            Route("products.item", window=2),
            "products.item.price",
            backend="python",
        )
        assert await anext(result[1]) == PRICES[0]
        await result[1].aclose()
        assert [product async for product in result[0]] == PRODUCTS
        await result.aclose()

    asyncio.run(run())


def test_multiplex_async_propagates_parser_errors():
    class InvalidAsyncReader:
        def __init__(self):
            self._returned = False

        async def read(self, size):
            if self._returned:
                return b""
            self._returned = True
            return b'{"products": '

    async def run():
        result = ijson.multiplex_async(
            InvalidAsyncReader(), "products.item", backend="python"
        )
        with pytest.raises(ijson.IncompleteJSONError):
            await anext(result[0])
        await result.aclose()

    asyncio.run(run())


def test_multiplex_auto_detects_async_source():
    async def run():
        result = ijson.multiplex(
            NonRewindableAsyncReader(JSON),
            "products.item.price",
            backend="python",
        )
        assert [price async for price in result[0]] == PRICES
        await result.aclose()

    asyncio.run(run())
