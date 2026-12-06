import unittest

import cachetools

from . import CacheTestMixin


class CacheTest(unittest.TestCase, CacheTestMixin[cachetools.Cache]):
    Cache = cachetools.Cache

    def test_cache_getsizeof(self):
        cache = cachetools.Cache[int, int](maxsize=3, getsizeof=lambda x: x)

        cache[1] = 1
        cache[2] = 2

        self.assertEqual(len(cache), 2)
        self.assertEqual(cache[1], 1)
        self.assertEqual(cache[2], 2)

        cache[3] = 3

        self.assertEqual(len(cache), 1)
        self.assertEqual(cache[3], 3)
        self.assertNotIn(1, cache)
        self.assertNotIn(2, cache)

        with self.assertRaises(ValueError):
            cache[4] = 4
        self.assertEqual(len(cache), 1)
        self.assertEqual(cache[3], 3)

    def test_maxsize_set_uses_popitem(self):
        class EvictionLog(cachetools.Cache):
            def __init__(self, maxsize):
                super().__init__(maxsize)
                self.evicted = []

            def popitem(self):
                item = super().popitem()
                self.evicted.append(item)
                return item

        cache = EvictionLog(maxsize=3)
        cache.update({1: 1, 2: 2, 3: 3})

        cache.maxsize = 1
        self.assertEqual(2, len(cache.evicted))
        self.assertEqual(1, len(cache))
        self.assertEqual(1, cache.currsize)

        # a regular insert at the new capacity uses the same eviction path
        cache[4] = 4
        self.assertEqual(3, len(cache.evicted))
        self.assertEqual(1, len(cache))
