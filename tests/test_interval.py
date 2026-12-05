import copy
import pickle
import unittest

from cachetools import IntervalIndex, LRUCache, TTLCache, cached, keys


class IntervalIndexTest(unittest.TestCase):
    def test_mapping_protocol(self):
        index = IntervalIndex()
        index["a"] = (0, 10)
        index["b"] = [(10, 20), (30, 40)]

        self.assertEqual(2, len(index))
        self.assertEqual(["a", "b"], list(index))
        self.assertIn("a", index)
        self.assertEqual(((0, 10),), index["a"])
        self.assertEqual(((10, 20), (30, 40)), index.get("b"))
        self.assertIsNone(index.get("c"))
        self.assertEqual(((0, 10),), index.pop("a"))
        self.assertNotIn("a", index)
        index.clear()
        self.assertEqual(0, len(index))

    def test_range_forms(self):
        index = IntervalIndex()
        index.register("a", range(0, 10), slice(10, 20))
        index.register("b", 20, 30, 30, 40)
        index.register("c", [(40, 50), (50, 60)])

        self.assertEqual(["a"], index.find_point(5))
        self.assertEqual(["a"], index.find_point(15))
        self.assertEqual(["b"], index.find_point(25))
        self.assertEqual(["b"], index.find_point(35))
        self.assertEqual(["c"], index.find_point(45))
        self.assertEqual(["c"], index.find_point(55))

        with self.assertRaises(ValueError):
            index.register("d", (10, 0))
        with self.assertRaises(TypeError):
            index.register("d", 1)

    def test_query_forms(self):
        index = IntervalIndex()
        index.register("a", (0, 10), (20, 30))
        index.register("b", (10, 20))

        self.assertEqual(["a", "b"], index.find([(0, 15), (25, 35)]))
        self.assertEqual(["a", "b"], index.find_many(0, 15, 25, 35))
        self.assertEqual(["a"], index.find_interval(25, 35))

    def test_copy_and_pickle(self):
        source = IntervalIndex()
        source.register("a", (0, 10))

        clone = copy.copy(source)
        clone.register("a", (20, 30))
        self.assertEqual(["a"], source.find_point(5))
        self.assertEqual(["a"], clone.find_point(25))

        clone = copy.deepcopy(source)
        clone.clear()
        self.assertEqual(["a"], source.find_point(5))

        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            clone = pickle.loads(pickle.dumps(source, protocol))
            self.assertEqual(["a"], clone.find_point(5))

    def test_multiple_ranges(self):
        index = IntervalIndex()
        index.register("a", (0, 5), (10, 15))

        self.assertEqual(["a"], index.find_point(2))
        self.assertEqual(["a"], index.find_point(12))
        self.assertEqual([], index.find_point(7))
        self.assertEqual(["a"], index.find_interval(4, 11))

    def test_adjacent_ranges_are_half_open(self):
        index = IntervalIndex()
        index.register("a", (0, 10))
        index.register("b", (10, 20))

        self.assertEqual(["a"], index.find_point(9))
        self.assertEqual(["b"], index.find_point(10))
        self.assertEqual(["a"], index.find_interval(0, 10))
        self.assertEqual(["b"], index.find_interval(10, 20))

    def test_reregister_replaces_ranges(self):
        index = IntervalIndex()
        index.register("a", (0, 10))
        index.register("a", (20, 30))

        self.assertEqual([], index.find_point(5))
        self.assertEqual(["a"], index.find_point(25))
        self.assertEqual(((20, 30),), index.intervals("a"))

    def test_invalidate_without_cache(self):
        index = IntervalIndex()
        index.register("a", (0, 10))
        index.register("b", (10, 20))

        self.assertEqual(["a"], index.invalidate(0, 10))
        self.assertEqual([], index.find_point(5))
        self.assertEqual(["b"], index.find_point(15))


class IntervalCacheTest(unittest.TestCase):
    def test_lru_eviction_removes_index_entries(self):
        cache = LRUCache(maxsize=2, interval_index=True)
        cache["a"] = 1
        cache.register("a", (0, 10))
        cache["b"] = 2
        cache.register("b", (10, 20))
        cache["c"] = 3
        cache.register("c", (20, 30))

        self.assertNotIn("a", cache)
        self.assertNotIn("a", cache.interval_index)
        self.assertEqual([], cache.lookup_point(5))
        self.assertEqual([], cache.invalidate(0, 10))
        self.assertEqual(["b"], cache.lookup_point(15))

    def test_invalidate_returns_live_affected_keys(self):
        cache = LRUCache(maxsize=3, interval_index=True)
        cache["a"] = 1
        cache["b"] = 2
        cache["c"] = 3
        cache.register("a", (0, 10), (30, 40))
        cache.register("b", (10, 20))
        cache.register("c", (40, 50))

        self.assertEqual(["a", "b"], cache.invalidate(0, 20))
        self.assertEqual(["c"], list(cache))
        self.assertEqual([], cache.lookup_point(5))
        self.assertEqual(["c"], cache.lookup_point(45))

    def test_expired_entries_are_not_returned(self):
        class Timer:
            now = 0

            def __call__(self):
                return self.now

        timer = Timer()
        cache = TTLCache(maxsize=10, ttl=2, timer=timer, interval_index=True)
        cache["a"] = 1
        cache.register("a", (0, 10))
        timer.now = 1
        cache["b"] = 2
        cache.register("b", (10, 20))

        timer.now = 2.1
        self.assertEqual(["b"], cache.invalidate(0, 20))
        self.assertEqual([], list(cache))
        self.assertEqual([], list(cache.interval_index))

    def test_decorator_reads_remaining_entries(self):
        cache = LRUCache(maxsize=4, interval_index=True)
        calls = []

        @cached(cache)
        def calc(station, level):
            calls.append((station, level))
            return (station, level)

        self.assertEqual(("a", 5), calc("a", 5))
        self.assertEqual(("b", 25), calc("b", 25))
        cache.register(keys.hashkey("a", 5), (0, 10))
        cache.register(keys.hashkey("b", 25), (20, 30))

        self.assertEqual([keys.hashkey("a", 5)], cache.invalidate(0, 15))
        self.assertEqual(2, len(calls))

        # The unaffected entry is still served by the original decorator.
        self.assertEqual(("b", 25), calc("b", 25))
        self.assertEqual(2, len(calls))

        # The invalidated entry is computed again and can be indexed again.
        self.assertEqual(("a", 5), calc("a", 5))
        self.assertEqual(3, len(calls))
        cache.register(keys.hashkey("a", 5), (0, 10), (30, 40))
        self.assertEqual([keys.hashkey("a", 5)], cache.lookup_point(35))

    def test_reregister_same_key_keeps_value_readable(self):
        cache = LRUCache(maxsize=2, interval_index=True)
        cache["a"] = 1
        cache.register("a", (0, 10))
        cache.register("a", (20, 30))

        self.assertEqual(1, cache["a"])
        self.assertEqual([], cache.lookup_point(5))
        self.assertEqual(["a"], cache.lookup_point(25))

    def test_index_callback_registers_values(self):
        cache = LRUCache(maxsize=2, index=lambda value: value)
        cache["a"] = (0, 10)
        self.assertEqual(["a"], cache.lookup_point(5))

        cache["a"] = (20, 30)
        self.assertEqual([], cache.lookup_point(5))
        self.assertEqual(["a"], cache.lookup_point(25))

    def test_index_callback_with_key_and_value(self):
        def index(key, value):
            return value

        cache = LRUCache(maxsize=2, index=index)
        cache["a"] = (0, 10)
        self.assertEqual(["a"], cache.lookup_point(5))

    def test_cache_copy_and_pickle(self):
        source = LRUCache(maxsize=2, interval_index=True)
        source["a"] = 1
        source.register("a", (0, 10))

        clone = copy.copy(source)
        clone.register("a", (20, 30))
        self.assertEqual(["a"], source.lookup_point(5))
        self.assertEqual(["a"], clone.lookup_point(25))

        clone = copy.deepcopy(source)
        self.assertEqual(["a"], clone.invalidate(0, 10))
        self.assertEqual([], list(clone))
        self.assertEqual(["a"], list(source))

        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            clone = pickle.loads(pickle.dumps(source, protocol))
            self.assertEqual(["a"], clone.invalidate(0, 10))
            self.assertEqual([], list(clone))

    def test_cache_lifecycle_removes_index_entries(self):
        cache = LRUCache(maxsize=2, interval_index=IntervalIndex())
        cache["a"] = 1
        cache.register("a", (0, 10))
        cache.popitem()
        self.assertEqual([], cache.lookup_point(5))

        cache["b"] = 2
        cache.register("b", (10, 20))
        cache.clear()
        self.assertEqual([], cache.lookup_point(15))
        self.assertEqual(0, len(cache.interval_index))

    def test_constructor_index_options(self):
        index = IntervalIndex()
        cache = LRUCache(maxsize=2, index=index)
        cache["a"] = 1
        cache.register("a", (0, 10))
        self.assertIs(index, cache.interval_index)

        cache = LRUCache(maxsize=2, range_index={"a": (0, 10)})
        cache["a"] = 1
        self.assertEqual(["a"], cache.lookup_point(5))

        cache.interval_index = {"a": (0, 10)}
        self.assertEqual(1, len(cache.interval_index))

        cache = LRUCache(maxsize=2)
        index = IntervalIndex(cache)
        self.assertIs(index, cache.interval_index)


if __name__ == "__main__":
    unittest.main()
