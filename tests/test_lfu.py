import unittest

from cachetools import LFUCache

from . import CacheTestMixin


class EpochTimer:
    def __init__(self, time=0):
        self.time = time

    def __call__(self):
        return self.time

    def tick(self, delta=1):
        self.time += delta


def item_size(value):
    return value


class LFUCacheTest(unittest.TestCase, CacheTestMixin[LFUCache]):
    Cache = LFUCache

    def test_lfu(self):
        cache = LFUCache[int, int](maxsize=2)

        cache[1] = 1
        cache[1]
        cache[2] = 2
        cache[3] = 3

        self.assertEqual(len(cache), 2)
        self.assertEqual(cache[1], 1)
        self.assertNotIn(2, cache)
        self.assertEqual(cache[3], 3)

        cache[3]
        cache[4] = 4
        self.assertEqual(len(cache), 2)
        self.assertNotIn(1, cache)
        self.assertEqual(cache[3], 3)
        self.assertEqual(cache[4], 4)

    def test_lfu_tie(self):
        cache = LFUCache[int, int](maxsize=3)

        cache[1] = 1
        cache[2] = 2
        cache[3] = 3

        cache[3]
        cache[2]
        cache[1]

        # do not use self.assertEqual(cache[1], 1) here, since that
        # would mess up usage counts
        self.assertEqual(len(cache), 3)
        self.assertIn(1, cache)
        self.assertIn(2, cache)
        self.assertIn(3, cache)

        cache[4] = 4
        self.assertEqual(len(cache), 3)
        self.assertIn(1, cache)
        self.assertIn(2, cache)
        self.assertNotIn(3, cache)
        self.assertIn(4, cache)

        cache[4]
        cache[5] = 5
        self.assertEqual(len(cache), 3)
        self.assertIn(1, cache)
        self.assertNotIn(2, cache)
        self.assertNotIn(3, cache)
        self.assertIn(4, cache)
        self.assertIn(5, cache)

    def test_lfu_tie_insert_only(self):
        cache = LFUCache[int, int](maxsize=3)

        cache[1] = 1
        cache[2] = 2
        cache[3] = 3

        # items never retrieved are tied at use count 1, so they are
        # evicted in insertion order; the set-based implementation
        # used up to v7.2 only fails this from key 17 on
        for key in range(4, 20):
            cache[key] = key
            self.assertEqual(len(cache), 3)
            self.assertNotIn(key - 3, cache)
            self.assertIn(key - 2, cache)
            self.assertIn(key - 1, cache)
            self.assertIn(key, cache)

    def test_lfu_update_existing(self):
        cache = LFUCache[int, int | str](maxsize=2)

        cache[1] = 1
        cache[2] = 2
        cache[1] = "updated"
        cache[3] = 3

        self.assertEqual(cache[1], "updated")
        self.assertIn(3, cache)
        self.assertNotIn(2, cache)

    def test_lfu_clear(self):
        cache = LFUCache[int, int](maxsize=2)

        cache[1] = 1
        cache[1]  # increment frequency
        cache[1]  # increment frequency again
        cache[2] = 2

        cache.clear()

        self.assertEqual(0, len(cache))
        self.assertEqual(0, cache.currsize)

        # verify LFU frequency tracking is reset after clear
        cache[3] = 3
        cache[4] = 4
        cache[3]  # access 3 to increment frequency
        cache[5] = 5  # should evict 4 (least frequently used)

        self.assertEqual(2, len(cache))
        self.assertIn(3, cache)
        self.assertIn(5, cache)
        self.assertNotIn(4, cache)

    def test_lfu_copy_use_counts(self):
        """Regression test for recursion errors from copying and
        pickling LFUCache with many use counts."""
        import copy
        import pickle
        import sys

        n = sys.getrecursionlimit()
        source = LFUCache[int, int](maxsize=n + 1)
        for key in range(n):
            source[key] = key
            for _ in range(key):
                source[key]  # key ends up with use count key + 1
        source[n] = n  # tied with key 0 at use count 1

        def check(cache):
            # compare keys only, since items() would count as a use
            self.assertEqual(list(source), list(cache))
            # the copy evicts by use count, then by age
            order = [cache.popitem()[0] for _ in range(len(cache))]
            self.assertEqual([0, n, *range(1, n)], order)

        check(copy.copy(source))
        check(copy.deepcopy(source))
        # protocols 0 and 1 are not supported
        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                check(pickle.loads(pickle.dumps(source, protocol)))

        self.assertEqual(n + 1, len(source))

    def test_lfu_epoch_decay_eviction_record(self):
        clock = EpochTimer()
        cache = LFUCache[str, int](maxsize=2, epoch=10, decay=0.5, timer=clock)

        cache["old"] = 1
        for _ in range(7):
            cache["old"]  # a hot item from two epochs ago

        clock.tick(10)
        cache["current"] = 2
        for _ in range(20):
            cache["current"]  # a much hotter item from the last epoch

        clock.tick(10)
        self.assertEqual(1, cache["old"])
        self.assertEqual(2, cache["current"])

        cache["new"] = 3
        self.assertNotIn("old", cache)
        self.assertIn("current", cache)
        self.assertEqual(2, len(cache))
        self.assertEqual(2, cache.currsize)

        record = cache.evictions[-1]
        self.assertEqual(("old", 1, 3, 2), record)

    def test_lfu_epoch_decay_same_frequency_lru(self):
        clock = EpochTimer()
        cache = LFUCache[str, int](maxsize=2, epoch=10, decay=0.5, timer=clock)

        cache["old"] = 1
        for _ in range(3):
            cache["old"]  # use count 4, but older than "recent"

        clock.tick(10)
        cache["recent"] = 2
        cache["recent"]  # use count 2, used later than "old"

        clock.tick(10)
        # both counts decay to 1, so the least recently used key loses
        key, value = cache.popitem()

        self.assertEqual(("old", 1), (key, value))
        self.assertIn("recent", cache)
        self.assertEqual(1, cache.currsize)
        self.assertEqual(("old", 1, 1, 2), cache.evictions[-1])

    def test_lfu_epoch_decay_getsizeof_copy_pickle(self):
        import copy
        import pickle

        clock = EpochTimer()
        cache = LFUCache[str, int](
            maxsize=10,
            getsizeof=item_size,
            epoch=10,
            decay=0.5,
            timer=clock,
        )

        cache["old"] = 3
        for _ in range(7):
            cache["old"]

        clock.tick(10)
        cache["current"] = 4
        for _ in range(20):
            cache["current"]

        clock.tick(10)
        cache["old"]
        cache["current"]
        cache["new"] = 4

        self.assertNotIn("old", cache)
        self.assertEqual(8, cache.currsize)
        self.assertEqual(("old", 3, 3, 2), cache.evictions[-1])

        check = copy.copy(cache)
        for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                check = pickle.loads(pickle.dumps(cache, protocol))
                self.assertEqual(list(cache), list(check))
                self.assertEqual(8, check.currsize)
                self.assertEqual(cache.evictions, check.evictions)
                check["extra"] = 4
                self.assertEqual(2, len(check))
                self.assertEqual(8, check.currsize)
                self.assertEqual(2, len(cache))
                self.assertEqual(8, cache.currsize)
