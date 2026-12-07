import math
import unittest

from cachetools import (
    Cache,
    FIFOCache,
    LFUCache,
    LRUCache,
    RRCache,
    TLRUCache,
    TTLCache,
    migrate,
    move,
    transfer,
)


class Timer:
    def __init__(self, time=0):
        self.time = time

    def __call__(self):
        return self.time

    def tick(self, delta=1):
        self.time += delta


class TransferTest(unittest.TestCase):
    def test_transfer_preserves_remaining_ttl_across_timers(self):
        source_timer = Timer(0)
        destination_timer = Timer(1000)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=3, ttl=100, timer=destination_timer)

        source["a"] = "result"
        source_timer.tick(9)

        report = source.transfer_to(destination)

        self.assertEqual({"a": "result"}, report.transferred)
        self.assertEqual(1001, destination.deadline("a"))
        self.assertEqual({"a": "result"}, dict(destination))
        self.assertEqual([], list(source))
        self.assertEqual({}, source._Cache__data)

        destination_timer.tick()
        self.assertNotIn("a", destination)
        self.assertEqual([], list(destination))

    def test_transfer_expired_at_source_edge(self):
        source_timer = Timer(0)
        destination_timer = Timer(100)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=3, ttl=100, timer=destination_timer)

        source["a"] = "result"
        source_timer.tick(10)

        report = source.transfer_to(destination)

        self.assertEqual({"a": "result"}, report.expired)
        self.assertEqual({}, report.transferred)
        self.assertEqual([], list(source))
        self.assertEqual({}, source._Cache__data)
        self.assertEqual([], list(destination))

    def test_transfer_recompute_ttl(self):
        source_timer = Timer(0)
        destination_timer = Timer(0)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=3, ttl=1, timer=destination_timer)

        source["a"] = "result"
        source_timer.tick(9)

        report = source.transfer_to(destination, recompute=True)

        self.assertEqual({"a": "result"}, report.transferred)
        self.assertEqual(1, destination.deadline("a"))
        destination_timer.tick()
        self.assertNotIn("a", destination)

    def test_transfer_tlru_preserve_does_not_call_ttu(self):
        source_timer = Timer(0)
        destination_timer = Timer(50)
        calls = []

        def source_ttu(_key, value, now):
            return now + value

        def destination_ttu(key, value, now):
            calls.append((key, value, now))
            return now + value + 1000

        source = TLRUCache(maxsize=3, ttu=source_ttu, timer=source_timer)
        destination = TLRUCache(maxsize=3, ttu=destination_ttu, timer=destination_timer)

        source["a"] = 1
        source_timer.tick(0.5)

        report = source.transfer_to(destination)

        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual(50.5, destination.deadline("a"))
        self.assertEqual([], calls)

    def test_transfer_tlru_recompute_calls_destination_ttu(self):
        source_timer = Timer(0)
        destination_timer = Timer(50)
        calls = []

        def source_ttu(_key, value, now):
            return now + value

        def destination_ttu(key, value, now):
            calls.append((key, value, now))
            return now + value + 1000

        source = TLRUCache(maxsize=3, ttu=source_ttu, timer=source_timer)
        destination = TLRUCache(maxsize=3, ttu=destination_ttu, timer=destination_timer)

        source["a"] = 1
        source_timer.tick(0.5)

        report = source.transfer_to(destination, recompute=True)

        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual(1051, destination.deadline("a"))
        self.assertEqual([("a", 1, 50)], calls)

    def test_transfer_untimed_source_to_timed_destination(self):
        destination_timer = Timer(50)
        calls = []

        def destination_ttu(key, value, now):
            calls.append((key, value, now))
            return now + value

        source = LRUCache(maxsize=3)
        destination = TLRUCache(maxsize=3, ttu=destination_ttu, timer=destination_timer)
        source["a"] = 10

        report = source.transfer_to(destination)

        self.assertEqual({"a": 10}, report.transferred)
        self.assertEqual(60, destination.deadline("a"))
        self.assertEqual([("a", 10, 50)], calls)

    def test_transfer_does_not_manufacture_hit_or_touch_counts(self):
        source = LFUCache(maxsize=3)
        source[1] = 1
        source[2] = 2
        source[1]
        source[1]
        source[2]

        counts = {key: link.count for key, link in source._LFUCache__links.items()}
        destination = LRUCache(maxsize=3)

        report = source.transfer_to(destination, keys=[1], remove=False)

        self.assertEqual({1: 1}, report.transferred)
        self.assertEqual({1: 1}, report.retained)
        self.assertEqual(
            counts, {k: v.count for k, v in source._LFUCache__links.items()}
        )

    def test_transfer_never_calls_source_getitem_for_expired_item(self):
        class TrackingTTLCache(TTLCache):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.hits = 0
                self.missing = 0

            def __getitem__(self, key):
                self.hits += 1
                return super().__getitem__(key)

            def __missing__(self, key):
                self.missing += 1
                self[key] = "recomputed"
                return "recomputed"

        source_timer = Timer(0)
        source = TrackingTTLCache(maxsize=2, ttl=10, timer=source_timer)
        source["a"] = "result"
        source_timer.tick(10)
        destination = TTLCache(maxsize=2, ttl=10, timer=Timer(0))

        report = source.transfer_to(destination)

        self.assertEqual({"a": "result"}, report.expired)
        self.assertEqual(0, source.hits)
        self.assertEqual(0, source.missing)
        self.assertEqual([], list(source))
        self.assertEqual({}, source._Cache__data)
        self.assertNotIn("a", destination)

    def test_transfer_destination_eviction(self):
        source_timer = Timer(0)
        destination_timer = Timer(100)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=2, ttl=100, timer=destination_timer)

        source.update({1: 1, 2: 2, 3: 3})
        destination["old"] = "old"

        report = source.transfer_to(destination)

        self.assertEqual([2, 3], list(destination))
        self.assertEqual([], list(source))
        self.assertEqual({}, source._Cache__data)
        self.assertEqual({"old": "old", 1: 1}, report.evicted)
        self.assertEqual({1: 1, 2: 2, 3: 3}, report.transferred)

    def test_transfer_capacity_rejection_keeps_source(self):
        source_timer = Timer(0)
        destination_timer = Timer(100)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=1, ttl=100, timer=destination_timer)

        source.update({1: 1, 2: 2})
        destination["old"] = "old"

        report = source.transfer_to(destination, evict=False)

        self.assertEqual({}, report.transferred)
        self.assertEqual({1: 1, 2: 2}, report.rejected)
        self.assertEqual({1: 1, 2: 2}, report.retained)
        self.assertEqual({1: 1, 2: 2}, report.source_retained)
        self.assertEqual([1, 2], list(source))
        self.assertEqual(["old"], list(destination))

    def test_transfer_oversized_value_rejected(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0), getsizeof=len)
        destination = TTLCache(maxsize=2, ttl=10, timer=Timer(0), getsizeof=len)
        source["abc"] = "abc"

        report = source.transfer_to(destination)

        self.assertEqual({"abc": "abc"}, report.rejected)
        self.assertEqual(["abc"], list(source))
        self.assertEqual([], list(destination))

    def test_transfer_copy_mode(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=3, ttl=10, timer=Timer(100))
        source["a"] = 1

        report = source.transfer_to(destination, remove=False)

        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual({"a": 1}, report.retained)
        self.assertEqual(["a"], list(source))
        self.assertEqual(["a"], list(destination))

    def test_transfer_incompatible_deadlines_need_mapping(self):
        class Opaque:
            pass

        def destination_timer():
            return Opaque()

        source_timer = Timer(0)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=3, ttl=10, timer=destination_timer)
        source["a"] = 1
        source_timer.tick(8)

        with self.assertRaises(TypeError):
            source.transfer_to(destination)
        self.assertEqual(["a"], list(source))

    def test_transfer_map_deadline(self):
        source_timer = Timer(0)
        destination_timer = Timer(0)
        source = TTLCache(maxsize=3, ttl=10, timer=source_timer)
        destination = TTLCache(maxsize=3, ttl=10, timer=destination_timer)
        source["a"] = 1
        source_timer.tick(8)

        def map_deadline(_key, _value, expires, source_time, destination_time):
            return destination_time + (expires - source_time) * 2

        report = source.transfer_to(destination, deadline=map_deadline)

        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual(4, destination.deadline("a"))

        with self.assertRaises(TypeError):
            source.transfer_to(
                destination, map_deadline=map_deadline, deadline=map_deadline
            )

    def test_module_transfer(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=3, ttl=10, timer=Timer(100))
        source["a"] = 1

        report = transfer(source, destination)

        self.assertEqual({"a": 1}, report.transferred)

    def test_transfer_same_cache_rejected(self):
        cache = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        cache["a"] = 1
        with self.assertRaises(ValueError):
            cache.transfer_to(cache)

    def test_transfer_infinite_default_ttl(self):
        source = TTLCache(maxsize=3, ttl=math.inf, timer=Timer(0))
        destination = TTLCache(maxsize=3, ttl=1, timer=Timer(100))
        source["a"] = 1

        report = source.transfer_to(destination)

        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual(math.inf, destination.deadline("a"))

    def test_transfer_from_and_module_helpers(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=3, ttl=10, timer=Timer(100))
        source["a"] = 1

        report = destination.transfer_from(source)
        self.assertEqual({"a": 1}, report.transferred)
        self.assertEqual([], list(source))

        source["b"] = 2
        self.assertEqual({"b": 2}, migrate(source, destination).transferred)
        source["c"] = 3
        self.assertEqual({"c": 3}, move(source, destination).transferred)

    def test_transfer_deadline_and_remaining(self):
        timer = Timer(0)
        cache = TTLCache(maxsize=2, ttl=10, timer=timer)
        cache["a"] = 1

        self.assertEqual(10, cache.deadline("a"))
        self.assertEqual(6, cache.remaining("a", time=4))
        self.assertEqual(10, cache.remaining("a"))
        timer.tick(11)
        self.assertEqual(-1, cache.remaining("a"))
        with self.assertRaises(KeyError):
            cache.deadline("missing")

        untimed = LRUCache(maxsize=2)
        untimed["a"] = 1
        self.assertIsNone(untimed.deadline("a"))
        self.assertIsNone(untimed.remaining("a"))
        with self.assertRaises(KeyError):
            untimed.deadline("missing")

    def test_transfer_report_aliases_and_comparisons(self):
        timer = Timer(0)
        source = TLRUCache(
            maxsize=3, ttu=lambda _key, value, now: now + value, timer=timer
        )
        destination = TTLCache(maxsize=3, ttl=100, timer=Timer(100))
        source["a"] = 1
        source["b"] = 10
        timer.tick(5)

        report = source.transfer_to(destination)

        self.assertEqual({"a": 1}, report.expired)
        self.assertEqual({"b": 10}, report.transferred)
        self.assertEqual(report.accepted, report.transferred)
        self.assertEqual(report.moved, report.transferred)
        self.assertEqual(report.inserted, report.transferred)
        self.assertEqual(report.migrated, report.transferred)
        self.assertEqual(report.transferred_items, report.transferred)
        self.assertEqual(report.kept, report.retained)
        self.assertEqual(report.retained_items, report.retained)
        self.assertEqual(report.capacity_rejected, report.rejected)
        self.assertEqual(report.failed, report.rejected)
        self.assertEqual(report.dropped, report.rejected)
        self.assertEqual(report.declined, report.rejected)
        self.assertEqual(report.rejected_items, report.rejected)
        self.assertEqual(report.expired_items, report.expired)
        self.assertEqual(report.destination_evicted, report.evicted)
        self.assertEqual(report.evicted_items, report.evicted)
        self.assertEqual(report.source_retained, report.retained)
        self.assertEqual({"b"}, report.transferred_keys)
        self.assertEqual(set(), report.retained_keys)
        self.assertEqual({"a"}, report.expired_keys)
        self.assertEqual(set(), report.rejected_keys)
        self.assertEqual(set(), report.evicted_keys)
        self.assertIn("TransferResult", repr(report))

        self.assertEqual({"a": 1}, report.expired)
        self.assertEqual({("a", 1)}, report.expired)
        self.assertEqual({"a"}, report.expired)
        self.assertFalse(report.expired == 1)
        self.assertNotEqual(report.expired, {"b"})

    def test_transfer_skips_missing_key(self):
        source = TTLCache(maxsize=2, ttl=10, timer=Timer(0))
        destination = LRUCache(maxsize=2)
        report = source.transfer_to(destination, keys=["missing"])
        self.assertEqual({}, report.transferred)
        self.assertEqual({}, report.retained)
        self.assertEqual({}, report.expired)

    def test_transfer_plain_sources_keep_their_order(self):
        for cls in (Cache, FIFOCache, RRCache):
            with self.subTest(cls=cls):
                source = cls(maxsize=3)
                source.update({1: 1, 2: 2, 3: 3})
                destination = LRUCache(maxsize=3)
                report = source.transfer_to(destination)
                self.assertEqual([1, 2, 3], list(destination))
                self.assertEqual({1: 1, 2: 2, 3: 3}, report.transferred)

    def test_transfer_evict_false_fits_and_replaces(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=4, ttl=100, timer=Timer(100))
        source.update({1: 1, 2: 2})
        destination["old"] = "old"

        report = source.transfer_to(destination, evict=False)
        self.assertEqual({1: 1, 2: 2}, report.transferred)
        self.assertEqual({}, report.rejected)

        source[1] = 10
        report = source.transfer_to(destination, keys=[1], evict=False)
        self.assertEqual({1: 10}, report.transferred)

        source[3] = 3
        report = source.transfer_to(destination, evict=False)
        self.assertEqual({3: 3}, report.transferred)

        source["a"] = 1
        empty = TTLCache(maxsize=0, ttl=100, timer=Timer(100))
        report = source.transfer_to(empty, keys=["a"], evict=False)
        self.assertEqual({"a": 1}, report.rejected)

    def test_transfer_evict_false_size_accounting(self):
        source = TTLCache(maxsize=5, ttl=10, timer=Timer(0), getsizeof=len)
        destination = TTLCache(maxsize=3, ttl=100, timer=Timer(100), getsizeof=len)
        source["ab"] = "ab"

        report = source.transfer_to(destination, evict=False)
        self.assertEqual({"ab": "ab"}, report.transferred)

        source["abcd"] = "abcd"
        report = source.transfer_to(destination, evict=False)
        self.assertEqual({"abcd": "abcd"}, report.rejected)

        source["neg"] = "neg"
        destination.getsizeof = lambda _value: -1
        report = source.transfer_to(destination, keys=["neg"], evict=False)
        self.assertEqual({"neg": "neg"}, report.rejected)

    def test_transfer_evict_false_size_error(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=3, ttl=100, timer=Timer(100), getsizeof=len)
        source["a"] = 1

        def bad_size(_value):
            raise ValueError("bad size")

        destination.getsizeof = bad_size
        report = source.transfer_to(destination, evict=False)
        self.assertEqual({"a": 1}, report.rejected)

    def test_transfer_plain_destination_oversized(self):
        source = TTLCache(maxsize=3, ttl=10, timer=Timer(0), getsizeof=len)
        destination = LRUCache(maxsize=2, getsizeof=len)
        source["abc"] = "abc"

        report = source.transfer_to(destination)
        self.assertEqual({"abc": "abc"}, report.rejected)

    def test_transfer_recompute_expired_at_destination(self):
        source = TTLCache(maxsize=2, ttl=10, timer=Timer(0))
        destination = TLRUCache(
            maxsize=2, ttu=lambda _key, _value, now: now, timer=Timer(100)
        )
        source["a"] = 1

        report = source.transfer_to(destination, recompute=True)
        self.assertEqual({"a": 1}, report.rejected)
        self.assertEqual({"a": 1}, report.retained)
        self.assertEqual(["a"], list(source))

    def test_transfer_mapped_deadline_not_comparable(self):
        source = TTLCache(maxsize=2, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=2, ttl=10, timer=Timer(100))
        source["a"] = 1

        with self.assertRaises(TypeError):
            source.transfer_to(destination, map_deadline=lambda *args: None)
        self.assertEqual(["a"], list(source))

    def test_transfer_replaces_existing_timed_items(self):
        source = TTLCache(maxsize=2, ttl=10, timer=Timer(0))
        destination = TTLCache(maxsize=2, ttl=100, timer=Timer(100))
        source["a"] = 1
        destination["a"] = "old"
        source.transfer_to(destination)
        self.assertEqual(1, destination["a"])

        source2 = TTLCache(maxsize=2, ttl=10, timer=Timer(0))
        destination2 = TLRUCache(
            maxsize=2, ttu=lambda _key, _value, now: now + 10, timer=Timer(100)
        )
        source2["b"] = 2
        destination2["b"] = "old"
        source2.transfer_to(destination2, recompute=True)
        self.assertEqual(2, destination2["b"])
