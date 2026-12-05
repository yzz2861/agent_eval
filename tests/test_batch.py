import gc
import unittest
import weakref

from cachetools import LRUCache, TTLCache

from . import TimedCacheTestMixin


def static_timer():
    return 0


class CacheBatchTest(unittest.TestCase):
    def test_lru_batch_revocation(self):
        cache = LRUCache[str, str](maxsize=3)

        with cache.begin_batch() as batch:
            cache["evicted"] = "stale-evicted"
            cache["refreshed"] = "stale-refreshed"
            cache["revoked"] = "stale-revoked"

        cache["other"] = "other"
        cache["refreshed"] = "fresh"

        result = batch.revoke()

        self.assertEqual(["revoked"], result.revoked)
        self.assertEqual(["refreshed"], result.refreshed)
        self.assertEqual(["evicted"], result.evicted)
        self.assertEqual([], result.expired)
        self.assertEqual([], result.deleted)
        self.assertEqual(
            {
                "revoked": "revoked",
                "refreshed": "refreshed",
                "evicted": "evicted",
            },
            result.report(),
        )
        self.assertEqual({"refreshed": "fresh", "other": "other"}, dict(cache))

    def test_ttl_batch_revocation(self):
        timer = TimedCacheTestMixin.Timer()
        timed_cache = TTLCache[str, str](maxsize=4, ttl=3, timer=timer)
        with timed_cache.begin_batch() as timed_batch:
            timed_cache["expired"] = "stale-expired"
            timed_cache["refreshed"] = "stale-refreshed"

        timer.tick()  # t=1: original batch entries have not yet expired
        timed_cache["other"] = "other"
        timed_cache["refreshed"] = "fresh"
        timer.tick()
        timer.tick()  # t=3: expired remains lazily stored until revocation

        timed_result = timed_batch.revoke()
        self.assertEqual(["expired"], timed_result.expired)
        self.assertEqual(["refreshed"], timed_result.refreshed)
        self.assertEqual("fresh", timed_cache["refreshed"])

        eviction_timer = TimedCacheTestMixin.Timer()
        eviction_cache = TTLCache[str, str](maxsize=3, ttl=3, timer=eviction_timer)
        with eviction_cache.begin_batch() as eviction_batch:
            eviction_cache["evicted"] = "stale-evicted"
            eviction_cache["refreshed"] = "stale-refreshed"
            eviction_cache["kept"] = "stale-kept"

        eviction_timer.tick()
        eviction_cache["other"] = "other"
        eviction_cache["refreshed"] = "fresh"

        eviction_result = eviction_batch.revoke()
        self.assertEqual(["evicted"], eviction_result.evicted)
        self.assertEqual(["refreshed"], eviction_result.refreshed)
        self.assertEqual("fresh", eviction_cache["refreshed"])
        self.assertNotIn("evicted", eviction_cache)

    def test_lru_batch_records_are_reclaimed(self):
        cache = LRUCache[str, str](maxsize=2)
        batch = cache.begin_batch()
        cache["one"] = "one"
        reference = weakref.ref(batch)

        result = batch.revoke()
        del batch
        gc.collect()

        self.assertIsNone(reference())
        self.assertEqual({}, cache._batch_records)
        self.assertEqual({}, cache._batch_keys)
        self.assertEqual(set(), cache._batches)
        self.assertEqual(["one"], result.revoked)

    def test_lru_getsizeof_eviction_keeps_batch_record(self):
        cache = LRUCache[str, str](maxsize=3, getsizeof=len)
        with cache.begin_batch() as batch:
            cache["one"] = "abc"
            cache["two"] = "x"

        cache["three"] = "abc"

        self.assertEqual(["one", "two"], sorted(batch.revoke().evicted))
        self.assertEqual(3, cache.currsize)

    def test_ttl_batch_records_are_reclaimed(self):
        cache = TTLCache[str, str](maxsize=2, ttl=10, timer=static_timer)
        batch = cache.begin_batch()
        cache["one"] = "one"
        reference = weakref.ref(batch)

        result = batch.revoke()
        del batch
        gc.collect()

        self.assertIsNone(reference())
        self.assertEqual({}, cache._batch_records)
        self.assertEqual({}, cache._batch_keys)
        self.assertEqual(set(), cache._batches)
        self.assertEqual(["one"], result.revoked)

    def test_explicit_delete_is_distinct_from_eviction(self):
        cache = LRUCache[str, str](maxsize=2)
        batch = cache.begin_batch()
        cache["one"] = "one"

        del cache["one"]

        self.assertEqual(["one"], batch.revoke().deleted)

    def test_clear_reports_batch_entries_as_evicted(self):
        cache = LRUCache[str, str](maxsize=2)
        batch = cache.begin_batch()
        cache["one"] = "one"

        cache.clear()

        self.assertEqual(["one"], batch.revoke().evicted)
        self.assertNotIn("one", cache._publications)

    def test_ttl_clear_and_explicit_delete_keep_batch_state(self):
        cache = TTLCache[str, str](maxsize=2, ttl=10, timer=static_timer)
        deleted_batch = cache.begin_batch()
        cache["deleted"] = "deleted"
        del cache["deleted"]
        self.assertEqual(["deleted"], deleted_batch.revoke().deleted)

        cleared_batch = cache.begin_batch()
        cache["cleared"] = "cleared"
        cache.clear()
        self.assertEqual(["cleared"], cleared_batch.revoke().evicted)

    def test_ttl_refresh_after_expiration_reports_refreshed(self):
        timer = TimedCacheTestMixin.Timer()
        cache = TTLCache[str, str](maxsize=2, ttl=1, timer=timer)
        with cache.begin_batch() as batch:
            cache["one"] = "stale"

        timer.tick()
        cache["one"] = "fresh"

        self.assertEqual(["one"], batch.revoke().refreshed)
        self.assertEqual("fresh", cache["one"])

    def test_ttl_expired_entry_can_be_revoked_in_a_later_batch(self):
        timer = TimedCacheTestMixin.Timer()
        cache = TTLCache[str, str](maxsize=2, ttl=1, timer=timer)
        with cache.begin_batch() as first:
            cache["one"] = "stale"
        timer.tick()
        with cache.begin_batch() as second:
            cache["one"] = "current"

        self.assertEqual(["one"], first.revoke().refreshed)
        self.assertEqual(["one"], second.revoke().revoked)
        self.assertNotIn("one", cache)

    def test_batch_can_republish_a_key(self):
        cache = LRUCache[str, str](maxsize=2)
        with cache.begin_batch() as batch:
            cache["one"] = "stale"
            cache["one"] = "current"

        self.assertEqual(["one"], batch.revoke().revoked)
        self.assertNotIn("one", cache)

    def test_later_batch_and_ordinary_writes_own_their_publications(self):
        cache = LRUCache[str, str](maxsize=4)
        with cache.begin_batch() as first:
            cache["first"] = "first"
            cache["second"] = "second"
            cache["ordinary"] = "ordinary"

        with cache.begin_batch() as second:
            cache["second"] = "second-batch"

        cache["ordinary"] = "ordinary-refresh"

        result = first.revoke()

        self.assertEqual(["first"], result.revoked)
        self.assertEqual(["ordinary", "second"], sorted(result.refreshed))
        self.assertEqual("second-batch", cache["second"])
        self.assertEqual("ordinary-refresh", cache["ordinary"])
        second.revoke()

    def test_only_one_batch_is_active_at_a_time(self):
        cache = LRUCache[str, str](maxsize=2)
        batch = cache.begin_batch()
        self.assertTrue(batch.active)
        with batch:
            with self.assertRaises(RuntimeError):
                cache.begin_batch()
        self.assertFalse(batch.active)

    def test_batch_type_stubs(self):
        cache = LRUCache[str, int](maxsize=2)
        batch = cache.begin_batch()
        result = batch.revoke()
        key: str = result.refreshed[0] if result.refreshed else ""
        report: dict[str, str] = result.report()
        self.assertEqual("", key)
        self.assertEqual({}, report)

    def test_revoke_is_idempotent(self):
        cache = LRUCache[str, str](maxsize=2)
        batch = cache.begin_batch()
        cache["one"] = "one"

        first = batch.revoke()
        second = batch.revoke()

        self.assertEqual(first.report(), second.report())
        self.assertTrue(batch.revoked)

    def test_revoking_inactive_batch_ends_without_active_batch(self):
        cache = LRUCache[str, str](maxsize=2)
        with cache.begin_batch() as batch:
            cache["one"] = "one"

        batch.revoke()

        self.assertIsNone(cache._active_batch)

    def test_copy_does_not_share_batch_tracking(self):
        import copy

        source = LRUCache[str, str](maxsize=2)
        batch = source.begin_batch()
        source["one"] = "one"

        copied = copy.copy(source)
        copied["two"] = "two"

        self.assertEqual(["one"], batch.revoke().revoked)
        self.assertIn("two", copied)
        self.assertEqual({}, copied._batch_records)

    def test_pickle_does_not_carry_batch_tracking(self):
        import pickle

        source = TTLCache[str, str](maxsize=2, ttl=10, timer=static_timer)
        batch = source.begin_batch()
        source["one"] = "one"

        restored = pickle.loads(pickle.dumps(source, protocol=2))

        self.assertEqual(["one"], batch.revoke().revoked)
        self.assertEqual("one", restored["one"])
        self.assertEqual({}, restored._batch_records)

    def test_lru_pickle_does_not_carry_batch_tracking(self):
        import pickle

        source = LRUCache[str, str](maxsize=2)
        batch = source.begin_batch()
        source["one"] = "one"

        restored = pickle.loads(pickle.dumps(source, protocol=2))

        self.assertEqual(["one"], batch.revoke().revoked)
        self.assertEqual("one", restored["one"])
        self.assertEqual({}, restored._batch_records)
