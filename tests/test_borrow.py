import unittest

from cachetools import BorrowedItem, LRUCache, TLRUCache, TTLCache


class Resource:
    def __init__(self, number, closed):
        self.number = number
        self.closed = closed

    def close(self):
        self.closed.append(self.number)


class BorrowedCacheTest(unittest.TestCase):
    def test_borrow_stubs(self):
        cache = LRUCache[str, Resource](maxsize=1)
        cache["parser"] = Resource(1, [])
        borrowed: BorrowedItem[Resource] = cache.borrow(
            "parser", lambda resource: resource.close()
        )
        resource: Resource = borrowed.value
        self.assertIs(resource, borrowed.value)
        cache.release(borrowed)

    def test_eviction_keeps_borrowed_item_until_released(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        first = Resource(1, closed)
        second = Resource(2, closed)

        cache[1] = first
        borrowed = cache.borrow(1, Resource.close)
        cache[2] = second

        self.assertNotIn(1, cache)
        self.assertIs(borrowed.value, first)
        self.assertEqual([], closed)

        borrowed.release()
        self.assertEqual([1], closed)
        second.close()
        self.assertEqual([1, 2], closed)

    def test_same_key_recomputation_separates_generations(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        first = Resource(1, closed)
        second = Resource(2, closed)

        cache[1] = first
        old = cache.borrow(1, Resource.close)
        cache[1] = second
        new = cache.borrow(1, Resource.close)

        self.assertIsNot(old.value, new.value)
        self.assertEqual([], closed)

        old.release()
        self.assertEqual([1], closed)
        new.release()
        self.assertEqual([1], closed)

        cache[1] = Resource(3, closed)
        self.assertEqual([1, 2], closed)

    def test_released_borrow_is_closed_after_eviction(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        resource = Resource(1, closed)

        cache[1] = resource
        borrowed = cache.borrow(1, Resource.close)
        borrowed.release()
        self.assertEqual([], closed)

        cache[2] = Resource(2, closed)
        self.assertEqual([1], closed)

    def test_explicit_delete_and_clear(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=2)
        first = Resource(1, closed)
        second = Resource(2, closed)

        cache[1] = first
        cache[2] = second
        deleted = cache.borrow(1, Resource.close)
        cleared = cache.borrow(2, Resource.close)

        del cache[1]
        cache.clear()
        self.assertEqual([], closed)

        deleted.release()
        cleared.release()
        self.assertEqual([1, 2], closed)

    def test_clear_then_reinsert_separates_generations(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        cache[1] = Resource(1, closed)
        old = cache.borrow(1, Resource.close)

        cache.clear()
        cache[1] = Resource(2, closed)
        new = cache.borrow(1, Resource.close)
        old.release()

        self.assertEqual([1], closed)
        new.release()
        self.assertEqual([1], closed)

    def test_multiple_borrows_close_on_last_release(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        resource = Resource(1, closed)

        cache[1] = resource
        first = cache.borrow(1, Resource.close)
        second = cache.borrow(1)
        del cache[1]

        first.release()
        self.assertEqual([], closed)
        second.release()
        self.assertEqual([1], closed)

    def test_ttl_expiration_keeps_borrowed_item_until_released(self):
        closed = []

        class Timer:
            def __init__(self):
                self.time = 0

            def __call__(self):
                return self.time

            def tick(self):
                self.time += 1

        cache = TTLCache[int, Resource](maxsize=1, ttl=1, timer=Timer())
        resource = Resource(1, closed)
        cache[1] = resource
        borrowed = cache.borrow(1, Resource.close)

        cache.timer.tick()
        self.assertEqual([(1, resource)], cache.expire())
        self.assertNotIn(1, cache)
        self.assertEqual([], closed)

        borrowed.release()
        self.assertEqual([1], closed)

    def test_tlru_expiration_keeps_borrowed_item_until_released(self):
        closed = []

        class Timer:
            def __init__(self):
                self.time = 0

            def __call__(self):
                return self.time

            def tick(self):
                self.time += 1

        cache = TLRUCache[int, Resource](
            maxsize=1,
            ttu=lambda _key, _value, now: now + 1,
            timer=Timer(),
        )
        resource = Resource(1, closed)
        cache[1] = resource
        borrowed = cache.borrow(1, Resource.close)

        cache.timer.tick()
        cache.timer.tick()
        self.assertEqual([(1, resource)], cache.expire())
        self.assertNotIn(1, cache)
        self.assertEqual([], closed)

        borrowed.release()
        self.assertEqual([1], closed)

    def test_context_manager_releases_borrow(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        resource = Resource(1, closed)
        cache[1] = resource

        with cache.borrow(1, Resource.close) as borrowed:
            del cache[1]
            self.assertIs(borrowed.value, resource)
            self.assertEqual([], closed)

        self.assertEqual([1], closed)

    def test_cache_release_waits_for_last_reference(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        resource = Resource(1, closed)
        cache[1] = resource
        first = cache.borrow(1)
        second = cache.borrow(1)
        del cache[1]

        cache.release(first)
        self.assertEqual([], closed)
        second.release(Resource.close)
        self.assertEqual([1], closed)

    def test_release_callback_can_be_provided_when_released(self):
        closed = []
        cache = LRUCache[int, Resource](maxsize=1)
        resource = Resource(1, closed)
        cache[1] = resource
        borrowed = cache.borrow(1)
        del cache[1]

        borrowed.release(Resource.close)
        self.assertEqual([1], closed)

    def test_double_release_is_rejected(self):
        cache = LRUCache[int, int](maxsize=1)
        cache[1] = 1
        borrowed = cache.borrow(1)
        borrowed.release()

        with self.assertRaises(RuntimeError):
            borrowed.release()

    def test_cache_release_rejects_other_items(self):
        cache = LRUCache[int, int](maxsize=1)
        cache[1] = 1

        with self.assertRaises(TypeError):
            cache.release(None)

    def test_borrow_missing_key(self):
        cache = LRUCache[int, int](maxsize=1)

        with self.assertRaises(KeyError):
            cache.borrow(1)

    def test_pickle_discards_active_borrows(self):
        import pickle

        cache = LRUCache[int, int](maxsize=1)
        cache[1] = 1
        borrowed = cache.borrow(1)
        restored = pickle.loads(pickle.dumps(cache, protocol=2))

        self.assertEqual(1, restored[1])
        borrowed.release()

    def test_copy_discards_active_borrows(self):
        import copy

        cache = LRUCache[int, int](maxsize=1)
        cache[1] = 1
        borrowed = cache.borrow(1)
        copied = copy.copy(cache)
        deep_copied = copy.deepcopy(cache)

        self.assertEqual(1, copied[1])
        self.assertEqual(1, deep_copied[1])
        borrowed.release()
