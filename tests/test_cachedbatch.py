import unittest
import copy
import pickle
from threading import Condition, Event, Lock, Thread

import cachetools

TIMEOUT = 10


class CachedClient:
    def __init__(self):
        self.cache = cachetools.LRUCache(10)
        self.condition = Condition()
        self.calls = []

    @cachetools.cachedmethod(
        lambda self: self.cache, condition=lambda self: self.condition
    )
    def get_one(self, n):
        self.calls.append(("one", n))
        return n * 10

    @cachetools.cachedbatchmethod(get_one)
    def get_many(self, ns):
        self.calls.append(("many", tuple(ns)))
        return {n: n * 10 for n in reversed(tuple(ns))}


@cachetools.cached({})
def pickled_get_one(n):
    return n


@cachetools.cachedbatch(pickled_get_one)
def pickled_get_many(ns):
    return {n: n for n in ns}


class CachedBatchTest(unittest.TestCase):
    def test_deduplicates_and_preserves_order(self):
        calls = []
        cache = cachetools.LRUCache(10)

        @cachetools.cached(cache)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(tuple(ns))
            return {n: n * 10 for n in reversed(tuple(ns))}

        self.assertEqual(get_many([2, 1, 2, 3]), [20, 10, 20, 30])
        self.assertEqual(calls, [(2, 1, 3)])
        self.assertEqual(
            [cache[cachetools.keys.hashkey(n)] for n in (1, 2, 3)], [10, 20, 30]
        )

        self.assertEqual(get_many([3, 1]), [30, 10])
        self.assertEqual(calls, [(2, 1, 3)])

    def test_uses_single_cache_and_key_function(self):
        calls = []
        cache = cachetools.LRUCache(10)

        def key(n):
            return ("value", n)

        @cachetools.cached(cache, key=key)
        def get_one(n):
            calls.append(("one", n))
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(("many", tuple(ns)))
            return {n: n * 10 for n in ns}

        self.assertEqual(get_one(1), 10)
        self.assertEqual(get_many([1, 2]), [10, 20])
        self.assertEqual(calls, [("one", 1), ("many", (2,))])
        self.assertEqual(set(cache), {("value", 1), ("value", 2)})

    def test_missing_backend_key_reports_original_key(self):
        cache = cachetools.LRUCache(10)

        @cachetools.cached(cache)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return [(n, n * 10) for n in ns if n != 2]

        with self.assertRaisesRegex(KeyError, "2"):
            get_many([1, 2, 3])
        self.assertEqual(
            set(cache), {cachetools.keys.hashkey(1), cachetools.keys.hashkey(3)}
        )

    def test_missing_backend_key_is_requested_again(self):
        calls = []
        cache = cachetools.LRUCache(10)

        @cachetools.cached(cache)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(tuple(ns))
            if len(calls) == 1:
                return {1: 10}
            return {n: n * 10 for n in ns}

        with self.assertRaisesRegex(KeyError, "2"):
            get_many([1, 2])
        self.assertEqual(get_many([2, 3]), [20, 30])
        self.assertEqual(calls, [(1, 2), (2, 3)])

    def test_missing_key_can_be_requested_after_wait(self):
        started = Event()
        release = Event()
        calls = []
        cond = Condition()

        @cachetools.cached(cachetools.LRUCache(10), condition=cond)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(tuple(ns))
            started.set()
            release.wait(TIMEOUT)
            if len(calls) == 1:
                return {n: n * 10 for n in ns if n != 2}
            return {n: n * 10 for n in ns}

        result = {}

        def run_first():
            try:
                get_many([1, 2])
            except KeyError as error:
                result["first"] = error.args[0]

        first = Thread(target=run_first)
        second = Thread(target=lambda: result.setdefault("second", get_many([2, 3])))
        first.start()
        self.assertTrue(started.wait(TIMEOUT))
        second.start()
        second.join(0.2)
        self.assertTrue(second.is_alive())
        release.set()
        first.join(TIMEOUT)
        second.join(TIMEOUT)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(result, {"first": 2, "second": [20, 30]})
        self.assertEqual(calls, [(1, 2), (2, 3)])

    def test_backend_exception_does_not_cache(self):
        cache = cachetools.LRUCache(10)

        @cachetools.cached(cache)
        def get_one(n):
            return n

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            raise RuntimeError("backend failed")

        with self.assertRaisesRegex(RuntimeError, "backend failed"):
            get_many([1, 2])
        self.assertEqual(cache, {})

    def test_recursive_batch_runs_uncached(self):
        cache = cachetools.LRUCache(10)
        calls = []

        @cachetools.cached(cache, condition=Condition())
        def get_one(n):
            return n

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(tuple(ns))
            if tuple(ns) == (1, 2):
                recursive = get_many([1, 3])
                self.assertEqual(recursive, [10, 30])
                return {1: 10, 2: 20, 3: 30}
            return {n: n * 10 for n in ns}

        self.assertEqual(get_many([1, 2]), [10, 20])
        self.assertEqual(calls, [(1, 2), (3, 1)])

    def test_recursive_missing_key_reports_original_key(self):
        @cachetools.cached({}, condition=Condition(), info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            if tuple(ns) == (1, 2):
                get_many([1, 3])
                return {1: 10, 2: 20}
            return {3: 30}

        with self.assertRaisesRegex(KeyError, "1"):
            get_many([1, 2])
        self.assertEqual(set(get_one.cache), {cachetools.keys.hashkey(3)})

    def test_recursive_missing_key_without_info(self):
        @cachetools.cached({}, condition=Condition())
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            if tuple(ns) == (1, 2):
                get_many([1, 3])
                return {1: 10, 2: 20}
            return {3: 30}

        with self.assertRaisesRegex(KeyError, "1"):
            get_many([1, 2])

    def test_condition_skips_backend_when_all_keys_are_recursive(self):
        @cachetools.cached({}, condition=Condition())
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            if tuple(ns) == (1, 2):
                return get_many([1])
            return {3: 30}

        with self.assertRaisesRegex(KeyError, "1"):
            get_many([1, 2])

    def test_invalid_backend_result(self):
        cache = {}

        @cachetools.cached(cache)
        def get_one(n):
            return n

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return 42

        with self.assertRaisesRegex(TypeError, "mapping or key-value pairs"):
            get_many([1])

    def test_backend_result_uses_cache_key_function(self):
        cache = {}

        @cachetools.cached(cache, key=lambda n: ("value", n))
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        self.assertEqual(get_many([1, 2]), [10, 20])
        self.assertEqual(set(cache), {("value", 1), ("value", 2)})

    def test_all_cached_keys_skip_backend(self):
        cache = {cachetools.keys.hashkey(1): 10, cachetools.keys.hashkey(2): 20}

        @cachetools.cached(cache)
        def get_one(n):
            raise AssertionError(n)

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            raise AssertionError(ns)

        self.assertEqual(get_many([2, 1]), [20, 10])

    def test_all_cached_keys_skip_backend_with_lock(self):
        cache = {cachetools.keys.hashkey(1): 10}

        @cachetools.cached(cache, lock=Lock())
        def get_one(n):
            raise AssertionError(n)

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            raise AssertionError(ns)

        self.assertEqual(get_many([1]), [10])

    def test_key_function_runs_outside_lock(self):
        class Lock:
            def __enter__(self):
                events.append("locked")

            def __exit__(self, *args):
                events.append("unlocked")

        class TrackingCondition(Condition):
            def __enter__(self):
                events.append("locked")
                return super().__enter__()

            def __exit__(self, *args):
                result = super().__exit__(*args)
                events.append("unlocked")
                return result

        for use_condition in (False, True):
            events = []
            lock = Lock() if not use_condition else TrackingCondition()
            condition = lock if use_condition else None

            def key(n, events=events):
                events.append("key")
                return (n,)

            kwargs = {"key": key, "lock": lock}
            if condition is not None:
                kwargs["condition"] = condition

            @cachetools.cached({}, **kwargs)
            def get_one(n):
                return n

            @cachetools.cachedbatch(get_one)
            def get_many(ns):
                return {n: n for n in ns}

            get_many([1])
            self.assertEqual(events[:2], ["key", "locked"])

        events = []

        def condition_key(n):
            events.append("key")
            return (n,)

        @cachetools.cached({}, key=condition_key, condition=TrackingCondition())
        def condition_get_one(n):
            return n

        @cachetools.cachedbatch(condition_get_one)
        def condition_get_many(ns):
            return {n: n for n in ns}

        condition_get_many([1])
        self.assertEqual(events[:2], ["key", "locked"])

    def test_condition_shared_with_single_wrapper(self):
        started = Event()
        release = Event()
        calls = []
        cond = Condition()

        @cachetools.cached(cachetools.LRUCache(10), condition=cond)
        def get_one(n):
            calls.append(("one", n))
            started.set()
            release.wait(TIMEOUT)
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(("many", tuple(ns)))
            return {n: n * 10 for n in ns}

        result = {}

        def run_batch():
            result["value"] = get_many([1, 2])

        first = Thread(target=get_one, args=(1,))
        second = Thread(target=run_batch)
        first.start()
        self.assertTrue(started.wait(TIMEOUT))
        second.start()
        second.join(0.2)
        self.assertTrue(second.is_alive())
        release.set()
        second.join(TIMEOUT)
        self.assertFalse(second.is_alive())
        self.assertEqual(result["value"], [10, 20])
        self.assertEqual(calls, [("one", 1), ("many", (2,))])

    def test_overlapping_batches_preserve_each_order(self):
        started = Event()
        release = Event()
        calls = []
        cond = Condition()

        @cachetools.cached(cachetools.LRUCache(10), condition=cond)
        def get_one(n):
            return n

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(tuple(ns))
            started.set()
            self.assertTrue(release.wait(TIMEOUT))
            return {n: n * 10 for n in reversed(tuple(ns))}

        results = []

        def run(items):
            results.append((items, get_many(items)))

        first = Thread(target=run, args=([1, 2, 3],))
        first.start()
        self.assertTrue(started.wait(TIMEOUT))
        second = Thread(target=run, args=([3, 2, 4],))
        second.start()
        second.join(0.2)
        self.assertTrue(second.is_alive())
        release.set()
        for thread in (first, second):
            thread.join(TIMEOUT)
            self.assertFalse(thread.is_alive())
        self.assertEqual(
            results, [([1, 2, 3], [10, 20, 30]), ([3, 2, 4], [30, 20, 40])]
        )
        self.assertEqual(calls, [(1, 2, 3), (4,)])

    def test_info_counts_unique_keys(self):
        @cachetools.cached(cachetools.LRUCache(10), lock=Lock(), info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        self.assertEqual(get_many([1, 1, 2]), [10, 10, 20])
        self.assertEqual(get_one.cache_info(), (0, 2, 10, 2))
        self.assertEqual(get_many([2, 1]), [20, 10])
        self.assertEqual(get_one.cache_info(), (2, 2, 10, 2))

    def test_info_without_lock(self):
        @cachetools.cached({}, info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        self.assertEqual(get_many([1, 1]), [10, 10])
        self.assertEqual(get_many([1]), [10])
        self.assertEqual(get_one.cache_info(), (1, 1, None, 1))

    def test_info_with_condition(self):
        @cachetools.cached({}, condition=Condition(), info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        self.assertEqual(get_many([1, 1]), [10, 10])
        self.assertEqual(get_many([1, 2]), [10, 20])
        self.assertEqual(get_one.cache_info(), (1, 2, None, 2))

    def test_info_condition_all_cached_and_no_lock(self):
        @cachetools.cached({}, info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        get_many([1])
        get_many([1])
        self.assertEqual(get_many.cache_info(), (1, 1, None, 1))

    def test_info_condition_recursive_missing_key(self):
        @cachetools.cached({}, condition=Condition(), info=True)
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            if tuple(ns) == (1, 2):
                get_many([1, 3])
                return {1: 10, 2: 20}
            return {3: 30}

        with self.assertRaisesRegex(KeyError, "1"):
            get_many([1, 2])
        self.assertEqual(get_many.cache_info().misses, 4)

    def test_condition_all_cached_skips_backend(self):
        cache = {cachetools.keys.hashkey(1): 10}

        @cachetools.cached(cache, condition=Condition())
        def get_one(n):
            raise AssertionError(n)

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            raise AssertionError(ns)

        self.assertEqual(get_many([1]), [10])

    def test_info_condition_all_cached_skips_backend(self):
        cache = {cachetools.keys.hashkey(1): 10}

        @cachetools.cached(cache, condition=Condition(), info=True)
        def get_one(n):
            raise AssertionError(n)

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            raise AssertionError(ns)

        self.assertEqual(get_many([1]), [10])

    def test_info_condition_waits_for_pending_key(self):
        started = Event()
        release = Event()
        calls = []

        @cachetools.cached({}, condition=Condition(), info=True)
        def get_one(n):
            calls.append(("one", n))
            started.set()
            release.wait(TIMEOUT)
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            calls.append(("many", tuple(ns)))
            return {n: n * 10 for n in ns}

        result = {}
        single = Thread(target=get_one, args=(1,))
        batch = Thread(target=lambda: result.setdefault("value", get_many([1, 2])))
        single.start()
        self.assertTrue(started.wait(TIMEOUT))
        batch.start()
        batch.join(0.2)
        self.assertTrue(batch.is_alive())
        release.set()
        batch.join(TIMEOUT)
        single.join(TIMEOUT)
        self.assertFalse(batch.is_alive())
        self.assertEqual(result["value"], [10, 20])
        self.assertEqual(calls, [("one", 1), ("many", (2,))])

    def test_batch_condition_state_without_single_condition(self):
        @cachetools.cached({})
        def get_one(n):
            return n * 10

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n * 10 for n in ns}

        self.assertIs(get_many._condition_state(), get_many._condition_state())

    def test_value_too_large_returns_value_without_result_error(self):
        @cachetools.cached(cachetools.Cache(0), lock=Lock(), info=True)
        def get_one(n):
            return n

        @cachetools.cachedbatch(get_one)
        def get_many(ns):
            return {n: n for n in ns}

        self.assertEqual(get_many([1]), [1])
        self.assertEqual(get_one.cache_info(), (0, 1, 0, 0))

    def test_wrapper_identity_and_pickle(self):
        get_many = pickled_get_many
        self.assertIs(copy.copy(get_many), get_many)
        self.assertIs(copy.deepcopy(get_many), get_many)
        self.assertIs(pickle.loads(pickle.dumps(get_many)), get_many)
        self.assertEqual(repr(get_many), f"<cachedbatch {get_many.__wrapped__!r}>")
        get_many.cache_clear()

    def test_invalid_wrapper(self):
        with self.assertRaisesRegex(TypeError, "cached function"):
            cachetools.cachedbatch(lambda ns: {})  # type: ignore[arg-type]
        with self.assertRaisesRegex(TypeError, "non-callable"):
            cachetools.cachedbatch(cachetools.cached({})(lambda n: n))(42)

    def test_method_uses_instance_cache(self):
        client = CachedClient()
        other = CachedClient()

        self.assertEqual(client.get_many([2, 1, 2]), [20, 10, 20])
        self.assertEqual(other.get_many([1]), [10])
        self.assertEqual(client.calls, [("many", (2, 1))])
        self.assertEqual(other.calls, [("many", (1,))])
        self.assertEqual(len(client.cache), 2)
        self.assertEqual(len(other.cache), 1)

    def test_unbound_method(self):
        client = CachedClient()
        self.assertEqual(CachedClient.get_many(client, [1, 2]), [10, 20])
        self.assertEqual(client.get_many([2, 1]), [20, 10])

    def test_method_repr_and_pickle(self):
        client = CachedClient()
        wrapper = client.get_many
        self.assertIn("<cachedbatchmethod", repr(wrapper))
        reduced = wrapper.__reduce__()
        self.assertEqual(reduced[1], (client,))

    def test_invalid_method_wrapper(self):
        class Descriptor:
            def __set_name__(self, owner, name):
                pass

        with self.assertRaisesRegex(TypeError, "cachedmethod descriptor"):
            cachetools.cachedbatchmethod(Descriptor())
        with self.assertRaisesRegex(TypeError, "non-callable"):
            cachetools.cachedbatchmethod(CachedClient.__dict__["get_one"])(object())

    def test_method_condition_shared_with_single_call(self):
        started = Event()
        release = Event()

        class SlowClient(CachedClient):
            @cachetools.cachedmethod(
                lambda self: self.cache, condition=lambda self: self.condition
            )
            def get_one(self, n):
                self.calls.append(("one", n))
                started.set()
                release.wait(TIMEOUT)
                return n * 10

            @cachetools.cachedbatchmethod(get_one)
            def get_many(self, ns):
                self.calls.append(("many", tuple(ns)))
                return {n: n * 10 for n in ns}

        client = SlowClient()
        single = Thread(target=client.get_one, args=(1,))
        single.start()
        self.assertTrue(started.wait(TIMEOUT))
        batch = Thread(target=client.get_many, args=([1, 2],))
        batch.start()
        batch.join(0.2)
        self.assertTrue(batch.is_alive())
        release.set()
        batch.join(TIMEOUT)
        single.join(TIMEOUT)
        self.assertFalse(batch.is_alive())
        self.assertEqual(client.calls[-1], ("many", (2,)))
