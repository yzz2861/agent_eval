import math
import queue
import threading
import unittest
from typing import assert_type

import cachetools
from cachetools import (
    LRUCache,
    ReadinessEvent,
    ReadinessSubscription,
    TLRUCache,
    TTLCache,
)


class Timer:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


class ReadinessTest(unittest.TestCase):
    def test_readiness_stubs(self):
        cache = LRUCache[str, int](maxsize=2)
        cache["term"] = 1
        subscription = cache.subscribe(("term",))
        event = subscription.get(block=False)
        assert_type(event, cachetools.ReadinessEvent[str, int, float])
        assert_type(event.key, str)
        assert_type(event.value, int | BaseException)
        cache.readiness.fail("term", RuntimeError("failed"))
        other_cache = LRUCache[str, str](maxsize=2)
        composite = subscription & other_cache.subscribe(("alias",))
        composite_event = composite.get(block=False)
        assert_type(composite_event, cachetools.ReadinessEvent[str, int | str, float])
        subscription.close()
        other_cache.subscribe(("alias",), immediate=False).close()

    def test_subscription_context_manager_exit_is_covered(self):
        cache = LRUCache(maxsize=2)
        with cache.subscribe((1,), immediate=False) as subscription:
            self.assertIsInstance(subscription, ReadinessSubscription)

    def test_subscription_iteration_stops_when_drained(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        cache[1] = "one"
        self.assertEqual([event.value for event in subscription], ["one"])
        subscription.close()

    def test_existing_value_is_replayed_without_cache_read_side_effect(self):
        cache = LRUCache(maxsize=2)
        cache[1] = "one"
        cache[2] = "two"

        subscription = cache.subscribe((1, 3))

        event = subscription.get(block=False)
        self.assertEqual(event.kind, ReadinessEvent.READY)
        self.assertEqual(event.key, 1)
        self.assertEqual(event.value, "one")
        self.assertIs(event.source, cache)
        with self.assertRaises(queue.Empty):
            subscription.get(block=False)
        self.assertEqual([1, 2], list(cache))
        subscription.close()

    def test_failure_is_replayed_and_replaced_by_ready_value(self):
        cache = LRUCache(maxsize=2)
        error = RuntimeError("generation failed")
        cache.readiness.fail(1, error)

        subscription = cache.subscribe((1,))
        event = subscription.get(block=False)
        self.assertEqual(event.kind, ReadinessEvent.FAILURE)
        self.assertIs(event.value, error)

        cache[1] = "one"
        ready = subscription.get()
        self.assertEqual(ready.kind, ReadinessEvent.READY)
        self.assertEqual(ready.value, "one")

        replay = cache.subscribe((1,))
        self.assertEqual(replay.get(block=False).kind, ReadinessEvent.READY)
        replay.close()
        subscription.close()

    def test_failure_without_subscription_is_replayed_later(self):
        cache = LRUCache(maxsize=2)
        error = RuntimeError("generation failed")
        cache.readiness.fail(1, error)
        subscription = cache.subscribe((1,))
        event = subscription.get(block=False)
        self.assertEqual(event.kind, ReadinessEvent.FAILURE)
        self.assertIs(event.value, error)
        subscription.close()

    def test_invalid_failure_raises_type_error(self):
        cache = LRUCache(maxsize=2)
        with self.assertRaises(TypeError):
            cache.readiness.fail(1, "failed")

    def test_failed_insert_resets_event_kind(self):
        cache = LRUCache(maxsize=0)
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(ValueError):
            cache[1] = "one"
        self.assertIsNone(cache.readiness._event_kind)
        subscription.close()

    def test_only_matching_subscribers_receive_events(self):
        cache = LRUCache(maxsize=4)
        first = cache.subscribe((1, 2), immediate=False)
        second = cache.subscribe((2, 3), immediate=False)

        cache[1] = "one"
        cache[2] = "two"
        cache[3] = "three"

        self.assertEqual(
            [(event.kind, event.key) for event in first.drain()],
            [(ReadinessEvent.READY, 1), (ReadinessEvent.READY, 2)],
        )
        self.assertEqual(
            [(event.kind, event.key) for event in second.drain()],
            [(ReadinessEvent.READY, 2), (ReadinessEvent.READY, 3)],
        )
        first.close()
        second.close()

    def test_overlapping_subscriptions_see_eviction_for_their_keys(self):
        cache = LRUCache(maxsize=3)
        cache["shared"] = 0
        left = cache.subscribe(("shared", "left"), immediate=False)
        right = cache.subscribe(("shared", "right"), immediate=False)

        cache["left"] = 1
        cache["right"] = 2
        cache["other"] = 3

        left_events = [(event.kind, event.key) for event in left.drain()]
        right_events = [(event.kind, event.key) for event in right.drain()]
        self.assertEqual(
            left_events,
            [
                (ReadinessEvent.READY, "left"),
                (ReadinessEvent.EVICT, "shared"),
            ],
        )
        self.assertEqual(
            right_events,
            [
                (ReadinessEvent.READY, "right"),
                (ReadinessEvent.EVICT, "shared"),
            ],
        )
        left.close()
        right.close()

    def test_explicit_delete_differs_from_eviction(self):
        cache = LRUCache(maxsize=2)
        cache[1] = "one"
        subscription = cache.subscribe((1, 2), immediate=False)

        del cache[1]
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.DELETE)
        self.assertEqual(event.key, 1)
        subscription.close()

    def test_sized_cache_eviction_emits_evict_event(self):
        cache = cachetools.Cache(maxsize=3, getsizeof=len)
        cache[1] = "abc"
        subscription = cache.subscribe((1, 2), immediate=False)
        cache[2] = "abc"
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EVICT)
        self.assertEqual(event.key, 1)
        ready = subscription.get()
        self.assertEqual(ready.kind, ReadinessEvent.READY)
        subscription.close()

    def test_sized_cache_replacement_eviction_emits_evict_event(self):
        cache = cachetools.Cache(maxsize=4, getsizeof=len)
        cache[1] = "abc"
        subscription = cache.subscribe((1, 2), immediate=False)
        cache[2] = "a"
        subscription.drain()
        cache[2] = "abcd"
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EVICT)
        self.assertEqual(event.key, 1)
        subscription.close()

    def test_clear_emits_eviction_for_values_and_failures(self):
        cache = LRUCache(maxsize=2)
        cache[1] = "one"
        error = RuntimeError("failed")
        cache.readiness.fail(2, error)
        subscription = cache.subscribe((1, 2))
        subscription.drain()

        cache.clear()
        events = {(event.kind, event.key) for event in subscription.drain()}
        self.assertEqual(
            events,
            {
                (ReadinessEvent.EVICT, 1),
                (ReadinessEvent.EVICT, 2),
            },
        )
        self.assertEqual(cache.subscribe((2,)).drain(), [])
        subscription.close()

    def test_clear_failure_only_notifies_matching_subscription(self):
        cache = LRUCache(maxsize=2)
        cache.readiness.fail(1, RuntimeError("failed"))
        matching = cache.subscribe((1,), immediate=False)
        other = cache.subscribe((2,), immediate=False)

        cache.clear()

        self.assertEqual(matching.get().kind, ReadinessEvent.EVICT)
        self.assertEqual(other.drain(), [])
        matching.close()
        other.close()

    def test_ttl_expiration_uses_cache_timer(self):
        timer = Timer()
        cache = TTLCache(maxsize=2, ttl=2, timer=timer)
        cache[1] = "one"
        cache[2] = "two"
        subscription = cache.subscribe((1, 2))
        subscription.drain()

        timer.now = 3
        expired = cache.expire()
        self.assertEqual(expired, [(1, "one"), (2, "two")])
        events = subscription.drain()
        self.assertEqual(
            [(event.kind, event.key) for event in events],
            [
                (ReadinessEvent.EXPIRE, 1),
                (ReadinessEvent.EXPIRE, 2),
            ],
        )
        self.assertEqual([event.time for event in events], [3, 3])
        subscription.close()

    def test_ttl_explicit_delete_of_expired_item_emits_expire(self):
        timer = Timer()
        cache = TTLCache(maxsize=1, ttl=1, timer=timer)
        cache[1] = "one"
        subscription = cache.subscribe((1,))
        subscription.drain()

        timer.now = 2
        with self.assertRaises(KeyError):
            del cache[1]
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EXPIRE)
        self.assertEqual(event.key, 1)
        self.assertEqual(event.time, 2)
        subscription.close()

    def test_ttl_delete_missing_key_preserves_key_error(self):
        cache = TTLCache(maxsize=1, ttl=1, timer=Timer())
        with self.assertRaises(KeyError):
            del cache[1]

    def test_ttl_delete_missing_key_with_subscription_preserves_key_error(self):
        cache = TTLCache(maxsize=1, ttl=1, timer=Timer())
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(KeyError):
            del cache[1]
        subscription.close()

    def test_ttl_delete_missing_link_with_subscription_preserves_key_error(self):
        cache = TTLCache(maxsize=1, ttl=1, timer=Timer())
        subscription = cache.subscribe((1,), immediate=False)
        cachetools.Cache.__setitem__(cache, 1, "one")
        with self.assertRaises(KeyError):
            del cache[1]
        subscription.close()

    def test_tlru_expiration_uses_cache_timer(self):
        timer = Timer()
        timer.now = 1
        ttl_cache = TLRUCache(
            maxsize=2,
            ttu=lambda key, value, time: time + (1 if key == 1 else 2),
            timer=timer,
        )
        ttl_cache[1] = "one"
        timer.now = 1
        ttl_cache[2] = "two"
        subscription = ttl_cache.subscribe((1, 2))
        subscription.drain()

        timer.now = 2
        self.assertEqual(ttl_cache.expire(), [(1, "one")])
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EXPIRE)
        self.assertEqual(event.key, 1)
        self.assertEqual(event.time, 2)
        subscription.close()

    def test_tlru_explicit_delete_of_expired_item_emits_expire(self):
        timer = Timer()
        cache = TLRUCache(maxsize=1, ttu=lambda key, value, time: time + 1, timer=timer)
        cache[1] = "one"
        subscription = cache.subscribe((1,))
        subscription.drain()

        timer.now = 2
        with self.assertRaises(KeyError):
            del cache[1]
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EXPIRE)
        self.assertEqual(event.key, 1)
        self.assertEqual(event.time, 2)
        subscription.close()

    def test_tlru_explicit_delete_of_active_item_emits_delete(self):
        cache = TLRUCache(
            maxsize=1, ttu=lambda key, value, time: time + 1, timer=Timer()
        )
        cache[1] = "one"
        subscription = cache.subscribe((1,), immediate=False)
        del cache[1]
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.DELETE)
        self.assertEqual(event.key, 1)
        subscription.close()

    def test_tlru_delete_missing_key_preserves_key_error(self):
        cache = TLRUCache(
            maxsize=1, ttu=lambda key, value, time: time + 1, timer=Timer()
        )
        with self.assertRaises(KeyError):
            del cache[1]

    def test_tlru_delete_missing_key_with_subscription_preserves_key_error(self):
        cache = TLRUCache(
            maxsize=1, ttu=lambda key, value, time: time + 1, timer=Timer()
        )
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(KeyError):
            del cache[1]
        subscription.close()

    def test_tlru_dead_on_arrival_replacement_keeps_expiration_event(self):
        timer = Timer()
        cache = TLRUCache(
            maxsize=1,
            ttu=lambda key, value, time: time if value == 0 else time + value,
            timer=timer,
        )
        cache[1] = 1
        subscription = cache.subscribe((1,))
        timer.now = 2
        cache[1] = 0
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.READY)
        event = subscription.get()
        self.assertEqual(event.kind, ReadinessEvent.EXPIRE)
        self.assertEqual(event.key, 1)
        subscription.close()

    def test_tlru_dead_on_arrival_replacement_without_subscription(self):
        timer = Timer()
        cache = TLRUCache(
            maxsize=1,
            ttu=lambda key, value, time: time if value == 0 else time + value,
            timer=timer,
        )
        cache[1] = 1
        timer.now = 2
        cache[1] = 0
        self.assertNotIn(1, cache)

    def test_composite_subscription_combines_two_caches(self):
        left_cache = LRUCache(maxsize=2)
        right_cache = LRUCache(maxsize=2)
        left_cache["shared"] = "left"
        right_cache["shared"] = "right"
        left = left_cache.subscribe(("shared", "left"))
        right = right_cache.subscribe(("shared", "right"))

        composite = left & right
        initial = composite.drain()
        self.assertEqual(
            [(event.key, event.value) for event in initial],
            [("shared", "left"), ("shared", "right")],
        )

        left_cache["left"] = 1
        right_cache["right"] = 2
        events = [(event.source, event.key) for event in composite.drain()]
        self.assertEqual(
            events,
            [
                (left_cache, "left"),
                (right_cache, "right"),
            ],
        )
        composite.close()
        self.assertTrue(left.wait(timeout=0))
        self.assertTrue(right.wait(timeout=0))

    def test_composite_context_manager_and_iteration(self):
        cache = LRUCache(maxsize=2)
        with cache.subscribe((1,), immediate=False) as subscription:
            composite = subscription & cache.subscribe((2,), immediate=False)
            cache[1] = "one"
            cache[2] = "two"
            self.assertEqual([event.key for event in composite], [1, 2])

    def test_composite_context_manager_closes_subscriptions(self):
        cache = LRUCache(maxsize=2)
        first = cache.subscribe((1,), immediate=False)
        second = cache.subscribe((2,), immediate=False)
        with first & second as composite:
            self.assertIsInstance(composite, cachetools.CompositeSubscription)
        with self.assertRaises(queue.Empty):
            first.get(block=False)
        with self.assertRaises(queue.Empty):
            second.get(block=False)

    def test_composite_context_manager_keeps_children_open_on_exception(self):
        cache = LRUCache(maxsize=2)
        first = cache.subscribe((1,), immediate=False)
        second = cache.subscribe((2,), immediate=False)
        composite = first & second
        with self.assertRaises(RuntimeError):
            with composite:
                raise RuntimeError("boom")
        cache[1] = "one"
        self.assertEqual(composite.get().value, "one")
        composite.close()

    def test_composite_get_timeout_returns_empty_without_event(self):
        cache = LRUCache(maxsize=2)
        composite = cache.subscribe((1,), immediate=False) & cache.subscribe(
            (2,), immediate=False
        )
        with self.assertRaises(queue.Empty):
            composite.get(timeout=0)
        with self.assertRaises(queue.Empty):
            composite.get(block=False)
        composite.close()
        composite._put(None)
        self.assertEqual(composite.drain(), [])

    def test_composite_wait_returns_true_when_event_is_available(self):
        cache = LRUCache(maxsize=2)
        composite = cache.subscribe((1,), immediate=False) & cache.subscribe(
            (2,), immediate=False
        )
        cache[1] = "one"
        self.assertTrue(composite.wait(timeout=0))
        composite.close()

    def test_composite_wait_returns_false_without_event(self):
        cache = LRUCache(maxsize=2)
        composite = cache.subscribe((1,), immediate=False) & cache.subscribe(
            (2,), immediate=False
        )
        self.assertFalse(composite.wait(timeout=0))
        composite.close()

    def test_composite_blocking_get_waits_until_event(self):
        cache = LRUCache(maxsize=2)
        composite = cache.subscribe((1,), immediate=False) & cache.subscribe(
            (2,), immediate=False
        )
        result = []

        def get_event():
            result.append(composite.get().value)

        thread = threading.Thread(target=get_event)
        thread.start()
        cache[2] = "two"
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, ["two"])
        composite.close()

    def test_closed_subscription_stops_receiving_events(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        subscription.close()
        subscription._put(None, 0)
        cache[1] = "one"
        self.assertFalse(subscription.wait(timeout=0))
        with self.assertRaises(queue.Empty):
            subscription.get(block=False)
        subscription.close()

    def test_context_manager_closes_subscription(self):
        cache = LRUCache(maxsize=2)
        with cache.subscribe((1,), immediate=False) as subscription:
            cache[1] = "one"
            self.assertEqual(subscription.get().key, 1)
        cache[2] = "two"
        with self.assertRaises(queue.Empty):
            subscription.get(block=False)

    def test_context_manager_keeps_subscription_open_on_exception(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(RuntimeError):
            with subscription:
                raise RuntimeError("boom")
        cache[1] = "one"
        self.assertEqual(subscription.get().value, "one")
        subscription.close()

    def test_copy_and_pickle_do_not_share_subscriptions(self):
        import copy
        import pickle as pickle_module

        source = LRUCache(maxsize=2)
        source[1] = "one"
        subscription = source.subscribe((1,))
        subscription.drain()

        copied = copy.copy(source)
        self.assertIsNot(source.readiness, copied.readiness)
        copied[1] = "copied"
        self.assertEqual(subscription.drain(), [])

        restored = pickle_module.loads(pickle_module.dumps(source))
        self.assertIsNot(source.readiness, restored.readiness)
        restored[1] = "restored"
        self.assertEqual(subscription.drain(), [])
        subscription.close()

    def test_deep_copy_does_not_share_subscriptions(self):
        import copy

        source = LRUCache(maxsize=2)
        source[1] = "one"
        subscription = source.subscribe((1,))
        subscription.drain()
        copied = copy.deepcopy(source)
        self.assertIsNot(source.readiness, copied.readiness)
        copied[1] = "copied"
        self.assertEqual(subscription.drain(), [])
        subscription.close()

    def test_wait_returns_true_when_event_is_available(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        cache[1] = "one"
        self.assertTrue(subscription.wait(timeout=0))
        subscription.close()

    def test_get_timeout_returns_empty_without_event(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(queue.Empty):
            subscription.get(timeout=0)
        subscription.close()

    def test_blocking_get_waits_until_event(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        result = []

        def get_event():
            result.append(subscription.get().value)

        thread = threading.Thread(target=get_event)
        thread.start()
        cache[1] = "one"
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, ["one"])
        subscription.close()

    def test_wait_is_thread_safe(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        result = []

        def wait_for_event():
            subscription.wait()
            result.append(subscription.get(block=False).value)

        thread = threading.Thread(target=wait_for_event)
        thread.start()
        cache[1] = "one"
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, ["one"])
        subscription.close()

    def test_duplicate_registry_raises_runtime_error(self):
        cache = LRUCache(maxsize=2)
        registry = cache.readiness
        with self.assertRaises(RuntimeError):
            cachetools.Readiness(cache)
        self.assertIs(cache.readiness, registry)

    def test_non_immediate_subscription_does_not_replay_values(self):
        cache = LRUCache(maxsize=2)
        cache[1] = "one"
        subscription = cache.subscribe((1,), immediate=False)
        with self.assertRaises(queue.Empty):
            subscription.get(block=False)
        subscription.close()

    def test_composition_rejects_non_subscription(self):
        cache = LRUCache(maxsize=2)
        subscription = cache.subscribe((1,), immediate=False)
        self.assertEqual(subscription.__and__(object()), NotImplemented)
        subscription.close()

    def test_composite_can_be_composed_again(self):
        first_cache = LRUCache(maxsize=2)
        second_cache = LRUCache(maxsize=2)
        first = first_cache.subscribe((1,), immediate=False)
        second = second_cache.subscribe((2,), immediate=False)
        composite = first & second
        nested = composite & first_cache.subscribe((3,), immediate=False)

        first_cache[1] = "one"
        second_cache[2] = "two"
        first_cache[3] = "three"
        self.assertEqual([event.key for event in nested.drain()], [1, 2, 3])
        nested.close()
        nested.close()

    def test_math_inf_ttl_does_not_expire_immediately(self):
        cache = TTLCache(maxsize=1, ttl=math.inf)
        cache[1] = "one"
        subscription = cache.subscribe((1,))
        self.assertEqual(subscription.get(block=False).kind, ReadinessEvent.READY)
        self.assertEqual(cache.expire(), [])
        subscription.close()

    def test_timed_readiness_property_reuses_registry(self):
        cache = TTLCache(maxsize=1, ttl=1, timer=Timer())
        registry = cache.readiness
        self.assertIs(cache.readiness, registry)
