"""Readiness subscriptions for cache keys."""

__all__ = (
    "CompositeSubscription",
    "Readiness",
    "ReadinessEvent",
    "ReadinessSubscription",
)

import collections
import queue
import threading
import time


class ReadinessEvent(
    collections.namedtuple("ReadinessEvent", "kind key value time source")
):
    """Event describing a readiness change for one cache key."""

    __slots__ = ()

    READY = "ready"
    FAILURE = "failure"
    DELETE = "delete"
    EVICT = "evict"
    EXPIRE = "expire"


def _cache_contains(cache, key):
    return cache._contains(key)


def _cache_getitem(cache, key):
    return cache._get(key)


class _SubscriptionBase:
    def __and__(self, other):
        if not isinstance(other, _SubscriptionBase):
            return NotImplemented
        subscription = CompositeSubscription()
        subscription._include(self)
        subscription._include(other)
        return subscription


class ReadinessSubscription(_SubscriptionBase):
    """A filtered stream of readiness events for one cache."""

    __slots__ = (
        "_closed",
        "_condition",
        "_keys",
        "_observers",
        "_queue",
        "_readiness",
    )

    def __init__(self, readiness, keys):
        self._readiness = readiness
        self._keys = tuple(dict.fromkeys(keys))
        self._queue = collections.deque()
        self._condition = threading.Condition()
        self._closed = False
        self._observers = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if exc[0] is None:
            self.close()

    def __iter__(self):
        while self._queue:
            yield self.get(block=False)

    def _put(self, event, version):
        if self._closed:
            return
        with self._condition:
            self._queue.append((version, event))
            self._condition.notify_all()
        for observer in list(self._observers):
            observer(event)

    def get(self, block=True, timeout=None):
        """Return the next event, optionally waiting for it."""
        with self._condition:
            if block:
                if timeout is None:
                    while not self._queue and not self._closed:
                        self._condition.wait()
                else:
                    self._condition.wait_for(
                        lambda: bool(self._queue) or self._closed, timeout
                    )
            if not self._queue:
                raise queue.Empty
            return self._queue.popleft()[1]

    def wait(self, timeout=None):
        """Wait until an event is available and return whether one is."""
        with self._condition:
            if self._queue:
                return True
            return self._condition.wait_for(lambda: bool(self._queue), timeout)

    def drain(self):
        """Return and remove all events currently queued."""
        with self._condition:
            events = [event for _, event in self._queue]
            self._queue.clear()
            return events

    def close(self):
        """Detach the subscription from its cache."""
        if self._closed:
            return
        self._readiness._unsubscribe(self)
        with self._condition:
            self._closed = True
            self._observers.clear()
            self._condition.notify_all()


class CompositeSubscription(_SubscriptionBase):
    """An event stream combining several readiness subscriptions."""

    __slots__ = ("_children", "_closed", "_condition", "_queue")

    def __init__(self):
        self._children = []
        self._closed = False
        self._condition = threading.Condition()
        self._queue = collections.deque()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if exc[0] is None:
            self.close()

    def __iter__(self):
        while self._queue:
            yield self.get(block=False)

    def _include(self, subscription):
        if isinstance(subscription, CompositeSubscription):
            for child in subscription._children:
                self._include(child)
            return
        subscription._observers.append(self._put)
        self._children.append(subscription)
        for event in subscription.drain():
            self._put(event)

    def _put(self, event):
        if self._closed:
            return
        with self._condition:
            self._queue.append(event)
            self._condition.notify_all()

    def get(self, block=True, timeout=None):
        """Return the next event, optionally waiting for it."""
        with self._condition:
            if block:
                if timeout is None:
                    while not self._queue and not self._closed:
                        self._condition.wait()
                else:
                    self._condition.wait_for(
                        lambda: bool(self._queue) or self._closed, timeout
                    )
            if not self._queue:
                raise queue.Empty
            return self._queue.popleft()

    def wait(self, timeout=None):
        """Wait until an event is available and return whether one is."""
        with self._condition:
            if self._queue:
                return True
            return self._condition.wait_for(lambda: bool(self._queue), timeout)

    def drain(self):
        """Return and remove all events currently queued."""
        with self._condition:
            events = list(self._queue)
            self._queue.clear()
            return events

    def close(self):
        """Detach all component subscriptions from their caches."""
        if self._closed:
            return
        for subscription in self._children:
            subscription.close()
        with self._condition:
            self._closed = True
            self._condition.notify_all()


class Readiness:
    """Dispatch readiness events for the keys of one cache."""

    __slots__ = (
        "_cache",
        "_errors",
        "_event_kind",
        "_lock",
        "_subscriptions",
        "_timer",
        "_versions",
    )

    def __init__(self, cache, timer=time.monotonic):
        if cache._readiness is not None:
            raise RuntimeError("cache already has a readiness registry")
        self._cache = cache
        self._lock = threading.Lock()
        self._timer = timer
        self._errors = {}
        self._subscriptions = set()
        self._versions = {}
        self._event_kind = None
        cache._readiness = self

    def subscribe(self, keys, *, immediate=True):
        """Subscribe to readiness events for an iterable of cache keys."""
        with self._lock:
            subscription = ReadinessSubscription(self, keys)
            self._subscriptions.add(subscription)
            if immediate:
                self._initialize(subscription)
        return subscription

    def fail(self, key, error):
        """Report that generating a value for a key failed."""
        if not isinstance(error, BaseException):
            raise TypeError("error must be an exception instance") from None
        self._emit(ReadinessEvent.FAILURE, key, error)

    def _event(self, kind, key, value):
        return ReadinessEvent(kind, key, value, self._timer(), self._cache)

    def _emit(self, kind, key, value=None):
        with self._lock:
            if kind == ReadinessEvent.FAILURE:
                self._errors[key] = value
            elif kind == ReadinessEvent.READY:
                self._errors.pop(key, None)
            else:
                self._errors.pop(key, None)
            subscriptions = [
                subscription
                for subscription in self._subscriptions
                if key in subscription._keys
            ]
            version = self._versions.get(key, 0) + 1
            self._versions[key] = version
            if not subscriptions:
                return
            event = self._event(kind, key, value)
            for subscription in subscriptions:
                subscription._put(event, version)

    def _initialize(self, subscription):
        for key in subscription._keys:
            if key in self._errors:
                event = self._event(ReadinessEvent.FAILURE, key, self._errors[key])
            elif _cache_contains(self._cache, key):
                event = self._event(
                    ReadinessEvent.READY,
                    key,
                    _cache_getitem(self._cache, key),
                )
            else:
                continue
            subscription._put(event, self._versions.get(key, 0))

    def _unsubscribe(self, subscription):
        with self._lock:
            self._subscriptions.discard(subscription)

    def _clear_failures(self):
        with self._lock:
            errors = list(self._errors.items())
            updates = [
                (
                    key,
                    self._event(ReadinessEvent.EVICT, key, error),
                    self._versions.get(key, 0) + 1,
                )
                for key, error in errors
            ]
            self._errors.clear()
            for key, event, version in updates:
                self._versions[key] = version
                for subscription in self._subscriptions:
                    if key in subscription._keys:
                        subscription._put(event, version)
            self._versions.clear()
