"""Explicit sharing of completed results between cached wrappers.

The :class:`SharedStore` provides a separate, explicitly addressed
key space for results that several :func:`cached` wrappers may borrow.
Each wrapper keeps its own cache and its own condition variable; the
store only coordinates the shared identifiers the wrappers agree on.

Keys are matched exactly as mapping keys.  A pending computation is
merged only by a caller presenting the very same hashable key.  A key
that is a prefix, suffix or extension of another key is a different
key and never merges.
"""

__all__ = ("MISSING", "SharedEntry", "SharedStore")

from threading import Condition, RLock, get_ident


class _Missing:
    """Sentinel for a shared key that has no completed result."""

    __slots__ = ()

    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


class SharedStore:
    """Thread-safe shared result space with exact-key pending merge."""

    def __init__(self, condition=None):
        if condition is None:
            condition = Condition(RLock())
        self._condition = condition
        self._values = {}
        self._pending = {}

    @property
    def condition(self):
        """The condition variable guarding this store's key spaces."""
        return self._condition

    def get(self, key, default=MISSING):
        """Return the completed shared value for `key`, or `default`."""
        with self._condition:
            return self._values.get(key, default)

    def publish(self, key, value):
        """Store a completed result and release any pending waiters."""
        with self._condition:
            self._values[key] = value
            self._pending.pop(key, None)
            self._condition.notify_all()

    def invalidate(self, key):
        """Remove a shared result and any pending coordination for `key`."""
        with self._condition:
            self._values.pop(key, None)
            self._pending.pop(key, None)
            self._condition.notify_all()

    def clear(self):
        """Remove all shared results and pending coordination."""
        with self._condition:
            self._values.clear()
            self._pending.clear()
            self._condition.notify_all()

    def run(self, key, compute):
        """Return the shared value for `key`, computing it at most once.

        A completed result is borrowed directly.  While the exact key
        is pending, other callers wait on the store's condition and
        receive the published result.  If the owner fails and releases
        the pending key without publishing, one waiting caller takes
        over and runs `compute` itself.
        """
        condition = self._condition
        with condition:
            while True:
                value = self._values.get(key, MISSING)
                if value is not MISSING:
                    return value
                owner = self._pending.get(key)
                if owner is None or owner == get_ident():
                    self._pending[key] = get_ident()
                    break
                condition.wait()

        try:
            value = compute()
        except BaseException:
            with condition:
                if self._pending.get(key) == get_ident():
                    del self._pending[key]
                    condition.notify_all()
            raise
        with condition:
            self._values[key] = value
            self._pending.pop(key, None)
            condition.notify_all()
        return value

    def __contains__(self, key):
        with self._condition:
            return key in self._values

    def __len__(self):
        with self._condition:
            return len(self._values)


class SharedEntry:
    """Explicit shared-read entry bound to one cached wrapper.

    `key` is called with the same arguments as the wrapped callable and
    returns the exact shared identifier for the request.  This key
    function is the key-space convention between the wrappers: role
    prefixed keys stay in each wrapper's private cache, while the
    shared identifier names only the request identity that may be
    borrowed.
    """

    def __init__(self, store, wrapper, key):
        self.store = store
        self.wrapper = wrapper
        self.key = key

    def shared_key(self, *args, **kwargs):
        """Return the exact shared identifier for a call."""
        return self.key(*args, **kwargs)

    def read(self, *args, **kwargs):
        """Read a completed shared result without computing.

        This is the explicit shared-read entry.  It never invokes the
        bound wrapper and never waits for a pending computation; the
        :data:`MISSING` sentinel reports that no shared result exists.
        """
        return self.store.get(self.key(*args, **kwargs))

    def call(self, *args, **kwargs):
        """Borrow a shared result or compute through the bound wrapper.

        A completed shared result is returned without invoking the
        wrapper.  For a miss, the caller owning the exact pending key
        runs the wrapper, so the result is written to that wrapper's
        own cache as well as published to the shared store.
        """
        key = self.key(*args, **kwargs)
        wrapper = self.wrapper

        def compute():
            return wrapper(*args, **kwargs)

        return self.store.run(key, compute)

    def invalidate(self, *args, **kwargs):
        """Invalidate the shared identifier for a call."""
        self.store.invalidate(self.key(*args, **kwargs))
