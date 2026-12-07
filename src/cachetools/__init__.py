"""Extensible memoizing collections and decorators."""

__all__ = (
    "Cache",
    "CacheInfo",
    "FIFOCache",
    "LFUCache",
    "LRUCache",
    "RRCache",
    "TLRUCache",
    "TTLCache",
    "TransferResult",
    "cached",
    "cachedmethod",
    "migrate",
    "transfer",
)

__version__ = "8.0.4"

import collections
import collections.abc
import contextlib
import functools
import heapq
import random
import time

from . import keys


_missing = object()


class _Outcome(dict):
    """Mapping that also compares equal to a set of keys or item pairs."""

    def __eq__(self, other):
        if isinstance(other, dict):
            return dict.__eq__(self, other)
        try:
            other = set(other)
        except TypeError:
            return NotImplemented
        if all(isinstance(item, tuple) and len(item) == 2 for item in other):
            return set(self.items()) == other
        return set(self) == other

    def __ne__(self, other):
        result = self.__eq__(other)
        return result if result is NotImplemented else not result


class TransferResult:
    """Outcome of transferring items between two caches.

    All categories map keys to values from the source cache at the time of
    the transfer.  ``transferred`` contains items accepted by the
    destination, ``retained`` contains items still stored by the source,
    ``expired`` contains source items that had reached their deadline, and
    ``rejected`` contains items the destination refused to store.
    ``evicted`` collects destination items removed to make room.

    """

    __slots__ = (
        "source",
        "destination",
        "transferred",
        "retained",
        "expired",
        "rejected",
        "evicted",
    )

    def __init__(
        self, source, destination, transferred, retained, expired, rejected, evicted
    ):
        self.source = source
        self.destination = destination
        self.transferred = _Outcome(transferred)
        self.retained = _Outcome(retained)
        self.expired = _Outcome(expired)
        self.rejected = _Outcome(rejected)
        self.evicted = _Outcome(evicted)

    def __repr__(self):
        return (
            "%s(transferred=%r, retained=%r, expired=%r, rejected=%r, evicted=%r)"
            % (
                type(self).__name__,
                self.transferred,
                self.retained,
                self.expired,
                self.rejected,
                self.evicted,
            )
        )

    @property
    def accepted(self):
        """Alias for :attr:`transferred`."""
        return self.transferred

    @property
    def moved(self):
        """Alias for :attr:`transferred`."""
        return self.transferred

    @property
    def inserted(self):
        """Alias for :attr:`transferred`."""
        return self.transferred

    @property
    def migrated(self):
        """Alias for :attr:`transferred`."""
        return self.transferred

    @property
    def transferred_items(self):
        """Alias for :attr:`transferred`."""
        return self.transferred

    @property
    def kept(self):
        """Alias for :attr:`retained`."""
        return self.retained

    @property
    def retained_items(self):
        """Alias for :attr:`retained`."""
        return self.retained

    @property
    def capacity_rejected(self):
        """Alias for :attr:`rejected`."""
        return self.rejected

    @property
    def failed(self):
        """Alias for :attr:`rejected`."""
        return self.rejected

    @property
    def dropped(self):
        """Alias for :attr:`rejected`."""
        return self.rejected

    @property
    def declined(self):
        """Alias for :attr:`rejected`."""
        return self.rejected

    @property
    def rejected_items(self):
        """Alias for :attr:`rejected`."""
        return self.rejected

    @property
    def expired_items(self):
        """Alias for :attr:`expired`."""
        return self.expired

    @property
    def destination_evicted(self):
        """Alias for :attr:`evicted`."""
        return self.evicted

    @property
    def evicted_items(self):
        """Alias for :attr:`evicted`."""
        return self.evicted

    @property
    def source_retained(self):
        """Items still stored by the source, whether accepted or rejected."""
        retained = _Outcome(self.retained)
        retained.update(self.rejected)
        return retained

    @property
    def transferred_keys(self):
        return set(self.transferred)

    @property
    def retained_keys(self):
        return set(self.retained)

    @property
    def expired_keys(self):
        return set(self.expired)

    @property
    def rejected_keys(self):
        return set(self.rejected)

    @property
    def evicted_keys(self):
        return set(self.evicted)


TransferReport = TransferResult
TransferOutcome = TransferResult
MigrationResult = TransferResult
MigrationReport = TransferResult
MigrateResult = TransferResult
TransferSummary = TransferResult
MigrationOutcome = TransferResult


class Cache(collections.abc.MutableMapping):
    """Mutable mapping to serve as a simple cache or cache base class."""

    __marker = object()

    __size = None

    def __init__(self, maxsize, getsizeof=None):
        if maxsize < 0:
            raise ValueError("maxsize must be non-negative")
        if getsizeof is not None:
            self.getsizeof = getsizeof
        if self.getsizeof is not Cache.getsizeof:
            self.__size = {}
        self.__data = {}
        self.__currsize = 0
        self.__maxsize = maxsize

    def __repr__(self):
        return "%s(%s, maxsize=%r, currsize=%r)" % (
            type(self).__name__,
            repr(self.__data),
            self.__maxsize,
            self.__currsize,
        )

    def __getitem__(self, key):
        try:
            return self.__data[key]
        except KeyError:
            return self.__missing__(key)

    def __setitem__(self, key, value):
        data = self.__data
        size = self.__size
        maxsize = self.__maxsize
        if size is None:
            if maxsize < 1:
                raise ValueError("value too large")
            elif key in data:
                data[key] = value
            else:
                while self.__currsize + 1 > maxsize:
                    self.popitem()
                data[key] = value
                self.__currsize += 1
        else:
            itemsize = self.getsizeof(value)
            if itemsize > maxsize:
                raise ValueError("value too large")
            if itemsize < 0:
                raise ValueError("value size must be non-negative")
            if key not in data:
                diffsize = itemsize
                while self.__currsize + diffsize > maxsize:
                    self.popitem()
            else:
                diffsize = itemsize - size[key]
                while self.__currsize + diffsize > maxsize:
                    self.popitem()
                    if key not in data:
                        diffsize = itemsize
            data[key] = value
            size[key] = itemsize
            self.__currsize += diffsize

    def __delitem__(self, key):
        size = self.__size
        if size is None:
            del self.__data[key]
            self.__currsize -= 1
        else:
            itemsize = size.pop(key)
            del self.__data[key]
            self.__currsize -= itemsize

    def __contains__(self, key):
        return key in self.__data

    def __missing__(self, key):
        raise KeyError(key)

    def __iter__(self):
        return iter(self.__data)

    def __len__(self):
        return len(self.__data)

    # Instance attributes are shared with the copy, except for the
    # cache's own data.  Subclasses providing additional attributes
    # that must not be shared should implement their own __copy__.

    def __copy__(self):
        cls = type(self)
        copy = cls.__new__(cls)
        copy.__dict__.update(self.__dict__)
        copy.__data = self.__data.copy()
        if self.__size is not None:
            copy.__size = self.__size.copy()
        return copy

    # Note that we cannot simply inherit get(), pop() and setdefault()
    # from MutableMapping, since these rely on __getitem__ raising a
    # KeyError on cache miss.  This is not the case if __missing__ is
    # implemented for a Cache subclass, so we have to roll our own,
    # somewhat less elegant versions.

    def get(self, key, default=None):
        if key in self:
            return self[key]
        else:
            return default

    def pop(self, key, default=__marker):
        if key in self:
            value = self[key]
            del self[key]
        elif default is self.__marker:
            raise KeyError(key)
        else:
            value = default
        return value

    def setdefault(self, key, default=None):
        if key in self:
            value = self[key]
        else:
            self[key] = value = default
        return value

    # Although the MutableMapping.clear() default implementation works
    # perfectly well, it calls popitem() in a loop until the cache is
    # empty, resulting in O(n) complexity.  For large caches, this
    # becomes a significant performance bottleneck, so we provide an
    # optimized version for each Cache subclass.

    def clear(self):
        size = self.__size
        if size is not None:
            size.clear()
        self.__data.clear()
        self.__currsize = 0

    def deadline(self, key):
        """Return the absolute expiration time of `key`, or :const:`None`.

        Untimed caches never have a deadline.  This method reads the cache's
        own bookkeeping and does not count as an access or invoke
        :meth:`__missing__`.

        """
        if key in self.__data:
            return None
        raise KeyError(key)

    def remaining(self, key, time=None):
        """Return the time left until `key` expires, or :const:`None`.

        If `time` is :const:`None`, the current value of :attr:`timer` is
        used.  The result may be negative for an expired, lazily retained
        timed item.

        """
        deadline = self.deadline(key)
        if deadline is None:
            return None
        if time is None:
            time = self.timer()
        return deadline - time

    expiry = deadline
    expires = deadline
    time_left = remaining

    def transfer_to(
        self,
        destination,
        keys=None,
        *,
        remove=True,
        recompute=False,
        evict=True,
        map_deadline=None,
        deadline=None,
    ):
        """Transfer items to `destination` and return a :class:`TransferResult`.

        Timed items keep their remaining lifetime by default, rather than
        restarting `destination`'s TTL or TLRU business deadline.  Set
        `recompute` to let the destination calculate a fresh deadline, or
        pass `map_deadline` to convert a source deadline explicitly when
        the timers use different units.  If `remove` is false, items that
        reach the destination are also retained in the source.

        """
        if deadline is not None:
            if map_deadline is not None:
                raise TypeError("pass either map_deadline or deadline, not both")
            map_deadline = deadline
        return _transfer(
            self,
            destination,
            keys,
            remove=remove,
            recompute=recompute,
            evict=evict,
            map_deadline=map_deadline,
        )

    def transfer_from(
        self,
        source,
        keys=None,
        *,
        remove=True,
        recompute=False,
        evict=True,
        map_deadline=None,
        deadline=None,
    ):
        """Transfer items from `source` into this cache."""
        return source.transfer_to(
            self,
            keys,
            remove=remove,
            recompute=recompute,
            evict=evict,
            map_deadline=map_deadline,
            deadline=deadline,
        )

    def _transfer_get(self, key):
        try:
            return self.__data[key]
        except KeyError:
            return _missing

    def _transfer_keys(self):
        return list(self.__data)

    def _transfer_deadline(self, key):
        return None

    def _transfer_fits(self, key, value):
        maxsize = self.__maxsize
        size = self.__size
        if size is None:
            itemsize = 1
        else:
            itemsize = self.getsizeof(value)
            if itemsize < 0 or itemsize > maxsize:
                return False
        if maxsize < itemsize:
            return False
        data = self.__data
        currsize = self.__currsize
        if key in data:
            oldsize = 1 if size is None else size[key]
            return currsize - oldsize + itemsize <= maxsize
        return currsize + itemsize <= maxsize

    # Explicit aliases for the common spellings of the same operation.
    transfer = transfer_to
    migrate_to = transfer_to
    migrate = transfer_to
    move_to = transfer_to
    move = transfer_to
    handover_to = transfer_to
    handover = transfer_to
    transfer_items = transfer_to
    migrate_items = transfer_to
    export_to = transfer_to
    export = transfer_to
    migrate_from = transfer_from
    move_from = transfer_from
    handover_from = transfer_from
    import_from = transfer_from
    absorb = transfer_from
    absorb_from = transfer_from

    @property
    def maxsize(self):
        """The maximum size of the cache."""
        return self.__maxsize

    @property
    def currsize(self):
        """The current size of the cache."""
        return self.__currsize

    @staticmethod
    def getsizeof(value):
        """Return the size of a cache element's value."""
        return 1


class FIFOCache(Cache):
    """First In First Out (FIFO) cache implementation."""

    def __init__(self, maxsize, getsizeof=None):
        Cache.__init__(self, maxsize, getsizeof)
        self.__order = collections.OrderedDict()

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        cache_setitem(self, key, value)
        if key in self.__order:
            self.__order.move_to_end(key)
        else:
            self.__order[key] = None

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        cache_delitem(self, key)
        del self.__order[key]

    def __copy__(self):
        copy = super().__copy__()
        copy.__order = self.__order.copy()
        return copy

    def popitem(self):
        """Remove and return the `(key, value)` pair first inserted."""
        try:
            key = next(iter(self.__order))
        except StopIteration:
            raise KeyError("%s is empty" % type(self).__name__) from None
        else:
            value = Cache.__getitem__(self, key)
            del self[key]
            return (key, value)

    def clear(self):
        Cache.clear(self)
        self.__order.clear()

    def _transfer_keys(self):
        return list(self.__order)


class LFUCache(Cache):
    """Least Frequently Used (LFU) cache implementation."""

    class _Link:
        __slots__ = ("count", "keys", "next", "prev")

        def __init__(self, count):
            self.count = count
            self.keys = collections.OrderedDict()

        def __reduce__(self):
            return LFUCache._Link, (self.count,), (None, {"keys": self.keys})

        def insert(self, next):
            self.next = next
            self.prev = prev = next.prev
            prev.next = next.prev = self

        def unlink(self):
            next = self.next
            prev = self.prev
            prev.next = next
            next.prev = prev

    def __init__(self, maxsize, getsizeof=None):
        Cache.__init__(self, maxsize, getsizeof)
        self.__root = root = LFUCache._Link(0)  # sentinel
        root.prev = root.next = root
        self.__links = {}

    def __getitem__(self, key, cache_getitem=Cache.__getitem__):
        value = cache_getitem(self, key)
        if key in self.__links:  # __missing__ may not store the item
            self.__touch(key)
        return value

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        cache_setitem(self, key, value)
        if key in self.__links:
            self.__touch(key)
            return
        root = self.__root
        link = root.next
        if link.count != 1:
            link = LFUCache._Link(1)
            link.next = root.next
            root.next = link.next.prev = link
            link.prev = root
        link.keys[key] = None
        self.__links[key] = link

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        cache_delitem(self, key)
        link = self.__links.pop(key)
        del link.keys[key]
        if not link.keys:
            link.unlink()

    def __copy__(self):
        copy = super().__copy__()
        copy.__root = root = LFUCache._Link(0)
        root.prev = root.next = root
        copy.__links = links = {}
        curr = self.__root.next
        while curr is not self.__root:
            link = LFUCache._Link(curr.count)
            link.keys = curr.keys.copy()
            link.insert(root)
            links.update(dict.fromkeys(link.keys, link))
            curr = curr.next
        return copy

    def __setstate__(self, state):
        self.__dict__.update(state)
        root = self.__root
        root.prev = root.next = root
        links = set(self.__links.values())
        for link in sorted(links, key=lambda obj: obj.count):
            link.insert(root)

    def popitem(self):
        """Remove and return the `(key, value)` pair least frequently used."""
        root = self.__root
        curr = root.next
        if curr is root:
            raise KeyError("%s is empty" % type(self).__name__) from None
        key = next(iter(curr.keys))  # least recently used key with the lowest use count
        value = Cache.__getitem__(self, key)
        del self[key]
        return (key, value)

    def clear(self):
        Cache.clear(self)
        root = self.__root
        root.prev = root.next = root
        self.__links.clear()

    def __touch(self, key):
        """Increment use count."""
        link = self.__links[key]
        curr = link.next
        if curr.count != link.count + 1:
            if len(link.keys) == 1:
                link.count += 1
                return
            curr = LFUCache._Link(link.count + 1)
            curr.next = link.next
            link.next = curr.next.prev = curr
            curr.prev = link
        curr.keys[key] = None
        del link.keys[key]
        if not link.keys:
            link.unlink()
        self.__links[key] = curr


class LRUCache(Cache):
    """Least Recently Used (LRU) cache implementation."""

    def __init__(self, maxsize, getsizeof=None):
        Cache.__init__(self, maxsize, getsizeof)
        self.__order = collections.OrderedDict()

    def __getitem__(self, key, cache_getitem=Cache.__getitem__):
        value = cache_getitem(self, key)
        try:
            self.__order.move_to_end(key)
        except KeyError:  # __missing__ may not store the item
            pass
        return value

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        cache_setitem(self, key, value)
        order = self.__order
        if key in order:
            order.move_to_end(key)
        else:
            order[key] = None

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        cache_delitem(self, key)
        del self.__order[key]

    def __copy__(self):
        copy = super().__copy__()
        copy.__order = self.__order.copy()
        return copy

    def popitem(self):
        """Remove and return the `(key, value)` pair least recently used."""
        try:
            key = next(iter(self.__order))
        except StopIteration:
            raise KeyError("%s is empty" % type(self).__name__) from None
        else:
            value = Cache.__getitem__(self, key)
            del self[key]
            return (key, value)

    def clear(self):
        Cache.clear(self)
        self.__order.clear()

    def _transfer_keys(self):
        return list(self.__order)


class RRCache(Cache):
    """Random Replacement (RR) cache implementation."""

    def __init__(self, maxsize, choice=random.choice, getsizeof=None):
        Cache.__init__(self, maxsize, getsizeof)
        self.__choice = choice
        self.__index = {}
        self.__keys = []

    def __copy__(self):
        copy = super().__copy__()
        copy.__index = self.__index.copy()
        copy.__keys = self.__keys.copy()
        return copy

    @property
    def choice(self):
        """The `choice` function used by the cache."""
        return self.__choice

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        cache_setitem(self, key, value)
        if key not in self.__index:
            self.__index[key] = len(self.__keys)
            self.__keys.append(key)

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        cache_delitem(self, key)
        index = self.__index.pop(key)
        if index != len(self.__keys) - 1:
            last = self.__keys[-1]
            self.__keys[index] = last
            self.__index[last] = index
        self.__keys.pop()

    def popitem(self):
        """Remove and return a random `(key, value)` pair."""
        keys = self.__keys
        if not keys:
            raise KeyError("%s is empty" % type(self).__name__) from None
        key = self.__choice(keys)
        value = Cache.__getitem__(self, key)
        del self[key]
        return (key, value)

    def clear(self):
        Cache.clear(self)
        self.__index.clear()
        del self.__keys[:]

    def _transfer_keys(self):
        return list(self.__keys)


class _TimedCache(Cache):
    """Base class for time-aware cache implementations."""

    class _Timer:
        def __init__(self, timer):
            self.__timer = timer
            self.__nesting = 0

        def __call__(self):
            if self.__nesting == 0:
                return self.__timer()
            else:
                return self.__time

        def __enter__(self):
            if self.__nesting == 0:
                self.__time = time = self.__timer()
            else:
                time = self.__time
            self.__nesting += 1
            return time

        def __exit__(self, *exc):
            self.__nesting -= 1

        def __copy__(self):
            return _TimedCache._Timer(self.__timer)

        def __deepcopy__(self, memo):
            # otherwise __getattr__ forwards to the timer's own __deepcopy__
            import copy

            return _TimedCache._Timer(copy.deepcopy(self.__timer, memo))

        def __reduce__(self):
            return _TimedCache._Timer, (self.__timer,)

        def __getattr__(self, name):
            return getattr(self.__timer, name)

    def __init__(self, maxsize, timer, getsizeof=None):
        Cache.__init__(self, maxsize, getsizeof)
        self.__timer = _TimedCache._Timer(timer)

    def __copy__(self):
        copy = super().__copy__()
        copy.__timer = self.__timer.__copy__()
        return copy

    def __repr__(self, cache_repr=Cache.__repr__):
        with self.__timer as time:
            self.expire(time)
            return cache_repr(self)

    def __len__(self, cache_len=Cache.__len__):
        with self.__timer as time:
            self.expire(time)
            return cache_len(self)

    @property
    def currsize(self):
        with self.__timer as time:
            self.expire(time)
            return super().currsize

    @property
    def timer(self):
        """The timer function used by the cache."""
        return self.__timer

    def get(self, *args, **kwargs):
        with self.__timer:
            return Cache.get(self, *args, **kwargs)

    def pop(self, *args, **kwargs):
        with self.__timer:
            return Cache.pop(self, *args, **kwargs)

    def setdefault(self, *args, **kwargs):
        with self.__timer:
            return Cache.setdefault(self, *args, **kwargs)

    def clear(self):
        # Subclasses must override this to also reset their own
        # time-tracking structures.  We do not call expire() here,
        # since clear() should be O(1) regardless of cache contents.
        Cache.clear(self)

    def expire(self, time=None):  # pragma: no cover
        raise NotImplementedError


class TTLCache(_TimedCache):
    """LRU Cache implementation with per-item time-to-live (TTL) value."""

    class _Link:
        __slots__ = ("expires", "key", "next", "prev")

        def __init__(self, key=None, expires=None):
            self.key = key
            self.expires = expires

        def __reduce__(self):
            return TTLCache._Link, (self.key, self.expires)

        def insert(self, next):
            self.next = next
            self.prev = prev = next.prev
            prev.next = next.prev = self

        def unlink(self):
            next = self.next
            prev = self.prev
            prev.next = next
            next.prev = prev

    def __init__(self, maxsize, ttl, timer=time.monotonic, getsizeof=None):
        _TimedCache.__init__(self, maxsize, timer, getsizeof)
        self.__root = root = TTLCache._Link()
        root.prev = root.next = root
        self.__links = collections.OrderedDict()
        self.__ttl = ttl

    def __contains__(self, key):
        try:
            link = self.__links[key]  # no reordering
        except KeyError:
            return False
        else:
            return self.timer() < link.expires

    def __getitem__(self, key, cache_getitem=Cache.__getitem__):
        links = self.__links
        try:
            link = links[key]
        except KeyError:
            return cache_getitem(self, key)
        links.move_to_end(key)
        if self.timer() < link.expires:
            return cache_getitem(self, key)
        else:
            return self.__missing__(key)

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        with self.timer as time:
            expires = time + self.__ttl
            self.expire(time)
            cache_setitem(self, key, value)
        links = self.__links
        link = links.get(key)
        if link is None:
            links[key] = link = TTLCache._Link(key)
        else:
            links.move_to_end(key)
            link.unlink()
        link.expires = expires
        link.insert(self.__root)

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        cache_delitem(self, key)
        link = self.__links.pop(key)
        link.unlink()
        if not (self.timer() < link.expires):
            raise KeyError(key)

    def __iter__(self):
        # Iterate over a snapshot of keys, in insertion order.  Inserting or
        # deleting items while iterating does not raise RuntimeError as for
        # dict, since items may also expire meanwhile.
        for key in list(Cache.__iter__(self)):
            # "freeze" time for iterator access
            with self.timer as time:
                link = self.__links.get(key)
                if link is not None and time < link.expires:
                    yield key

    def __copy__(self):
        copy = super().__copy__()
        copy.__root = root = TTLCache._Link()
        root.prev = root.next = root
        links = {}
        curr = self.__root.next
        while curr is not self.__root:
            links[curr.key] = link = TTLCache._Link(curr.key, curr.expires)
            link.insert(root)
            curr = curr.next
        copy.__links = collections.OrderedDict(
            (key, links[key]) for key in self.__links
        )
        return copy

    def __setstate__(self, state):
        self.__dict__.update(state)
        root = self.__root
        root.prev = root.next = root
        for link in sorted(self.__links.values(), key=lambda obj: obj.expires):
            link.insert(root)
        self.expire(self.timer())

    @property
    def ttl(self):
        """The time-to-live value of the cache's items."""
        return self.__ttl

    def deadline(self, key):
        """Return the absolute expiration time of `key`."""
        return self.__links[key].expires

    def _transfer_deadline(self, key):
        return self.__links[key].expires

    def _transfer_keys(self):
        return list(self.__links)

    def _transfer_fresh_expires(self, key, value, time):
        return time + self.__ttl

    def _transfer_setitem(
        self, key, value, expires, time, cache_setitem=Cache.__setitem__
    ):
        self.expire(time)
        cache_setitem(self, key, value)
        links = self.__links
        link = links.get(key)
        if link is None:
            links[key] = link = TTLCache._Link(key)
        else:
            links.move_to_end(key)
            link.unlink()
        link.expires = expires
        link.insert(self.__root)
        return True

    def expire(self, time=None):
        """Remove expired items from the cache and return an iterable of the
        expired `(key, value)` pairs.

        """
        if time is None:
            time = self.timer()
        root = self.__root
        curr = root.next
        if curr is root or time < curr.expires:
            return []  # fast path: nothing has expired
        links = self.__links
        expired = []
        cache_delitem = Cache.__delitem__
        cache_getitem = Cache.__getitem__
        while curr is not root and not (time < curr.expires):
            expired.append((curr.key, cache_getitem(self, curr.key)))
            cache_delitem(self, curr.key)
            del links[curr.key]
            next = curr.next
            curr.unlink()
            curr = next
        return expired

    def popitem(self):
        """Remove and return the `(key, value)` pair least recently used that
        has not already expired.

        """
        with self.timer as time:
            self.expire(time)
            try:
                key = next(iter(self.__links))
            except StopIteration:
                raise KeyError("%s is empty" % type(self).__name__) from None
            else:
                value = Cache.__getitem__(self, key)
                del self[key]
                return (key, value)

    def clear(self):
        _TimedCache.clear(self)
        root = self.__root
        root.prev = root.next = root
        self.__links.clear()


class TLRUCache(_TimedCache):
    """Time-aware Least Recently Used (TLRU) cache implementation."""

    __HEAP_CLEANUP_FACTOR = 2  # clean up the heap if size > N * len(items)

    @functools.total_ordering
    class _Item:
        __slots__ = ("expires", "key", "removed")

        def __init__(self, key=None, expires=None):
            self.key = key
            self.expires = expires
            self.removed = False

        def __lt__(self, other):
            return self.expires < other.expires

    def __init__(self, maxsize, ttu, timer=time.monotonic, getsizeof=None):
        _TimedCache.__init__(self, maxsize, timer, getsizeof)
        self.__items = collections.OrderedDict()
        self.__order = []
        self.__ttu = ttu

    def __contains__(self, key):
        try:
            item = self.__items[key]  # no reordering
        except KeyError:
            return False
        else:
            return self.timer() < item.expires

    def __getitem__(self, key, cache_getitem=Cache.__getitem__):
        items = self.__items
        try:
            item = items[key]
        except KeyError:
            return cache_getitem(self, key)
        items.move_to_end(key)
        if self.timer() < item.expires:
            return cache_getitem(self, key)
        else:
            return self.__missing__(key)

    def __setitem__(self, key, value, cache_setitem=Cache.__setitem__):
        with self.timer as time:
            self.expire(time)
            expires = self.__ttu(key, value, time)
            if not (time < expires):
                # Updating an existing item with an already expired
                # one should remove the existing item.
                return self.__delitem(key)
            cache_setitem(self, key, value)
        # Removing an existing item would break the heap structure, so
        # only mark it as removed for now.
        items = self.__items
        item = items.get(key)
        if item is not None:
            item.removed = True
            items.move_to_end(key)
        items[key] = item = TLRUCache._Item(key, expires)
        heapq.heappush(self.__order, item)

    def __delitem__(self, key, cache_delitem=Cache.__delitem__):
        with self.timer as time:
            # no self.expire() for performance reasons, e.g. when evicting [#67]
            cache_delitem(self, key)
        item = self.__items.pop(key)
        item.removed = True
        if not (time < item.expires):
            raise KeyError(key)

    def __iter__(self):
        # Iterate over a snapshot of keys, in insertion order.  Inserting or
        # deleting items while iterating does not raise RuntimeError as for
        # dict, since items may also expire meanwhile.
        for key in list(Cache.__iter__(self)):
            # "freeze" time for iterator access
            with self.timer as time:
                item = self.__items.get(key)
                if item is not None and time < item.expires:
                    yield key

    def __copy__(self):
        copy = super().__copy__()
        items = {}
        for item in self.__order:
            items[item] = new = TLRUCache._Item(item.key, item.expires)
            new.removed = item.removed
        copy.__order = [items[item] for item in self.__order]
        copy.__items = collections.OrderedDict(
            (key, items[item]) for key, item in self.__items.items()
        )
        return copy

    @property
    def ttu(self):
        """The time-to-use function used by the cache."""
        return self.__ttu

    def deadline(self, key):
        """Return the absolute expiration time of `key`."""
        return self.__items[key].expires

    def _transfer_deadline(self, key):
        return self.__items[key].expires

    def _transfer_keys(self):
        return list(self.__items)

    def _transfer_fresh_expires(self, key, value, time):
        return self.__ttu(key, value, time)

    def _transfer_setitem(
        self, key, value, expires, time, cache_setitem=Cache.__setitem__
    ):
        self.expire(time)
        cache_setitem(self, key, value)
        items = self.__items
        item = items.get(key)
        if item is not None:
            item.removed = True
            items.move_to_end(key)
        items[key] = item = TLRUCache._Item(key, expires)
        heapq.heappush(self.__order, item)
        return True

    def expire(self, time=None):
        """Remove expired items from the cache and return an iterable of the
        expired `(key, value)` pairs.

        """
        if time is None:
            time = self.timer()
        items = self.__items
        order = self.__order
        # clean up the heap if too many items are marked as removed
        if len(order) > len(items) * self.__HEAP_CLEANUP_FACTOR:
            self.__order = order = [item for item in order if not item.removed]
            heapq.heapify(order)
        if not order or (not order[0].removed and time < order[0].expires):
            return []  # fast path: nothing has expired
        expired = []
        cache_delitem = Cache.__delitem__
        cache_getitem = Cache.__getitem__
        while order and (order[0].removed or not (time < order[0].expires)):
            item = heapq.heappop(order)
            if not item.removed:
                expired.append((item.key, cache_getitem(self, item.key)))
                cache_delitem(self, item.key)
                del items[item.key]
        return expired

    def popitem(self):
        """Remove and return the `(key, value)` pair least recently used that
        has not already expired.

        """
        with self.timer as time:
            self.expire(time)
            try:
                key = next(iter(self.__items))
            except StopIteration:
                raise KeyError("%s is empty" % type(self).__name__) from None
            else:
                value = Cache.__getitem__(self, key)
                del self[key]
                return (key, value)

    def clear(self):
        _TimedCache.clear(self)
        self.__items.clear()
        del self.__order[:]

    def __delitem(self, key, cache_delitem=Cache.__delitem__):
        try:
            self.__items.pop(key).removed = True
        except KeyError:
            pass
        else:
            cache_delitem(self, key)


def _transfer_delete(cache, key):
    try:
        del cache[key]
    except KeyError:
        try:
            Cache.__delitem__(cache, key)
        except KeyError:
            pass


def _transfer(source, destination, keys, remove, recompute, evict, map_deadline):
    if source is destination:
        raise ValueError("source and destination must be different caches")

    source_timer = (
        source.timer if isinstance(source, _TimedCache) else contextlib.nullcontext()
    )
    destination_timer = (
        destination.timer
        if isinstance(destination, _TimedCache)
        else contextlib.nullcontext()
    )

    transferred = {}
    retained = {}
    expired = {}
    rejected = {}
    evicted = {}
    source_seen = {}

    with source_timer as source_time, destination_timer as destination_time:
        if keys is None:
            source_keys = source._transfer_keys()
        else:
            source_keys = list(dict.fromkeys(keys))

        candidates = []
        for key in source_keys:
            value = source._transfer_get(key)
            if value is _missing:
                continue
            source_seen[key] = value
            expires = source._transfer_deadline(key)
            if expires is not None and not (source_time < expires):
                expired[key] = value
                continue
            if isinstance(destination, _TimedCache):
                if recompute:
                    new_expires = destination._transfer_fresh_expires(
                        key, value, destination_time
                    )
                elif expires is None and map_deadline is None:
                    new_expires = destination._transfer_fresh_expires(
                        key, value, destination_time
                    )
                elif map_deadline is not None:
                    new_expires = map_deadline(
                        key, value, expires, source_time, destination_time
                    )
                else:
                    try:
                        remaining = expires - source_time
                        new_expires = destination_time + remaining
                    except TypeError:
                        raise TypeError(
                            "cannot preserve deadline between incompatible timers; "
                            "pass recompute=True or map_deadline"
                        ) from None
                try:
                    live = destination_time < new_expires
                except TypeError:
                    raise TypeError(
                        "destination deadline is not comparable with its timer; "
                        "pass map_deadline"
                    ) from None
                if not live:
                    rejected[key] = value
                    continue
            else:
                new_expires = None
            candidates.append((key, value, new_expires))

        if isinstance(destination, _TimedCache):
            destination.expire(destination_time)

        for key, value, expires in candidates:
            if not evict:
                try:
                    fits = destination._transfer_fits(key, value)
                except ValueError:
                    fits = False
                if not fits:
                    rejected[key] = value
                    continue
            before = destination._Cache__data.copy()
            if isinstance(destination, _TimedCache):
                try:
                    inserted = destination._transfer_setitem(
                        key, value, expires, destination_time
                    )
                except ValueError:
                    inserted = False
            else:
                try:
                    destination[key] = value
                except ValueError:
                    inserted = False
                else:
                    inserted = True
            after = destination._Cache__data
            for old_key, old_value in before.items():
                if old_key not in after:
                    evicted[old_key] = old_value
            if not inserted:
                rejected[key] = value
                continue
            transferred[key] = value
            if remove:
                _transfer_delete(source, key)

        for key, value in expired.items():
            _transfer_delete(source, key)

        retained.update(
            (key, value)
            for key, value in source_seen.items()
            if source._transfer_get(key) is not _missing
        )

    return TransferResult(
        source,
        destination,
        transferred,
        retained,
        expired,
        rejected,
        evicted,
    )


def transfer(source, destination, keys=None, **kwargs):
    """Transfer items from `source` to `destination`.

    This is a shorthand for :meth:`Cache.transfer_to`.

    """
    return source.transfer_to(destination, keys, **kwargs)


def migrate(source, destination, keys=None, **kwargs):
    """Alias for :func:`transfer`."""
    return source.transfer_to(destination, keys, **kwargs)


move = transfer
handover = transfer
transfer_items = transfer
migrate_items = transfer


class CacheInfo(collections.namedtuple("CacheInfo", "hits misses maxsize currsize")):
    """Named tuple holding cache statistics."""

    __slots__ = ()

    @classmethod
    def _make_info(cls, cache, hits, misses):
        if isinstance(cache, Cache):
            return cls(hits, misses, cache.maxsize, cache.currsize)
        else:
            return cls(hits, misses, None, len(cache))


def cached(cache, key=keys.hashkey, lock=None, condition=None, info=False):
    """Decorator to wrap a function with a memoizing callable that saves
    results in a cache.

    """
    from ._cached import _wrapper

    if cache is None:  # unsupported since v8.0.0
        raise TypeError("cache must not be None")

    def decorator(func):
        make_info = CacheInfo._make_info if info else None
        return _wrapper(func, cache, key, lock, condition, make_info)

    return decorator


def cachedmethod(cache, key=keys.methodkey, lock=None, condition=None, info=False):
    """Decorator to wrap a method with a memoizing callable that saves
    results in a cache.

    """
    from ._cachedmethod import _wrapper

    if not callable(cache):
        raise TypeError("cache must be callable")

    def decorator(method):
        if not callable(method):
            raise TypeError(
                f"Cannot decorate {type(method).__name__!r} object with "
                "@cachedmethod: decorating class methods or properties is "
                "not supported"
            )
        make_info = CacheInfo._make_info if info else None
        return _wrapper(method, cache, key, lock, condition, make_info)

    return decorator
