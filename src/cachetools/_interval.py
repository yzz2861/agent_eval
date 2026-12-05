"""Optional index for cache keys registered over half-open intervals."""

import collections.abc

__all__ = ("IntervalIndex", "RangeIndex")


class IntervalIndex(collections.abc.MutableMapping):
    """Map cache keys to one or more half-open ranges.

    A key may be registered for several disjoint ranges.  A range is
    represented by its lower and upper bound and includes the lower but
    excludes the upper bound.  Registering a key again replaces all of
    its previous ranges.

    """

    def __init__(self, cache=None):
        self.__ranges = {}
        self.__cache = None
        if cache is not None:
            if hasattr(type(cache), "interval_index"):
                self.install(cache)
            else:
                for key, ranges in cache.items():
                    self.register(key, ranges)

    def __repr__(self):
        return "%s(%r)" % (type(self).__name__, self.__ranges)

    def __len__(self):
        return len(self.__ranges)

    def __iter__(self):
        return iter(self.__ranges)

    def __contains__(self, key):
        return key in self.__ranges

    def __getitem__(self, key):
        return self.__ranges[key]

    def __setitem__(self, key, ranges):
        self.register(key, ranges)

    def __delitem__(self, key):
        del self.__ranges[key]

    def __copy__(self):
        copy = type(self)()
        copy.__ranges = self.__ranges.copy()
        copy.__cache = self.__cache
        return copy

    def __deepcopy__(self, memo):
        import copy

        cls = type(self)
        clone = cls.__new__(cls)
        memo[id(self)] = clone
        clone.__ranges = {}
        for key, ranges in self.__ranges.items():
            clone.__ranges[copy.deepcopy(key, memo)] = copy.deepcopy(ranges, memo)
        clone.__cache = copy.deepcopy(self.__cache, memo)
        return clone

    @property
    def cache(self):
        """The cache this index is installed on, if any."""
        return self.__cache

    def install(self, cache):
        """Install this index on `cache` and return the index."""
        self.__cache = cache
        cache.interval_index = self
        return self

    def _attach(self, cache):
        self.__cache = cache

    def _rebind(self, cache):
        self.__cache = cache

    def _discard(self, key):
        self.__ranges.pop(key, None)

    def register(self, key, *ranges):
        """Register or replace the half-open `ranges` for `key`."""
        parsed = self.__parse(ranges)
        if parsed:
            self.__ranges[key] = parsed
        else:
            self.__ranges.pop(key, None)
        return self

    # Common spellings for the same operation.

    add = register
    add_interval = register
    add_intervals = register
    add_range = register
    add_ranges = register
    set_intervals = register
    register_intervals = register

    def unregister(self, key, default=None):
        """Remove all ranges registered for `key`."""
        return self.__ranges.pop(key, default)

    discard = unregister
    remove = unregister
    remove_interval = unregister
    remove_intervals = unregister
    remove_range = unregister
    remove_ranges = unregister
    unregister_intervals = unregister

    def intervals(self, key, default=None):
        """Return the registered ranges of `key`, or `default`."""
        return self.__ranges.get(key, default)

    ranges = intervals
    get = intervals
    get_intervals = intervals

    def find(self, start, stop=None):
        """Return keys registered for a point or an overlapping range.

        With one scalar argument, return keys containing that point.  A
        single range object, slice or two-element sequence is accepted
        as an interval as well.  With two arguments, return keys whose
        registered ranges overlap the half-open query range.

        """
        if stop is None:
            if self.__is_interval(start):
                start, stop = self.__as_interval(start)
                keys = self.__find_interval(start, stop)
            else:
                try:
                    ranges = self.__parse((start,))
                except TypeError:
                    ranges = ()
                if len(ranges) == 1:
                    keys = self.__find_interval(*ranges[0])
                elif len(ranges) > 1:
                    keys = self.__find_many(ranges)
                else:
                    keys = self.__find_point(start)
        elif self.__is_interval(start) and self.__is_interval(stop):
            keys = self.__find_many(
                (self.__as_interval(start), self.__as_interval(stop))
            )
        else:
            keys = self.__find_interval(start, stop)
        return self.__live(keys)

    def __find_point(self, point):
        keys = []
        for key, ranges in self.__ranges.items():
            for lower, upper in ranges:
                if lower <= point < upper:
                    keys.append(key)
                    break
        return keys

    def __find_interval(self, start, stop):
        keys = []
        for key, ranges in self.__ranges.items():
            for lower, upper in ranges:
                if lower < stop and start < upper:
                    keys.append(key)
                    break
        return keys

    def __find_many(self, ranges):
        keys = []
        seen = set()
        for start, stop in ranges:
            for key in self.__find_interval(start, stop):
                if key not in seen:
                    seen.add(key)
                    keys.append(key)
        return keys

    def __live(self, keys):
        cache = self.__cache
        if cache is None:
            return keys
        live = []
        for key in keys:
            try:
                present = key in cache
            except TypeError:
                present = False
            if present:
                live.append(key)
            else:
                self.__ranges.pop(key, None)
        return live

    lookup = find
    match = find
    overlaps = find
    query = find
    affected = find
    find_keys = find
    matching_keys = find

    def find_point(self, point):
        """Return keys registered for the given `point`."""
        return self.__live(self.__find_point(point))

    contains_point = find_point

    def find_interval(self, start, stop):
        """Return keys whose ranges overlap `[start, stop)`."""
        return self.__live(self.__find_interval(start, stop))

    overlaps_interval = find_interval

    def find_many(self, *ranges):
        """Return keys overlapping any of the given ranges."""
        return self.__live(self.__find_many(self.__parse(ranges)))

    find_ranges = find_many
    query_ranges = find_many

    def invalidate(self, start, stop=None):
        """Remove matching keys and return the keys actually removed."""
        cache = self.__cache
        if cache is not None:
            expire = getattr(cache, "expire", None)
            if expire is not None:
                expire()
        keys = self.find(start, stop)
        if cache is None:
            for key in keys:
                self.__ranges.pop(key, None)
            return keys
        removed = []
        for key in keys:
            self.__ranges.pop(key, None)
            try:
                present = key in cache
            except TypeError:
                present = False
            if present:
                try:
                    cache.pop(key)
                except KeyError:
                    pass
                else:
                    removed.append(key)
        return removed

    invalidate_range = invalidate
    invalidate_interval = invalidate
    invalidate_ranges = invalidate
    discard_range = invalidate
    discard_interval = invalidate
    expire_range = invalidate
    expire_interval = invalidate
    invalidate_many = invalidate

    def clear(self):
        """Remove all registered ranges."""
        self.__ranges.clear()

    @staticmethod
    def __is_interval(value):
        if isinstance(value, (range, slice)):
            return True
        if isinstance(value, (tuple, list)) and len(value) == 2:
            return not (
                IntervalIndex.__is_interval(value[0])
                or IntervalIndex.__is_interval(value[1])
            )
        return False

    @staticmethod
    def __as_interval(value):
        if isinstance(value, range):
            return (value.start, value.stop)
        if isinstance(value, slice):
            if value.start is None or value.stop is None:
                raise TypeError("range bounds must not be None")
            return (value.start, value.stop)
        try:
            lower, upper = value
        except (TypeError, ValueError):
            raise TypeError("range must be a (start, stop) pair") from None
        return (lower, upper)

    @classmethod
    def __parse(cls, ranges):
        if not ranges:
            return ()
        if len(ranges) == 1:
            value = ranges[0]
            if cls.__is_interval(value):
                candidates = (value,)
            else:
                try:
                    candidates = tuple(value)
                except TypeError:
                    raise TypeError("ranges must be (start, stop) pairs") from None
        else:
            if all(cls.__is_interval(value) for value in ranges):
                candidates = ranges
            elif len(ranges) % 2 == 0 and not any(
                cls.__is_interval(value) for value in ranges
            ):
                candidates = tuple(
                    (ranges[i], ranges[i + 1]) for i in range(0, len(ranges), 2)
                )
            else:
                candidates = tuple(ranges)
        parsed = []
        for value in candidates:
            if not cls.__is_interval(value):
                raise TypeError("range must be a (start, stop) pair")
            lower, upper = cls.__as_interval(value)
            if lower > upper:
                raise ValueError("range start must not be greater than stop")
            if lower < upper:
                parsed.append((lower, upper))
        return tuple(parsed)


RangeIndex = IntervalIndex
