"""Fanout cache automatically shards keys and values."""

import contextlib as cl
import functools
import itertools as it
import json
import operator
import os
import os.path as op
import re
import shutil
import sqlite3
import tempfile
import time

from .core import DEFAULT_SETTINGS, ENOVAL, Cache, Disk, Timeout
from .persistent import Deque, Index

SHARD_DIR_RE = re.compile(r'^[0-9]{3}$')
MIGRATION_STATE_FILENAME = 'migration.json'
MIGRATION_TEMP_DIRNAME = '.migrate'


class FanoutCache:
    """Cache that shards keys and values."""

    def __init__(
        self, directory=None, shards=8, timeout=0.010, disk=Disk, **settings
    ):
        """Initialize cache instance.

        If `directory` already contains a fanout cache with a different
        number of shards, a progressive migration to the new shard count
        begins automatically. Reads fall back to the old layout, writes and
        deletes are applied to both layouts, and keys are moved incrementally
        by calling `migrate`. Use `migration_status` to check when the old
        layout is fully drained and safe to cut over.

        :param str directory: cache directory
        :param int shards: number of shards to distribute writes
        :param float timeout: SQLite connection timeout
        :param disk: `Disk` instance for serialization
        :param settings: any of `DEFAULT_SETTINGS`

        """
        if directory is None:
            directory = tempfile.mkdtemp(prefix='diskcache-')
        directory = str(directory)
        directory = op.expanduser(directory)
        directory = op.expandvars(directory)

        default_size_limit = DEFAULT_SETTINGS['size_limit']
        size_limit = settings.pop('size_limit', default_size_limit) / shards

        self._count = shards
        self._directory = directory
        self._disk = disk
        self._timeout = timeout
        self._settings = settings
        self._size_limit = size_limit
        self._state_path = op.join(directory, MIGRATION_STATE_FILENAME)

        state = self._read_migration_state()

        if state is None and op.isdir(directory):
            shard_dirs = [
                name
                for name in os.listdir(directory)
                if SHARD_DIR_RE.match(name)
                and op.isdir(op.join(directory, name))
            ]
            if shard_dirs and len(shard_dirs) != shards:
                state = {
                    'old_count': len(shard_dirs),
                    'new_count': shards,
                    'placed': [],
                }
                self._write_migration_state(state)

        if state is None:
            self._migrating = False
            self._old_count = 0
            self._old_shards = {}
            self._shards = tuple(
                self._open_shard(op.join(directory, '%03d' % num))
                for num in range(shards)
            )
        else:
            new_count = state['new_count']
            if new_count != shards:
                raise ValueError(
                    'migration to %d shards in progress,'
                    ' open with shards=%d to resume' % (new_count, new_count)
                )
            placed = set(state['placed'])
            temp_directory = op.join(directory, MIGRATION_TEMP_DIRNAME)
            new_shards = []
            for num in range(shards):
                if num in placed:
                    shard_directory = op.join(directory, '%03d' % num)
                else:
                    shard_directory = op.join(temp_directory, '%03d' % num)
                new_shards.append(self._open_shard(shard_directory))
            self._migrating = True
            self._old_count = state['old_count']
            self._shards = tuple(new_shards)
            self._old_shards = {
                num: self._open_shard(op.join(directory, '%03d' % num))
                for num in range(self._old_count)
                if num not in placed
                and op.isdir(op.join(directory, '%03d' % num))
            }

        self._hash = self._shards[0].disk.hash
        self._caches = {}
        self._deques = {}
        self._indexes = {}

    def _open_shard(self, shard_directory):
        """Open `Cache` for shard directory with initialization settings."""
        return Cache(
            directory=shard_directory,
            timeout=self._timeout,
            disk=self._disk,
            size_limit=self._size_limit,
            **self._settings
        )

    def _read_migration_state(self):
        """Read migration state file, or None if absent or invalid."""
        try:
            with open(self._state_path) as state_file:
                return json.load(state_file)
        except (IOError, ValueError):
            return None

    def _write_migration_state(self, state):
        """Write migration state file atomically."""
        temp_path = self._state_path + '.tmp'
        with open(temp_path, 'w') as state_file:
            json.dump(state, state_file)
        os.rename(temp_path, self._state_path)

    def _old_shard_for(self, key):
        """Return old-layout shard for `key` or None if not migrating."""
        if not self._migrating:
            return None
        return self._old_shards.get(self._hash(key) % self._old_count)

    def _pull(self, old_shard, key):
        """Move `key` from `old_shard` to its new shard if present.

        The expire time and tag are preserved. A value already stored in the
        new layout is never overwritten, so the last write always wins.

        """
        value, expire_time, tag = old_shard.get(
            key, default=ENOVAL, expire_time=True, tag=True, retry=True
        )
        if value is not ENOVAL:
            expire = (
                None if expire_time is None else expire_time - time.time()
            )
            index = self._hash(key) % self._count
            self._shards[index].add(
                key, value, expire=expire, tag=tag, retry=True
            )
        old_shard.delete(key, retry=True)

    @property
    def is_migrating(self):
        """True while a shard-count migration is in progress."""
        return self._migrating

    def migration_status(self):
        """Return progress of the shard-count migration.

        When `done` is True the old layout has been fully drained and
        removed; callers may safely cut over to the new layout.

        >>> cache = FanoutCache()
        >>> cache.migration_status()['done']
        True

        :return: dict with `migrating`, `done`, `remaining`,
            `old_count`, and `new_count`

        """
        if not self._migrating:
            return {
                'migrating': False,
                'done': True,
                'remaining': 0,
                'old_count': self._count,
                'new_count': self._count,
            }
        remaining = sum(len(shard) for shard in self._old_shards.values())
        return {
            'migrating': True,
            'done': False,
            'remaining': remaining,
            'old_count': self._old_count,
            'new_count': self._count,
        }

    def migrate(self, count=None):
        """Move up to `count` keys from the old layout to the new layout.

        Migration is incremental and resumable: moved keys are deleted from
        the old layout as they go, so an interrupted process simply resumes
        where it left off on the next `migrate` call. When the last old key
        is moved, the old shard directories are removed and the new layout
        is put in place, one shard at a time.

        Does nothing and returns zero when no migration is in progress.

        :param int count: maximum number of keys to move (default None, all)
        :return: count of keys moved

        """
        if not self._migrating:
            return 0
        migrated = 0
        for old_shard in list(self._old_shards.values()):
            while count is None or migrated < count:
                key = next(iter(old_shard), ENOVAL)
                if key is ENOVAL:
                    break
                self._pull(old_shard, key)
                migrated += 1
        drained = all(
            next(iter(shard), ENOVAL) is ENOVAL
            for shard in self._old_shards.values()
        )
        if drained:
            self._finalize_migration()
        return migrated

    def _finalize_migration(self):
        """Remove the old layout and put new shard directories in place."""
        for shard in it.chain(self._shards, self._old_shards.values()):
            shard.close()
        state = self._read_migration_state()
        placed = set(state['placed'])
        old_count = state['old_count']
        temp_directory = op.join(self._directory, MIGRATION_TEMP_DIRNAME)
        for num in range(self._count):
            if num in placed:
                continue
            final_directory = op.join(self._directory, '%03d' % num)
            if op.isdir(final_directory):
                shutil.rmtree(final_directory)
            temp_shard = op.join(temp_directory, '%03d' % num)
            os.rename(temp_shard, final_directory)
            placed.add(num)
            state['placed'] = sorted(placed)
            self._write_migration_state(state)
        for num in range(self._count, old_count):
            old_directory = op.join(self._directory, '%03d' % num)
            shutil.rmtree(old_directory, ignore_errors=True)
        shutil.rmtree(temp_directory, ignore_errors=True)
        os.remove(self._state_path)
        self._shards = tuple(
            self._open_shard(op.join(self._directory, '%03d' % num))
            for num in range(self._count)
        )
        self._hash = self._shards[0].disk.hash
        self._old_count = 0
        self._old_shards = {}
        self._migrating = False

    @property
    def directory(self):
        """Cache directory."""
        return self._directory

    def __getattr__(self, name):
        safe_names = {'timeout', 'disk'}
        valid_name = name in DEFAULT_SETTINGS or name in safe_names
        assert valid_name, 'cannot access {} in cache shard'.format(name)
        return getattr(self._shards[0], name)

    @cl.contextmanager
    def transact(self, retry=True):
        """Context manager to perform a transaction by locking the cache.

        While the cache is locked, no other write operation is permitted.
        Transactions should therefore be as short as possible. Read and write
        operations performed in a transaction are atomic. Read operations may
        occur concurrent to a transaction.

        Transactions may be nested and may not be shared between threads.

        Blocks until transactions are held on all cache shards by retrying as
        necessary.

        >>> cache = FanoutCache()
        >>> with cache.transact():  # Atomically increment two keys.
        ...     _ = cache.incr('total', 123.4)
        ...     _ = cache.incr('count', 1)
        >>> with cache.transact():  # Atomically calculate average.
        ...     average = cache['total'] / cache['count']
        >>> average
        123.4

        :return: context manager for use in `with` statement

        """
        assert retry, 'retry must be True in FanoutCache'
        with cl.ExitStack() as stack:
            shards = it.chain(self._shards, self._old_shards.values())
            for shard in shards:
                shard_transaction = shard.transact(retry=True)
                stack.enter_context(shard_transaction)
            yield

    def set(self, key, value, expire=None, read=False, tag=None, retry=False):
        """Set `key` and `value` item in cache.

        When `read` is `True`, `value` should be a file-like object opened
        for reading in binary mode.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param value: value for item
        :param float expire: seconds until the key expires
            (default None, no expiry)
        :param bool read: read value as raw bytes from file (default False)
        :param str tag: text to associate with key (default None)
        :param bool retry: retry if database timeout occurs (default False)
        :return: True if item was set

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            result = shard.set(key, value, expire, read, tag, retry)
        except Timeout:
            return False
        old_shard = self._old_shard_for(key)
        if result and old_shard is not None:
            old_shard.delete(key, retry=True)
        return result

    def __setitem__(self, key, value):
        """Set `key` and `value` item in cache.

        Calls :func:`FanoutCache.set` internally with `retry` set to `True`.

        :param key: key for item
        :param value: value for item

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        shard[key] = value
        old_shard = self._old_shard_for(key)
        if old_shard is not None:
            old_shard.delete(key, retry=True)

    def touch(self, key, expire=None, retry=False):
        """Touch `key` in cache and update `expire` time.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param float expire: seconds until the key expires
            (default None, no expiry)
        :param bool retry: retry if database timeout occurs (default False)
        :return: True if key was touched

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            result = shard.touch(key, expire, retry)
        except Timeout:
            return False
        old_shard = self._old_shard_for(key)
        if not result and old_shard is not None:
            try:
                result = old_shard.touch(key, expire, retry)
            except Timeout:
                return False
        return result

    def add(self, key, value, expire=None, read=False, tag=None, retry=False):
        """Add `key` and `value` item to cache.

        Similar to `set`, but only add to cache if key not present.

        This operation is atomic. Only one concurrent add operation for given
        key from separate threads or processes will succeed.

        When `read` is `True`, `value` should be a file-like object opened
        for reading in binary mode.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param value: value for item
        :param float expire: seconds until the key expires
            (default None, no expiry)
        :param bool read: read value as bytes from file (default False)
        :param str tag: text to associate with key (default None)
        :param bool retry: retry if database timeout occurs (default False)
        :return: True if item was added

        """
        old_shard = self._old_shard_for(key)
        if old_shard is not None and key in old_shard:
            return False
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.add(key, value, expire, read, tag, retry)
        except Timeout:
            return False

    def incr(self, key, delta=1, default=0, retry=False):
        """Increment value by delta for item with key.

        If key is missing and default is None then raise KeyError. Else if key
        is missing and default is not None then use default for value.

        Operation is atomic. All concurrent increment operations will be
        counted individually.

        Assumes value may be stored in a SQLite column. Most builds that target
        machines with 64-bit pointer widths will support 64-bit signed
        integers.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param int delta: amount to increment (default 1)
        :param int default: value if key is missing (default 0)
        :param bool retry: retry if database timeout occurs (default False)
        :return: new value for item on success else None
        :raises KeyError: if key is not found and default is None

        """
        old_shard = self._old_shard_for(key)
        if old_shard is not None:
            self._pull(old_shard, key)
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.incr(key, delta, default, retry)
        except Timeout:
            return None

    def decr(self, key, delta=1, default=0, retry=False):
        """Decrement value by delta for item with key.

        If key is missing and default is None then raise KeyError. Else if key
        is missing and default is not None then use default for value.

        Operation is atomic. All concurrent decrement operations will be
        counted individually.

        Unlike Memcached, negative values are supported. Value may be
        decremented below zero.

        Assumes value may be stored in a SQLite column. Most builds that target
        machines with 64-bit pointer widths will support 64-bit signed
        integers.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param int delta: amount to decrement (default 1)
        :param int default: value if key is missing (default 0)
        :param bool retry: retry if database timeout occurs (default False)
        :return: new value for item on success else None
        :raises KeyError: if key is not found and default is None

        """
        old_shard = self._old_shard_for(key)
        if old_shard is not None:
            self._pull(old_shard, key)
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.decr(key, delta, default, retry)
        except Timeout:
            return None

    def get(
        self,
        key,
        default=None,
        read=False,
        expire_time=False,
        tag=False,
        retry=False,
    ):
        """Retrieve value from cache. If `key` is missing, return `default`.

        If database timeout occurs then returns `default` unless `retry` is set
        to `True` (default `False`).

        :param key: key for item
        :param default: return value if key is missing (default None)
        :param bool read: if True, return file handle to value
            (default False)
        :param float expire_time: if True, return expire_time in tuple
            (default False)
        :param tag: if True, return tag in tuple (default False)
        :param bool retry: retry if database timeout occurs (default False)
        :return: value for item if key is found else default

        """
        if expire_time and tag:
            miss = (default, None, None)
        elif expire_time or tag:
            miss = (default, None)
        else:
            miss = default
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            result = shard.get(key, ENOVAL, read, expire_time, tag, retry)
        except (Timeout, sqlite3.OperationalError):
            return default
        value = result[0] if expire_time or tag else result
        old_shard = self._old_shard_for(key)
        if value is ENOVAL and old_shard is not None:
            try:
                result = old_shard.get(
                    key, ENOVAL, read, expire_time, tag, retry
                )
            except (Timeout, sqlite3.OperationalError):
                return default
            value = result[0] if expire_time or tag else result
        return miss if value is ENOVAL else result

    def __getitem__(self, key):
        """Return corresponding value for `key` from cache.

        Calls :func:`FanoutCache.get` internally with `retry` set to `True`.

        :param key: key for item
        :return: value for item
        :raises KeyError: if key is not found

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard[key]
        except KeyError:
            old_shard = self._old_shard_for(key)
            if old_shard is None:
                raise
            return old_shard[key]

    def read(self, key):
        """Return file handle corresponding to `key` from cache.

        :param key: key for item
        :return: file open for reading in binary mode
        :raises KeyError: if key is not found

        """
        handle = self.get(key, default=ENOVAL, read=True, retry=True)
        if handle is ENOVAL:
            raise KeyError(key)
        return handle

    def __contains__(self, key):
        """Return `True` if `key` matching item is found in cache.

        :param key: key for item
        :return: True if key is found

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        if key in shard:
            return True
        old_shard = self._old_shard_for(key)
        return old_shard is not None and key in old_shard

    def pop(
        self, key, default=None, expire_time=False, tag=False, retry=False
    ):  # noqa: E501
        """Remove corresponding item for `key` from cache and return value.

        If `key` is missing, return `default`.

        Operation is atomic. Concurrent operations will be serialized.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param default: return value if key is missing (default None)
        :param float expire_time: if True, return expire_time in tuple
            (default False)
        :param tag: if True, return tag in tuple (default False)
        :param bool retry: retry if database timeout occurs (default False)
        :return: value for item if key is found else default

        """
        if expire_time and tag:
            miss = (default, None, None)
        elif expire_time or tag:
            miss = (default, None)
        else:
            miss = default
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            result = shard.pop(key, ENOVAL, expire_time, tag, retry)
        except Timeout:
            return default
        value = result[0] if expire_time or tag else result
        old_shard = self._old_shard_for(key)
        if value is ENOVAL:
            if old_shard is None:
                return miss
            try:
                result = old_shard.pop(key, ENOVAL, expire_time, tag, retry)
            except Timeout:
                return default
            value = result[0] if expire_time or tag else result
            return miss if value is ENOVAL else result
        if old_shard is not None:
            old_shard.delete(key, retry=True)
        return result

    def delete(self, key, retry=False):
        """Delete corresponding item for `key` from cache.

        Missing keys are ignored.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param bool retry: retry if database timeout occurs (default False)
        :return: True if item was deleted

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            result = shard.delete(key, retry)
        except Timeout:
            result = False
        old_shard = self._old_shard_for(key)
        if old_shard is not None:
            try:
                result = old_shard.delete(key, retry) or result
            except Timeout:
                pass
        return result

    def __delitem__(self, key):
        """Delete corresponding item for `key` from cache.

        Calls :func:`FanoutCache.delete` internally with `retry` set to `True`.

        :param key: key for item
        :raises KeyError: if key is not found

        """
        if key not in self:
            raise KeyError(key)
        self.delete(key, retry=True)

    def check(self, fix=False, retry=False):
        """Check database and file system consistency.

        Intended for use in testing and post-mortem error analysis.

        While checking the cache table for consistency, a writer lock is held
        on the database. The lock blocks other cache clients from writing to
        the database. For caches with many file references, the lock may be
        held for a long time. For example, local benchmarking shows that a
        cache with 1,000 file references takes ~60ms to check.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param bool fix: correct inconsistencies
        :param bool retry: retry if database timeout occurs (default False)
        :return: list of warnings
        :raises Timeout: if database timeout occurs

        """
        shards = it.chain(self._shards, self._old_shards.values())
        warnings = (shard.check(fix, retry) for shard in shards)
        return functools.reduce(operator.iadd, warnings, [])

    def expire(self, retry=False):
        """Remove expired items from cache.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param bool retry: retry if database timeout occurs (default False)
        :return: count of items removed

        """
        return self._remove('expire', args=(time.time(),), retry=retry)

    def create_tag_index(self):
        """Create tag index on cache database.

        Better to initialize cache with `tag_index=True` than use this.

        :raises Timeout: if database timeout occurs

        """
        for shard in it.chain(self._shards, self._old_shards.values()):
            shard.create_tag_index()

    def drop_tag_index(self):
        """Drop tag index on cache database.

        :raises Timeout: if database timeout occurs

        """
        for shard in it.chain(self._shards, self._old_shards.values()):
            shard.drop_tag_index()

    def evict(self, tag, retry=False):
        """Remove items with matching `tag` from cache.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param str tag: tag identifying items
        :param bool retry: retry if database timeout occurs (default False)
        :return: count of items removed

        """
        return self._remove('evict', args=(tag,), retry=retry)

    def cull(self, retry=False):
        """Cull items from cache until volume is less than size limit.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param bool retry: retry if database timeout occurs (default False)
        :return: count of items removed

        """
        return self._remove('cull', retry=retry)

    def clear(self, retry=False):
        """Remove all items from cache.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param bool retry: retry if database timeout occurs (default False)
        :return: count of items removed

        """
        return self._remove('clear', retry=retry)

    def _remove(self, name, args=(), retry=False):
        total = 0
        for shard in it.chain(self._shards, self._old_shards.values()):
            method = getattr(shard, name)
            while True:
                try:
                    count = method(*args, retry=retry)
                    total += count
                except Timeout as timeout:
                    total += timeout.args[0]
                else:
                    break
        return total

    def stats(self, enable=True, reset=False):
        """Return cache statistics hits and misses.

        :param bool enable: enable collecting statistics (default True)
        :param bool reset: reset hits and misses to 0 (default False)
        :return: (hits, misses)

        """
        shards = it.chain(self._shards, self._old_shards.values())
        results = [shard.stats(enable, reset) for shard in shards]
        total_hits = sum(hits for hits, _ in results)
        total_misses = sum(misses for _, misses in results)
        return total_hits, total_misses

    def volume(self):
        """Return estimated total size of cache on disk.

        :return: size in bytes

        """
        shards = it.chain(self._shards, self._old_shards.values())
        return sum(shard.volume() for shard in shards)

    def close(self):
        """Close database connection."""
        for shard in it.chain(self._shards, self._old_shards.values()):
            shard.close()
        self._caches.clear()
        self._deques.clear()
        self._indexes.clear()

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.close()

    def __getstate__(self):
        return (self._directory, self._count, self.timeout, type(self.disk))

    def __setstate__(self, state):
        self.__init__(*state)

    def __iter__(self):
        """Iterate keys in cache including expired items."""
        if not self._migrating:
            iterators = (iter(shard) for shard in self._shards)
            return it.chain.from_iterable(iterators)
        return self._iter_migrating()

    def _iter_migrating(self):
        seen = set()
        for shard in self._shards:
            for key in shard:
                seen.add(key)
                yield key
        for old_shard in self._old_shards.values():
            for key in old_shard:
                if key not in seen:
                    yield key

    def __reversed__(self):
        """Reverse iterate keys in cache including expired items."""
        if not self._migrating:
            iterators = (reversed(shard) for shard in reversed(self._shards))
            return it.chain.from_iterable(iterators)
        return self._reversed_migrating()

    def _reversed_migrating(self):
        new_keys = set()
        for shard in self._shards:
            new_keys.update(shard)
        old_shards = list(self._old_shards.values())
        for old_shard in reversed(old_shards):
            for key in reversed(old_shard):
                if key not in new_keys:
                    yield key
        for shard in reversed(self._shards):
            for key in reversed(shard):
                yield key

    def __len__(self):
        """Count of items in cache including expired items."""
        total = sum(len(shard) for shard in self._shards)
        if self._migrating:
            new_keys = set()
            for shard in self._shards:
                new_keys.update(shard)
            for old_shard in self._old_shards.values():
                total += sum(1 for key in old_shard if key not in new_keys)
        return total

    def reset(self, key, value=ENOVAL):
        """Reset `key` and `value` item from Settings table.

        If `value` is not given, it is reloaded from the Settings
        table. Otherwise, the Settings table is updated.

        Settings attributes on cache objects are lazy-loaded and
        read-only. Use `reset` to update the value.

        Settings with the ``sqlite_`` prefix correspond to SQLite
        pragmas. Updating the value will execute the corresponding PRAGMA
        statement.

        :param str key: Settings key for item
        :param value: value for item (optional)
        :return: updated value for item

        """
        for shard in it.chain(self._shards, self._old_shards.values()):
            while True:
                try:
                    result = shard.reset(key, value)
                except Timeout:
                    pass
                else:
                    break
        return result

    def cache(self, name, timeout=60, disk=None, **settings):
        """Return Cache with given `name` in subdirectory.

        If disk is none (default), uses the fanout cache disk.

        >>> fanout_cache = FanoutCache()
        >>> cache = fanout_cache.cache('test')
        >>> cache.set('abc', 123)
        True
        >>> cache.get('abc')
        123
        >>> len(cache)
        1
        >>> cache.delete('abc')
        True

        :param str name: subdirectory name for Cache
        :param float timeout: SQLite connection timeout
        :param disk: Disk type or subclass for serialization
        :param settings: any of DEFAULT_SETTINGS
        :return: Cache with given name

        """
        _caches = self._caches

        try:
            return _caches[name]
        except KeyError:
            parts = name.split('/')
            directory = op.join(self._directory, 'cache', *parts)
            temp = Cache(
                directory=directory,
                timeout=timeout,
                disk=self._disk if disk is None else Disk,
                **settings,
            )
            _caches[name] = temp
            return temp

    def deque(self, name, maxlen=None):
        """Return Deque with given `name` in subdirectory.

        >>> cache = FanoutCache()
        >>> deque = cache.deque('test')
        >>> deque.extend('abc')
        >>> deque.popleft()
        'a'
        >>> deque.pop()
        'c'
        >>> len(deque)
        1

        :param str name: subdirectory name for Deque
        :param maxlen: max length (default None, no max)
        :return: Deque with given name

        """
        _deques = self._deques

        try:
            return _deques[name]
        except KeyError:
            parts = name.split('/')
            directory = op.join(self._directory, 'deque', *parts)
            cache = Cache(
                directory=directory,
                disk=self._disk,
                eviction_policy='none',
            )
            deque = Deque.fromcache(cache, maxlen=maxlen)
            _deques[name] = deque
            return deque

    def index(self, name):
        """Return Index with given `name` in subdirectory.

        >>> cache = FanoutCache()
        >>> index = cache.index('test')
        >>> index['abc'] = 123
        >>> index['def'] = 456
        >>> index['ghi'] = 789
        >>> index.popitem()
        ('ghi', 789)
        >>> del index['abc']
        >>> len(index)
        1
        >>> index['def']
        456

        :param str name: subdirectory name for Index
        :return: Index with given name

        """
        _indexes = self._indexes

        try:
            return _indexes[name]
        except KeyError:
            parts = name.split('/')
            directory = op.join(self._directory, 'index', *parts)
            cache = Cache(
                directory=directory,
                disk=self._disk,
                eviction_policy='none',
            )
            index = Index.fromcache(cache)
            _indexes[name] = index
            return index


FanoutCache.memoize = Cache.memoize  # type: ignore
