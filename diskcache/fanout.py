"""Fanout cache automatically shards keys and values."""

import contextlib as cl
import functools
import itertools as it
import json
import operator
import os
import os.path as op
import sqlite3
import tempfile
import time
import uuid

from .core import DEFAULT_SETTINGS, ENOVAL, Cache, Disk, Timeout
from .persistent import Deque, Index


class FreezeIncomplete(Exception):
    """A multi-shard freeze or unfreeze stopped before convergence.

    Fanout shards are independent SQLite databases, so applying a state to
    every shard cannot be one atomic transaction.  When a shard fails, the
    remaining shards are left unchanged, the recovery intent file is kept,
    and this exception carries the observed mixed status.  ``recover_freeze``
    is idempotent and completes the interrupted operation.

    :param dict status: :meth:`FanoutCache.freeze_status` result
    :param str message: optional detail

    """

    def __init__(self, status, message=None):
        self.status = status
        if message is None:
            message = 'fanout freeze incomplete; state=%s' % status.get(
                'state'
            )
        super().__init__(message)


class FanoutWriteLease:
    """A short instance-local lease covering every shard of a fanout cache.

    It is a convenience wrapper around one :class:`WriteLease` per shard.
    Like individual shard leases, it is in-memory only and does not survive
    process restart.

    """

    def __init__(self, leases, reason=None):
        self._leases = tuple(leases)
        self.reason = reason
        self.expires_at = min(
            (lease.expires_at for lease in self._leases), default=None
        )

    @property
    def active(self):
        """True only while every shard lease remains active."""
        return bool(self._leases) and all(
            lease.active for lease in self._leases
        )

    @property
    def remaining(self):
        """Seconds until the first shard lease expires."""
        if not self._leases:
            return 0.0
        return min(lease.remaining for lease in self._leases)

    def release(self):
        """Release every shard lease."""
        for lease in self._leases:
            lease.release()

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.release()


class FanoutCache:
    """Cache that shards keys and values."""

    # pylint: disable=too-many-public-methods

    FREEZE_INTENT = '.maintenance-write-freeze.json'

    def __init__(
        self, directory=None, shards=8, timeout=0.010, disk=Disk, **settings
    ):
        """Initialize cache instance.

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
        self._shards = tuple(
            Cache(
                directory=op.join(directory, '%03d' % num),
                timeout=timeout,
                disk=disk,
                size_limit=size_limit,
                **settings,
            )
            for num in range(shards)
        )
        self._hash = self._shards[0].disk.hash
        self._caches = {}
        self._deques = {}
        self._indexes = {}

    @property
    def directory(self):
        """Cache directory."""
        return self._directory

    def __getattr__(self, name):
        safe_names = {'timeout', 'disk'}
        valid_name = name in DEFAULT_SETTINGS or name in safe_names
        assert valid_name, 'cannot access {} in cache shard'.format(name)
        return getattr(self._shards[0], name)

    @property
    def _freeze_intent_path(self):
        return op.join(self._directory, self.FREEZE_INTENT)

    def _read_freeze_intent(self):
        """Return (intent, error) for the fanout recovery marker."""
        path = self._freeze_intent_path

        try:
            with open(path, 'r', encoding='utf-8') as reader:
                intent = json.load(reader)
        except FileNotFoundError:
            return None, None
        except (OSError, ValueError) as error:
            return None, str(error)

        if not isinstance(intent, dict):
            return None, 'freeze intent is not a JSON object'

        return intent, None

    def _write_freeze_intent(self, intent):
        """Atomically persist the fanout recovery marker."""
        os.makedirs(self._directory, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix='.freeze-intent-', dir=self._directory
        )

        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8') as writer:
                json.dump(intent, writer, sort_keys=True)
                writer.flush()
                os.fsync(writer.fileno())
            os.replace(temporary, self._freeze_intent_path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:  # pragma: no cover
                pass
            raise

    def _clear_freeze_intent(self):
        try:
            os.unlink(self._freeze_intent_path)
        except OSError:
            pass

    def freeze_status(self):
        """Return aggregate and per-shard maintenance freeze status.

        Fanout shards are separate SQLite databases.  Each shard freezes
        atomically, but a multi-shard operation is not atomic.  This method
        never hides a partially applied state: ``state`` is ``"frozen"`` only
        when every shard is frozen, ``"unfrozen"`` when every shard allows
        writes, ``"mixed"`` when the shards disagree, ``"invalid"`` when a
        freeze record is corrupt (treated fail-closed), and ``"unknown"``
        when a shard could not be inspected.

        ``intent`` is the persisted recovery marker written before a
        multi-shard change.  It is normally absent after a successful
        operation and remains present after a crash or incomplete operation.
        ``consistent`` is True only when every shard agrees and no recovery
        marker is pending.

        :return: aggregate status dictionary with a ``shards`` list

        """
        shards = []
        states = []
        rejected = 0
        errors = False
        invalid = False

        for index, shard in enumerate(self._shards):
            try:
                status = shard.freeze_status()
            except (OSError, sqlite3.Error) as error:
                errors = True
                status = {
                    'frozen': False,
                    'state': 'error',
                    'reason': None,
                    'owner': None,
                    'since': None,
                    'until': None,
                    'min_size': None,
                    'id': None,
                    'rejected': 0,
                    'error': str(error),
                }

            status = dict(status)
            status['shard'] = index
            shards.append(status)
            states.append(status['state'])
            rejected += status.get('rejected', 0)
            invalid = invalid or status['state'] == 'invalid'

        frozen_count = sum(1 for status in shards if status['frozen'])
        clear_states = {'unfrozen', 'expired'}

        if errors:
            state = 'unknown'
        elif invalid:
            state = 'invalid'
        elif frozen_count == len(shards):
            state = 'frozen'
        elif all(value in clear_states for value in states):
            state = (
                'expired'
                if all(value == 'expired' for value in states)
                else 'unfrozen'
            )
        elif all(value in clear_states | {'frozen'} for value in states):
            state = 'mixed'
        else:
            state = 'unknown'

        intent, intent_error = self._read_freeze_intent()

        frozen_shards = [status for status in shards if status['frozen']]

        def uniform(field):
            values = {status.get(field) for status in frozen_shards}
            return values.pop() if len(values) == 1 else None

        return {
            'state': state,
            'frozen': frozen_count > 0,
            'fully_frozen': frozen_count == len(shards),
            'consistent': (
                state in {'frozen', 'unfrozen', 'expired'}
                and intent is None
                and intent_error is None
            ),
            'frozen_shards': frozen_count,
            'total_shards': len(shards),
            'reason': uniform('reason'),
            'owner': uniform('owner'),
            'until': uniform('until'),
            'min_size': uniform('min_size'),
            'id': uniform('id'),
            'rejected': rejected,
            'shards': shards,
            'intent': intent,
            'intent_error': intent_error,
            'now': time.time(),
        }

    @property
    def writes_frozen(self):
        """True when at least one shard currently rejects writes."""
        return self.freeze_status()['frozen']

    write_frozen = writes_frozen

    def freeze_writes(
        self,
        reason=None,
        *,
        owner=None,
        ttl=None,
        until=None,
        min_size=None,
        retry=False,
        replace=False
    ):
        """Freeze writes across all fanout shards.

        Consistency and failure recovery
        -------------------------------

        Every shard is its own SQLite database; the cross-shard operation is
        not one transaction.  Before touching a shard, an intent marker is
        atomically written to the fanout root.  Shards are then frozen
        one-by-one.  If the process crashes or a shard raises, some shards
        may remain unfrozen and the marker remains.  That is a fail-closed
        ``"mixed"`` state, not a silent success.

        Reopen the cache and inspect :meth:`freeze_status` to see the exact
        per-shard reasons.  Then call :meth:`recover_freeze` to converge to
        either ``"frozen"`` or ``"unfrozen"``.  Recovery is idempotent and
        resumes from the marker, so it does not need the original arguments.
        Reads and expiration/removal operations remain available on every
        shard throughout.

        The freeze covers the shards used by the fanout cache API.  Separate
        caches, deques, and indexes returned by :meth:`cache`, :meth:`deque`,
        and :meth:`index` are independent databases and must be frozen
        individually if they are also written by offline tasks.

        If a valid frozen marker already exists and ``replace`` is False,
        this call resumes the original freeze (same reason, owner, id, and
        deadline) rather than starting a new one.  ``replace=True`` starts a
        new freeze on every shard and clears rejection history.

        :param str reason: why writes are frozen (shown to rejected writers)
        :param str owner: operator or component that applied the freeze
        :param float ttl: seconds until the freeze expires automatically
        :param float until: absolute expiry timestamp (default None)
        :param int min_size: minimum stored size blocked (default None, all)
        :param bool retry: retry if a shard database timeout occurs
        :param bool replace: replace existing freeze records
        :return: aggregate :meth:`freeze_status` after convergence
        :raises FreezeIncomplete: when one or more shards did not change

        """
        now = time.time()
        intent, intent_error = self._read_freeze_intent()

        if ttl is not None and until is not None:
            raise ValueError('ttl and until are mutually exclusive')

        if ttl is not None:
            ttl = float(ttl)
            if ttl <= 0:
                raise ValueError('ttl must be greater than zero')
            until = now + ttl

        if until is not None:
            until = float(until)
            if until <= now:
                raise ValueError('until must be in the future')

        if min_size is not None:
            min_size = int(min_size)
            if min_size < 0:
                raise ValueError('min_size must be non-negative')

        if reason is None or reason == '':
            reason = 'maintenance write freeze'
        else:
            reason = str(reason)

        resume = (
            intent is not None
            and intent_error is None
            and intent.get('state') == 'frozen'
            and not replace
        )

        if resume:
            details = intent
        else:
            details = {
                'state': 'frozen',
                'id': uuid.uuid4().hex,
                'reason': reason,
                'owner': None if owner is None else str(owner),
                'since': now,
                'until': until,
                'min_size': min_size,
            }
            self._write_freeze_intent(details)

        for shard in self._shards:
            try:
                shard.freeze_writes(
                    details.get('reason'),
                    owner=details.get('owner'),
                    until=details.get('until'),
                    min_size=details.get('min_size'),
                    freeze_id=details.get('id'),
                    retry=retry,
                    force=replace,
                )
            except Exception as error:  # pylint: disable=broad-except
                status = self.freeze_status()
                raise FreezeIncomplete(status) from error

        self._clear_freeze_intent()
        return self.freeze_status()

    def unfreeze_writes(self, retry=False):
        """Lift the maintenance write freeze across all fanout shards.

        An unfrozen intent marker is written before changing shards.  If the
        process exits midway, the next client sees a ``"mixed"`` status and
        can finish with :meth:`recover_freeze` (which defaults to the marker's
        ``"unfrozen"`` target).

        :param bool retry: retry if a shard database timeout occurs
        :return: aggregate :meth:`freeze_status` after convergence
        :raises FreezeIncomplete: when one or more shards did not change

        """
        intent, intent_error = self._read_freeze_intent()
        resume = (
            intent is not None
            and intent_error is None
            and intent.get('state') == 'unfrozen'
        )

        if not resume:
            self._write_freeze_intent(
                {
                    'state': 'unfrozen',
                    'since': time.time(),
                    'id': uuid.uuid4().hex,
                }
            )

        for shard in self._shards:
            try:
                shard.unfreeze_writes(retry=retry)
            except Exception as error:  # pylint: disable=broad-except
                status = self.freeze_status()
                raise FreezeIncomplete(status) from error

        self._clear_freeze_intent()
        return self.freeze_status()

    def recover_freeze(
        self,
        target=None,
        *,
        reason=None,
        owner=None,
        until=None,
        min_size=None,
        retry=False
    ):
        """Converge all shards to one explicit freeze state.

        ``target`` is ``"frozen"`` or ``"unfrozen"``.  When omitted, the
        persisted intent marker from an interrupted operation is used.  If
        there is no marker, ``target`` is required.

        Recovery is idempotent.  For ``"frozen"``, already frozen shards are
        left untouched and missing shards receive the marker's reason,
        owner, id, deadline, and size threshold.  If no marker exists, those
        details come from the optional keyword arguments or the first frozen
        shard.  For ``"unfrozen"``, every shard is thawed.

        :param str target: ``"frozen"`` or ``"unfrozen"`` (default marker)
        :param str reason: reason used when no marker or frozen shard exists
        :param str owner: owner used when no marker or frozen shard exists
        :param float until: absolute deadline used when no marker exists
        :param int min_size: size threshold used when no marker exists
        :param bool retry: retry if a shard database timeout occurs
        :return: aggregate :meth:`freeze_status` after convergence
        :raises ValueError: for an unknown target or missing freeze details
        :raises FreezeIncomplete: when one or more shards did not change

        """
        intent, intent_error = self._read_freeze_intent()

        if target is None:
            if intent is None or intent_error is not None:
                raise ValueError(
                    'target is required when no valid freeze intent exists'
                )
            target = intent.get('state')

        if target not in {'frozen', 'unfrozen'}:
            raise ValueError('target must be "frozen" or "unfrozen"')

        if target == 'unfrozen':
            return self.unfreeze_writes(retry=retry)

        if (
            intent is not None
            and intent_error is None
            and (intent.get('state') == 'frozen')
        ):
            details = intent
        else:
            status = self.freeze_status()
            frozen_shards = [
                shard
                for shard in status['shards']
                if shard.get('state') == 'frozen'
            ]

            if frozen_shards:
                first = frozen_shards[0]
                details = {
                    'state': 'frozen',
                    'id': first.get('id'),
                    'reason': first.get('reason'),
                    'owner': first.get('owner'),
                    'since': first.get('since'),
                    'until': first.get('until'),
                    'min_size': first.get('min_size'),
                }
            elif reason is not None:
                now = time.time()
                details = {
                    'state': 'frozen',
                    'id': uuid.uuid4().hex,
                    'reason': str(reason),
                    'owner': None if owner is None else str(owner),
                    'since': now,
                    'until': until,
                    'min_size': min_size,
                }
            else:
                raise ValueError(
                    'reason is required to recover to frozen with no marker'
                )

            self._write_freeze_intent(details)

        if details.get('until') is not None:
            details = dict(details)
            details['until'] = float(details['until'])

            if details['until'] <= time.time():
                raise ValueError(
                    'freeze intent expired; recover target must be unfrozen'
                )

        for shard in self._shards:
            try:
                shard.freeze_writes(
                    details.get('reason'),
                    owner=details.get('owner'),
                    until=details.get('until'),
                    min_size=details.get('min_size'),
                    freeze_id=details.get('id'),
                    retry=retry,
                )
            except Exception as error:  # pylint: disable=broad-except
                status = self.freeze_status()
                raise FreezeIncomplete(status) from error

        self._clear_freeze_intent()
        return self.freeze_status()

    def freeze_rejections(self, limit=20):
        """Return recent rejected writes from all shards, newest first.

        Each row includes a ``shard`` field so operators can correlate the
        rejection with :meth:`freeze_status`.

        :param int limit: maximum rows to return
        :return: list of rejection dictionaries

        """
        limit = int(limit)

        if limit <= 0:
            return []

        rows = []

        for index, shard in enumerate(self._shards):
            for row in shard.freeze_rejections(limit):
                row = dict(row)
                row['shard'] = index
                rows.append(row)

        rows.sort(key=lambda row: row.get('timestamp') or 0, reverse=True)
        return rows[:limit]

    def request_write_lease(self, seconds, reason=None):
        """Request a short instance-local write lease on every shard.

        The leases are held in memory by this FanoutCache instance only.  They
        override the shared freeze for bounded critical writes and disappear
        on process exit.  Other clients remain frozen.

        :param float seconds: lease duration in seconds
        :param str reason: optional description for local diagnostics
        :return: :class:`FanoutWriteLease` context manager

        """
        leases = [
            shard.request_write_lease(seconds, reason=reason)
            for shard in self._shards
        ]
        return FanoutWriteLease(leases, reason=reason)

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
            for shard in self._shards:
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
        :raises WriteFrozen: if maintenance freeze blocks the write

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.set(key, value, expire, read, tag, retry)
        except Timeout:
            return False

    def __setitem__(self, key, value):
        """Set `key` and `value` item in cache.

        Calls :func:`FanoutCache.set` internally with `retry` set to `True`.

        :param key: key for item
        :param value: value for item

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        shard[key] = value

    def touch(self, key, expire=None, retry=False):
        """Touch `key` in cache and update `expire` time.

        If database timeout occurs then fails silently unless `retry` is set to
        `True` (default `False`).

        :param key: key for item
        :param float expire: seconds until the key expires
            (default None, no expiry)
        :param bool retry: retry if database timeout occurs (default False)
        :return: True if key was touched
        :raises WriteFrozen: if maintenance freeze blocks the write

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.touch(key, expire, retry)
        except Timeout:
            return False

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
        :raises WriteFrozen: if maintenance freeze blocks the write

        """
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
        :raises WriteFrozen: if maintenance freeze blocks the write
        :raises KeyError: if key is not found and default is None

        """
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
        :raises WriteFrozen: if maintenance freeze blocks the write
        :raises KeyError: if key is not found and default is None

        """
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
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.get(key, default, read, expire_time, tag, retry)
        except (Timeout, sqlite3.OperationalError):
            return default

    def __getitem__(self, key):
        """Return corresponding value for `key` from cache.

        Calls :func:`FanoutCache.get` internally with `retry` set to `True`.

        :param key: key for item
        :return: value for item
        :raises KeyError: if key is not found

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        return shard[key]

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
        return key in shard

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
        index = self._hash(key) % self._count
        shard = self._shards[index]
        try:
            return shard.pop(key, default, expire_time, tag, retry)
        except Timeout:
            return default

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
            return shard.delete(key, retry)
        except Timeout:
            return False

    def __delitem__(self, key):
        """Delete corresponding item for `key` from cache.

        Calls :func:`FanoutCache.delete` internally with `retry` set to `True`.

        :param key: key for item
        :raises KeyError: if key is not found

        """
        index = self._hash(key) % self._count
        shard = self._shards[index]
        del shard[key]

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
        warnings = (shard.check(fix, retry) for shard in self._shards)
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
        for shard in self._shards:
            shard.create_tag_index()

    def drop_tag_index(self):
        """Drop tag index on cache database.

        :raises Timeout: if database timeout occurs

        """
        for shard in self._shards:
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
        for shard in self._shards:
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
        results = [shard.stats(enable, reset) for shard in self._shards]
        total_hits = sum(hits for hits, _ in results)
        total_misses = sum(misses for _, misses in results)
        return total_hits, total_misses

    def volume(self):
        """Return estimated total size of cache on disk.

        :return: size in bytes

        """
        return sum(shard.volume() for shard in self._shards)

    def close(self):
        """Close database connection."""
        for shard in self._shards:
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
        iterators = (iter(shard) for shard in self._shards)
        return it.chain.from_iterable(iterators)

    def __reversed__(self):
        """Reverse iterate keys in cache including expired items."""
        iterators = (reversed(shard) for shard in reversed(self._shards))
        return it.chain.from_iterable(iterators)

    def __len__(self):
        """Count of items in cache including expired items."""
        return sum(len(shard) for shard in self._shards)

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
        for shard in self._shards:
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
