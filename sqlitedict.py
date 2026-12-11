#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# This code is distributed under the terms and conditions
# from the Apache License, Version 2.0
#
# http://opensource.org/licenses/apache2.0.php
#
# This code was inspired by:
#  * http://code.activestate.com/recipes/576638-draft-for-an-sqlite3-based-dbm/
#  * http://code.activestate.com/recipes/526618/

"""
A lightweight wrapper around Python's sqlite3 database, with a dict-like interface
and multi-thread access support::

>>> mydict = SqliteDict('some.db', autocommit=True) # the mapping will be persisted to file `some.db`
>>> mydict['some_key'] = any_picklable_object
>>> print mydict['some_key']
>>> print len(mydict) # etc... all dict functions work

Pickle is used internally to serialize the values. Keys are strings.

If you don't use autocommit (default is no autocommit for performance), then
don't forget to call `mydict.commit()` when done with a transaction.

"""

import sqlite3
import os
import sys
import tempfile
import threading
import logging
import traceback
from base64 import b64decode, b64encode
import weakref

__version__ = '2.1.0'


def reraise(tp, value, tb=None):
    if value is None:
        value = tp()
    if value.__traceback__ is not tb:
        raise value.with_traceback(tb)
    raise value


try:
    from cPickle import dumps, loads, HIGHEST_PROTOCOL as PICKLE_PROTOCOL
except ImportError:
    from pickle import dumps, loads, HIGHEST_PROTOCOL as PICKLE_PROTOCOL

try:
    from cPickle import UnpicklingError
except ImportError:
    from pickle import UnpicklingError

# some Python 3 vs 2 imports
try:
    from collections import UserDict as DictClass
except ImportError:
    from UserDict import DictMixin as DictClass

try:
    from queue import Queue
except ImportError:
    from Queue import Queue


logger = logging.getLogger(__name__)

#
# There's a thread that holds the actual SQL connection (SqliteMultithread).
# We communicate with this thread via queues (request and responses).
# The requests can either be SQL commands or one of the "special" commands
# below:
#
# _REQUEST_CLOSE: request that the SQL connection be closed
# _REQUEST_COMMIT: request that any changes be committed to the DB
#
# Responses are either SQL records (e.g. results of a SELECT) or the magic
# _RESPONSE_NO_MORE command, which indicates nothing else will ever be written
# to the response queue.
#
_REQUEST_CLOSE = '--close--'
_REQUEST_COMMIT = '--commit--'
_RESPONSE_NO_MORE = '--no more--'

#
# We work with weak references for better memory efficiency.
# Dereferencing, checking the referent queue still exists, and putting to it
# is boring and repetitive, so we have a _put function to handle it for us.
#
_PUT_OK, _PUT_REFERENT_DESTROYED, _PUT_NOOP = 0, 1, 2


def _put(queue_reference, item):
    if queue_reference is not None:
        queue = queue_reference()
        if queue is None:
            #
            # We got a reference to a queue, but that queue no longer exists
            #
            retval = _PUT_REFERENT_DESTROYED
        else:
            queue.put(item)
            retval = _PUT_OK

        del queue
        return retval

    #
    # We didn't get a reference to a queue, so do nothing (no-op).
    #
    return _PUT_NOOP


def open(*args, **kwargs):
    """See documentation of the SqliteDict class."""
    return SqliteDict(*args, **kwargs)


def encode(obj):
    """Serialize an object using pickle to a binary format accepted by SQLite."""
    return sqlite3.Binary(dumps(obj, protocol=PICKLE_PROTOCOL))


def decode(obj):
    """Deserialize objects retrieved from SQLite."""
    return loads(bytes(obj))


def encode_key(key):
    """Serialize a key using pickle + base64 encoding to text accepted by SQLite."""
    return b64encode(dumps(key, protocol=PICKLE_PROTOCOL)).decode("ascii")


def decode_key(key):
    """Deserialize a key retrieved from SQLite."""
    return loads(b64decode(key.encode("ascii")))


def identity(obj):
    """Identity f(x) = x function for encoding/decoding."""
    return obj


class CorruptValueError(UnpicklingError, ValueError):
    """A value in a resumable snapshot could not be decoded.

    ``key`` is the decoded key when available (otherwise the stored key),
    while ``position`` is the one-based position of the failed row.  The same
    number can be passed to ``items_from``/``continue_at`` as the zero-based
    starting position of the next row, so no preceding rows are decoded again.

    The original exception is available as ``cause`` and, on Python 3, as the
    exception's ``__cause__``.
    """

    def __init__(self, key, position, resume_at, cause, rowid=None,
                 raw_key=None, raw_value=None, view=None, iterator=None,
                 next_key=None, next_rowid=None):
        self.key = key
        self.failed_key = key
        self.position = position
        self.failed_position = position
        self.ordinal = position
        self.failed_ordinal = position
        self.index = resume_at - 1
        self.failed_index = resume_at - 1
        self.offset = resume_at - 1
        self.resume_at = resume_at
        self.resume = resume_at
        self.resume_position = resume_at
        self.next_position = resume_at + 1
        self.next_index = resume_at
        self.next_ordinal = resume_at + 1
        self.cause = cause
        self.error = cause
        self.rowid = rowid
        self.raw_key = raw_key
        self.raw_value = raw_value
        self.failed_value = raw_value
        self.view = view
        self.snapshot = view
        self.snapshot_view = view
        self.iterator = iterator
        self.next_key = next_key
        self.next_rowid = next_rowid
        self.resume_key = next_key
        self.resume_rowid = next_rowid
        self.bad_key = key
        self.bad_position = position
        self.continue_position = resume_at
        UnpicklingError.__init__(self, 'cannot decode item with key %r at position %d: %s' % (
            key, position, cause))

    def __reduce__(self):
        return (self.__class__, (self.key, self.position, self.resume_at,
                                 self.cause, self.rowid, self.raw_key,
                                 self.raw_value))

    def resume_from(self, view=None):
        """Return an iterator starting immediately after the failed row."""
        if view is None:
            view = self.view
        if view is None:
            raise ValueError('this error is not attached to a snapshot view')
        on_error = self.iterator.on_error if self.iterator is not None else None
        return view.items_from(self.resume_at, on_error=on_error)

    continue_from = resume_from


class SnapshotIterator(object):
    """Lazily decode rows from an immutable :class:`SqliteSnapshot`."""

    _SKIP = object()

    def __init__(self, view, kind='items', on_error=None, start=0):
        self.view = view
        self.kind = kind
        self.on_error = on_error
        self.index = view._resolve_start(start)
        self.position = self.index
        self.errors = []
        self.closed = False

    @property
    def resume_at(self):
        return self.index

    @property
    def next_position(self):
        return self.index + 1

    def __iter__(self):
        return self

    def __next__(self):
        if self.closed:
            raise StopIteration

        while self.index < len(self.view):
            index = self.index
            self.index += 1
            self.position = self.index
            rowid, raw_key, raw_value = self.view._rows[index]
            key = None

            try:
                if self.kind != 'values':
                    key = self.view._store.decode_key(raw_key)

                if self.kind == 'keys':
                    return key

                value = self.view._store.decode(raw_value)
                if self.kind == 'values':
                    return value
                return key, value
            except Exception as exc:
                if key is None:
                    try:
                        key = self.view._store.decode_key(raw_key)
                    except Exception:
                        key = raw_key

                next_key = None
                next_rowid = None
                if self.index < len(self.view):
                    next_rowid, next_raw_key = self.view._rows[self.index][:2]
                    try:
                        next_key = self.view._store.decode_key(next_raw_key)
                    except Exception:
                        next_key = next_raw_key

                error = CorruptValueError(
                    key=key,
                    position=index + 1,
                    resume_at=self.index,
                    cause=exc,
                    rowid=rowid,
                    raw_key=raw_key,
                    raw_value=raw_value,
                    view=self.view,
                    iterator=self,
                    next_key=next_key,
                    next_rowid=next_rowid,
                )
                self.errors.append(error)
                self.view.errors.append(error)
                replacement = self._handle_error(error, exc)
                if replacement is self._SKIP:
                    continue
                return replacement

        raise StopIteration

    next = __next__

    def _handle_error(self, error, cause):
        handler = self.on_error
        if handler is None or handler is False or handler == 'strict':
            raise cause
        if handler is True or handler in ('raise', 'report', 'error'):
            raise error from cause
        if handler in ('skip', 'ignore', 'collect', 'quiet'):
            return self._SKIP
        if handler == 'stop':
            raise StopIteration
        if callable(handler):
            result = handler(error)
            if result is True or result in ('skip', 'ignore'):
                return self._SKIP
            if result is False or result is None:
                raise error from cause
            return result
        raise ValueError('unknown corruption handler: %r' % (handler,))

    def _advance(self, count):
        """Consume up to count entries and return the number actually consumed."""
        consumed = 0
        while consumed < count:
            try:
                next(self)
            except StopIteration:
                break
            consumed += 1
        return consumed

    def resume(self):
        """Return this iterator; after an error it already points at the next row."""
        return self

    def continue_from(self, position=None, **kwargs):
        if position is None:
            position = self.index
        kwargs.setdefault('on_error', self.on_error)
        return self.view.items_from(position, **kwargs)

    def close(self):
        self.closed = True
        return None


class SqliteSnapshot(object):
    """An immutable, lazily-decoded view of a :class:`SqliteDict`.

    Creating a snapshot reads the stored key/value blobs exactly once.  The
    rows are not decoded until they are consumed, and later writes through
    other connections do not alter this view.
    """

    def __init__(self, store, on_error=None):
        if store.conn is None:
            raise RuntimeError('cannot snapshot a closed SqliteDict')
        GET_ITEMS = 'SELECT rowid, key, value FROM "%s" ORDER BY rowid' % store.tablename
        self._store = store
        self._rows = list(store.conn.select(GET_ITEMS))
        self.on_error = on_error
        self.errors = []

    def __len__(self):
        return len(self._rows)

    def __iter__(self):
        return self.iterkeys()

    def __contains__(self, key):
        encoded = self._store.encode_key(key)
        return any(row[1] == encoded for row in self._rows)

    def __getitem__(self, key):
        encoded = self._store.encode_key(key)
        for rowid, raw_key, raw_value in self._rows:
            if raw_key == encoded:
                try:
                    return self._store.decode(raw_value)
                except Exception as exc:
                    index = self._rows.index((rowid, raw_key, raw_value))
                    error = CorruptValueError(
                        key=key, position=index + 1, resume_at=index + 1,
                        cause=exc, rowid=rowid, raw_key=raw_key,
                        raw_value=raw_value, view=self)
                    self.errors.append(error)
                    raise error from exc
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def close(self):
        """Release the view reference; snapshots do not hold SQLite locks."""
        self._rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()

    def _resolve_start(self, start):
        if start is None:
            return 0
        if isinstance(start, CorruptValueError):
            return start.resume_at
        if hasattr(start, 'resume_at'):
            return int(start.resume_at)
        if isinstance(start, int):
            if start < 0:
                raise ValueError('snapshot position cannot be negative')
            return min(start, len(self._rows))

        encoded = self._store.encode_key(start)
        for index, row in enumerate(self._rows):
            if row[1] == encoded:
                return index
        raise KeyError(start)

    def _new_iterator(self, kind, on_error=None, start=0):
        if on_error is None:
            on_error = self.on_error
        iterator = SnapshotIterator(self, kind=kind, on_error=on_error,
                                    start=start)
        return iterator

    def iterkeys(self, on_error=None, start=None, **kwargs):
        on_error, _, start = _snapshot_kwargs(on_error, None, start, kwargs)
        return self._new_iterator('keys', on_error=on_error, start=start)

    def itervalues(self, on_error=None, start=None, **kwargs):
        on_error, _, start = _snapshot_kwargs(on_error, None, start, kwargs)
        return self._new_iterator('values', on_error=on_error, start=start)

    def iteritems(self, on_error=None, start=None, **kwargs):
        on_error, _, start = _snapshot_kwargs(on_error, None, start, kwargs)
        return self._new_iterator('items', on_error=on_error, start=start)

    def keys(self, **kwargs):
        return self.iterkeys(**kwargs)

    def values(self, **kwargs):
        return self.itervalues(**kwargs)

    def items(self, **kwargs):
        return self.iteritems(**kwargs)

    def items_from(self, position=None, on_error=None, **kwargs):
        """Iterate items beginning at a resume position (or key)."""
        if 'start' in kwargs or 'position' in kwargs or 'resume_at' in kwargs:
            if position is not None:
                raise TypeError('position specified more than once')
            if 'start' in kwargs:
                position = kwargs.pop('start')
            elif 'position' in kwargs:
                position = kwargs.pop('position')
            else:
                position = kwargs.pop('resume_at')
        return self.iteritems(on_error=on_error, start=position, **kwargs)

    iteritems_from = items_from
    items_at = items_from
    iter_from = items_from
    items_after = items_from
    continue_at = items_from
    continue_from = items_from
    resume = items_from
    scan = items_from


Snapshot = SqliteSnapshot
ReadSnapshot = SqliteSnapshot
CorruptionError = CorruptValueError
CorruptItemError = CorruptValueError


def _snapshot_kwargs(on_error, snapshot, start, kwargs):
    """Normalize friendly aliases used by the resumable traversal API."""
    kwargs = dict(kwargs)
    for name in ('on_corruption', 'corruption_handler', 'error_handler',
                 'on_decode_error', 'decode_error', 'corrupt', 'error',
                 'handler'):
        if name in kwargs:
            if on_error is not None:
                raise TypeError('on_error specified more than once')
            on_error = kwargs.pop(name)
    for name in ('resume_at', 'resume', 'resume_position', 'position',
                 'start_at', 'from_position', 'start_position', 'offset',
                 'after'):
        if name in kwargs:
            if start is not None:
                raise TypeError('start specified more than once')
            start = kwargs.pop(name)
    for name in ('start_key', 'resume_key', 'after_key'):
        if name not in kwargs:
            continue
        if start is not None:
            raise TypeError('start specified more than once')
        start = kwargs.pop(name)
    strict = kwargs.pop('strict', None)
    if strict is not None:
        if strict:
            on_error = 'strict'
        elif on_error is None:
            on_error = 'skip'
    if kwargs:
        raise TypeError('unexpected arguments: %s' % ', '.join(sorted(kwargs)))
    return on_error, snapshot, start


class SqliteDict(DictClass):
    VALID_FLAGS = ['c', 'r', 'w', 'n']

    def __init__(self, filename=None, tablename='unnamed', flag='c',
                 autocommit=False, journal_mode="DELETE", encode=encode,
                 decode=decode, encode_key=identity, decode_key=identity,
                 timeout=5, outer_stack=True):
        """
        Initialize a thread-safe sqlite-backed dictionary. The dictionary will
        be a table `tablename` in database file `filename`. A single file (=database)
        may contain multiple tables.

        If no `filename` is given, a random file in temp will be used (and deleted
        from temp once the dict is closed/deleted).

        If you enable `autocommit`, changes will be committed after each operation
        (more inefficient but safer). Otherwise, changes are committed on `self.commit()`,
        `self.clear()` and `self.close()`.

        Set `journal_mode` to 'OFF' if you're experiencing sqlite I/O problems
        or if you need performance and don't care about crash-consistency.

        Set `outer_stack` to False to disable the output of the outer exception
        to the error logs.  This may improve the efficiency of sqlitedict
        operation at the expense of a detailed exception trace.

        The `flag` parameter. Exactly one of:
          'c': default mode, open for read/write, creating the db/table if necessary.
          'w': open for r/w, but drop `tablename` contents first (start with empty table)
          'r': open as read-only
          'n': create a new database (erasing any existing tables, not just `tablename`!).

        The `encode` and `decode` parameters are used to customize how the values
        are serialized and deserialized.
        The `encode` parameter must be a function that takes a single Python
        object and returns a serialized representation.
        The `decode` function must be a function that takes the serialized
        representation produced by `encode` and returns a deserialized Python
        object.
        The default is to use pickle.

        The `timeout` defines the maximum time (in seconds) to wait for initial Thread startup.

        """
        self.in_temp = filename is None
        if self.in_temp:
            fd, filename = tempfile.mkstemp(prefix='sqldict')
            os.close(fd)

        if flag not in SqliteDict.VALID_FLAGS:
            raise RuntimeError("Unrecognized flag: %s" % flag)
        self.flag = flag

        if flag == 'n':
            if os.path.exists(filename):
                os.remove(filename)

        dirname = os.path.dirname(filename)
        if dirname:
            if not os.path.exists(dirname):
                raise RuntimeError('Error! The directory does not exist, %s' % dirname)

        self.filename = filename

        # Use standard SQL escaping of double quote characters in identifiers, by doubling them.
        # See https://github.com/RaRe-Technologies/sqlitedict/pull/113
        self.tablename = tablename.replace('"', '""')

        self.autocommit = autocommit
        self.journal_mode = journal_mode
        self.encode = encode
        self.decode = decode
        self.encode_key = encode_key
        self.decode_key = decode_key
        self._outer_stack = outer_stack

        logger.debug("opening Sqlite table %r in %r" % (tablename, filename))
        self.conn = self._new_conn()
        if self.flag == 'r':
            if self.tablename not in SqliteDict.get_tablenames(self.filename):
                msg = 'Refusing to create a new table "%s" in read-only DB mode' % tablename
                raise RuntimeError(msg)
        else:
            MAKE_TABLE = 'CREATE TABLE IF NOT EXISTS "%s" (key TEXT PRIMARY KEY, value BLOB)' % self.tablename
            self.conn.execute(MAKE_TABLE)
            self.conn.commit()
        if flag == 'w':
            self.clear()

    def _new_conn(self):
        return SqliteMultithread(
            self.filename,
            autocommit=self.autocommit,
            journal_mode=self.journal_mode,
            outer_stack=self._outer_stack,
        )

    def __enter__(self):
        if not hasattr(self, 'conn') or self.conn is None:
            self.conn = self._new_conn()
        return self

    def __exit__(self, *exc_info):
        self.close()

    def __str__(self):
        return "SqliteDict(%s)" % (self.filename)

    def __repr__(self):
        return str(self)  # no need of something complex

    def __len__(self):
        # `select count (*)` is super slow in sqlite (does a linear scan!!)
        # As a result, len() is very slow too once the table size grows beyond trivial.
        # We could keep the total count of rows ourselves, by means of triggers,
        # but that seems too complicated and would slow down normal operation
        # (insert/delete etc).
        GET_LEN = 'SELECT COUNT(*) FROM "%s"' % self.tablename
        rows = self.conn.select_one(GET_LEN)[0]
        return rows if rows is not None else 0

    def __bool__(self):
        # No elements is False, otherwise True
        GET_MAX = 'SELECT MAX(ROWID) FROM "%s"' % self.tablename
        m = self.conn.select_one(GET_MAX)[0]
        # Explicit better than implicit and bla bla
        return True if m is not None else False

    def _iterkeys_strict(self):
        GET_KEYS = 'SELECT key FROM "%s" ORDER BY rowid' % self.tablename
        for key in self.conn.select(GET_KEYS):
            yield self.decode_key(key[0])

    def _itervalues_strict(self):
        GET_VALUES = 'SELECT value FROM "%s" ORDER BY rowid' % self.tablename
        for value in self.conn.select(GET_VALUES):
            yield self.decode(value[0])

    def _iteritems_strict(self):
        GET_ITEMS = 'SELECT key, value FROM "%s" ORDER BY rowid' % self.tablename
        for key, value in self.conn.select(GET_ITEMS):
            yield self.decode_key(key), self.decode(value)

    def snapshot(self, on_error=None):
        """Return an immutable, lazily-decoded view of the current rows.

        A snapshot reads the stored blobs once when it is created.  It can be
        traversed again from any reported resume position while later writes
        continue through other connections.

        The default traversal remains strict.  Pass ``on_error='report'`` (or
        ``'skip'``) to the snapshot's ``items()`` method to opt into corruption
        reporting.  The reporting mode raises :class:`CorruptValueError`, whose
        ``key`` and ``resume_at`` attributes identify the failure and the row
        from which traversal can continue.
        """
        return SqliteSnapshot(self, on_error=on_error)

    read_snapshot = snapshot
    read_view = snapshot
    open_snapshot = snapshot

    def iterkeys(self, on_error=None, snapshot=None, start=None, **kwargs):
        on_error, snapshot, start = _snapshot_kwargs(
            on_error, snapshot, start, kwargs)
        if on_error is None and snapshot is None and start is None:
            return self._iterkeys_strict()
        view = snapshot if isinstance(snapshot, SqliteSnapshot) else self.snapshot()
        return view.iterkeys(on_error=on_error, start=start)

    def itervalues(self, on_error=None, snapshot=None, start=None, **kwargs):
        on_error, snapshot, start = _snapshot_kwargs(
            on_error, snapshot, start, kwargs)
        if on_error is None and snapshot is None and start is None:
            return self._itervalues_strict()
        view = snapshot if isinstance(snapshot, SqliteSnapshot) else self.snapshot()
        return view.itervalues(on_error=on_error, start=start)

    def iteritems(self, on_error=None, snapshot=None, start=None, **kwargs):
        on_error, snapshot, start = _snapshot_kwargs(
            on_error, snapshot, start, kwargs)
        if on_error is None and snapshot is None and start is None:
            return self._iteritems_strict()
        if isinstance(snapshot, SqliteSnapshot):
            view = snapshot
        elif isinstance(start, CorruptValueError) and start.view is not None:
            view = start.view
        else:
            view = self.snapshot()
        return view.iteritems(on_error=on_error, start=start)

    def keys(self, **kwargs):
        return self.iterkeys(**kwargs)

    def values(self, **kwargs):
        return self.itervalues(**kwargs)

    def items(self, **kwargs):
        return self.iteritems(**kwargs)

    def iteritems_resumable(self, on_error='report', **kwargs):
        """Convenience wrapper for a snapshot scan with corruption reporting."""
        kwargs['snapshot'] = True
        return self.iteritems(on_error=on_error, **kwargs)

    items_resumable = iteritems_resumable
    resumable_items = iteritems_resumable
    scan_items = iteritems_resumable

    def __contains__(self, key):
        HAS_ITEM = 'SELECT 1 FROM "%s" WHERE key = ?' % self.tablename
        return self.conn.select_one(HAS_ITEM, (self.encode_key(key),)) is not None

    def __getitem__(self, key):
        GET_ITEM = 'SELECT value FROM "%s" WHERE key = ?' % self.tablename
        item = self.conn.select_one(GET_ITEM, (self.encode_key(key),))
        if item is None:
            raise KeyError(key)
        return self.decode(item[0])

    def __setitem__(self, key, value):
        if self.flag == 'r':
            raise RuntimeError('Refusing to write to read-only SqliteDict')

        ADD_ITEM = 'REPLACE INTO "%s" (key, value) VALUES (?,?)' % self.tablename
        self.conn.execute(ADD_ITEM, (self.encode_key(key), self.encode(value)))
        if self.autocommit:
            self.commit()

    def __delitem__(self, key):
        if self.flag == 'r':
            raise RuntimeError('Refusing to delete from read-only SqliteDict')

        if key not in self:
            raise KeyError(key)
        DEL_ITEM = 'DELETE FROM "%s" WHERE key = ?' % self.tablename
        self.conn.execute(DEL_ITEM, (self.encode_key(key),))
        if self.autocommit:
            self.commit()

    def update(self, items=(), **kwds):
        if self.flag == 'r':
            raise RuntimeError('Refusing to update read-only SqliteDict')

        try:
            items = items.items()
        except AttributeError:
            pass
        items = [(self.encode_key(k), self.encode(v)) for k, v in items]

        UPDATE_ITEMS = 'REPLACE INTO "%s" (key, value) VALUES (?, ?)' % self.tablename
        self.conn.executemany(UPDATE_ITEMS, items)
        if kwds:
            self.update(kwds)
        if self.autocommit:
            self.commit()

    def __iter__(self):
        return self.iterkeys()

    def clear(self):
        if self.flag == 'r':
            raise RuntimeError('Refusing to clear read-only SqliteDict')

        # avoid VACUUM, as it gives "OperationalError: database schema has changed"
        CLEAR_ALL = 'DELETE FROM "%s";' % self.tablename
        self.conn.commit()
        self.conn.execute(CLEAR_ALL)
        self.conn.commit()

    @staticmethod
    def get_tablenames(filename):
        """get the names of the tables in an sqlite db as a list"""
        if not os.path.isfile(filename):
            raise IOError('file %s does not exist' % (filename))
        GET_TABLENAMES = 'SELECT name FROM sqlite_master WHERE type="table"'
        with sqlite3.connect(filename) as conn:
            cursor = conn.execute(GET_TABLENAMES)
            res = cursor.fetchall()

        return [name[0] for name in res]

    def commit(self, blocking=True):
        """
        Persist all data to disk.

        When `blocking` is False, the commit command is queued, but the data is
        not guaranteed persisted (default implication when autocommit=True).
        """
        if self.conn is not None:
            self.conn.commit(blocking)
    sync = commit

    def close(self, do_log=True, force=False):
        if do_log:
            logger.debug("closing %s" % self)
        if hasattr(self, 'conn') and self.conn is not None:
            if self.conn.autocommit and not force:
                # typically calls to commit are non-blocking when autocommit is
                # used.  However, we need to block on close() to ensure any
                # awaiting exceptions are handled and that all data is
                # persisted to disk before returning.
                self.conn.commit(blocking=True)
            self.conn.close(force=force)
            self.conn = None
        if self.in_temp:
            try:
                os.remove(self.filename)
            except Exception:
                pass

    def terminate(self):
        """Delete the underlying database file. Use with care."""
        if self.flag == 'r':
            raise RuntimeError('Refusing to terminate read-only SqliteDict')

        self.close()

        if self.filename == ':memory:':
            return

        logger.info("deleting %s" % self.filename)
        try:
            if os.path.isfile(self.filename):
                os.remove(self.filename)
        except (OSError, IOError):
            logger.exception("failed to delete %s" % (self.filename))

    def __del__(self):
        # like close(), but assume globals are gone by now (do not log!)
        try:
            self.close(do_log=False, force=True)
        except Exception:
            # prevent error log flood in case of multiple SqliteDicts
            # closed after connection lost (exceptions are always ignored
            # in __del__ method.
            pass


class SqliteMultithread(threading.Thread):
    """
    Wrap sqlite connection in a way that allows concurrent requests from multiple threads.

    This is done by internally queueing the requests and processing them sequentially
    in a separate thread (in the same order they arrived).

    """
    def __init__(self, filename, autocommit, journal_mode, outer_stack=True):
        super(SqliteMultithread, self).__init__()
        self.filename = filename
        self.autocommit = autocommit
        self.journal_mode = journal_mode
        # use request queue of unlimited size
        self.reqs = Queue()
        self.daemon = True
        self._outer_stack = outer_stack
        self.log = logging.getLogger('sqlitedict.SqliteMultithread')

        #
        # Parts of this object's state get accessed from different threads, so
        # we use synchronization to avoid race conditions.  For example,
        # .exception gets set inside the new daemon thread that we spawned, but
        # gets read from the main thread.  This is particularly important
        # during initialization: the Thread needs some time to actually start
        # working, and until this happens, any calls to e.g.
        # check_raise_error() will prematurely return None, meaning all is
        # well.  If the that connection happens to fail, we'll never know about
        # it, and instead wait for a result that never arrives (effectively,
        # deadlocking).  Locking solves this problem by eliminating the race
        # condition.
        #
        self._lock = threading.Lock()
        self._lock.acquire()
        self.exception = None

        self.start()

    def _connect(self):
        """Connect to the underlying database.

        Raises an exception on failure.  Returns the connection and cursor on success.
        """
        try:
            if self.autocommit:
                conn = sqlite3.connect(self.filename, isolation_level=None, check_same_thread=False)
            else:
                conn = sqlite3.connect(self.filename, check_same_thread=False)
        except Exception:
            self.log.exception("Failed to initialize connection for filename: %s" % self.filename)
            self.exception = sys.exc_info()
            raise

        try:
            conn.execute('PRAGMA journal_mode = %s' % self.journal_mode)
            conn.text_factory = str
            cursor = conn.cursor()
            conn.commit()
            cursor.execute('PRAGMA synchronous=OFF')
        except Exception:
            self.log.exception("Failed to execute PRAGMA statements.")
            self.exception = sys.exc_info()
            raise

        return conn, cursor

    def run(self):
        #
        # Nb. this is what actually runs inside the new daemon thread.
        # self._lock is locked at this stage - see the initializer function.
        #
        try:
            conn, cursor = self._connect()
        finally:
            self._lock.release()

        res_ref = None
        while True:
            #
            # req: an SQL command or one of the --magic-- commands we use internally
            # arg: arguments for the command
            # res_ref: a weak reference to the queue into which responses must be placed
            # outer_stack: the outer stack, for producing more informative traces in case of error
            #
            req, arg, res_ref, outer_stack = self.reqs.get()

            if req == _REQUEST_CLOSE:
                assert res_ref, ('--close-- without return queue', res_ref)
                break
            elif req == _REQUEST_COMMIT:
                conn.commit()
                _put(res_ref, _RESPONSE_NO_MORE)
            else:
                try:
                    cursor.execute(req, arg)
                except Exception:
                    with self._lock:
                        self.exception = (e_type, e_value, e_tb) = sys.exc_info()

                    inner_stack = traceback.extract_stack()

                    # An exception occurred in our thread, but we may not
                    # immediately able to throw it in our calling thread, if it has
                    # no return `res` queue: log as level ERROR both the inner and
                    # outer exception immediately.
                    #
                    # Any iteration of res.get() or any next call will detect the
                    # inner exception and re-raise it in the calling Thread; though
                    # it may be confusing to see an exception for an unrelated
                    # statement, an ERROR log statement from the 'sqlitedict.*'
                    # namespace contains the original outer stack location.
                    self.log.error('Inner exception:')
                    for item in traceback.format_list(inner_stack):
                        self.log.error(item)
                    self.log.error('')  # deliniate traceback & exception w/blank line
                    for item in traceback.format_exception_only(e_type, e_value):
                        self.log.error(item)

                    self.log.error('')  # exception & outer stack w/blank line

                    if self._outer_stack:
                        self.log.error('Outer stack:')
                        for item in traceback.format_list(outer_stack):
                            self.log.error(item)
                        self.log.error('Exception will be re-raised at next call.')
                    else:
                        self.log.error(
                            'Unable to show the outer stack. Pass '
                            'outer_stack=True when initializing the '
                            'SqliteDict instance to show the outer stack.'
                        )

                if res_ref:
                    for rec in cursor:
                        if _put(res_ref, rec) == _PUT_REFERENT_DESTROYED:
                            #
                            # The queue we are sending responses to got garbage
                            # collected.  Nobody is listening anymore, so we
                            # stop sending responses.
                            #
                            break

                    _put(res_ref, _RESPONSE_NO_MORE)

                if self.autocommit:
                    conn.commit()

        self.log.debug('received: %s, send: --no more--', req)
        conn.close()

        _put(res_ref, _RESPONSE_NO_MORE)

    def check_raise_error(self):
        """
        Check for and raise exception for any previous sqlite query.

        For the `execute*` family of method calls, such calls are non-blocking and any
        exception raised in the thread cannot be handled by the calling Thread (usually
        MainThread).  This method is called on `close`, and prior to any subsequent
        calls to the `execute*` methods to check for and raise an exception in a
        previous call to the MainThread.
        """
        with self._lock:
            if self.exception:
                e_type, e_value, e_tb = self.exception

                # clear self.exception, if the caller decides to handle such
                # exception, we should not repeatedly re-raise it.
                self.exception = None

                self.log.error('An exception occurred from a previous statement, view '
                               'the logging namespace "sqlitedict" for outer stack.')

                # The third argument to raise is the traceback object, and it is
                # substituted instead of the current location as the place where
                # the exception occurred, this is so that when using debuggers such
                # as `pdb', or simply evaluating the naturally raised traceback, we
                # retain the original (inner) location of where the exception
                # occurred.
                reraise(e_type, e_value, e_tb)

    def execute(self, req, arg=None, res=None):
        """
        `execute` calls are non-blocking: just queue up the request and return immediately.

        :param req: The request (an SQL command)
        :param arg: Arguments to the SQL command
        :param res: A queue in which to place responses as they become available
        """
        self.check_raise_error()
        stack = None

        if self._outer_stack:
            # NOTE: This might be a lot of information to pump into an input
            # queue, affecting performance.  I've also seen earlier versions of
            # jython take a severe performance impact for throwing exceptions
            # so often.
            stack = traceback.extract_stack()[:-1]

        #
        # We pass a weak reference to the response queue instead of a regular
        # reference, because we want the queues to be garbage-collected
        # more aggressively.
        #
        res_ref = None
        if res:
            res_ref = weakref.ref(res)

        self.reqs.put((req, arg or tuple(), res_ref, stack))

    def executemany(self, req, items):
        for item in items:
            self.execute(req, item)
        self.check_raise_error()

    def select(self, req, arg=None):
        """
        Unlike sqlite's native select, this select doesn't handle iteration efficiently.

        The result of `select` starts filling up with values as soon as the
        request is dequeued, and although you can iterate over the result normally
        (`for res in self.select(): ...`), the entire result will be in memory.
        """
        res = Queue()  # results of the select will appear as items in this queue
        self.execute(req, arg, res)
        while True:
            rec = res.get()
            self.check_raise_error()
            if rec == _RESPONSE_NO_MORE:
                break
            yield rec

    def select_one(self, req, arg=None):
        """Return only the first row of the SELECT, or None if there are no matching rows."""
        try:
            return next(iter(self.select(req, arg)))
        except StopIteration:
            return None

    def commit(self, blocking=True):
        if blocking:
            # by default, we await completion of commit() unless
            # blocking=False.  This ensures any available exceptions for any
            # previous statement are thrown before returning, and that the
            # data has actually persisted to disk!
            self.select_one(_REQUEST_COMMIT)
        else:
            # otherwise, we fire and forget as usual.
            self.execute(_REQUEST_COMMIT)

    def close(self, force=False):
        if force:
            # If a SqliteDict is being killed or garbage-collected, then select_one()
            # could hang forever because run() might already have exited and therefore
            # can't process the request. Instead, push the close command to the requests
            # queue directly. If run() is still alive, it will exit gracefully. If not,
            # then there's nothing we can do anyway.
            self.reqs.put((_REQUEST_CLOSE, None, weakref.ref(Queue()), None))
        else:
            # we abuse 'select' to "iter" over a "--close--" statement so that we
            # can confirm the completion of close before joining the thread and
            # returning (by semaphore '--no more--'
            self.select_one(_REQUEST_CLOSE)
            self.join()


#
# This is here for .github/workflows/release.yml
#
if __name__ == '__main__':
    print(__version__)
