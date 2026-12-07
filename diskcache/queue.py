"""Durable reservation queue built on top of :class:`Cache`.
"""

import pickle
import time
from collections import namedtuple

from .core import Cache


RESERVED = 'reserved'
READY = 'ready'
TIMED_OUT = 'timed-out'


Reservation = namedtuple('Reservation', ('key', 'deadline'))
TimeoutEvidence = namedtuple(
    'TimeoutEvidence', ('key', 'deadline', 'observed_at', 'reason')
)


class ReservationQueue(object):
    """FIFO queue supporting delivery after a slot has been reserved.

    Reservations occupy their queue position immediately. A later delivery
    replaces the reservation with its artifact without changing the key. If
    the deadline passes first, the reservation is atomically replaced by
    timeout evidence. Terminal queue entries are retained so named consumers
    can independently advance durable cursors.
    """

    def __init__(self, cache, name='images', clock=None):
        if not isinstance(cache, Cache):
            raise TypeError('cache must be a diskcache.Cache instance')
        self._cache = cache
        self._name = name
        self._clock = time.time if clock is None else clock

    @property
    def name(self):
        """Return the queue name."""
        return self._name

    def reserve(self, ttl, retry=True):
        """Reserve the next queue position for a future artifact.

        :param float ttl: seconds until the reservation expires
        :param bool retry: retry if a database timeout occurs
        :return: :class:`Reservation`
        """
        now = self._clock()
        deadline = now + ttl
        cache = self._cache

        with cache._transact(retry) as (sql, _):  # pylint: disable=protected-access
            if ttl <= 0:
                raise ValueError('ttl must be positive')
            key = self._next_key(sql)
            value = Reservation(key, deadline)
            tag = self._encode_tag((RESERVED, deadline, now, None))
            db_key, raw = cache._disk.put(key)  # pylint: disable=protected-access
            size, mode, filename, db_value = cache._disk.store(  # pylint: disable=protected-access
                value, False, key=key
            )
            cache._row_insert(  # pylint: disable=protected-access
                db_key, raw, now,
                (None, tag, size, mode, filename, db_value)
            )
        return value

    def deliver(self, key, artifact, read=False, retry=True):
        """Deliver an artifact to a reservation.

        Delivery succeeds only while the reservation is still reserved and its
        deadline has not passed. A late artifact is not linked to the queue.

        :param key: reservation key
        :param artifact: artifact value or file-like object
        :param bool read: read artifact when True
        :param bool retry: retry if a database timeout occurs
        :return: True when delivery changed the queue
        """
        now = self._clock()
        cache = self._cache
        db_key, _ = cache._disk.put(key)  # pylint: disable=protected-access
        size, mode, filename, db_value = cache._disk.store(  # pylint: disable=protected-access
            artifact, read, key=key
        )

        with cache._transact(retry, filename) as (sql, cleanup):  # pylint: disable=protected-access
            rows = sql(
                'SELECT rowid, tag FROM Cache WHERE key = ? AND raw = 1',
                (db_key,),
            ).fetchall()

            if not rows:
                cleanup(filename)
                return False

            ((rowid, tag),) = rows
            state, deadline, created_at, _ = self._decode_tag(tag)
            expired = now >= deadline

            if state != RESERVED or expired:
                cleanup(filename)
                return False

            columns = (
                None,
                self._encode_tag((READY, deadline, created_at, now)),
                size,
                mode,
                filename,
                db_value,
            )
            self._cleanup(sql, rowid, cache, filename)
            cache._row_update(rowid, now, columns)  # pylint: disable=protected-access
            return True

    def pull(self, consumer, default=(None, None), retry=True):
        """Return the next terminal entry for a durable named consumer.

        Reserved entries block FIFO progress. Expired reservations are
        converted to timeout evidence in the same transaction. Each consumer
        has an independent cursor, so all consumers receive every terminal
        entry.

        :param str consumer: durable consumer name
        :param default: value returned when no terminal entry is available
        :param bool retry: retry if a database timeout occurs
        :return: key and value pair, or default
        """
        now = self._clock()
        cache = self._cache

        with cache._transact(retry) as (sql, _):  # pylint: disable=protected-access
            cursor = self._get_cursor(sql, consumer)
            key, _, mode, filename, db_value = self._next_terminal(
                sql, cursor, now
            )

            if key is None:
                return default

            value = cache._disk.fetch(  # pylint: disable=protected-access
                mode, filename, db_value, False
            )
            self._set_cursor(sql, consumer, key, now)
            return key, value

    def timeout_expired(self, retry=True):
        """Convert every expired reservation to timeout evidence.

        :param bool retry: retry if a database timeout occurs
        :return: converted reservation keys
        """
        now = self._clock()
        cache = self._cache

        converted = []

        with cache._transact(retry) as (sql, _):  # pylint: disable=protected-access
            rows = sql(self._select(), (self._min_key(), self._max_key())).fetchall()

            for rowid, key, tag, _, _, _ in rows:
                state, deadline, created_at, _ = self._decode_tag(tag)

                if state == RESERVED and now >= deadline:
                    value = TimeoutEvidence(key, deadline, now, 'deadline reached')
                    self._update_value(
                        sql, rowid, value,
                        self._encode_tag((TIMED_OUT, deadline, created_at, now)), now
                    )
                    converted.append(key)

        return converted

    def referenced_files(self, retry=True):
        """Return queue artifact filenames still referenced after reopening.

        :param bool retry: retry if a database timeout occurs
        :return: set of relative filenames
        """
        cache = self._cache
        with cache._transact(retry) as (sql, _):  # pylint: disable=protected-access
            rows = sql(
                'SELECT filename FROM Cache'
                ' WHERE ? < key AND key < ? AND raw = 1'
                ' AND filename IS NOT NULL',
                (self._min_key(), self._max_key()),
            ).fetchall()
        return set(filename for (filename,) in rows)

    def _next_key(self, sql):
        cache = self._cache
        rows = sql(
            'SELECT key FROM Cache'
            ' WHERE ? < key AND key < ? AND raw = 1'
            ' ORDER BY key DESC LIMIT 1',
            (self._min_key(), self._max_key()),
        ).fetchall()

        if rows:
            ((key,),) = rows
            number = int(key.rsplit('-', 1)[1]) + 1
        else:
            number = 500000000000000

        return '{0}-{1:015d}'.format(self._name, number)

    def _next_terminal(self, sql, cursor, now):
        rows = sql(self._select(), (self._min_key(), self._max_key())).fetchall()

        for rowid, key, tag, mode, filename, db_value in rows:
            if key <= cursor:
                continue

            state, deadline, created_at, _ = self._decode_tag(tag)

            if state == RESERVED:
                if now < deadline:
                    break
                value = TimeoutEvidence(key, deadline, now, 'deadline reached')
                self._update_value(
                    sql, rowid, value,
                    self._encode_tag((TIMED_OUT, deadline, created_at, now)), now
                )
                state = TIMED_OUT
                mode, filename, db_value = self._row_value(sql, rowid)
                tag = None

            if state in (READY, TIMED_OUT):
                return key, tag, mode, filename, db_value

            break

        return None, None, None, None, None

    def _update_value(self, sql, rowid, value, tag, now):
        cache = self._cache
        size, mode, filename, db_value = cache._disk.store(value, False)
        self._cleanup(sql, rowid, cache, filename)
        columns = (None, tag, size, mode, filename, db_value)
        cache._row_update(rowid, now, columns)  # pylint: disable=protected-access

    def _cleanup(self, sql, rowid, cache, replacement_filename):
        rows = sql(
            'SELECT filename FROM Cache WHERE rowid = ?', (rowid,)
        ).fetchall()
        if not rows:
            return
        ((old_filename,),) = rows
        if old_filename is not None and old_filename != replacement_filename:
            cache._disk.remove(old_filename)  # pylint: disable=protected-access

    def _row_value(self, sql, rowid):
        ((mode, filename, db_value),) = sql(
            'SELECT mode, filename, value FROM Cache WHERE rowid = ?',
            (rowid,),
        ).fetchall()
        return mode, filename, db_value

    def _encode_tag(self, tag):
        return pickle.dumps(tag, protocol=pickle.HIGHEST_PROTOCOL)

    def _decode_tag(self, tag):
        return pickle.loads(tag)

    def _get_cursor(self, sql, consumer):
        key = (self._name, 'cursor', consumer)
        db_key, _ = self._cache._disk.put(key)  # pylint: disable=protected-access
        raw = 0
        rows = sql(
            'SELECT mode, filename, value, raw FROM Cache'
            ' WHERE key = ? AND raw = ?',
            (db_key, raw),
        ).fetchall()
        if not rows:
            return self._min_key()
        ((mode, filename, db_value, stored_raw),) = rows
        return self._cache._disk.fetch(  # pylint: disable=protected-access
            mode, filename, db_value, False
        ) if stored_raw == raw else self._min_key()

    def _set_cursor(self, sql, consumer, queue_key, now):
        cache = self._cache
        key = (self._name, 'cursor', consumer)
        db_key, _ = cache._disk.put(key)  # pylint: disable=protected-access
        raw = 0
        size, mode, filename, db_value = cache._disk.store(  # pylint: disable=protected-access
            queue_key, False, key=key
        )
        assert filename is None
        columns = (None, None, size, mode, filename, db_value)

        rows = sql(
            'SELECT rowid FROM Cache WHERE key = ? AND raw = ?',
            (db_key, raw),
        ).fetchall()

        if rows:
            ((rowid,),) = rows
            cache._row_update(rowid, now, columns)  # pylint: disable=protected-access
        else:
            cache._row_insert(  # pylint: disable=protected-access
                db_key, raw, now, columns
            )

    def _select(self):
        return (
            'SELECT rowid, key, tag, mode, filename, value FROM Cache'
            ' WHERE ? < key AND key < ? AND raw = 1'
            ' ORDER BY key ASC'
        )

    def _min_key(self):
        return '{0}-000000000000000'.format(self._name)

    def _max_key(self):
        return '{0}-999999999999999'.format(self._name)
