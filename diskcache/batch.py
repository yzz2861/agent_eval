"""Explicit consistent batch reads across several DiskCache shards.

The cost service publishes one parameter item whose pieces live on several
independent :class:`~diskcache.Cache` shards.  Reading the pieces one by one
can observe a mixed state: one shard may already hold a new version, another
may be locked by a publisher, and a third may have had its expired piece
swept away.  :class:`ConsistentBatchReader` makes the common read point
explicit: every piece is read concurrently from its shard and its row
signature is re-checked against the version captured for the attempt.

A batch is delivered only when every piece is present, live, decoded and
still at the captured read point.  Any missing, expired, locked or changed
piece invalidates the common point and the whole item is retried.  When a
shard times out, the attempt still returns per-shard :class:`ShardResult`
diagnostics but never exposes the assembled business values.

>>> import os
>>> import tempfile
>>> from diskcache import Cache
>>> from diskcache.batch import BatchPiece, ConsistentBatchReader
>>> root = tempfile.mkdtemp(prefix='batch-read-')
>>> shards = [Cache(os.path.join(root, '%03d' % i)) for i in range(3)]
>>> for index, shard in enumerate(shards):
...     _ = shard.set('param-%d' % index, {'version': 1, 'shard': index})
>>> reader = ConsistentBatchReader(shards, timeout=1.0)
>>> result = reader.read_once([
...     BatchPiece(0, 'param-0', name='rates'),
...     BatchPiece(1, 'param-1', name='limits'),
...     BatchPiece(2, 'param-2', name='fee'),
... ])
>>> result.delivered
True
>>> sorted(result.values)
['fee', 'limits', 'rates']
>>> reader.verify_point(result.read_point).holds
True
>>> reader.close()
>>> for shard in shards:
...     shard.close()
"""

import os.path as op
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .core import DBNAME, Timeout as CacheTimeout

# Per-shard read outcomes.
STATUS_OK = 'ok'
STATUS_MISSING = 'missing'
STATUS_EXPIRED = 'expired'
STATUS_LOCKED = 'locked'
STATUS_CONFLICT = 'conflict'
STATUS_DECODE_ERROR = 'decode_error'
STATUS_ERROR = 'error'

# Whole-batch outcomes.
BATCH_DELIVERED = 'delivered'
BATCH_TIMEOUT = 'timeout'
BATCH_CONFLICT = 'conflict'
BATCH_INCOMPLETE = 'incomplete'
BATCH_FAILED = 'failed'


class BatchReadError(Exception):
    """Base class for consistent batch read failures."""


class BatchNotDelivered(BatchReadError):
    """Raised when business values are requested from an undelivered batch.

    Per-shard diagnostics remain available on
    :attr:`BatchReadResult.shards`; only the assembled business bundle is
    withheld.
    """


class BatchPiece:
    """One parameter piece stored on a specific shard.

    :param int shard: index of the shard in the reader's shard sequence
    :param key: cache key of the piece
    :param name: logical parameter name used as the delivered value mapping
        key (defaults to `key`)

    """

    __slots__ = ('shard', 'key', 'name')

    def __init__(self, shard, key, name=None):
        self.shard = int(shard)
        self.key = key
        self.name = key if name is None else name

    def __repr__(self):
        return 'BatchPiece(shard=%r, key=%r, name=%r)' % (
            self.shard, self.key, self.name
        )

    @classmethod
    def coerce(cls, piece):
        """Coerce a `BatchPiece` or ``(shard, key[, name])`` tuple."""
        if isinstance(piece, BatchPiece):
            return piece
        if isinstance(piece, (tuple, list)):
            if len(piece) == 2:
                shard, key = piece
                return cls(shard, key)
            if len(piece) == 3:
                shard, key, name = piece
                return cls(shard, key, name)
        raise ValueError('invalid batch piece: %r' % (piece,))


class ShardResult:  # pylint: disable=too-many-instance-attributes
    """Outcome of reading a single piece from one shard."""

    __slots__ = (
        'shard',
        'key',
        'name',
        'status',
        'value',
        'version',
        'previous_version',
        'expire_time',
        'error',
        'attempt',
        'elapsed',
    )

    def __init__(self, piece, attempt):
        self.shard = piece.shard
        self.key = piece.key
        self.name = piece.name
        self.status = STATUS_ERROR
        self.value = None
        self.version = None
        self.previous_version = None
        self.expire_time = None
        self.error = None
        self.attempt = attempt
        self.elapsed = 0.0

    @property
    def ok(self):
        """Return `True` when the piece was read at the common point."""
        return self.status == STATUS_OK

    def as_dict(self):
        """Return a JSON-friendly representation of the shard outcome."""
        return {
            'shard': self.shard,
            'key': self.key,
            'name': self.name,
            'status': self.status,
            'version': self.version,
            'previous_version': self.previous_version,
            'expire_time': self.expire_time,
            'error': self.error,
            'attempt': self.attempt,
            'elapsed': self.elapsed,
            'value': self.value if self.ok else None,
        }

    def __repr__(self):
        return 'ShardResult(shard=%d, key=%r, status=%s)' % (
            self.shard, self.key, self.status
        )


class ReadPoint:
    """Explicit common read point: one version token per piece.

    Each token is ``(shard, key, rowid, store_time)``.  The point holds as
    long as every referenced row still has the captured ``rowid`` and
    ``store_time``.  The shards are independent SQLite databases so there is
    no cross-shard transaction; this version vector is the explicit
    agreement point used by the batch reader.
    """

    __slots__ = ('tokens', 'created_at')

    def __init__(self, tokens, created_at=None):
        self.tokens = tuple(tokens)
        self.created_at = time.time() if created_at is None else created_at

    def as_dict(self):
        """Return ``{(shard, key): (rowid, store_time)}``."""
        return {
            (shard, key): (rowid, store_time)
            for shard, key, rowid, store_time in self.tokens
        }

    def __len__(self):
        return len(self.tokens)

    def __iter__(self):
        return iter(self.tokens)

    def __repr__(self):
        return 'ReadPoint(%d tokens)' % len(self.tokens)


class PointCheck:
    """Result of re-validating a :class:`ReadPoint`."""

    __slots__ = ('holds', 'changes')

    def __init__(self, holds, changes):
        self.holds = holds
        self.changes = tuple(changes)

    def __repr__(self):
        return 'PointCheck(holds=%s, changes=%r)' % (self.holds, self.changes)


class BatchReadResult:  # pylint: disable=too-many-instance-attributes
    """Outcome of a consistent batch read attempt or retried batch."""

    __slots__ = (
        'attempt',
        'attempts',
        'status',
        'delivered',
        'timed_out',
        'reason',
        'shards',
        'read_point',
        'elapsed',
        'history',
        '_values',
    )

    def __init__(self, attempt):
        self.attempt = attempt
        self.attempts = attempt
        self.status = BATCH_FAILED
        self.delivered = False
        self.timed_out = False
        self.reason = None
        self.shards = []
        self.read_point = None
        self.elapsed = 0.0
        self.history = ()
        self._values = None

    @property
    def values(self):
        """Business values keyed by piece name (or key).

        :raises BatchNotDelivered: if the common read point did not hold for
            every piece or a shard timed out.  Per-shard diagnostics remain
            available on :attr:`shards`.
        """
        if not self.delivered:
            presentation = ', '.join(
                '%d:%s' % (item.shard, item.status) for item in self.shards
            )
            raise BatchNotDelivered(
                'batch read not delivered on attempt %d [%s]%s'
                % (
                    self.attempt,
                    presentation,
                    ': ' + self.reason if self.reason else '',
                )
            )
        return self._values

    def get(self, name, default=None):
        """Return one delivered business value or `default` when undelivered."""
        if not self.delivered:
            return default
        return self._values.get(name, default)

    def shard_result(self, shard):
        """Return the :class:`ShardResult` for `shard` index."""
        for item in self.shards:
            if item.shard == shard:
                return item
        raise KeyError(shard)

    def summary(self):
        """Return ``(shard, key, status)`` tuples in piece order."""
        return [(item.shard, item.key, item.status) for item in self.shards]

    def as_dict(self):
        """Return a JSON-friendly representation of the batch outcome."""
        return {
            'attempt': self.attempt,
            'attempts': self.attempts,
            'status': self.status,
            'delivered': self.delivered,
            'timed_out': self.timed_out,
            'reason': self.reason,
            'read_point': (
                self.read_point.as_dict() if self.read_point is not None else None
            ),
            'shards': [item.as_dict() for item in self.shards],
        }

    def __repr__(self):
        return 'BatchReadResult(attempt=%d, status=%s, delivered=%s)' % (
            self.attempt, self.status, self.delivered
        )


class ConsistentBatchReader:
    """Read parameter pieces from several shards at one common read point.

    :param shards: sequence of :class:`diskcache.Cache` instances; the
        ``shard`` index of each :class:`BatchPiece` indexes this sequence
    :param float timeout: per-shard SQLite busy timeout in seconds applied to
        the read-point queries (default 1.0); a lock wait beyond this reports
        the shard as ``locked``
    :param int max_workers: maximum concurrent shard workers (default one
        worker per shard)

    The reader owns a small thread pool.  Worker threads use the Cache's
    thread-local connections and close them as soon as the shard group is
    read, so failed or timed-out attempts do not leak connections.
    """

    def __init__(self, shards, timeout=1.0, max_workers=None):
        self._shards = tuple(shards)
        if not self._shards:
            raise ValueError('ConsistentBatchReader requires at least one shard')
        if timeout is None:
            self._timeout = None
        else:
            self._timeout = max(0.0, float(timeout))
        if max_workers is None:
            max_workers = max(1, len(self._shards))
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix='diskcache-batch',
        )
        self._closed = False
        self._close_lock = threading.Lock()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()

    def close(self):
        """Shut down the worker pool and reclaim its threads."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self._executor.shutdown(wait=True)

    def read_once(self, pieces, attempt=1, on_shard=None):
        """Run one explicit consistent batch attempt.

        Pieces grouped on the same shard are read sequentially on one worker
        connection while different shards are read concurrently.  The result
        is delivered only when every piece is ``ok`` and its captured row
        signature still matches at validation.

        :param pieces: iterable of :class:`BatchPiece` or
            ``(shard, key)`` / ``(shard, key, name)`` tuples
        :param int attempt: attempt number recorded on shard results
        :param callable on_shard: optional hook
            ``on_shard(shard_index, key, version_token, attempt)`` invoked
            after a piece row is captured and decoded but before read-point
            validation; useful for observability and deterministic fault
            injection
        :return: per-shard batch result
        :rtype: BatchReadResult
        :raises BatchReadError: if the reader has been closed
        :raises ValueError: if a piece references an unknown shard
        """
        if self._closed:
            raise BatchReadError('ConsistentBatchReader is closed')

        pieces = [BatchPiece.coerce(piece) for piece in pieces]
        for piece in pieces:
            if not 0 <= piece.shard < len(self._shards):
                raise ValueError(
                    'piece shard %d is out of range for %d shards'
                    % (piece.shard, len(self._shards))
                )

        result = BatchReadResult(attempt=attempt)
        started = time.monotonic()

        groups = {}
        group_order = []
        for index, piece in enumerate(pieces):
            if piece.shard not in groups:
                groups[piece.shard] = []
                group_order.append(piece.shard)
            groups[piece.shard].append((index, piece))

        futures = {
            self._executor.submit(
                self._read_shard_group,
                shard_index,
                groups[shard_index],
                attempt,
                on_shard,
            ): shard_index
            for shard_index in group_order
        }

        indexed_results = [None] * len(pieces)
        for future, shard_index in futures.items():
            group_pieces = groups[shard_index]
            try:
                group_outcomes = future.result()
            except Exception as exc:  # defensive: worker must not die
                group_outcomes = [
                    (index, self._failure_result(piece, attempt, STATUS_ERROR, exc))
                    for index, piece in group_pieces
                ]
            for index, shard_result in group_outcomes:
                indexed_results[index] = shard_result

        result.shards = indexed_results
        result.elapsed = time.monotonic() - started

        tokens = []
        for item in result.shards:
            if item is not None and item.version is not None:
                tokens.append(
                    (item.shard, item.key, item.version[0], item.version[1])
                )
        result.read_point = ReadPoint(tokens) if tokens else None

        self._finalize(result, pieces)
        return result

    def read_consistent(
        self,
        pieces,
        max_attempts=3,
        retry_delay=0.0,
        on_attempt=None,
        on_shard=None,
    ):
        """Read the whole batch and retry the entire item on any failure.

        Every attempt re-reads every piece at a fresh common read point; a
        single missing, expired, locked or conflicting shard invalidates the
        whole item and triggers another attempt.

        :param int max_attempts: maximum number of attempts (default 3)
        :param float retry_delay: seconds to wait between attempts
        :param callable on_attempt: optional ``on_attempt(result, attempt)``
            callback after each non-delivered attempt, before the next retry
        :param callable on_shard: forwarded to :meth:`read_once`
        :return: final result with ``history`` holding every attempt result
            and ``attempts`` set to the number of attempts performed
        :rtype: BatchReadResult
        """
        pieces = [BatchPiece.coerce(piece) for piece in pieces]
        max_attempts = max(1, int(max_attempts))
        history = []
        result = None

        for attempt in range(1, max_attempts + 1):
            result = self.read_once(pieces, attempt=attempt, on_shard=on_shard)
            history.append(result)
            if result.delivered:
                break
            if on_attempt is not None:
                on_attempt(result, attempt)
            if attempt < max_attempts and retry_delay > 0:
                time.sleep(retry_delay)

        result.history = tuple(history)
        result.attempts = len(history)
        return result

    def verify_point(self, read_point):
        """Re-check a :class:`ReadPoint` against the current shard rows.

        This lets a caller detect whether a previously established common
        read point still holds while writers continue to update shards.

        :param ReadPoint read_point: point returned by a batch result
        :return: check with ``holds`` and a tuple of change descriptions
        :rtype: PointCheck
        """
        changes = []
        for shard_index, key, rowid, store_time in read_point.tokens:
            shard = self._shards[shard_index]
            db_key, raw = shard.disk.put(key)
            row = shard._sql(
                'SELECT rowid, store_time FROM Cache WHERE key = ? AND raw = ?',
                (db_key, raw),
            ).fetchall()
            if not row:
                changes.append({
                    'shard': shard_index,
                    'key': key,
                    'expected': (rowid, store_time),
                    'actual': None,
                    'change': 'deleted',
                })
                continue
            actual_rowid, actual_store_time = row[0]
            if (actual_rowid, actual_store_time) != (rowid, store_time):
                changes.append({
                    'shard': shard_index,
                    'key': key,
                    'expected': (rowid, store_time),
                    'actual': (actual_rowid, actual_store_time),
                    'change': 'updated',
                })
        return PointCheck(not changes, changes)

    def _finalize(self, result, pieces):
        if all(item is not None and item.ok for item in result.shards):
            result.delivered = True
            result.status = BATCH_DELIVERED
            values = {}
            for piece, item in zip(pieces, result.shards):
                values[piece.name] = item.value
            result._values = values
            result.reason = None
            return

        result.timed_out = any(
            item.status == STATUS_LOCKED for item in result.shards if item
        )
        statuses = {
            item.status for item in result.shards if item is not None
        }
        if result.timed_out:
            result.status = BATCH_TIMEOUT
        elif STATUS_CONFLICT in statuses:
            result.status = BATCH_CONFLICT
        elif STATUS_MISSING in statuses or STATUS_EXPIRED in statuses:
            result.status = BATCH_INCOMPLETE
        else:
            result.status = BATCH_FAILED

        details = []
        for item in result.shards:
            if item is None or item.ok:
                continue
            details.append(
                'shard %d key %r: %s%s'
                % (
                    item.shard,
                    item.key,
                    item.status,
                    ' (%s)' % item.error if item.error else '',
                )
            )
        result.reason = '; '.join(details) or 'batch read incomplete'

    def _read_shard_group(self, shard_index, indexed_pieces, attempt, on_shard):
        shard = self._shards[shard_index]
        outcomes = []
        con = None
        try:
            # Open a dedicated short-lived read connection for this shard
            # group.  Using the Cache's thread-local connection would replay
            # every sqlite_ pragma on a fresh worker connection, including
            # lock-sensitive pragmas; the batch reader only needs bounded
            # read access and closes the connection deterministically.
            con = sqlite3.connect(
                op.join(shard.directory, DBNAME),
                timeout=self._timeout if self._timeout is not None else 60.0,
                isolation_level=None,
            )
            if self._timeout is not None:
                con.execute(
                    'PRAGMA busy_timeout = %d' % int(self._timeout * 1000)
                )
        except Exception as exc:
            for index, piece in indexed_pieces:
                outcomes.append(
                    (index, self._failure_result(piece, attempt, STATUS_ERROR, exc))
                )
            if con is not None:
                self._close_connection(con)
            return outcomes

        try:
            for index, piece in indexed_pieces:
                outcomes.append(
                    (
                        index,
                        self._read_piece(
                            shard, con, piece, attempt, on_shard
                        ),
                    )
                )
        finally:
            self._close_connection(con)
        return outcomes

    @staticmethod
    def _close_connection(con):
        # Close on the worker thread that opened it so reclamation is
        # deterministic instead of waiting for thread/GC teardown.
        try:
            con.close()
        except Exception:
            pass

    def _read_piece(self, shard, con, piece, attempt, on_shard):
        item = ShardResult(piece, attempt)
        started = time.monotonic()
        try:
            db_key, raw = shard.disk.put(piece.key)
            select_row = (
                'SELECT rowid, store_time, expire_time, mode, filename, value'
                ' FROM Cache WHERE key = ? AND raw = ?'
            )
            rows = con.execute(select_row, (db_key, raw)).fetchall()

            if not rows:
                item.status = STATUS_MISSING
                item.error = 'key not found on shard'
                return item

            (
                rowid,
                store_time,
                expire_time,
                mode,
                filename,
                db_value,
            ) = rows[0]
            item.expire_time = expire_time

            if expire_time is not None and expire_time <= time.time():
                item.status = STATUS_EXPIRED
                item.version = (rowid, store_time)
                item.error = 'item expired'
                return item

            signature = (
                rowid, store_time, expire_time, filename, db_value
            )
            token = (rowid, store_time)
            item.version = token

            try:
                value = shard.disk.fetch(mode, filename, db_value, False)
            except (IOError, OSError) as exc:
                item.status = STATUS_MISSING
                item.version = None
                item.error = 'value payload unavailable: %r' % (exc,)
                return item
            except Exception as exc:  # corrupt or incompatible payload
                item.status = STATUS_DECODE_ERROR
                item.version = None
                item.error = 'decode failed: %r' % (exc,)
                return item

            if on_shard is not None:
                on_shard(piece.shard, piece.key, token, attempt)

            checked = con.execute(
                'SELECT rowid, store_time, expire_time, filename, value'
                ' FROM Cache WHERE rowid = ?',
                (rowid,),
            ).fetchall()

            if not checked:
                item.status = STATUS_MISSING
                item.previous_version = token
                item.version = None
                item.error = 'row deleted while the common read point was held'
                return item

            (
                new_rowid,
                new_store_time,
                new_expire_time,
                new_filename,
                new_value,
            ) = checked[0]
            new_signature = (
                new_rowid,
                new_store_time,
                new_expire_time,
                new_filename,
                new_value,
            )

            if new_signature != signature:
                item.status = STATUS_CONFLICT
                item.previous_version = token
                item.version = (new_rowid, new_store_time)
                item.expire_time = new_expire_time
                item.error = 'read point changed during batch read'
                return item

            if new_expire_time is not None and new_expire_time <= time.time():
                item.status = STATUS_EXPIRED
                item.error = 'item expired during batch read'
                return item

            item.value = value
            item.status = STATUS_OK
        except sqlite3.OperationalError as exc:
            if str(exc) == 'database is locked':
                item.status = STATUS_LOCKED
                item.error = 'database is locked; per-shard timeout reached'
            else:
                item.status = STATUS_ERROR
                item.error = '%s: %s' % (type(exc).__name__, exc)
        except CacheTimeout as exc:
            item.status = STATUS_LOCKED
            item.error = repr(exc)
        except Exception as exc:
            item.status = STATUS_ERROR
            item.error = '%s: %s' % (type(exc).__name__, exc)
        finally:
            item.elapsed = time.monotonic() - started

        return item

    @staticmethod
    def _failure_result(piece, attempt, status, exc):
        item = ShardResult(piece, attempt)
        item.status = status
        item.error = '%s: %s' % (type(exc).__name__, exc)
        return item
