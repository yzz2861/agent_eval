"""Resumable, time-bounded snapshots of Cache keys.

The snapshot keys are materialized in the cache database. A paused cursor
therefore does not keep a SQLite read transaction open and cannot pin an old
WAL snapshot.
"""

from __future__ import annotations

import base64
import json
import pickle
import time
import uuid
import zlib
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Iterator, Optional, Union

if TYPE_CHECKING:
    from .core import Cache

__all__ = [
    'DEFAULT_SNAPSHOT_TTL',
    'KeySnapshotCursor',
    'SnapshotCursorError',
    'SnapshotCursorInvalid',
    'SnapshotExpired',
    'create_key_snapshot',
    'decode_cursor_token',
    'encode_cursor_token',
    'purge_expired_key_snapshots',
    'resume_key_snapshot',
]

TOKEN_PREFIX = 'dckey-snap-v1'
DEFAULT_SNAPSHOT_TTL = 3600.0
DEFAULT_BATCH_SIZE = 100

CREATE_SNAPSHOT_TABLE = """
CREATE TABLE IF NOT EXISTS KeySnapshot (
    snapshot_id TEXT PRIMARY KEY,
    direction INTEGER NOT NULL,
    total INTEGER NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
)
"""

CREATE_SNAPSHOT_KEY_TABLE = """
CREATE TABLE IF NOT EXISTS KeySnapshotKey (
    snapshot_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    key BLOB,
    raw INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, position)
)
"""

CREATE_CURSOR_TABLE = """
CREATE TABLE IF NOT EXISTS KeyCursor (
    cursor_id TEXT PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL
)
"""

CREATE_CURSOR_SNAPSHOT_INDEX = """
CREATE INDEX IF NOT EXISTS KeyCursor_snapshot_id ON KeyCursor (snapshot_id)
"""


class SnapshotCursorError(RuntimeError):
    """Base class for resumable key snapshot errors."""


class SnapshotExpired(SnapshotCursorError):
    """Raised when a key snapshot or cursor has passed its validity window."""


class SnapshotCursorInvalid(SnapshotCursorError, ValueError):
    """Raised when a cursor token or persisted snapshot cannot be resumed."""


KeySnapshotExpired = SnapshotExpired
KeyCursorExpired = SnapshotExpired
KeySnapshotCursorInvalid = SnapshotCursorInvalid
CursorExpired = SnapshotExpired
CursorInvalid = SnapshotCursorInvalid
SnapshotExpiredError = SnapshotExpired
SnapshotCursorInvalidError = SnapshotCursorInvalid


def encode_cursor_token(cursor_id: str) -> str:
    """Encode a compact, checksummed cursor resume token."""
    payload = json.dumps(
        {'version': 1, 'cursor_id': cursor_id},
        separators=(',', ':'),
        sort_keys=True,
    ).encode('utf-8')
    body = base64.urlsafe_b64encode(payload).decode('ascii').rstrip('=')
    checksum = '%08x' % (zlib.crc32(body.encode('ascii')) & 0xFFFFFFFF)
    return '%s.%s.%s' % (TOKEN_PREFIX, body, checksum)


def decode_cursor_token(checkpoint: Any) -> str:
    """Return the cursor id from a token, state object, or cursor instance."""
    if isinstance(checkpoint, KeySnapshotCursor):
        return checkpoint.cursor_id

    if isinstance(checkpoint, dict):
        checkpoint = checkpoint.get('token') or checkpoint.get('cursor_token')
        if checkpoint is None:
            cursor_id = checkpoint.get('cursor_id')
            if isinstance(cursor_id, str) and cursor_id:
                return cursor_id
            raise SnapshotCursorInvalid('Cursor state does not contain a token')

    if isinstance(checkpoint, (bytes, bytearray)):
        raw_checkpoint = bytes(checkpoint)
        try:
            checkpoint = raw_checkpoint.decode('utf-8')
        except UnicodeDecodeError:
            try:
                loaded_checkpoint = pickle.loads(raw_checkpoint)
            except pickle.PickleError as error:
                raise SnapshotCursorInvalid(
                    'Cursor checkpoint bytes are not a valid token'
                ) from error
            if isinstance(loaded_checkpoint, KeySnapshotCursor):
                return loaded_checkpoint.cursor_id
            if isinstance(loaded_checkpoint, dict):
                return decode_cursor_token(loaded_checkpoint)
            raise SnapshotCursorInvalid(
                'Pickled cursor checkpoint does not contain a cursor token'
            )

    if not isinstance(checkpoint, str):
        raise SnapshotCursorInvalid('Cursor checkpoint must be a string or state')

    parts = checkpoint.split('.')
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise SnapshotCursorInvalid('Malformed key snapshot cursor token')

    _, body, checksum = parts
    expected_checksum = '%08x' % (zlib.crc32(body.encode('ascii')) & 0xFFFFFFFF)
    if checksum != expected_checksum:
        raise SnapshotCursorInvalid('Key snapshot cursor token checksum mismatch')

    padded = body + '=' * (-len(body) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode('ascii')))
    except ValueError as error:
        raise SnapshotCursorInvalid('Malformed key snapshot cursor token') from error

    if not isinstance(payload, dict) or payload.get('version') != 1:
        raise SnapshotCursorInvalid('Unsupported key snapshot cursor token version')

    cursor_id = payload.get('cursor_id')
    if not isinstance(cursor_id, str) or not cursor_id:
        raise SnapshotCursorInvalid('Key snapshot cursor token missing cursor id')

    return cursor_id


def ensure_key_snapshot_tables(cache: 'Cache') -> None:
    """Create the persistent snapshot and cursor tables if needed."""
    sql = cache._sql
    sql(CREATE_SNAPSHOT_TABLE)
    sql(CREATE_SNAPSHOT_KEY_TABLE)
    sql(CREATE_CURSOR_TABLE)
    sql(CREATE_CURSOR_SNAPSHOT_INDEX)


def purge_expired_key_snapshots(cache: 'Cache', now: Optional[float] = None) -> int:
    """Delete expired snapshot materializations and their cursors."""
    current_time = time.time() if now is None else float(now)

    with cache._transact(retry=True) as (sql, _):
        row = sql(
            'SELECT COUNT(*) FROM KeySnapshot WHERE expires_at <= ?',
            (current_time,),
        ).fetchone()
        expired_count = int(row[0])

        sql(
            'DELETE FROM KeySnapshotKey WHERE snapshot_id IN ('
            'SELECT snapshot_id FROM KeySnapshot WHERE expires_at <= ?)',
            (current_time,),
        )
        sql(
            'DELETE FROM KeyCursor WHERE snapshot_id IN ('
            'SELECT snapshot_id FROM KeySnapshot WHERE expires_at <= ?)',
            (current_time,),
        )
        sql(
            'DELETE FROM KeySnapshot WHERE expires_at <= ?',
            (current_time,),
        )

    return expired_count


def _coerce_deadline(
    ttl: Union[float, int, timedelta, None],
    expires_at: Optional[Union[float, int]],
) -> tuple[float, float]:
    now = time.time()

    if expires_at is not None:
        deadline = float(expires_at)
    elif ttl is None:
        raise ValueError('A positive ttl or an absolute expires_at is required')
    else:
        if isinstance(ttl, timedelta):
            ttl_value = ttl.total_seconds()
        else:
            ttl_value = float(ttl)
        if ttl_value <= 0:
            raise ValueError('ttl must be a positive number of seconds')
        deadline = now + ttl_value

    if deadline <= now:
        raise ValueError('expires_at must be in the future')

    return now, deadline


def _load_cursor_row(cache: 'Cache', cursor_id: str):
    return cache._sql(
        """
        SELECT
            c.cursor_id,
            c.snapshot_id,
            c.position,
            c.expires_at AS cursor_expires_at,
            s.total,
            s.direction,
            s.expires_at AS snapshot_expires_at
        FROM KeyCursor AS c
        LEFT JOIN KeySnapshot AS s ON s.snapshot_id = c.snapshot_id
        WHERE c.cursor_id = ?
        """,
        (cursor_id,),
    ).fetchone()


def create_key_snapshot(
    cache: 'Cache',
    ttl: Union[float, int, timedelta, None] = DEFAULT_SNAPSHOT_TTL,
    *,
    expires_at: Optional[Union[float, int]] = None,
    reverse: bool = False,
    cursor_id: Optional[str] = None,
) -> 'KeySnapshotCursor':
    """Materialize current key ordering and create a resumable cursor.

    The snapshot uses the same database ordering as Cache.iterkeys. Concurrent
    changes to Cache after this call do not affect the materialized key list.
    """
    ensure_key_snapshot_tables(cache)
    purge_expired_key_snapshots(cache)

    now, deadline = _coerce_deadline(ttl, expires_at)
    snapshot_id = uuid.uuid4().hex
    cursor_id = cursor_id or uuid.uuid4().hex
    if not isinstance(cursor_id, str) or not cursor_id:
        raise ValueError('cursor_id must be a non-empty string')

    direction = 1 if reverse else 0
    order = 'DESC' if reverse else 'ASC'
    select_keys = 'SELECT key, raw FROM Cache ORDER BY key %s, raw %s' % (order, order)
    insert_key = (
        'INSERT INTO KeySnapshotKey '
        '(snapshot_id, position, key, raw) VALUES (?, ?, ?, ?)'
    )

    with cache._transact(retry=True) as (sql, _):
        key_rows = sql(select_keys).fetchall()
        total = len(key_rows)

        sql(
            'INSERT INTO KeySnapshot '
            '(snapshot_id, direction, total, created_at, expires_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (snapshot_id, direction, total, now, deadline),
        )
        sql(
            'INSERT INTO KeyCursor '
            '(cursor_id, snapshot_id, position, created_at, updated_at, '
            'expires_at) VALUES (?, ?, 0, ?, ?, ?)',
            (cursor_id, snapshot_id, now, now, deadline),
        )
        cache._con.executemany(
            insert_key,
            [
                (snapshot_id, position, key, raw)
                for position, (key, raw) in enumerate(key_rows)
            ],
        )

    return KeySnapshotCursor(
        cache,
        cursor_id=cursor_id,
        snapshot_id=snapshot_id,
        position=0,
        total=total,
        direction=direction,
        expires_at=deadline,
        token=encode_cursor_token(cursor_id),
    )


def resume_key_snapshot(cache: 'Cache', checkpoint: Any) -> 'KeySnapshotCursor':
    """Resume a persisted key snapshot cursor from a token or state.

    Raises SnapshotExpired when the explicit validity window has elapsed and
    SnapshotCursorInvalid when the token, cursor, or snapshot is unavailable.
    """
    cursor_id = decode_cursor_token(checkpoint)
    ensure_key_snapshot_tables(cache)
    row = _load_cursor_row(cache, cursor_id)

    if row is None:
        raise SnapshotCursorInvalid(
            'Unknown or deleted key snapshot cursor: %s' % cursor_id
        )

    (
        loaded_cursor_id,
        snapshot_id,
        position,
        cursor_expires_at,
        total,
        direction,
        snapshot_expires_at,
    ) = row

    if total is None or direction is None or snapshot_expires_at is None:
        raise SnapshotCursorInvalid(
            'Key snapshot %s is missing its materialized metadata' % snapshot_id
        )

    deadline = min(float(cursor_expires_at), float(snapshot_expires_at))
    now = time.time()
    if now >= deadline:
        raise SnapshotExpired(
            'Key snapshot %s expired at %.6f' % (snapshot_id, deadline)
        )

    return KeySnapshotCursor(
        cache,
        cursor_id=loaded_cursor_id,
        snapshot_id=snapshot_id,
        position=int(position),
        total=int(total),
        direction=int(direction),
        expires_at=deadline,
        token=encode_cursor_token(loaded_cursor_id),
    )


class KeySnapshotCursor:
    """A resumable iterator over one materialized Cache key snapshot.

    Instances are returned by Cache.create_key_snapshot and
    Cache.resume_key_snapshot. Each batch is committed to the persistent
    cursor before it is returned, so reopening the cache and resuming the
    token continues at the next unread position.
    """

    def __init__(
        self,
        cache: 'Cache',
        *,
        cursor_id: str,
        snapshot_id: str,
        position: int,
        total: int,
        direction: int,
        expires_at: float,
        token: str,
    ) -> None:
        self._cache = cache
        self._cursor_id = cursor_id
        self._snapshot_id = snapshot_id
        self._position = position
        self._total = total
        self._direction = direction
        self._expires_at = expires_at
        self._token = token

    @property
    def cache(self) -> 'Cache':
        """Cache owning the snapshot database."""
        return self._cache

    @property
    def token(self) -> str:
        """Compact durable token used to resume this cursor."""
        return self._token

    @property
    def cursor_id(self) -> str:
        """Persistent cursor identifier."""
        return self._cursor_id

    @property
    def snapshot_id(self) -> str:
        """Persistent snapshot identifier."""
        return self._snapshot_id

    @property
    def position(self) -> int:
        """Number of snapshot keys already delivered."""
        return self._position

    @property
    def consumed(self) -> int:
        """Alias for position."""
        return self._position

    @property
    def total(self) -> int:
        """Number of keys in the immutable snapshot."""
        return self._total

    @property
    def remaining(self) -> int:
        """Number of snapshot keys not yet delivered by this object."""
        return max(0, self._total - self._position)

    @property
    def reverse(self) -> bool:
        """Whether the snapshot is ordered in descending key order."""
        return bool(self._direction)

    @property
    def expires_at(self) -> float:
        """Unix timestamp when this cursor and snapshot become invalid."""
        return self._expires_at

    @property
    def expired(self) -> bool:
        """Whether the explicit validity window has elapsed."""
        return time.time() >= self._expires_at

    @property
    def done(self) -> bool:
        """Whether all snapshot keys have been delivered."""
        return self._position >= self._total

    @property
    def state(self) -> dict[str, Any]:
        """Small JSON-serializable checkpoint state without snapshot keys."""
        return {
            'version': 1,
            'type': 'diskcache.KeySnapshotCursor',
            'token': self._token,
            'cursor_id': self._cursor_id,
            'snapshot_id': self._snapshot_id,
            'position': self._position,
            'total': self._total,
            'remaining': self.remaining,
            'reverse': self.reverse,
            'expires_at': self._expires_at,
        }

    def export_state(self) -> bytes:
        """Return the compact checkpoint state as UTF-8 JSON bytes."""
        return json.dumps(self.state, separators=(',', ':'), sort_keys=True).encode(
            'utf-8'
        )

    to_bytes = export_state
    dump_checkpoint = export_state

    def refresh(self) -> 'KeySnapshotCursor':
        """Reload progress and validity from the persistent cursor row."""
        row = _load_cursor_row(self._cache, self._cursor_id)
        if row is None:
            raise SnapshotCursorInvalid(
                'Unknown or deleted key snapshot cursor: %s' % self._cursor_id
            )

        (
            _,
            snapshot_id,
            position,
            cursor_expires_at,
            total,
            direction,
            snapshot_expires_at,
        ) = row

        if total is None or direction is None or snapshot_expires_at is None:
            raise SnapshotCursorInvalid(
                'Key snapshot %s is missing its materialized metadata' % snapshot_id
            )

        deadline = min(float(cursor_expires_at), float(snapshot_expires_at))
        if time.time() >= deadline:
            raise SnapshotExpired(
                'Key snapshot %s expired at %.6f' % (snapshot_id, deadline)
            )

        self._snapshot_id = snapshot_id
        self._position = int(position)
        self._total = int(total)
        self._direction = int(direction)
        self._expires_at = deadline
        return self

    def take(self, limit: int = DEFAULT_BATCH_SIZE) -> list[Any]:
        """Return and checkpoint the next limit keys.

        The cursor position is committed atomically with the batch selection.
        An empty list indicates that the snapshot has been fully consumed.
        """
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError('limit must be a positive integer')

        self.refresh()
        if self._position >= self._total:
            return []

        with self._cache._transact(retry=True) as (sql, _):
            cursor_row = sql(
                'SELECT position, expires_at FROM KeyCursor WHERE cursor_id = ?',
                (self._cursor_id,),
            ).fetchone()
            if cursor_row is None:
                raise SnapshotCursorInvalid(
                    'Unknown or deleted key snapshot cursor: %s' % self._cursor_id
                )

            current_position, cursor_expires_at = cursor_row
            snapshot_row = sql(
                'SELECT total, direction, expires_at FROM KeySnapshot '
                'WHERE snapshot_id = ?',
                (self._snapshot_id,),
            ).fetchone()
            if snapshot_row is None:
                raise SnapshotCursorInvalid(
                    'Missing materialized key snapshot: %s' % self._snapshot_id
                )

            total, direction, snapshot_expires_at = snapshot_row
            deadline = min(float(cursor_expires_at), float(snapshot_expires_at))
            if time.time() >= deadline:
                raise SnapshotExpired(
                    'Key snapshot %s expired at %.6f' % (self._snapshot_id, deadline)
                )

            start = int(current_position)
            total = int(total)
            if start < 0 or start > total:
                raise SnapshotCursorInvalid(
                    'Cursor position %d is outside snapshot total %d' % (start, total)
                )
            if start >= total:
                self._position = total
                self._total = total
                return []

            end = min(start + limit, total)
            rows = sql(
                'SELECT key, raw FROM KeySnapshotKey '
                'WHERE snapshot_id = ? AND position >= ? AND position < ? '
                'ORDER BY position ASC',
                (self._snapshot_id, start, end),
            ).fetchall()

            if len(rows) != end - start:
                raise SnapshotCursorInvalid(
                    'Key snapshot %s is incomplete at positions %d:%d'
                    % (self._snapshot_id, start, end)
                )

            keys = [self._cache.disk.get(key, raw) for key, raw in rows]
            sql(
                'UPDATE KeyCursor SET position = ?, updated_at = ? WHERE cursor_id = ?',
                (end, time.time(), self._cursor_id),
            )

        self._position = end
        self._total = total
        self._direction = int(direction)
        self._expires_at = deadline
        return keys

    next_batch = take
    get_batch = take
    fetch_batch = take
    read_batch = take

    def next(self, limit: Optional[int] = None) -> Union[Any, list[Any]]:
        """Return one key by default, or a list when limit is given."""
        if limit is None:
            batch = self.take(1)
            if not batch:
                raise StopIteration
            return batch[0]
        return self.take(limit)

    def batches(self, batch_size: int = DEFAULT_BATCH_SIZE) -> Iterator[list[Any]]:
        """Yield checkpointed key batches until the snapshot is exhausted."""
        while True:
            batch = self.take(batch_size)
            if not batch:
                return
            yield batch

    def seek(self, position: int) -> 'KeySnapshotCursor':
        """Move the persisted cursor to an absolute snapshot position."""
        self.refresh()
        target = int(position)
        if target < 0 or target > self._total:
            raise ValueError('position must be between 0 and %d' % self._total)

        with self._cache._transact(retry=True) as (sql, _):
            sql(
                'UPDATE KeyCursor SET position = ?, updated_at = ? WHERE cursor_id = ?',
                (target, time.time(), self._cursor_id),
            )

        self._position = target
        return self

    def discard(self) -> None:
        """Delete this cursor and its materialized snapshot from the cache."""
        with self._cache._transact(retry=True) as (sql, _):
            sql(
                'DELETE FROM KeyCursor WHERE cursor_id = ?',
                (self._cursor_id,),
            )
            sql(
                'DELETE FROM KeySnapshotKey WHERE snapshot_id = ?',
                (self._snapshot_id,),
            )
            sql(
                'DELETE FROM KeySnapshot WHERE snapshot_id = ?',
                (self._snapshot_id,),
            )

    def close(self) -> None:
        """Close the in-memory handle without deleting the resume checkpoint."""

    def __iter__(self) -> 'KeySnapshotCursor':
        return self

    def __next__(self) -> Any:
        return self.next()

    def __enter__(self) -> 'KeySnapshotCursor':
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    def __repr__(self) -> str:
        return '<KeySnapshotCursor snapshot=%s position=%d/%d expires_at=%.3f>' % (
            self._snapshot_id,
            self._position,
            self._total,
            self._expires_at,
        )


KeySnapshot = KeySnapshotCursor
ResumableKeyCursor = KeySnapshotCursor
ResumableKeyIterator = KeySnapshotCursor
SnapshotKeyCursor = KeySnapshotCursor
ResumableKeySnapshot = KeySnapshotCursor
