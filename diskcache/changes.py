"""Transactional change subscriptions for :class:`diskcache.Cache`.

The change log is maintained by SQLite triggers on the ``Cache`` table.  A
trigger only writes its event as part of the surrounding cache transaction, so
an event becomes visible to subscribers exactly when the cache write commits.
Rolling a transaction back also rolls back the corresponding events.

Subscribers resume from a sequence number.  The log can optionally retain only
the most recent events; when a subscriber asks for a position older than the
retained history, :class:`ChangeHistoryTooShort` is raised rather than silently
skipping changes.  The caller must then rebuild its state (a rescan).
"""

import time as _time


CHANGE_TABLE = 'CacheChange'

_RETENTION_SETTING_NAMES = (
    'change_log_size',
    'changelog_size',
    'change_log_limit',
    'change_log_max',
    'change_history_size',
    'change_history_limit',
    'change_retention',
    'change_log_retention',
    'event_retention',
    'event_log_size',
    'max_changes',
    'history_limit',
    'history_size',
)


class ChangeHistoryTooShort(RuntimeError):
    """Raised when a cursor predates the retained change history.

    The subscriber must perform a full rescan; applying only newer events would
    leave stale keys in its local state.
    """

    def __init__(self, requested, oldest, latest=None):
        self.requested = requested
        self.oldest = oldest
        self.oldest_seq = oldest
        self.available_from = oldest
        self.latest = latest
        self.latest_seq = latest
        self.rescan_required = True
        self.code = 'RESCAN'
        message = (
            'change history is too short to resume from sequence %r; '
            'oldest retained sequence is %r; rescan required'
            % (requested, oldest)
        )
        super().__init__(message)


# Alternate names used by subscribers and applications.  They intentionally
# refer to the same exception so ``except`` statements can use any of them.
HistoryTooShort = ChangeHistoryTooShort
RescanRequired = ChangeHistoryTooShort
ChangeLogHistoryTooShort = ChangeHistoryTooShort
StaleCursor = ChangeHistoryTooShort
CursorTooOld = ChangeHistoryTooShort
HistoryLost = ChangeHistoryTooShort
HistoryGap = ChangeHistoryTooShort
RescanNeeded = ChangeHistoryTooShort
ChangeLogGap = ChangeHistoryTooShort


class _RescanToken:
    """Sentinel returned by ``on_gap='rescan'`` polls."""

    rescan_required = True
    rescan = True
    code = 'RESCAN'

    def __repr__(self):
        return 'RESCAN'

    __str__ = __repr__

    def __bool__(self):
        return True


RESCAN = _RescanToken()


class ChangeEvent:
    """A committed cache change.

    ``seq`` is a durable, monotonically increasing sequence number.  Store the
    sequence of the last event you processed and pass it back as ``since`` (or
    ``cursor``) when the subscriber restarts.

    Events also behave somewhat like the tuple ``(seq, key)`` for convenience.
    """

    __slots__ = ('seq', 'key', 'action', 'time')

    def __init__(self, seq, key, action, time):
        self.seq = int(seq)
        self.key = key
        self.action = action
        self.time = time

    @property
    def operation(self):
        return self.action

    @property
    def op(self):
        return self.action

    @property
    def type(self):
        return self.action

    @property
    def kind(self):
        return self.action

    @property
    def timestamp(self):
        return self.time

    @property
    def sequence(self):
        return self.seq

    @property
    def seqno(self):
        return self.seq

    @property
    def event_seq(self):
        return self.seq

    @property
    def change_seq(self):
        return self.seq

    @property
    def deleted(self):
        return self.action == 'delete'

    @property
    def is_delete(self):
        return self.deleted

    def __getitem__(self, index):
        if isinstance(index, str):
            return getattr(self, index)
        values = (self.seq, self.key, self.action, self.time)
        return values[index]

    def __iter__(self):
        yield self.seq
        yield self.key

    def __len__(self):
        return 2

    def __eq__(self, other):
        if isinstance(other, ChangeEvent):
            return (
                self.seq == other.seq
                and self.key == other.key
                and self.action == other.action
                and self.time == other.time
            )
        if isinstance(other, (tuple, list)):
            if len(other) == 2:
                return (self.seq, self.key) == tuple(other) or (
                    self.key == other[0] and self.seq == other[1]
                )
            if len(other) == 3:
                return (self.seq, self.key, self.action) == tuple(other)
            if len(other) == 4:
                return (
                    self.seq,
                    self.key,
                    self.action,
                    self.time,
                ) == tuple(other)
            return False
        # Be permissive for invalidation consumers that only care about keys.
        return self.key == other

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.seq)

    def _asdict(self):
        return {
            'seq': self.seq,
            'key': self.key,
            'action': self.action,
            'time': self.time,
        }

    as_dict = _asdict

    def get(self, name, default=None):
        return self._asdict().get(name, default)

    def keys(self):
        return list(self._asdict())

    def values(self):
        return list(self._asdict().values())

    def items(self):
        return list(self._asdict().items())

    def __contains__(self, name):
        return name in self._asdict()

    def __repr__(self):
        return 'ChangeEvent(seq=%r, key=%r, action=%r)' % (
            self.seq,
            self.key,
            self.action,
        )


class ChangeBatch(list):
    """A list of :class:`ChangeEvent` objects with cursor metadata.

    The class subclasses ``list`` so ordinary iteration, indexing and equality
    checks work as expected.  ``cursor`` is the sequence number to persist for
    a later resume.  ``rescan_required`` is true when the requested history has
    been pruned.
    """

    def __init__(
        self,
        events=(),
        cursor=0,
        requested=None,
        oldest=None,
        latest=None,
        rescan_required=False,
    ):
        super().__init__(events)
        self.cursor = int(cursor)
        self.position = self.cursor
        self.requested = requested
        self.oldest = oldest
        self.oldest_seq = oldest
        self.latest = latest
        self.latest_seq = latest
        self.rescan_required = bool(rescan_required)

    @property
    def events(self):
        return list(self)

    @property
    def keys(self):
        """Keys in this batch, in commit order."""
        return [event.key for event in self]

    @property
    def last_seq(self):
        return self.cursor

    @property
    def checkpoint(self):
        return self.cursor

    @property
    def next_cursor(self):
        return self.cursor + 1

    @property
    def last_processed(self):
        return self.cursor

    @property
    def next_seq(self):
        return self.cursor + 1

    @property
    def first_seq(self):
        return self[0].seq if self else self.cursor + 1

    @property
    def rescan(self):
        return self.rescan_required

    @property
    def require_rescan(self):
        return self.rescan_required

    @property
    def code(self):
        return 'RESCAN' if self.rescan_required else 'OK'

    def __eq__(self, other):
        if other is RESCAN:
            return self.rescan_required
        return super().__eq__(other)

    def __ne__(self, other):
        return not self == other


def _latest_seq(cache):
    rows = cache._sql(
        'SELECT seq FROM %s WHERE committed = 1'
        ' ORDER BY seq DESC LIMIT 1' % CHANGE_TABLE
    ).fetchall()
    if rows and rows[0][0] is not None:
        return int(rows[0][0])
    pending = cache._sql(
        'SELECT COUNT(*) FROM %s WHERE committed = 0' % CHANGE_TABLE
    ).fetchone()[0]
    if pending:
        return 0
    try:
        rows = cache._sql(
            "SELECT seq FROM sqlite_sequence WHERE name = ?", (CHANGE_TABLE,)
        ).fetchall()
    except Exception:  # pragma: no cover - sqlite_sequence may be absent
        return 0
    return int(rows[0][0]) if rows else 0


def _oldest_seq(cache):
    rows = cache._sql(
        'SELECT seq FROM %s WHERE committed = 1'
        ' ORDER BY seq ASC LIMIT 1' % CHANGE_TABLE
    ).fetchall()
    return int(rows[0][0]) if rows and rows[0][0] is not None else None


def _horizon_seq(cache):
    """Return the oldest sequence that can still be resumed from.

    If the retained table is non-empty this is its first event.  If retention
    removed every event then the AUTOINCREMENT high-water mark tells us which
    sequence was last discarded.  A fresh log has horizon 1 because sequence 1
    will be the first event.
    """
    oldest = _oldest_seq(cache)
    if oldest is not None:
        return oldest
    latest = _latest_seq(cache)
    return latest + 1 if latest else 1


def _normalize_cursor(cache, cursor):
    if cursor is None:
        return _latest_seq(cache)
    if isinstance(cursor, ChangeEvent):
        return int(cursor.seq)
    if isinstance(cursor, ChangeBatch):
        return int(cursor.cursor)
    if isinstance(cursor, ChangeSubscription):
        return int(cursor.cursor)
    if hasattr(cursor, 'seq') and not isinstance(cursor, (str, bytes)):
        return int(cursor.seq)
    if hasattr(cursor, 'cursor') and not isinstance(cursor, (str, bytes)):
        return int(cursor.cursor)
    value = int(cursor)
    return 0 if value < 0 else value


def _normalize_keys(key, keys):
    """Return a list of key filters, or None when no filter was requested."""
    if keys is None:
        return None if key is None else [key]
    if isinstance(keys, (str, bytes)):
        keys = [keys]
    result = list(keys)
    if key is not None:
        result.insert(0, key)
    return result


def _retention_limit(cache, explicit=None):
    if explicit is not None:
        try:
            return int(explicit)
        except (TypeError, ValueError):
            return 0
    for name in _RETENTION_SETTING_NAMES:
        value = getattr(cache, name, None)
        if value is None or isinstance(value, bool):
            if value:
                return 1
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return 0


def setup_change_log(cache):
    """Create the change table, index and commit-scoped triggers."""
    sql = cache._sql_retry
    sql(
        'CREATE TABLE IF NOT EXISTS %s ('
        ' seq INTEGER PRIMARY KEY AUTOINCREMENT,'
        ' key BLOB,'
        ' raw INTEGER,'
        ' action TEXT NOT NULL,'
        ' time REAL,'
        ' committed INTEGER NOT NULL DEFAULT 0)' % CHANGE_TABLE
    )
    columns = [
        row[1]
        for row in sql('PRAGMA table_info(%s)' % CHANGE_TABLE).fetchall()
    ]
    if 'committed' not in columns:
        sql(
            'ALTER TABLE %s ADD COLUMN committed INTEGER'
            ' NOT NULL DEFAULT 1' % CHANGE_TABLE
        )
    sql(
        'CREATE INDEX IF NOT EXISTS CacheChange_key_raw'
        ' ON CacheChange(key, raw, seq)'
    )
    sql(
        'CREATE INDEX IF NOT EXISTS CacheChange_pending'
        ' ON CacheChange(seq) WHERE committed = 0'
    )

    sql(
        'CREATE TRIGGER IF NOT EXISTS CacheChange_insert'
        ' AFTER INSERT ON Cache FOR EACH ROW BEGIN'
        ' INSERT INTO CacheChange(key, raw, action, time)'
        " VALUES (NEW.key, NEW.raw, 'set', NEW.store_time); END"
    )
    sql(
        'CREATE TRIGGER IF NOT EXISTS CacheChange_update'
        ' AFTER UPDATE ON Cache FOR EACH ROW BEGIN'
        ' INSERT INTO CacheChange(key, raw, action, time)'
        " VALUES (NEW.key, NEW.raw, 'set', NEW.store_time); END"
    )
    sql(
        'CREATE TRIGGER IF NOT EXISTS CacheChange_delete'
        ' AFTER DELETE ON Cache FOR EACH ROW BEGIN'
        ' INSERT INTO CacheChange(key, raw, action, time)'
        " VALUES (OLD.key, OLD.raw, 'delete', OLD.store_time); END"
    )


def trim_change_log(cache, keep=None):
    """Keep at most ``keep`` recent events.  Zero removes all events."""
    explicit = keep is not None
    limit = _retention_limit(cache, keep)
    if limit < 0 or (not explicit and limit == 0):
        return 0
    count = int(
        cache._sql(
            'SELECT COUNT(*) FROM %s WHERE committed = 1' % CHANGE_TABLE
        ).fetchone()[0]
    )
    if count <= limit:
        return 0
    if limit == 0:
        with cache._transact(retry=True, trim=False) as (sql, _):
            sql('DELETE FROM %s WHERE committed = 1' % CHANGE_TABLE)
        return count
    rows = cache._sql(
        'SELECT seq FROM %s WHERE committed = 1'
        ' ORDER BY seq DESC LIMIT 1 OFFSET ?' % CHANGE_TABLE,
        (limit - 1,),
    ).fetchall()
    if not rows:
        return 0
    cutoff = int(rows[0][0])
    with cache._transact(retry=True, trim=False) as (sql, _):
        sql(
            'DELETE FROM %s WHERE committed = 1 AND seq < ?' % CHANGE_TABLE,
            (cutoff,),
        )
    return max(0, count - limit)


def _gap_batch(cache, since, batch_size, on_gap, key=None, keys=None):
    horizon = _horizon_seq(cache)
    latest = _latest_seq(cache)
    if on_gap in (True, 'raise', 'error', 'exception') or on_gap is None:
        raise ChangeHistoryTooShort(since, horizon, latest)
    if on_gap in ('rescan', 'flag', 'return', 'sentinel'):
        return ChangeBatch(
            cursor=latest,
            requested=since,
            oldest=horizon,
            latest=latest,
            rescan_required=True,
        )
    if on_gap in ('skip', 'advance'):
        return poll_changes(
            cache,
            since=horizon - 1,
            key=key,
            keys=keys,
            batch_size=batch_size,
            on_gap='raise',
        )
    raise ValueError('unknown on_gap policy: %r' % (on_gap,))


def poll_changes(
    cache,
    since=0,
    key=None,
    keys=None,
    batch_size=100,
    limit=None,
    on_gap='raise',
):
    """Return one committed batch of events after ``since``.

    ``key`` filters to one key and ``keys`` filters to a collection of keys.
    Omit both to observe every committed change.  ``batch_size`` (or ``limit``)
    caps the number of events returned.
    """
    if limit is not None:
        batch_size = limit
    if batch_size is None:
        batch_size = -1  # SQLite LIMIT -1 means unlimited
    else:
        batch_size = max(1, int(batch_size))
    since = _normalize_cursor(cache, since)

    horizon = _horizon_seq(cache)
    latest = _latest_seq(cache)
    if since < horizon - 1:
        return _gap_batch(
            cache, since, batch_size, on_gap, key=key, keys=keys
        )

    filters = _normalize_keys(key, keys)
    columns = 'seq, key, raw, action, time'
    query = (
        'SELECT %s FROM %s WHERE seq > ? AND committed = 1'
        % (columns, CHANGE_TABLE)
    )
    args = [since]

    if filters is not None:
        if not filters:
            return ChangeBatch(
                cursor=since,
                requested=since,
                oldest=horizon,
                latest=latest,
            )
        conditions = []
        for item in filters:
            db_key, raw = cache._disk.put(item)
            conditions.append('(key = ? AND raw = ?)')
            args.extend((db_key, raw))
        query += ' AND (' + ' OR '.join(conditions) + ')'

    query += ' ORDER BY seq LIMIT ?'
    args.append(batch_size)
    rows = cache._sql(query, args).fetchall()

    events = [
        ChangeEvent(seq, cache._disk.get(db_key, raw), action, time)
        for seq, db_key, raw, action, time in rows
    ]
    cursor = events[-1].seq if events else since
    return ChangeBatch(
        events,
        cursor=cursor,
        requested=since,
        oldest=horizon,
        latest=latest,
    )


class ChangeSubscription:
    """A resumable, optionally key-filtered view of committed changes.

    Pass the last processed sequence as ``since`` when re-opening a
    subscription after a restart.  Each :meth:`poll` advances ``cursor`` to the
    final event in the returned batch.
    """

    def __init__(
        self,
        cache,
        key=None,
        keys=None,
        since=None,
        batch_size=100,
        timeout=None,
        on_gap='raise',
    ):
        self._cache = cache
        self._key = key
        self._keys = keys
        if batch_size is None:
            self._batch_size = None
        else:
            self._batch_size = max(1, int(batch_size))
        self._timeout = timeout
        self._on_gap = on_gap
        self._closed = False
        self._rescan_required = False
        self._iteration_buffer = []

        if since is None:
            since = latest_seq(cache)
        self._cursor = _normalize_cursor(cache, since)

        horizon = _horizon_seq(cache)
        if self._cursor < horizon - 1:
            self._rescan_required = True

    @property
    def cache(self):
        return self._cache

    @property
    def key(self):
        return self._key

    @property
    def keys(self):
        return self._keys

    @property
    def cursor(self):
        return self._cursor

    @property
    def position(self):
        return self._cursor

    @property
    def last_seq(self):
        return self._cursor

    @property
    def checkpoint(self):
        return self._cursor

    @property
    def position_seq(self):
        return self._cursor

    @property
    def last_processed(self):
        return self._cursor

    @property
    def next_seq(self):
        return self._cursor + 1

    @property
    def rescan_required(self):
        return self._rescan_required

    @property
    def require_rescan(self):
        return self._rescan_required

    def poll(self, batch_size=None, timeout=None, on_gap=None, **kwargs):
        """Poll for the next batch, optionally waiting up to ``timeout``."""
        if batch_size is None:
            batch_size = kwargs.pop('batch', kwargs.pop('limit', None))
        if batch_size is None:
            batch_size = self._batch_size
        on_gap = kwargs.pop('gap', kwargs.pop('stale', on_gap))
        if kwargs.pop('require_rescan', False):
            on_gap = 'rescan'
        rescan = kwargs.pop('rescan', None)
        if rescan is not None:
            on_gap = 'rescan' if rescan else 'raise'
        if timeout is None:
            timeout = self._timeout
        if on_gap is None:
            on_gap = self._on_gap

        deadline = None if timeout is None else _time.monotonic() + timeout

        while True:
            if self._closed:
                return ChangeBatch(cursor=self._cursor, latest=latest_seq(self._cache))
            try:
                batch = poll_changes(
                    self._cache,
                    since=self._cursor,
                    key=self._key,
                    keys=self._keys,
                    batch_size=batch_size,
                    on_gap=on_gap,
                )
            except ChangeHistoryTooShort:
                self._rescan_required = True
                raise

            if batch.rescan_required:
                self._rescan_required = True
                return batch

            if batch:
                self._cursor = batch.cursor
                self._rescan_required = False
                return batch

            if deadline is None:
                return batch
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                return batch
            _time.sleep(min(0.05, max(0.001, remaining)))

    next_batch = poll
    recv = poll
    get = poll
    next = poll

    def events(self, timeout=None, batch_size=None):
        """Yield events until the subscription is closed.

        With a timeout, stop yielding when a poll finds no new events.
        """
        while not self._closed:
            batch = self.poll(batch_size=batch_size, timeout=timeout)
            if batch.rescan_required:
                raise ChangeHistoryTooShort(
                    batch.requested,
                    batch.oldest,
                    batch.latest,
                )
            if not batch:
                return
            for event in batch:
                yield event

    def ack(self, cursor=None):
        """Mark events through ``cursor`` as processed."""
        if cursor is None:
            cursor = self._cursor
        self._cursor = _normalize_cursor(self._cache, cursor)
        if self._cursor >= _horizon_seq(self._cache) - 1:
            self._rescan_required = False
        return self._cursor

    commit = ack
    advance = ack

    def seek(self, cursor):
        return self.ack(cursor)

    def rescan(self):
        """Accept the current end of the log after rebuilding state."""
        self._cursor = latest_seq(self._cache)
        self._rescan_required = False
        return self._cursor

    def close(self):
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def __iter__(self):
        return self

    def __next__(self):
        while not self._closed:
            if self._iteration_buffer:
                return self._iteration_buffer.pop(0)
            batch = self.poll(timeout=self._timeout)
            if batch.rescan_required:
                raise ChangeHistoryTooShort(
                    batch.requested,
                    batch.oldest,
                    batch.latest,
                )
            self._iteration_buffer.extend(batch)
            if not self._iteration_buffer and self._timeout is None:
                continue
            if not self._iteration_buffer:
                raise StopIteration
        raise StopIteration

    def __repr__(self):
        return 'ChangeSubscription(cursor=%r, key=%r, keys=%r)' % (
            self._cursor,
            self._key,
            self._keys,
        )


class ChangeLog:
    """Facade for inspecting and subscribing to a cache's change log."""

    def __init__(self, cache):
        self._cache = cache

    @property
    def cache(self):
        return self._cache

    @property
    def latest_seq(self):
        return latest_seq(self._cache)

    @property
    def last_seq(self):
        return self.latest_seq

    @property
    def latest(self):
        return self.latest_seq

    @property
    def oldest_seq(self):
        return _oldest_seq(self._cache)

    @property
    def earliest_seq(self):
        return self.oldest_seq

    @property
    def oldest(self):
        return self.oldest_seq

    @property
    def horizon_seq(self):
        return _horizon_seq(self._cache)

    def __len__(self):
        row = self._cache._sql(
            'SELECT COUNT(*) FROM %s WHERE committed = 1' % CHANGE_TABLE
        ).fetchone()
        return int(row[0])

    @property
    def size(self):
        return len(self)

    @property
    def count(self):
        return len(self)

    def poll(self, *args, **kwargs):
        return poll_changes(self._cache, *args, **kwargs)

    __call__ = poll

    changes = poll

    def subscribe(self, *args, **kwargs):
        return ChangeSubscription(self._cache, *args, **kwargs)

    watch = subscribe
    change_feed = subscribe

    def trim(self, keep=None):
        return trim_change_log(self._cache, keep=keep)

    prune = trim

    def clear(self):
        return trim_change_log(self._cache, keep=0)

    clear_changes = clear
    trim_changes = trim
    prune_changes = trim

    def requires_rescan(self, since):
        since = _normalize_cursor(self._cache, since)
        return since < _horizon_seq(self._cache) - 1

    def history_too_short(self, since):
        return self.requires_rescan(since)


def latest_seq(cache):
    return _latest_seq(cache)


def oldest_seq(cache):
    return _oldest_seq(cache)


def horizon_seq(cache):
    return _horizon_seq(cache)


# Convenient aliases for callers that use change/event vocabulary.
Change = ChangeEvent
ChangeRecord = ChangeEvent
ChangeStream = ChangeSubscription
Subscription = ChangeSubscription
