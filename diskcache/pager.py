"""Diagnostic paged scans across sharded fanout caches.

The scanner never holds a global lock. Every page is assembled with short,
per-shard read queries while background processes may keep appending and
deleting rows. Each shard maintains a monotonically increasing write epoch
so a saved cursor can distinguish three situations on resume:

* the shard was not written since the previous page (still referenceable);
* the shard received writes but kept its identity (per-key revalidation);
* the shard was reset or replaced (its previous page is stale).

"""

import base64
import heapq
import json
import sqlite3


class _HeapKey:
    """Comparable wrapper matching SQLite ORDER BY type ordering.

    SQLite's observed sort order is INTEGER/REAL before TEXT before BLOB.
    Python cannot compare instances of those types directly, so normalize the
    ordering here while keeping the serialized key for tie breaking.

    """

    __slots__ = ('kind', 'key', 'raw', 'index', 'identity')

    def __init__(self, key, raw, index, identity):
        if isinstance(key, (bytes, sqlite3.Binary)):
            kind = 2
        elif isinstance(key, (int, float)):
            kind = 0
        else:
            kind = 1
        self.kind = kind
        self.key = key
        self.raw = raw
        self.index = index
        self.identity = identity

    def _token(self):
        if self.kind == 2:
            return bytes(self.key)
        return self.key

    def __lt__(self, other):
        left = (self.kind, self._token(), self.raw, self.index)
        right = (other.kind, other._token(), other.raw, other.index)
        return left < right


class ScanRecord(tuple):
    """One row emitted by a diagnostic page scan.

    The tuple fields are ``(shard, key, rowid, store_time, state)``. On the
    first page every record is ``'current'``. On later pages the ``state`` is
    one of:

    * ``'current'``: freshly read and consistent with the saved cursor;
    * ``'changed'``: the same business key was overwritten since the prior
      page, so earlier page references are no longer valid;
    * ``'missing'``: the key was deleted (or the shard was reset) since the
      prior page.

    """

    __slots__ = ()

    def __new__(cls, shard, key, rowid, store_time, state):
        return tuple.__new__(cls, (shard, key, rowid, store_time, state))

    @property
    def shard(self):
        """Zero based index of the shard containing the row."""
        return self[0]

    @property
    def key(self):
        """Decoded business key."""
        return self[1]

    @property
    def rowid(self):
        """SQLite rowid at scan time."""
        return self[2]

    @property
    def store_time(self):
        """Last write timestamp of the row at scan time."""
        return self[3]

    @property
    def state(self):
        """Consistency state relative to the previous page."""
        return self[4]


class ScanPage(tuple):
    """Result of one diagnostic page scan.

    Fields: ``records``, ``cursor``, ``shards``, ``revalidated``,
    ``reset_shards``, and ``done``. The cursor is a JSON string that may be
    persisted and passed back to :func:`scan_page` after the process exits.

    """

    __slots__ = ()

    def __new__(cls, records, cursor, shards, revalidated, reset_shards, done):
        return tuple.__new__(
            cls, (records, cursor, shards, revalidated, reset_shards, done)
        )

    @property
    def records(self):
        """List of :class:`ScanRecord` on this page."""
        return self[0]

    @property
    def cursor(self):
        """Opaque JSON cursor for resuming the scan."""
        return self[1]

    @property
    def shards(self):
        """Mapping of shard index to its scan status dict."""
        return self[2]

    @property
    def revalidated(self):
        """Mapping of business key to ``'changed'`` or ``'missing'``."""
        return self[3]

    @property
    def reset_shards(self):
        """Tuple of shard indices that were reset since the prior page."""
        return self[4]

    @property
    def done(self):
        """True when every shard reports no further matching rows."""
        return self[5]


def _encode_key(key):
    if isinstance(key, (bytes, sqlite3.Binary)):
        return {'b': base64.b64encode(bytes(key)).decode('ascii')}
    return key


def _decode_key(payload):
    if isinstance(payload, dict) and 'b' in payload:
        return sqlite3.Binary(base64.b64decode(payload['b']))
    return payload


def _encode_record(key, raw, rowid, store_time):
    return {
        'key': _encode_key(key),
        'raw': raw,
        'rowid': rowid,
        'store_time': store_time,
    }


def _decode_record(item):
    return (
        _decode_key(item['key']),
        item['raw'],
        item['rowid'],
        item['store_time'],
    )


def _classify_shard(previous, current):
    """Compare saved scan state with the shard's current fingerprint."""
    epoch, max_rowid = current

    if previous is None:
        return 'unknown', epoch, max_rowid

    old_epoch = previous['epoch']
    old_max_rowid = previous['max_rowid']

    if epoch == old_epoch and max_rowid == old_max_rowid:
        return 'stable', epoch, max_rowid

    # Recreated databases restart their rowids and write epoch near zero
    # even though an earlier cursor observed larger values.
    if epoch < old_epoch or (
        epoch == old_epoch and max_rowid < old_max_rowid
    ):
        return 'reset', epoch, max_rowid

    return 'modified', epoch, max_rowid


def _load_cursor(cursor):
    if cursor is None:
        return None
    payload = json.loads(cursor)
    payload['positions'] = {
        int(index): position
        for index, position in payload.get('positions', {}).items()
    }
    payload['states'] = {
        int(index): state
        for index, state in payload.get('states', {}).items()
    }
    payload['checkpoints'] = {
        int(index): [_decode_record(item) for item in records]
        for index, records in payload.get('checkpoints', {}).items()
    }
    return payload


def scan_page(cache, tag, limit=100, cursor=None, update_epoch=None):
    """Scan one globally ordered page of rows matching `tag`.

    Rows are ordered by ``(tag, business key)`` across all shards. Each shard
    is queried independently with a keyset position, so concurrent writers
    are never frozen with a global transaction.

    The returned cursor captures every shard's keyset position, write epoch,
    and maximum rowid plus every record emitted on the previous page. On
    resume, modified shards are revalidated key by key while reset shards
    are reported explicitly.

    :param FanoutCache cache: sharded cache to scan
    :param tag: tag identifying rows; None scans untagged rows
    :param int limit: maximum number of records on the page
    :param str cursor: opaque cursor returned by an earlier call, or None
    :param update_epoch: optional update boundary. Either a mapping of shard
        index to baseline epoch (as returned by
        :meth:`FanoutCache.scan_epochs`) or a single integer applied to every
        shard. Shards whose epoch is at or below their baseline are reported
        ``'pre-update'`` and later epochs as ``'post-update'``. The baseline
        is stored in the cursor so resumed pages keep the same boundary.
    :return: :class:`ScanPage`

    """
    saved = _load_cursor(cursor)
    shard_count = cache._count
    shards = cache._shards

    if saved is None:
        positions = {index: None for index in range(shard_count)}
        states = {}
        previous_checkpoints = {
            index: [] for index in range(shard_count)
        }
        baseline = {}
    else:
        if saved.get('tag') != tag:
            raise ValueError('cursor tag does not match scan tag')
        positions = saved['positions']
        states = saved['states']
        previous_checkpoints = saved['checkpoints']
        baseline = {
            int(index): epoch
            for index, epoch in saved.get('baseline', {}).items()
        }

    if update_epoch is not None:
        if isinstance(update_epoch, dict):
            baseline = {
                int(index): epoch for index, epoch in update_epoch.items()
            }
        else:
            baseline = {
                index: update_epoch for index in range(shard_count)
            }

    active_positions = dict(positions)

    statuses = {}
    revalidated = {}
    reset_shards = []

    # Refresh each shard fingerprint. Detect resets first because a recreated
    # shard cannot answer per-key version questions about its old rows.

    for index, shard in enumerate(shards):
        current = shard.scan_state()
        state, epoch, max_rowid = _classify_shard(states.get(index), current)

        if not baseline:
            phase = 'unmarked'
        elif epoch <= baseline[index]:
            phase = 'pre-update'
        else:
            phase = 'post-update'

        statuses[index] = {
            'state': state,
            'phase': phase,
            'epoch': epoch,
            'max_rowid': max_rowid,
        }

        if state == 'reset':
            reset_shards.append(index)
            # The old keyset no longer exists; restart this shard from its
            # first matching row instead of skipping past the new data.
            active_positions[index] = None

    # Revalidate every record emitted on the previous page. A shard that kept
    # its identity answers point lookups; a reset shard invalidates all keys.

    for index, records in previous_checkpoints.items():
        status = statuses[index]['state']

        if not records or status == 'stable':
            continue

        if status == 'reset':
            for key, raw, _rowid, _store_time in records:
                revalidated[shards[index].disk.get(key, raw)] = 'missing'
            continue

        if status != 'modified':
            continue

        versions = shards[index].scan_versions(records)

        identities = {
            (record[0], record[1]): (record[2], record[3])
            for record in records
        }

        for (key, raw), current in versions.items():
            business_key = shards[index].disk.get(key, raw)
            rowid, store_time = identities[(key, raw)]

            if current is None:
                revalidated[business_key] = 'missing'
            elif current[0] != rowid or current[1] != store_time:
                revalidated[business_key] = 'changed'

    # Build one globally ordered page with a k-way merge of shard streams.

    heap = []
    buffers = {}
    stream_cursors = {}
    new_positions = {}
    new_checkpoints = {index: [] for index in range(shard_count)}
    emitted = []
    exhausted = set()

    def refill(index):
        last_key, last_raw = stream_cursors.get(index, (None, None))

        rows = shards[index].scan_page(
            tag, last_key, last_raw, limit=limit
        )
        buffers[index] = list(rows)

        if not rows:
            exhausted.add(index)
        else:
            exhausted.discard(index)
            stream_cursors[index] = (rows[-1][0], rows[-1][1])

    for index, position in active_positions.items():
        if position is not None:
            stream_cursors[index] = (
                _decode_key(position['key']),
                position['raw'],
            )

    for index in range(shard_count):
        refill(index)
        rows = buffers[index]

        if rows:
            key, raw, rowid, store_time = rows[0]
            heapq.heappush(
                heap, _HeapKey(key, raw, index, (rowid, store_time))
            )

    while heap and len(emitted) < limit:
        entry = heapq.heappop(heap)
        key, raw, index, identity = (
            entry.key,
            entry.raw,
            entry.index,
            entry.identity,
        )
        rowid, store_time = identity
        rows = buffers[index]
        rows.pop(0)

        business_key = shards[index].disk.get(key, raw)
        record_state = revalidated.get(business_key, 'current')
        emitted.append(
            ScanRecord(index, business_key, rowid, store_time, record_state)
        )
        position = _encode_record(key, raw, rowid, store_time)
        new_positions[index] = position
        new_checkpoints[index].append(position)

        if rows:
            next_key, next_raw, next_rowid, next_store_time = rows[0]
            heapq.heappush(
                heap,
                _HeapKey(
                    next_key,
                    next_raw,
                    index,
                    (next_rowid, next_store_time),
                ),
            )
        else:
            refill(index)
            rows = buffers[index]

            if rows:
                next_key, next_raw, next_rowid, next_store_time = rows[0]
                heapq.heappush(
                    heap,
                    _HeapKey(
                        next_key,
                        next_raw,
                        index,
                        (next_rowid, next_store_time),
                    ),
                )

    # Positions only advance; shards that did not emit keep their old one.

    merged_positions = dict(active_positions)
    merged_positions.update(new_positions)

    next_cursor = json.dumps(
        {
            'version': 1,
            'tag': tag,
            'limit': limit,
            'positions': {
                str(index): position
                for index, position in merged_positions.items()
            },
            'states': {
                str(index): statuses[index]
                for index in range(shard_count)
            },
            'checkpoints': {
                str(index): records
                for index, records in new_checkpoints.items()
            },
            'baseline': {
                str(index): epoch for index, epoch in baseline.items()
            },
        },
        separators=(',', ':'),
        sort_keys=True,
    )

    done = len(exhausted) == shard_count and not heap

    return ScanPage(
        records=emitted,
        cursor=next_cursor,
        shards=statuses,
        revalidated=revalidated,
        reset_shards=tuple(reset_shards),
        done=done,
    )
