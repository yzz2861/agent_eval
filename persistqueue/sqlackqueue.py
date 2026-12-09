import logging
import sqlite3
import time as _time
import threading
import uuid
import warnings
from typing import Any, Dict, Optional, Tuple

from . import sqlbase
from .exceptions import Empty, StaleTokenError

sqlite3.enable_callback_tracebacks(True)
log = logging.getLogger(__name__)

# 10 seconds interval for `wait` of event
TICK_FOR_WAIT = 10


class AckStatus:
    inited = '0'
    ready = '1'
    unack = '2'
    acked = '5'
    ack_failed = '9'


class SQLiteAckQueue(sqlbase.SQLiteBase):
    """SQLite3 based FIFO queue with ack support.

    Claimed (unack) tasks are protected by a lease: every claim records
    the owner, an expiry time and a unique token.  A task whose lease is
    missing or expired is considered orphaned and may be reclaimed by any
    consumer, while tasks held by a live consumer are left untouched.
    A late submission carrying an old claim token is rejected with
    'StaleTokenError'.
    """
    _TABLE_NAME = 'ack_queue'
    _KEY_COLUMN = '_id'  # the name of the key column, used in DB CRUD
    _MAX_ACKED_LENGTH = 1000  # deprecated
    # Default lease duration, in seconds, for claimed tasks.
    DEFAULT_LEASE_SECONDS = 60.0
    # Columns tracking claims; existing databases are migrated on open.
    _LEASE_COLUMNS = (
        ('lease_owner', 'TEXT'),
        ('lease_expires', 'FLOAT'),
        ('lease_token', 'TEXT'),
    )
    # SQL to create a table
    _SQL_CREATE = (
        'CREATE TABLE IF NOT EXISTS {table_name} ('
        '{key_column} INTEGER PRIMARY KEY AUTOINCREMENT, '
        'data BLOB, timestamp FLOAT, status INTEGER, '
        'lease_owner TEXT, lease_expires FLOAT, lease_token TEXT)'
    )
    # SQL to insert a record
    _SQL_INSERT = (
        'INSERT INTO {table_name} (data, timestamp, status)'
        ' VALUES (?, ?, %s)' % AckStatus.inited
    )
    # Rows that may be (re)claimed: not yet handed out, or claimed by an
    # owner whose lease is missing or has expired.
    _SQL_CLAIMABLE = (
        '(status < {unack} OR (status = {unack} AND '
        '(lease_expires IS NULL OR lease_expires <= {{lease_now}})))'
    ).format(unack=AckStatus.unack)
    # SQL to select a record
    _SQL_SELECT_ID = (
        'SELECT {key_column}, data, timestamp, status FROM {table_name} WHERE'
        ' {key_column} = {rowid} AND ' + _SQL_CLAIMABLE
    )
    _SQL_SELECT = (
        'SELECT {key_column}, data, timestamp, status FROM {table_name} '
        'WHERE {key_column} > {rowid} AND ' + _SQL_CLAIMABLE + ' '
        'ORDER BY {key_column} ASC LIMIT 1'
    )
    # Atomically claim a row, only if it is still claimable.
    _SQL_CLAIM = (
        'UPDATE {table_name} SET status = {unack}, lease_owner = ?, '
        'lease_expires = ?, lease_token = ? '
        'WHERE {key_column} = ? AND (status < {unack} OR '
        '(status = {unack} AND '
        '(lease_expires IS NULL OR lease_expires <= ?)))'
    )
    # Finalize (ack/nack/ack_failed) a claim, only if the token matches.
    _SQL_FINALIZE = (
        'UPDATE {table_name} SET status = ?, lease_owner = NULL, '
        'lease_expires = NULL, lease_token = NULL '
        'WHERE {key_column} = ? AND status = {unack} AND lease_token IS ?'
    )
    # Resume orphaned claims only (missing or expired lease).
    _SQL_RESUME = (
        'UPDATE {table_name} SET status = {ready}, lease_owner = NULL, '
        'lease_expires = NULL, lease_token = NULL '
        'WHERE status = {unack} AND '
        '(lease_expires IS NULL OR lease_expires <= ?)'
    )
    # Release all claims owned by this instance (on clean close).
    _SQL_RELEASE = (
        'UPDATE {table_name} SET lease_owner = NULL, lease_expires = NULL, '
        'lease_token = NULL WHERE lease_owner = ? AND status = {unack}'
    )
    # Extend the lease of a claim, only if the token matches.
    _SQL_HEARTBEAT = (
        'UPDATE {table_name} SET lease_expires = ? '
        'WHERE {key_column} = ? AND status = {unack} AND lease_token IS ?'
    )
    _SQL_SELECT_WHERE = (
        'SELECT {key_column}, data, timestamp FROM {table_name}'
        ' WHERE {key_column} > {rowid} AND status < %s AND'
        ' {column} {op} ? ORDER BY {key_column} ASC'
        ' LIMIT 1 ' % AckStatus.unack
    )
    _SQL_UPDATE = 'UPDATE {table_name} SET data = ? WHERE {key_column} = ?'

    def __init__(self, path: str, auto_resume: bool = True,
                 lease_seconds: Optional[float] = DEFAULT_LEASE_SECONDS,
                 **kwargs):
        # Unique id of this queue instance, recorded on every claim.
        self._owner_id = uuid.uuid4().hex
        # Lease duration for claims; None disables lease expiry.
        self._lease_seconds = lease_seconds
        super(SQLiteAckQueue, self).__init__(path, **kwargs)
        if not self.auto_commit:
            warnings.warn("disable auto commit is not supported in ack queue")
            self.auto_commit = True
        self._unack_cache = {}
        self._lease_tokens = {}
        if auto_resume:
            self.resume_unack_tasks()

    def resume_unack_tasks(self) -> int:
        """Resume orphaned claims so they can be handed out again.

        Only claims whose lease is missing (legacy rows) or expired are
        resumed; tasks claimed by a live consumer keep their claim and
        already acked tasks are never touched, no matter how often this
        runs.  Returns the number of resumed tasks.
        """
        sql = self._SQL_RESUME.format(
            table_name=self._table_name,
            ready=AckStatus.ready,
            unack=AckStatus.unack,
        )
        with self.tran_lock:
            with self._putter as tran:
                resumed = tran.execute(sql, (_time.time(),)).rowcount
        if resumed:
            log.info("resume %d orphaned unack tasks", resumed)
            self.put_event.set()
        self.total = self._count()
        return resumed

    def put(self, item: Any) -> Optional[int]:
        obj = self._serializer.dumps(item)
        _id = self._insert_into(obj, _time.time())
        self.total += 1
        self.put_event.set()
        return _id

    def _init(self) -> None:
        super(SQLiteAckQueue, self)._init()
        self.action_lock = threading.Lock()
        self._migrate_lease_schema()
        self.total = self._count()

    def _migrate_lease_schema(self) -> None:
        rows = self._getter.execute(
            'PRAGMA table_info({})'.format(self._table_name)
        ).fetchall()
        existing = set(row[1] for row in rows)
        with self.tran_lock:
            with self._putter as tran:
                for column, decl in self._LEASE_COLUMNS:
                    if column not in existing:
                        tran.execute(
                            'ALTER TABLE {} ADD COLUMN {} {}'.format(
                                self._table_name, column, decl))
                index = 'idx_{}_{}_lease'.format(self._TABLE_NAME, self.name)
                tran.execute(
                    'CREATE INDEX IF NOT EXISTS "{}" ON {} '
                    '(status, lease_expires)'.format(
                        index, self._table_name))

    def _lease_expiry(self, now: float) -> float:
        if self._lease_seconds is None:
            return float('inf')
        return now + self._lease_seconds

    def _sql_select(self, rowid) -> str:
        return self._SQL_SELECT.format(
            table_name=self._table_name,
            key_column=self._key_column,
            rowid=rowid,
            lease_now=repr(_time.time()),
        )

    def _sql_select_id(self, rowid) -> str:
        return self._SQL_SELECT_ID.format(
            table_name=self._table_name,
            key_column=self._key_column,
            rowid=rowid,
            lease_now=repr(_time.time()),
        )

    def _claim(self, rowid: int, token: str) -> bool:
        now = _time.time()
        sql = self._SQL_CLAIM.format(
            table_name=self._table_name,
            key_column=self._key_column,
            unack=AckStatus.unack,
        )
        with self.tran_lock:
            with self._putter as tran:
                cur = tran.execute(
                    sql, (self._owner_id, self._lease_expiry(now), token,
                          rowid, now))
        return cur.rowcount == 1

    def _finalize_claim(self, rowid: int, status: str,
                        token: Optional[str]) -> bool:
        sql = self._SQL_FINALIZE.format(
            table_name=self._table_name,
            key_column=self._key_column,
            unack=AckStatus.unack,
        )
        with self.tran_lock:
            with self._putter as tran:
                cur = tran.execute(sql, (status, rowid, token))
        return cur.rowcount == 1

    def _token_for(self, _id: int, token: Optional[str]) -> Optional[str]:
        if token is not None:
            return token
        return self._lease_tokens.get(_id)

    def close(self) -> None:
        """Release owned claims, then close the sqlite connections.

        Releasing marks the claims of this instance as orphaned (their
        status stays unack) so a standby or restarted consumer can take
        them over immediately instead of waiting for the lease to expire.
        """
        self._release_claims()
        super(SQLiteAckQueue, self).close()

    def _release_claims(self) -> None:
        putter = getattr(self, '_putter', None)
        owner = getattr(self, '_owner_id', None)
        if putter is None or owner is None:
            return
        try:
            sql = self._SQL_RELEASE.format(
                table_name=self._table_name, unack=AckStatus.unack)
            with self.tran_lock:
                with putter as tran:
                    tran.execute(sql, (owner,))
        except Exception as ex:  # best effort during shutdown/GC
            log.debug("failed to release claims on close: %s", ex)

    def _count(self) -> int:
        sql = 'SELECT COUNT({}) FROM {} WHERE status < ?'.format(
            self._key_column, self._table_name
        )
        row = self._getter.execute(sql, (AckStatus.unack,)).fetchone()
        return row[0] if row else 0

    def _ack_count_via_status(self, status: str) -> int:
        sql = 'SELECT COUNT({}) FROM {} WHERE status = ?'.format(
            self._key_column, self._table_name
        )
        row = self._getter.execute(sql, (status,)).fetchone()
        return row[0] if row else 0

    def unack_count(self) -> int:
        return self._ack_count_via_status(AckStatus.unack)

    def acked_count(self) -> int:
        return self._ack_count_via_status(AckStatus.acked)

    def ready_count(self) -> int:
        return self._ack_count_via_status(AckStatus.ready)

    def ack_failed_count(self) -> int:
        return self._ack_count_via_status(AckStatus.ack_failed)

    @sqlbase.with_conditional_transaction
    def clear_acked_data(
        self, max_delete: int = 1000, keep_latest: int = 1000,
        clear_ack_failed: bool = False
    ) -> None:
        acked_clear_all = ''
        acked_to_delete = ''
        acked_to_keep = ''
        if self._MAX_ACKED_LENGTH != 1000 and not max_delete:
            # Added for backward compatibility for
            # those that set the _MAX_ACKED_LENGTH
            print(
                "_MAX_ACKED_LENGTH has been deprecated.  "
                "Use clear_acked_data(keep_latest=1000, max_delete=1000)"
            )
            keep_latest = self._MAX_ACKED_LENGTH
        if clear_ack_failed:
            acked_clear_all = 'OR status = %s' % AckStatus.ack_failed
        if max_delete and max_delete > 0:
            acked_to_delete = 'LIMIT %d' % max_delete
        if keep_latest and keep_latest > 0:
            acked_to_keep = 'OFFSET %d' % keep_latest
        sql = """DELETE FROM {table_name}
            WHERE {key_column} IN (
                SELECT _id FROM {table_name}
                WHERE status = ? {clear_ack_failed}
                ORDER BY {key_column}
                DESC {acked_to_delete} {acked_to_keep}
            )""".format(
            table_name=self._table_name,
            key_column=self._key_column,
            acked_to_delete=acked_to_delete,
            acked_to_keep=acked_to_keep,
            clear_ack_failed=acked_clear_all,
        )
        return sql, AckStatus.acked

    def _pop(self, rowid: Optional[int] = None, next_in_order: bool = False,
             raw: bool = False) -> Optional[Dict[str, Any]]:
        with self.action_lock:
            row = self._select(next_in_order=next_in_order, rowid=rowid)
            while row and row[0] is not None:
                token = uuid.uuid4().hex
                if self._claim(row[0], token):
                    item = self._serializer.loads(row[1])
                    self._unack_cache[row[0]] = item
                    self._lease_tokens[row[0]] = token
                    self.total -= 1
                    if raw:
                        return {
                            'pqid': row[0],
                            'data': item,
                            'timestamp': row[2],
                            'token': token,
                        }
                    else:
                        return item
                # Lost the race to another consumer; try the next row.
                row = self._select(next_in_order=next_in_order, rowid=rowid)
            return None

    def _find_item_id(self, item: Any, search: bool = True) -> Optional[int]:
        if item is None:
            return None
        elif isinstance(item, dict) and "pqid" in item:
            return item.get("pqid")
        elif search:
            for key, value in self._unack_cache.items():
                if value is item:
                    return key
        elif isinstance(item, int) or (
            isinstance(item, str) and item.isnumeric()
        ):
            return int(item)
        log.warning("Item id not Interger and can't find item in unack cache.")
        return None

    def _check_id(self, item: Any, id: Optional[int]) -> Tuple[Any, bool]:
        if id is not None and item is not None:
            raise ValueError("Specify an id or an item, not both.")
        elif id is None and item is None:
            raise ValueError("Specify an id or an item.")
        elif id is not None:
            search = False
            item = id
        else:
            search = True
        return item, search

    def ack(self, item: Any = None, id: Optional[int] = None,
            token: Optional[str] = None) -> Optional[int]:
        item, search = self._check_id(item, id)
        with self.action_lock:
            _id = self._find_item_id(item, search)
            if _id is None:
                return None
            if not self._finalize_claim(
                    _id, AckStatus.acked, self._token_for(_id, token)):
                raise StaleTokenError(
                    "ack rejected: claim for task %s is no longer valid "
                    "(lease lost or task already finalized)" % _id)
            self._unack_cache.pop(_id, None)
            self._lease_tokens.pop(_id, None)
        return _id

    def ack_failed(self, item: Any = None, id: Optional[int] = None,
                   token: Optional[str] = None) -> Optional[int]:
        item, search = self._check_id(item, id)
        with self.action_lock:
            _id = self._find_item_id(item, search)
            if _id is None:
                return None
            if not self._finalize_claim(
                    _id, AckStatus.ack_failed, self._token_for(_id, token)):
                raise StaleTokenError(
                    "ack_failed rejected: claim for task %s is no longer "
                    "valid (lease lost or task already finalized)" % _id)
            self._unack_cache.pop(_id, None)
            self._lease_tokens.pop(_id, None)
        return _id

    def nack(self, item: Any = None, id: Optional[int] = None,
             token: Optional[str] = None) -> Optional[int]:
        item, search = self._check_id(item, id)
        with self.action_lock:
            _id = self._find_item_id(item, search)
            if _id is None:
                return None
            if not self._finalize_claim(
                    _id, AckStatus.ready, self._token_for(_id, token)):
                raise StaleTokenError(
                    "nack rejected: claim for task %s is no longer valid "
                    "(lease lost or task already finalized)" % _id)
            self._unack_cache.pop(_id, None)
            self._lease_tokens.pop(_id, None)
            self.total += 1
        return _id

    def heartbeat(self, item: Any = None, id: Optional[int] = None,
                  token: Optional[str] = None) -> Optional[int]:
        """Renew the lease of a claimed task.

        Raises 'StaleTokenError' if the claim is no longer valid.
        Returns the task id on success, 'None' for unknown items.
        """
        item, search = self._check_id(item, id)
        with self.action_lock:
            _id = self._find_item_id(item, search)
            if _id is None:
                return None
            now = _time.time()
            sql = self._SQL_HEARTBEAT.format(
                table_name=self._table_name,
                key_column=self._key_column,
                unack=AckStatus.unack,
            )
            with self.tran_lock:
                with self._putter as tran:
                    cur = tran.execute(
                        sql, (self._lease_expiry(now), _id,
                              self._token_for(_id, token)))
            if cur.rowcount != 1:
                raise StaleTokenError(
                    "heartbeat rejected: claim for task %s is no longer "
                    "valid (lease lost or task already finalized)" % _id)
        return _id

    def update(self, item: Any, id: Optional[int] = None) -> Optional[int]:
        _id = None
        if isinstance(item, dict) and "pqid" in item:
            _id = item.get("pqid")
            item = item.get("data")
        if id is not None:
            _id = id
        if _id is None:
            raise ValueError("Provide an id or raw item")
        obj = self._serializer.dumps(item)
        self._update(_id, obj)
        return _id

    def get(
            self, block: bool = True, timeout: Optional[float] = None,
            id: Optional[int] = None, next_in_order: bool = False,
            raw: bool = False) -> Any:
        rowid = self._find_item_id(id, search=False)
        if rowid is None and next_in_order:
            raise ValueError(
                "'next_in_order' requires the preceding 'id' be specified."
            )
        if next_in_order and not isinstance(next_in_order, bool):
            raise ValueError("'next_in_order' must be a boolean (True/False)")
        if not block:
            serialized = self._pop(
                next_in_order=next_in_order, raw=raw, rowid=rowid
            )
            if serialized is None:
                raise Empty
        elif timeout is None:
            # block until a put event.
            serialized = self._pop(
                next_in_order=next_in_order, raw=raw, rowid=rowid
            )
            while serialized is None:
                self.put_event.clear()
                self.put_event.wait(TICK_FOR_WAIT)
                serialized = self._pop(
                    next_in_order=next_in_order, raw=raw, rowid=rowid
                )
        elif timeout < 0:
            raise ValueError("'timeout' must be a non-negative number")
        else:
            # block until the timeout reached
            endtime = _time.time() + timeout
            serialized = self._pop(
                next_in_order=next_in_order, raw=raw, rowid=rowid
            )
            while serialized is None:
                self.put_event.clear()
                remaining = endtime - _time.time()
                if remaining <= 0.0:
                    raise Empty
                self.put_event.wait(
                    TICK_FOR_WAIT if TICK_FOR_WAIT < remaining else remaining
                )
                serialized = self._pop(
                    next_in_order=next_in_order, raw=raw, rowid=rowid
                )
        return serialized

    def task_done(self) -> None:
        """Persist the current state if auto_commit=False."""
        if not self.auto_commit:
            self._task_done()

    def queue(self) -> Any:
        rows = self._sql_queue()
        datarows = []
        for row in rows:
            item = {
                'id': row[0],
                'data': self._serializer.loads(row[1]),
                'timestamp': row[2],
                'status': row[3],
            }
            datarows.append(item)
        return datarows

    @property
    def size(self) -> int:
        return self.total

    def qsize(self) -> int:
        return max(0, self.size)

    def active_size(self) -> int:
        return max(0, self.size + len(self._unack_cache))

    def empty(self) -> bool:
        return self.size == 0

    def full(self) -> bool:
        return False

    def __len__(self) -> int:
        return self.size


FIFOSQLiteAckQueue = SQLiteAckQueue


class FILOSQLiteAckQueue(SQLiteAckQueue):
    """SQLite3 based FILO queue with ack support."""
    _TABLE_NAME = 'ack_filo_queue'
    # SQL to select a record
    _SQL_SELECT = (
        'SELECT {key_column}, data, timestamp, status FROM {table_name} '
        'WHERE {key_column} < {rowid} AND ' +
        SQLiteAckQueue._SQL_CLAIMABLE + ' '
        'ORDER BY {key_column} DESC LIMIT 1'
    )


class UniqueAckQ(SQLiteAckQueue):
    _TABLE_NAME = 'ack_unique_queue'
    _SQL_CREATE = (
        'CREATE TABLE IF NOT EXISTS {table_name} ('
        '{key_column} INTEGER PRIMARY KEY AUTOINCREMENT, '
        'data BLOB, timestamp FLOAT, status INTEGER, '
        'lease_owner TEXT, lease_expires FLOAT, lease_token TEXT, '
        'UNIQUE (data))'
    )

    def put(self, item: Any) -> Optional[int]:
        obj = self._serializer.dumps(item, sort_keys=True)
        _id = None
        try:
            _id = self._insert_into(obj, _time.time())
        except sqlite3.IntegrityError:
            pass
        else:
            self.total += 1
            self.put_event.set()
        return _id
