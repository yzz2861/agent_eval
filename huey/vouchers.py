"""
SQLite-backed run-vouchers for Huey task groups.

A *run voucher* is a durable admission ticket issued for a task group during
a freeze/handover window.  Configuring a group with ``quota=N`` issues exactly
``N`` vouchers, and every time a consumer releases a not-started candidate
from the queue the candidate atomically claims one voucher.  Once the vouchers
are exhausted, further candidates are reported as waiting (or parked as
retry-wait schedule records), so the group can never exceed the agreed number
of releases.

The implementation is deliberately split into:

* cursor-level SQL helpers (``claim_on_cursor`` ...) which can run inside an
  existing ``SqliteStorage`` transaction so that candidate removal and voucher
  claim are atomic;
* :class:`VoucherPool`, a standalone / storage-bound manager with durable
  policy, ticket and execution-ledger tables plus :meth:`VoucherPool.reconcile`;
* :class:`VoucherSqliteStorage`, a :class:`~huey.storage.SqliteStorage`
  subclass whose ``dequeue`` applies the gate atomically;
* :class:`VoucherHuey`, a :class:`~huey.api.SqliteHuey` wiring the gate,
  task-group resolution and execution signals together.

Retry consumption is explicit per group via ``retry_rule``:

* ``reuse`` (default) -- a retried task keeps the voucher bound to its stable
  task id; the logical order consumes one voucher regardless of attempts;
* ``consume`` -- every execution attempt claims (and burns) a fresh voucher.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from huey.exceptions import HueyException
from huey.api import SqliteHuey
from huey.storage import SqliteStorage

logger = logging.getLogger('huey.vouchers')

RULE_REUSE = 'reuse'
RULE_CONSUME = 'consume'
RETRY_RULES = (RULE_REUSE, RULE_CONSUME)

STATE_AVAILABLE = 'available'
STATE_GRANTED = 'granted'
STATE_USED = 'used'
STATE_REFUNDED = 'refunded'

RUN_ADMITTED = 'admitted'
RUN_STARTED = 'started'
RUN_SUCCEEDED = 'succeeded'
RUN_FAILED = 'failed'
RUN_RETRYING = 'retrying'
RUN_INTERRUPTED = 'interrupted'

#: A claim that could not be served because the group has no free voucher.
REASON_EXHAUSTED = 'exhausted'
#: A claim lost the atomic race for the last voucher.
REASON_CONTENTION = 'contention'
#: The group is not configured for voucher gating.
REASON_UNCONFIGURED = 'unconfigured'
#: The current time is outside the configured freeze window.
REASON_OUTSIDE_FREEZE = 'outside_freeze'

TABLE_POLICY = 'voucher_group'
TABLE_TICKET = 'voucher_ticket'
TABLE_RUN = 'voucher_run'
TABLE_WAIT = 'voucher_wait'

VOUCHER_DDL = [
    """create table if not exists voucher_group (
        group_key text not null primary key,
        quota integer not null,
        freeze_start real,
        freeze_end real,
        retry_rule text not null default 'reuse',
        retry_wait real not null default 0.05,
        enabled integer not null default 1,
        epoch text not null default '',
        created_at real not null,
        updated_at real not null
    )""",
    """create table if not exists voucher_ticket (
        id integer not null primary key autoincrement,
        group_key text not null,
        seq integer not null,
        state text not null default 'available',
        task_id text,
        attempt integer not null default 0,
        run_id integer,
        created_at real not null,
        granted_at real,
        used_at real,
        unique (group_key, seq)
    )""",
    'create index if not exists voucher_ticket_group_state '
    'on voucher_ticket (group_key, state)',
    'create index if not exists voucher_ticket_task '
    'on voucher_ticket (group_key, task_id)',
    """create table if not exists voucher_run (
        id integer not null primary key autoincrement,
        group_key text not null,
        task_id text not null,
        attempt integer not null default 0,
        voucher_id integer,
        state text not null,
        error text,
        created_at real not null,
        started_at real,
        finished_at real
    )""",
    'create index if not exists voucher_run_group_task '
    'on voucher_run (group_key, task_id, id)',
    """create table if not exists voucher_wait (
        id integer not null primary key autoincrement,
        group_key text not null,
        task_id text,
        reason text not null,
        retry_after real not null,
        created_at real not null
    )""",
    'create index if not exists voucher_wait_group '
    'on voucher_wait (group_key, id)',
]


class VoucherError(HueyException):
    """Base class for run-voucher configuration and accounting errors."""


class VoucherWait(VoucherError):
    """No voucher is currently available; the operation should retry after
    ``retry_after`` seconds (the third contender sits in retry-wait)."""

    def __init__(self, group, retry_after=0.05, reason=REASON_EXHAUSTED,
                 task_id=None):
        self.group = group
        self.retry_after = float(retry_after)
        self.reason = reason
        self.task_id = task_id
        super(VoucherWait, self).__init__(group, retry_after, reason, task_id)

    def __str__(self):
        return ('voucher group %r is waiting (%s); retry in %.3fs' %
                (self.group, self.reason, self.retry_after))


class VoucherExhausted(VoucherWait):
    """All ``quota`` vouchers of an active freeze group have been released."""


class VoucherConfigurationError(VoucherError):
    """Invalid voucher policy configuration."""


@dataclass
class VoucherPolicy:
    """Durable configuration of the freeze-period voucher pool for a group."""

    group: str
    quota: int
    freeze_start: Optional[float] = None
    freeze_end: Optional[float] = None
    retry_rule: str = RULE_REUSE
    retry_wait: float = 0.05
    retry_consumes: Optional[bool] = None
    enabled: bool = True
    epoch: str = ''
    created_at: float = 0.0
    updated_at: float = 0.0

    def __post_init__(self):
        if self.retry_consumes is not None:
            self.retry_rule = (RULE_CONSUME if self.retry_consumes
                              else RULE_REUSE)
        if not isinstance(self.group, str) or not self.group:
            raise VoucherConfigurationError('voucher group must be a non-empty '
                                            'string')
        if int(self.quota) < 0:
            raise VoucherConfigurationError('quota must be >= 0')
        if self.retry_rule not in RETRY_RULES:
            raise VoucherConfigurationError(
                'retry_rule must be one of %s, got %r' %
                (RETRY_RULES, self.retry_rule))
        if self.retry_wait < 0:
            raise VoucherConfigurationError('retry_wait must be >= 0')

    @property
    def quota_value(self):
        return int(self.quota)

    def active(self, now=None):
        now = time.time() if now is None else now
        if not self.enabled:
            return False
        if self.freeze_start is not None and now < self.freeze_start:
            return False
        if self.freeze_end is not None and now >= self.freeze_end:
            return False
        return True

    def to_row(self):
        return (self.group, int(self.quota), self.freeze_start,
                self.freeze_end, self.retry_rule, float(self.retry_wait),
                1 if self.enabled else 0, self.epoch,
                self.created_at or time.time(), self.updated_at or time.time())

    @classmethod
    def from_row(cls, row):
        (group, quota, freeze_start, freeze_end, retry_rule, retry_wait,
         enabled, epoch, created_at, updated_at) = row
        return cls(group=group, quota=quota, freeze_start=freeze_start,
                   freeze_end=freeze_end, retry_rule=retry_rule,
                   retry_wait=retry_wait, enabled=bool(enabled), epoch=epoch,
                   created_at=created_at, updated_at=updated_at)


#: Alias for readers that prefer the freeze terminology.
FreezeConfig = VoucherPolicy


@dataclass
class Voucher:
    """One run voucher (a single ticket row in ``voucher_ticket``)."""

    id: int
    group: str
    seq: int
    state: str
    task_id: Optional[str] = None
    attempt: int = 0
    run_id: Optional[int] = None
    created_at: float = 0.0
    granted_at: Optional[float] = None
    used_at: Optional[float] = None


RunVoucher = Voucher


@dataclass
class ClaimResult:
    """Outcome of an atomic voucher claim.

    A granted result carries the bound :class:`Voucher`.  A blocked result has
    ``waiting=True`` and a ``retry_after`` hint; callers either poll again or
    raise :class:`VoucherWait`.
    """

    granted: bool
    group: str
    voucher: Optional[Voucher] = None
    task_id: Optional[str] = None
    attempt: int = 0
    reused: bool = False
    open_group: bool = False
    waiting: bool = False
    reason: Optional[str] = None
    retry_after: float = 0.0
    run_id: Optional[int] = None

    def __bool__(self):
        return self.granted

    @property
    def ticket_id(self):
        return self.voucher.id if self.voucher is not None else None

    def raise_if_blocked(self):
        if not self.granted and self.waiting:
            raise VoucherWait(self.group, self.retry_after,
                              self.reason or REASON_EXHAUSTED, self.task_id)
        return self


Admission = ClaimResult
Claim = ClaimResult


@dataclass
class GroupAccount:
    """Reconciled books for one task group."""

    group: str
    quota: int = 0
    policy_active: bool = True
    tickets_total: int = 0
    available: int = 0
    granted: int = 0
    used: int = 0
    refunded: int = 0
    real_executions: int = 0
    started_runs: int = 0
    succeeded: int = 0
    failed: int = 0
    retrying: int = 0
    admitted: int = 0
    interrupted: int = 0
    distinct_tasks: int = 0
    retained_plans: int = 0
    pending_candidates: int = 0
    orphan_vouchers: int = 0
    issues: List[str] = field(default_factory=list)

    @property
    def balanced(self):
        return not self.issues

    @property
    def vouchers_consumed(self):
        return self.used + self.granted

    def to_dict(self):
        return dict(self.__dict__)


@dataclass
class ReconciliationReport:
    """Result of reconciling durable voucher books with real runs and the
    retained Huey schedule plans after a process restart."""

    path: str
    queue: Optional[str]
    groups: Dict[str, GroupAccount] = field(default_factory=dict)
    repaired: bool = False

    @property
    def ok(self):
        return all(account.balanced for account in self.groups.values())

    def to_dict(self):
        return {'path': self.path, 'queue': self.queue,
                'repaired': self.repaired,
                'groups': {k: v.to_dict() for k, v in self.groups.items()}}


def ensure_voucher_schema(curs):
    for ddl in VOUCHER_DDL:
        curs.execute(ddl)


def _row_to_policy(row):
    return VoucherPolicy.from_row(row)


def get_policy_on_cursor(curs, group):
    row = curs.execute(
        'select group_key, quota, freeze_start, freeze_end, retry_rule, '
        'retry_wait, enabled, epoch, created_at, updated_at '
        'from voucher_group where group_key = ?', (group,)).fetchone()
    return _row_to_policy(row) if row else None


def upsert_policy_on_cursor(curs, policy, now=None):
    now = time.time() if now is None else now
    policy.created_at = policy.created_at or now
    policy.updated_at = now
    curs.execute(
        'insert into voucher_group (group_key, quota, freeze_start, '
        'freeze_end, retry_rule, retry_wait, enabled, epoch, created_at, '
        'updated_at) values (?,?,?,?,?,?,?,?,?,?) '
        'on conflict(group_key) do update set quota=excluded.quota, '
        'freeze_start=excluded.freeze_start, freeze_end=excluded.freeze_end, '
        'retry_rule=excluded.retry_rule, retry_wait=excluded.retry_wait, '
        'enabled=excluded.enabled, epoch=excluded.epoch, '
        'updated_at=excluded.updated_at',
        policy.to_row())
    return policy


def ensure_tickets_on_cursor(curs, group, quota, now=None):
    """Make sure the group owns exactly ``quota`` ticket rows (idempotent)."""
    now = time.time() if now is None else now
    count = curs.execute('select count(*) from voucher_ticket where group_key=?',
                         (group,)).fetchone()[0]
    if count >= quota:
        return count
    next_seq = curs.execute(
        'select coalesce(max(seq), 0) from voucher_ticket where group_key=?',
        (group,)).fetchone()[0]
    for offset in range(quota - count):
        next_seq += 1
        curs.execute(
            'insert into voucher_ticket (group_key, seq, state, created_at) '
            'values (?,?,?,?)',
            (group, next_seq, STATE_AVAILABLE, now))
    return quota


def record_wait_on_cursor(curs, group, task_id, reason, retry_after, now=None):
    now = time.time() if now is None else now
    curs.execute(
        'insert into voucher_wait (group_key, task_id, reason, retry_after, '
        'created_at) values (?,?,?,?,?)',
        (group, task_id, reason, float(retry_after), now))


def reset_group_books_on_cursor(curs, group):
    """Drop all ticket/run/wait rows for a group so a new freeze epoch can
    issue a fresh, exact quota.
    """
    curs.execute('delete from voucher_ticket where group_key=?', (group,))
    curs.execute('delete from voucher_run where group_key=?', (group,))
    curs.execute('delete from voucher_wait where group_key=?', (group,))


def _ticket_from_row(row):
    return Voucher(id=row[0], group=row[1], seq=row[2], state=row[3],
                   task_id=row[4], attempt=row[5] or 0, run_id=row[6],
                   created_at=row[7] or 0.0, granted_at=row[8],
                   used_at=row[9])


TICKET_COLUMNS = ('id, group_key, seq, state, task_id, attempt, run_id, '
                  'created_at, granted_at, used_at')


def claim_on_cursor(curs, group, task_id=None, attempt=None, now=None):
    """Atomically claim one voucher for ``group`` inside the caller's write
    transaction.  Returns a :class:`ClaimResult`; never raises for exhaustion.
    """
    now = time.time() if now is None else now
    policy = get_policy_on_cursor(curs, group)
    if policy is None or not policy.enabled:
        return ClaimResult(True, group, open_group=True,
                           reason=REASON_UNCONFIGURED, task_id=task_id,
                           attempt=attempt or 0)
    if not policy.active(now):
        return ClaimResult(True, group, open_group=True,
                           reason=REASON_OUTSIDE_FREEZE, task_id=task_id,
                           attempt=attempt or 0)

    if attempt is None:
        attempt = curs.execute(
            'select count(*) from voucher_run where group_key=? and '
            'task_id=?', (group, task_id or '')).fetchone()[0]

    # Explicit retry rule: reuse the voucher bound to this stable task id.
    if policy.retry_rule == RULE_REUSE and task_id:
        row = curs.execute(
            'select %s from voucher_ticket where group_key=? and task_id=? '
            'and state in (?, ?) order by id limit 1' % TICKET_COLUMNS,
            (group, task_id, STATE_GRANTED, STATE_USED)).fetchone()
        if row is not None:
            ticket = _ticket_from_row(row)
            cur = curs.execute(
                'insert into voucher_run (group_key, task_id, attempt, '
                'voucher_id, state, created_at) values (?,?,?,?,?,?)',
                (group, task_id, attempt, ticket.id, RUN_ADMITTED, now))
            run_id = cur.lastrowid
            return ClaimResult(True, group, voucher=ticket, task_id=task_id,
                               attempt=attempt, reused=True, run_id=run_id)

    row = curs.execute(
        'select %s from voucher_ticket where group_key=? and state=? '
        'order by id limit 1' % TICKET_COLUMNS,
        (group, STATE_AVAILABLE)).fetchone()
    if row is None:
        return ClaimResult(False, group, task_id=task_id, attempt=attempt,
                           waiting=True, reason=REASON_EXHAUSTED,
                           retry_after=policy.retry_wait)

    ticket_id = row[0]
    seq = row[2]
    update = curs.execute(
        'update voucher_ticket set state=?, task_id=?, attempt=?, '
        'granted_at=? where id=? and state=?',
        (STATE_GRANTED, task_id, attempt, now, ticket_id, STATE_AVAILABLE))
    if update.rowcount != 1:
        return ClaimResult(False, group, task_id=task_id, attempt=attempt,
                           waiting=True, reason=REASON_CONTENTION,
                           retry_after=policy.retry_wait)

    cur = curs.execute(
        'insert into voucher_run (group_key, task_id, attempt, voucher_id, '
        'state, created_at) values (?,?,?,?,?,?)',
        (group, task_id, attempt, ticket_id, RUN_ADMITTED, now))
    run_id = cur.lastrowid
    curs.execute('update voucher_ticket set run_id=? where id=?',
                 (run_id, ticket_id))
    ticket = Voucher(id=ticket_id, group=group, seq=seq,
                     state=STATE_GRANTED, task_id=task_id, attempt=attempt,
                     run_id=run_id, created_at=row[7] or now,
                     granted_at=now)
    return ClaimResult(True, group, voucher=ticket, task_id=task_id,
                       attempt=attempt, run_id=run_id)


def latest_run_on_cursor(curs, task_id):
    return curs.execute(
        'select id, voucher_id, state from voucher_run where task_id=? '
        'order by id desc limit 1', (task_id,)).fetchone()


def mark_run_on_cursor(curs, task_id, state, now=None, error=None,
                       finalize_ticket=None):
    """Update the newest run row for ``task_id`` and optionally finalize its
    bound ticket.
    """
    now = time.time() if now is None else now
    row = latest_run_on_cursor(curs, task_id)
    if row is None:
        return None
    run_id, voucher_id, current_state = row
    sets = ['state = ?']
    params: List[Any] = [state]
    if state == RUN_STARTED:
        sets.append('started_at = ?')
        params.append(now)
    if state in (RUN_SUCCEEDED, RUN_FAILED, RUN_RETRYING, RUN_INTERRUPTED):
        sets.append('finished_at = ?')
        params.append(now)
    if error is not None:
        sets.append('error = ?')
        params.append(str(error)[:4000])
    params.append(run_id)
    curs.execute('update voucher_run set %s where id = ?' % ', '.join(sets),
                 params)
    if finalize_ticket and voucher_id is not None:
        curs.execute(
            'update voucher_ticket set state=?, used_at=? where id=? '
            'and state in (?, ?)',
            (finalize_ticket, now, voucher_id, STATE_GRANTED, STATE_USED))
    return run_id


class VoucherPool(object):
    """SQLite-backed voucher pool for one database file (or a bound storage).

    Standalone usage::

        pool = VoucherPool('/path/to/night.db')
        pool.configure('night', quota=2)
        result = pool.claim('night', task_id='order-1')
        ...
        pool.reconcile()

    The class is thread-safe; claims are atomic thanks to conditional
    ``UPDATE ... WHERE state='available'`` inside an immediate write
    transaction, so multiple consumers (threads or processes) never release
    more than ``quota`` candidates.
    """

    def __init__(self, filename=None, storage=None, connection=None,
                 name='huey', timeout=5.0, journal_mode='wal', create=True):
        self.name = name
        self.filename = filename
        self._storage = storage
        self._external_conn = connection
        self._conn = None
        self._lock = threading.RLock()
        self.path = ':memory:'

        if storage is not None:
            self.path = getattr(storage, 'filename', None) or ':memory:'
            if create:
                with storage.db(commit=True) as curs:
                    ensure_voucher_schema(curs)
        elif connection is not None:
            self.path = 'connection:%r' % (id(connection),)
            self._conn = connection
            if create:
                with self.transaction() as curs:
                    ensure_voucher_schema(curs)
        else:
            if not filename:
                raise VoucherConfigurationError(
                    'VoucherPool requires a filename, storage or connection')
            self.path = filename
            self._conn = sqlite3.connect(filename, timeout=timeout,
                                         check_same_thread=False)
            self._conn.isolation_level = None  # Explicit transaction control.
            try:
                self._conn.execute('pragma busy_timeout=%d'
                                    % int(timeout * 1000))
            except sqlite3.Error:
                pass
            if journal_mode:
                try:
                    self._conn.execute('pragma journal_mode=%s' %
                                        journal_mode)
                except sqlite3.Error:
                    pass
            if create:
                with self.transaction() as curs:
                    ensure_voucher_schema(curs)

    # -- transaction plumbing ------------------------------------------------

    @contextmanager
    def transaction(self, commit=True):
        if self._storage is not None:
            with self._storage.db(commit=commit) as curs:
                yield curs
            return
        with self._lock:
            conn = self._conn
            curs = conn.cursor()
            try:
                if commit:
                    conn.execute('begin immediate')
                yield curs
            except Exception:
                if commit:
                    try:
                        conn.rollback()
                    except sqlite3.Error:
                        pass
                raise
            else:
                if commit:
                    conn.commit()
            finally:
                curs.close()

    @contextmanager
    def read_cursor(self):
        if self._storage is not None:
            with self._storage.db(commit=False) as curs:
                yield curs
            return
        with self._lock:
            curs = self._conn.cursor()
            try:
                yield curs
            finally:
                curs.close()

    def close(self):
        if self._storage is not None or self._external_conn is not None:
            return False
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None
            return True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # -- configuration ------------------------------------------------------

    def configure(self, group, quota=None, freeze_start=None, freeze_end=None,
                  retry_rule=RULE_REUSE, retry_wait=0.05, enabled=True,
                  epoch=None, reset=False, now=None, retry_consumes=None,
                  **extra):
        """Create/update the policy for ``group`` and issue its ``quota``
        vouchers.  Idempotent across process restarts.
        """
        if quota is None:
            quota = extra.pop('limit', None)
        if quota is None:
            raise VoucherConfigurationError('configure() requires quota=N')
        if extra:
            raise VoucherConfigurationError('unknown policy options: %s'
                                            % sorted(extra))
        if retry_consumes is not None:
            retry_rule = RULE_CONSUME if retry_consumes else RULE_REUSE
        now = time.time() if now is None else now
        policy = VoucherPolicy(
            group=group, quota=int(quota), freeze_start=freeze_start,
            freeze_end=freeze_end, retry_rule=retry_rule,
            retry_wait=retry_wait, enabled=enabled,
            retry_consumes=retry_consumes,
            epoch=epoch or (str(uuid.uuid4()) if reset else ''),
            created_at=now, updated_at=now)
        with self.transaction() as curs:
            existing = get_policy_on_cursor(curs, group)
            if existing is not None and not reset:
                # Preserve the original creation/epoch unless explicitly reset.
                policy.created_at = existing.created_at
                policy.epoch = existing.epoch
            upsert_policy_on_cursor(curs, policy, now=now)
            if reset:
                reset_group_books_on_cursor(curs, group)
            ensure_tickets_on_cursor(curs, group, policy.quota_value, now=now)
        return policy

    #: Narrative alias: open the freeze window and equip the group with N.
    def freeze(self, group, quota, duration=None, start=None, end=None,
               **kwargs):
        now = time.time()
        if duration is not None and end is None:
            end = now + float(duration)
        if start is None and duration is not None:
            start = now
        return self.configure(group, quota, freeze_start=start,
                              freeze_end=end, **kwargs)

    def set_policy(self, policy, reset=False):
        return self.configure(policy.group, policy.quota,
                              freeze_start=policy.freeze_start,
                              freeze_end=policy.freeze_end,
                              retry_rule=policy.retry_rule,
                              retry_wait=policy.retry_wait,
                              enabled=policy.enabled,
                              epoch=policy.epoch or None, reset=reset)

    def attach_policy(self, policy):
        return self.set_policy(policy)

    def add_group(self, group, quota, **kwargs):
        return self.configure(group, quota, **kwargs)

    def issue(self, group, quota=None, reset=False):
        """Issue (top up) vouchers for an already configured group."""
        with self.transaction() as curs:
            policy = get_policy_on_cursor(curs, group)
            if policy is None:
                raise VoucherConfigurationError(
                    'group %r is not configured; call configure() first'
                    % group)
            target = int(quota) if quota is not None else policy.quota_value
            if reset:
                reset_group_books_on_cursor(curs, group)
            total = ensure_tickets_on_cursor(curs, group, target)
            if quota is not None:
                upsert_policy_on_cursor(
                    curs, VoucherPolicy(group=group, quota=target,
                                        retry_rule=policy.retry_rule,
                                        retry_wait=policy.retry_wait,
                                        freeze_start=policy.freeze_start,
                                        freeze_end=policy.freeze_end,
                                        enabled=policy.enabled,
                                        epoch=policy.epoch,
                                        created_at=policy.created_at))
            return total

    def policies(self):
        with self.read_cursor() as curs:
            rows = curs.execute(
                'select group_key, quota, freeze_start, freeze_end, '
                'retry_rule, retry_wait, enabled, epoch, created_at, '
                'updated_at from voucher_group order by group_key').fetchall()
        return [VoucherPolicy.from_row(row) for row in rows]

    # -- claiming ------------------------------------------------------------

    def claim(self, group, task_id=None, attempt=None, now=None,
              record_wait=True):
        """Claim a voucher for one candidate operation.

        Returns :class:`ClaimResult`.  When the pool is exhausted the result
        has ``granted=False`` and ``waiting=True``; optionally a wait row is
        persisted for audit.
        """
        now = time.time() if now is None else now
        with self.transaction() as curs:
            result = claim_on_cursor(curs, group, task_id=task_id,
                                      attempt=attempt, now=now)
            if not result.granted and record_wait:
                record_wait_on_cursor(curs, group, task_id, result.reason,
                                      result.retry_after, now=now)
            return result

    #: Explicit-release alias for :meth:`claim`.
    admit = claim

    def acquire(self, group, task_id=None, attempt=None, now=None):
        """Claim a voucher or raise :class:`VoucherWait` for retry-wait."""
        result = self.claim(group, task_id=task_id, attempt=attempt, now=now)
        if not result.granted:
            result.raise_if_blocked()
        return result.voucher

    def wait_for_voucher(self, group, task_id=None, timeout=10.0, poll=None,
                         now=None):
        """Block (polling) until a voucher is granted or ``timeout`` elapses.

        This is the explicit retry-wait loop used by consumers that prefer
        to wait inside the operation instead of requeueing the candidate.
        Returns the :class:`ClaimResult`.
        """
        deadline = time.monotonic() + timeout
        delay = poll if poll is not None else 0.01
        last = None
        while True:
            last = self.claim(group, task_id=task_id)
            if last.granted:
                return last
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last.raise_if_blocked()
            time.sleep(min(delay, last.retry_after or delay, remaining))
            delay = min(delay * 2, 0.2)

    # -- execution ledger ----------------------------------------------------

    def on_executing(self, task_id):
        if task_id is None:
            return
        with self.transaction() as curs:
            mark_run_on_cursor(curs, task_id, RUN_STARTED)

    def on_succeeded(self, task_id):
        if task_id is None:
            return
        with self.transaction() as curs:
            mark_run_on_cursor(curs, task_id, RUN_SUCCEEDED,
                               finalize_ticket=STATE_USED)

    def on_failed(self, task_id, error=None):
        if task_id is None:
            return
        with self.transaction() as curs:
            run = latest_run_on_cursor(curs, task_id)
            rule = RULE_REUSE
            if run is not None:
                policy = get_policy_on_cursor(curs, self._group_for_run(curs, run))
                if policy is not None:
                    rule = policy.retry_rule
            finalize = STATE_USED if rule == RULE_CONSUME else None
            mark_run_on_cursor(curs, task_id, RUN_FAILED, error=error,
                               finalize_ticket=finalize)

    def on_retrying(self, task_id):
        if task_id is None:
            return
        with self.transaction() as curs:
            run = latest_run_on_cursor(curs, task_id)
            rule = RULE_REUSE
            group = None
            if run is not None:
                group = self._group_for_run(curs, run)
                policy = get_policy_on_cursor(curs, group)
                if policy is not None:
                    rule = policy.retry_rule
            # Under consume-rule the attempt's voucher is burned even though
            # the logical task will be retried; reuse keeps the ticket bound.
            finalize = STATE_USED if rule == RULE_CONSUME else None
            mark_run_on_cursor(curs, task_id, RUN_RETRYING,
                               finalize_ticket=finalize)

    @staticmethod
    def _group_for_run(curs, run_row):
        # run row is (id, voucher_id, state); look up group via run id.
        row = curs.execute('select group_key from voucher_run where id=?',
                           (run_row[0],)).fetchone()
        return row[0] if row else None

    def record_run(self, group, task_id, state, attempt=0, voucher_id=None,
                   error=None):
        with self.transaction() as curs:
            cur = curs.execute(
                'insert into voucher_run (group_key, task_id, attempt, '
                'voucher_id, state, error, created_at, started_at, '
                'finished_at) values (?,?,?,?,?,?,?,?,?)',
                (group, task_id, attempt, voucher_id, state, error,
                 time.time(), time.time() if state == RUN_STARTED else None,
                 time.time() if state in (RUN_SUCCEEDED, RUN_FAILED) else None))
            return cur.lastrowid

    # -- status / reconciliation --------------------------------------------

    def group_status(self, group):
        with self.read_cursor() as curs:
            return self._group_status_on_cursor(curs, group)

    def status(self, group=None):
        if group is not None:
            return self.group_status(group)
        return {policy.group: self.group_status(policy.group)
                for policy in self.policies()}

    @staticmethod
    def _group_status_on_cursor(curs, group):
        counts = dict(curs.execute(
            'select state, count(*) from voucher_ticket where group_key=? '
            'group by state', (group,)).fetchall())
        run_counts = dict(curs.execute(
            'select state, count(*) from voucher_run where group_key=? '
            'group by state', (group,)).fetchall())
        started = curs.execute(
            'select count(*) from voucher_run where group_key=? and '
            'started_at is not null', (group,)).fetchone()[0]
        return {
            'group': group,
            'tickets_total': sum(counts.values()),
            'available': counts.get(STATE_AVAILABLE, 0),
            'granted': counts.get(STATE_GRANTED, 0),
            'used': counts.get(STATE_USED, 0),
            'refunded': counts.get(STATE_REFUNDED, 0),
            'runs': run_counts,
            'real_executions': started,
            'waiting_events': curs.execute(
                'select count(*) from voucher_wait where group_key=?',
                (group,)).fetchone()[0],
        }

    def reconcile(self, huey=None, repair=False, now=None):
        """Cross-check durable voucher books against real execution records
        and the Huey schedule plans still retained in SQLite.  With
        ``repair=True``, vouchers granted but never backed by a real run are
        returned to the available pool and their run rows marked interrupted.
        """
        now = time.time() if now is None else now
        queue_name = getattr(huey, 'name', None) or self.name
        report = ReconciliationReport(path=self.path, queue=queue_name)
        with self.transaction(commit=repair) as curs:
            policies = [VoucherPolicy.from_row(row) for row in curs.execute(
                'select group_key, quota, freeze_start, freeze_end, '
                'retry_rule, retry_wait, enabled, epoch, created_at, '
                'updated_at from voucher_group order by group_key').fetchall()]
            for policy in policies:
                account = self._reconcile_group(curs, policy, queue_name,
                                                 repair=repair, now=now)
                report.groups[policy.group] = account
            report.repaired = repair
        return report

    def _reconcile_group(self, curs, policy, queue_name, repair, now):
        group = policy.group
        status = self._group_status_on_cursor(curs, group)
        account = GroupAccount(
            group=group, quota=policy.quota_value,
            policy_active=policy.active(now),
            tickets_total=status['tickets_total'],
            available=status['available'], granted=status['granted'],
            used=status['used'], refunded=status['refunded'],
            real_executions=status['real_executions'],
            started_runs=status['real_executions'],
            succeeded=status['runs'].get(RUN_SUCCEEDED, 0),
            failed=status['runs'].get(RUN_FAILED, 0),
            retrying=status['runs'].get(RUN_RETRYING, 0),
            admitted=status['runs'].get(RUN_ADMITTED, 0),
            interrupted=status['runs'].get(RUN_INTERRUPTED, 0))
        account.distinct_tasks = curs.execute(
            'select count(distinct task_id) from voucher_run where group_key=?',
            (group,)).fetchone()[0]

        if self._table_exists(curs, 'schedule'):
            account.retained_plans = curs.execute(
                'select count(*) from schedule where queue=?',
                (queue_name,)).fetchone()[0]
        if self._table_exists(curs, 'task'):
            account.pending_candidates = curs.execute(
                'select count(*) from task where queue=?',
                (queue_name,)).fetchone()[0]

        # Orphan grants: a ticket is bound to a run that never actually
        # started (process died between claim and execution).
        orphan_rows = curs.execute(
            """select t.id, t.task_id, r.id from voucher_ticket t
               left join voucher_run r on r.voucher_id = t.id
                 and r.started_at is not null
               where t.group_key = ? and t.state = ? and r.id is null""",
            (group, STATE_GRANTED)).fetchall()
        # The left join can multiply; dedupe ticket ids.
        orphan_ids = sorted({row[0] for row in orphan_rows})
        account.orphan_vouchers = len(orphan_ids)
        if orphan_ids:
            account.issues.append(
                '%d granted voucher(s) without a real execution' %
                len(orphan_ids))
            if repair:
                for ticket_id in orphan_ids:
                    curs.execute(
                        'update voucher_ticket set state=?, task_id=NULL, '
                        'attempt=0, run_id=NULL, granted_at=NULL '
                        'where id=? and state=?',
                        (STATE_AVAILABLE, ticket_id, STATE_GRANTED))
                    curs.execute(
                        "update voucher_run set state=?, finished_at=? "
                        "where voucher_id=? and state=?",
                        (RUN_INTERRUPTED, now, ticket_id, RUN_ADMITTED))
                account.orphan_vouchers = 0
                account.available += len(orphan_ids)
                account.granted -= len(orphan_ids)
                account.interrupted += len(orphan_ids)

        phantom = curs.execute(
            'select count(*) from voucher_ticket t where t.group_key = ? '
            'and t.state = ? and not exists ('
            'select 1 from voucher_run r where r.voucher_id = t.id '
            'and r.started_at is not null)',
            (group, STATE_USED)).fetchone()[0]
        if phantom:
            account.issues.append(
                '%d used voucher(s) without a real execution' % phantom)

        if account.tickets_total != account.quota:
            account.issues.append(
                'ticket total %d != configured quota %d' %
                (account.tickets_total, account.quota))

        if not policy.enabled:
            account.issues.append('policy disabled')
        return account

    @staticmethod
    def _table_exists(curs, table):
        row = curs.execute(
            "select 1 from sqlite_master where type='table' and name=?",
            (table,)).fetchone()
        return row is not None


#: Most explicit manager alias.
VoucherManager = VoucherPool
RunVoucherPool = VoucherPool
RunVoucherManager = VoucherPool


def reconcile_vouchers(filename, name='huey', repair=False):
    pool = VoucherPool(filename, name=name)
    try:
        return pool.reconcile(repair=repair)
    finally:
        pool.close()


def _unpickle_message(data):
    """Best-effort decode of a Huey queue payload into its Message."""
    try:
        from huey.serializer import Serializer
        message = Serializer().deserialize(bytes(data))
        return message
    except Exception:
        return None


class VoucherSqliteStorage(SqliteStorage):
    """SQLite storage that applies the per-group run-voucher gate inside the
    same exclusive transaction used to select and remove the next candidate.
    """

    ddl = list(SqliteStorage.ddl) + list(VOUCHER_DDL)

    def __init__(self, name='huey', filename='huey.db', cache_mb=8,
                 fsync=None, journal_mode='wal', timeout=5, strict_fifo=False,
                 create_tables=True, voucher_pool=None, voucher_config=None,
                 group_resolver=None, group_map=None, park_deferred=False,
                 **kwargs):
        self.group_resolver = group_resolver
        self.group_map = dict(group_map or {})
        self.park_deferred = bool(park_deferred)
        self.last_claim = None
        super(VoucherSqliteStorage, self).__init__(
            name=name, filename=filename, cache_mb=cache_mb, fsync=fsync,
            journal_mode=journal_mode, timeout=timeout,
            strict_fifo=strict_fifo, create_tables=create_tables, **kwargs)
        self.vouchers = voucher_pool or VoucherPool(storage=self, name=name)
        if voucher_config:
            for group, config in voucher_config.items():
                if isinstance(config, VoucherPolicy):
                    self.vouchers.attach_policy(config)
                elif isinstance(config, dict):
                    self.vouchers.configure(group, **config)
                else:
                    self.vouchers.configure(group, quota=int(config))

    def resolve_group(self, data):
        if self.group_resolver is not None:
            return self.group_resolver(data)
        message = _unpickle_message(data)
        if message is None:
            return None
        mapped = self.group_map.get(message.name)
        if mapped is None:
            mapped = self.group_map.get(message.name.split('.')[-1])
        return mapped

    def dequeue(self):
        if not self.sql('select 1 from task where queue = ? limit 1',
                        (self.name,), results=True):
            return None

        with self.db(commit=True) as curs:
            curs.execute('select id, data from task where queue = ? '
                         'order by priority desc, id limit 1', (self.name,))
            candidate = curs.fetchone()
            if candidate is None:
                return None
            task_row_id, data = candidate

            group = None
            message = None
            try:
                group = self.resolve_group(data)
            except Exception:
                logger.exception('voucher group resolution failed; allowing '
                                 'candidate through')
            if group is None and self.group_resolver is None:
                message = _unpickle_message(data)
            elif group is not None:
                message = _unpickle_message(data)
            task_id = getattr(message, 'id', None) if message is not None \
                else None

            if not group:
                curs.execute('delete from task where id = ?', (task_row_id,))
                if curs.rowcount == 1:
                    return data
                return None

            outcome = claim_on_cursor(curs, group, task_id=task_id)
            self.last_claim = outcome
            if outcome.granted:
                curs.execute('delete from task where id = ?', (task_row_id,))
                if curs.rowcount != 1:
                    raise sqlite3.OperationalError(
                        'candidate task row %s vanished during voucher '
                        'admission' % task_row_id)
                return data

            # No voucher: the operation enters explicit retry-wait.  Either
            # persist a wait audit row (candidate stays queued and the worker
            # polls again) or park the candidate as a future schedule plan.
            if self.park_deferred:
                retry_after = outcome.retry_after or 0.05
                curs.execute(
                    'insert into schedule (queue, data, timestamp) '
                    'values (?, ?, ?)',
                    (self.name, self.to_blob(data),
                     time.time() + retry_after))
                curs.execute('delete from task where id = ?', (task_row_id,))
            else:
                record_wait_on_cursor(curs, group, task_id, outcome.reason,
                                       outcome.retry_after)
            return None

    def wait_events(self, group=None, limit=None):
        sql = ('select id, group_key, task_id, reason, retry_after, '
               'created_at from voucher_wait ')
        params = ()
        if group is not None:
            sql += ' where group_key = ?'
            params = (group,)
        sql += ' order by id desc'
        if limit is not None:
            sql += ' limit ?'
            params = params + (int(limit),)
        return self.sql(sql, params, results=True)


class VoucherHuey(SqliteHuey):
    """SqliteHuey with per-task-group run-voucher admission enabled.

    Task groups are declared either via ``@huey.task(voucher_group='g')``
    (the setting is stored on the generated task class) or via a
    ``group_resolver`` callable.  Policies are passed as
    ``voucher_groups={'night': {'quota': 2, 'retry_rule': 'reuse'}}``.
    """

    storage_class = VoucherSqliteStorage

    def __init__(self, name='huey', voucher_groups=None, group_resolver=None,
                 park_deferred=False, connect_signals=True, **storage_kwargs):
        super(VoucherHuey, self).__init__(name=name, **storage_kwargs)
        storage = self.storage
        if not isinstance(storage, VoucherSqliteStorage):
            raise VoucherConfigurationError(
                'VoucherHuey requires VoucherSqliteStorage, got %r' %
                type(storage))
        self._voucher_group_resolver = group_resolver
        storage.park_deferred = bool(park_deferred)
        storage.group_resolver = group_resolver or self._resolve_voucher_group
        if voucher_groups:
            for group, config in voucher_groups.items():
                if isinstance(config, VoucherPolicy):
                    storage.vouchers.attach_policy(config)
                elif isinstance(config, dict):
                    storage.vouchers.configure(group, **config)
                else:
                    storage.vouchers.configure(group, quota=int(config))
        if connect_signals:
            self._connect_voucher_signals()

    @property
    def voucher_pool(self):
        return self.storage.vouchers

    def configure_voucher_group(self, group, quota=None, **kwargs):
        return self.storage.vouchers.configure(group, quota=quota, **kwargs)

    def freeze_voucher_group(self, group, quota, **kwargs):
        return self.storage.vouchers.freeze(group, quota, **kwargs)

    def voucher_status(self, group=None):
        return self.storage.vouchers.status(group)

    def reconcile_vouchers(self, repair=False):
        return self.storage.vouchers.reconcile(huey=self, repair=repair)

    def _resolve_voucher_group(self, data):
        try:
            task = self.deserialize_task(data)
        except Exception:
            logger.debug('unable to deserialize task for voucher group',
                         exc_info=True)
            return None
        group = getattr(task, 'voucher_group', None)
        if group:
            return group
        task_class = type(task)
        full_name = '%s.%s' % (task_class.__module__, task_class.__name__)
        mapping = getattr(self, '_voucher_name_map', None)
        if mapping:
            return mapping.get(full_name) or mapping.get(task_class.__name__)
        return None

    def set_voucher_name_map(self, mapping):
        self._voucher_name_map = dict(mapping or {})

    def _connect_voucher_signals(self):
        pool = self.storage.vouchers

        def on_executing(signal, task, *args, **kwargs):
            pool.on_executing(getattr(task, 'id', None))

        def on_complete(signal, task, *args, **kwargs):
            pool.on_succeeded(getattr(task, 'id', None))

        def on_error(signal, task, exc=None, *args, **kwargs):
            pool.on_failed(getattr(task, 'id', None), error=exc)

        def on_retrying(signal, task, *args, **kwargs):
            pool.on_retrying(getattr(task, 'id', None))

        self._signal.connect(on_executing, 'executing')
        self._signal.connect(on_complete, 'complete')
        self._signal.connect(on_error, 'error')
        self._signal.connect(on_retrying, 'retrying')
        # Other terminal/attempt failures still count as real executions and
        # follow the configured retry-consumption rule.
        for signal_name in ('timeout', 'locked', 'rate-limited', 'canceled',
                            'interrupted'):
            self._signal.connect(on_error, signal_name)


# Convenience factory.
def create_voucher_huey(filename, name='huey', voucher_groups=None, **kwargs):
    return VoucherHuey(name=name, filename=filename,
                         voucher_groups=voucher_groups, **kwargs)


#: Module-level default manager cache helpers are intentionally not provided;
#: construct a :class:`VoucherPool` (or :class:`VoucherHuey`) per database.
__all__ = [
    'VoucherError', 'VoucherWait', 'VoucherExhausted',
    'VoucherConfigurationError', 'VoucherPolicy', 'FreezeConfig', 'Voucher',
    'RunVoucher', 'ClaimResult', 'Admission', 'Claim', 'GroupAccount',
    'ReconciliationReport', 'VoucherPool', 'VoucherManager',
    'RunVoucherPool', 'RunVoucherManager', 'VoucherSqliteStorage',
    'VoucherHuey', 'create_voucher_huey', 'reconcile_vouchers',
    'claim_on_cursor', 'ensure_voucher_schema', 'RULE_REUSE',
    'RULE_CONSUME',
]
