"""Snapshot read routing for Peewee applications backed by SQLite.

The exhibition (展区) deployment keeps all writes on one primary SQLite file
while a replicator materializes read-only snapshot files (replicas).
Read-heavy pages may serve lightweight reads from a snapshot, but a read
performed after a create/update can carry a min_version barrier: a snapshot
older than that version is skipped and the read falls back to the primary
file.

The centerpiece is SnapshotRouter, a Peewee SqliteDatabase subclass.  A
routed business read pins exactly one Source for its duration, so model
relationship loading (foreign-key descriptors and joins), peewee.prefetch
and explicit atomic/savepoint blocks all run on the same driver connection
and therefore the same SQLite file.  Every selection -- including each
retry attempt -- is appended to a RouteLog so the data source that served
any attempt stays auditable.

The module is framework-only; the reference exhibition page application
lives in exhibition_pages.py and the three-file scenario verification in
tests/snapshot_router_tests.py.
"""

from __future__ import annotations

import contextvars
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Union
from urllib.parse import unquote, urlparse

from peewee import ImproperlyConfigured
from peewee import OperationalError as PeeweeOperationalError
from peewee import SqliteDatabase

__all__ = [
    'DEFAULT_META_TABLE',
    'DEFAULT_VERSION_KEY',
    'SourceRole',
    'Source',
    'CandidateView',
    'RouteDecision',
    'RouteLog',
    'RouteRecorder',
    'RoutePolicy',
    'SnapshotRouter',
    'ReadReplicaRouter',
    'ReadReplicaDatabase',
    'ReplicaRouter',
    'SnapshotDatabase',
    'Replicator',
    'ReplicationError',
    'SnapshotRoutingError',
    'NoEligibleSource',
    'VersionBarrierNotSatisfied',
    'VersionProbe',
    'MetaTableVersionProbe',
    'PragmaVersionProbe',
    'ChainedVersionProbe',
    'bump_version',
    'get_version',
    'set_file_version',
    'read_file_version',
    'replicate_sqlite_file',
    'snapshot_sqlite_file',
    'sqlite_readonly_uri',
    'normalize_db_path',
    'create_snapshot_router',
    'create_read_router',
    'build_router',
    'snapshot_read',
    'run_business_read',
    'default_route_log',
    'get_default_route_log',
]

DEFAULT_META_TABLE = 'snapshot_meta'
DEFAULT_VERSION_KEY = 'version'


class SourceRole(object):
    PRIMARY = 'primary'
    REPLICA = 'replica'
    SNAPSHOT = 'snapshot'


class SnapshotRoutingError(Exception):
    """Base class for snapshot routing failures."""


class ReplicationError(SnapshotRoutingError):
    """Raised when a snapshot file cannot be produced."""


class NoEligibleSource(SnapshotRoutingError):
    """Raised when no registered source can satisfy the read."""


class VersionBarrierNotSatisfied(SnapshotRoutingError):
    """Raised when every source is behind the requested minimum version."""


def quote_identifier(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def normalize_db_path(value: Optional[str]) -> Optional[str]:
    """Normalize a driver-reported database name to a real absolute path."""
    if value is None:
        return None
    text = str(value)
    if text.startswith('file:'):
        parsed = urlparse(text)
        text = unquote(parsed.path or text)
    text = text.split('?', 1)[0]
    if not text:
        return None
    return os.path.realpath(os.path.abspath(text))


def sqlite_readonly_uri(path: Union[str, os.PathLike]) -> str:
    """Return a file URI opening path in read-only mode."""
    uri = Path(os.path.abspath(os.fspath(path))).as_uri()
    return uri + '?mode=ro'


class VersionProbe(object):
    """Read the monotonic version marker carried by a SQLite file."""

    def read(self, path: str) -> Optional[int]:
        raise NotImplementedError


class MetaTableVersionProbe(VersionProbe):
    """Read the version row from a key/value metadata table.

    The default marker is the snapshot_meta table with the row
    key = 'version'.  The marker travels with a file copy, so every
    snapshot reports the primary revision it was replicated from.
    """

    def __init__(self,
                 table: str = DEFAULT_META_TABLE,
                 key_column: str = 'key',
                 value_column: str = 'value',
                 key: str = DEFAULT_VERSION_KEY):
        self.table = table
        self.key_column = key_column
        self.value_column = value_column
        self.key = key

    def read(self, path: str) -> Optional[int]:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True, timeout=5)
        try:
            sql = 'SELECT %s FROM %s WHERE %s = ?' % (
                quote_identifier(self.value_column),
                quote_identifier(self.table),
                quote_identifier(self.key_column))
            row = conn.execute(sql, (self.key,)).fetchone()
            if not row or row[0] is None:
                return None
            return int(row[0])
        except sqlite3.Error:
            return None
        finally:
            conn.close()


class PragmaVersionProbe(VersionProbe):
    """Read the per-file PRAGMA user_version integer."""

    def read(self, path: str) -> Optional[int]:
        conn = sqlite3.connect(sqlite_readonly_uri(path), uri=True, timeout=5)
        try:
            row = conn.execute('PRAGMA user_version').fetchone()
            return int(row[0]) if row else None
        except sqlite3.Error:
            return None
        finally:
            conn.close()


class ChainedVersionProbe(VersionProbe):
    """Try probes in order; the first non-None result wins."""

    def __init__(self, probes: Sequence[VersionProbe]):
        self.probes = list(probes)

    def read(self, path: str) -> Optional[int]:
        for probe in self.probes:
            version = probe.read(path)
            if version is not None:
                return version
        return None


def get_version(conn_or_db: Any,
                table: str = DEFAULT_META_TABLE,
                key: str = DEFAULT_VERSION_KEY) -> Optional[int]:
    """Read the version marker via a raw connection or a Peewee database."""
    execute = getattr(conn_or_db, 'execute_sql', None)
    sql = 'SELECT %s FROM %s WHERE %s = ?' % (
        quote_identifier('value'), quote_identifier(table),
        quote_identifier('key'))
    if callable(execute):
        row = execute(sql, (key,)).fetchone()
    else:
        row = conn_or_db.execute(sql, (key,)).fetchone()
    if not row or row[0] is None:
        return None
    return int(row[0])


def bump_version(db: Any,
                table: str = DEFAULT_META_TABLE,
                key: str = DEFAULT_VERSION_KEY) -> int:
    """Advance the version marker by one and return the new version.

    Call this inside the same atomic block as the create/modify so the
    version barrier and the data become visible together.
    """
    db.execute_sql(
        'CREATE TABLE IF NOT EXISTS %s (%s TEXT PRIMARY KEY, %s TEXT '
        'NOT NULL)' % (quote_identifier(table), quote_identifier('key'),
                       quote_identifier('value')))
    current = get_version(db, table=table, key=key)
    new_version = (current or 0) + 1
    if current is None:
        db.execute_sql(
            'INSERT INTO %s (%s, %s) VALUES (?, ?)' % (
                quote_identifier(table), quote_identifier('key'),
                quote_identifier('value')),
            (key, str(new_version)))
    else:
        db.execute_sql(
            'UPDATE %s SET %s = ? WHERE %s = ?' % (
                quote_identifier(table), quote_identifier('value'),
                quote_identifier('key')),
            (str(new_version), key))
    return new_version


def set_file_version(path: Union[str, os.PathLike],
                     version: int,
                     table: str = DEFAULT_META_TABLE,
                     key: str = DEFAULT_VERSION_KEY) -> int:
    """Create or overwrite the version marker in a standalone SQLite file."""
    path = os.path.abspath(os.fspath(path))
    conn = sqlite3.connect(path, isolation_level=None, timeout=5)
    try:
        conn.execute(
            'CREATE TABLE IF NOT EXISTS %s (%s TEXT PRIMARY KEY, %s TEXT '
            'NOT NULL)' % (quote_identifier(table), quote_identifier('key'),
                           quote_identifier('value')))
        conn.execute(
            'INSERT INTO %s (%s, %s) VALUES (?, ?) '
            'ON CONFLICT(%s) DO UPDATE SET %s = excluded.%s' % (
                quote_identifier(table), quote_identifier('key'),
                quote_identifier('value'), quote_identifier('key'),
                quote_identifier('value'), quote_identifier('value')),
            (key, str(int(version))))
    finally:
        conn.close()
    return int(version)


def read_file_version(path: Union[str, os.PathLike],
                      probe: Optional[VersionProbe] = None) -> Optional[int]:
    """Read the version marker from a standalone SQLite file."""
    probe = probe or MetaTableVersionProbe()
    return probe.read(os.path.abspath(os.fspath(path)))


def replicate_sqlite_file(source: Union[str, os.PathLike],
                          target: Union[str, os.PathLike]) -> str:
    """Copy a consistent snapshot of source to target via the SQLite
    online backup API.

    The backup API yields a transactionally consistent image even when the
    primary is open; a plain file copy can race a writer.
    """
    source_path = os.path.abspath(os.fspath(source))
    target_path = os.path.abspath(os.fspath(target))
    target_dir = os.path.dirname(target_path)
    if target_dir:
        os.makedirs(target_dir, exist_ok=True)
    if os.path.exists(target_path):
        os.chmod(target_path, 0o644)
    source_conn = sqlite3.connect(source_path, timeout=30)
    target_conn = sqlite3.connect(target_path, timeout=30)
    try:
        source_conn.backup(target_conn)
    except sqlite3.Error as exc:
        raise ReplicationError('Failed to replicate %s -> %s: %s' % (
            source_path, target_path, exc)) from exc
    finally:
        target_conn.close()
        source_conn.close()
    return target_path


snapshot_sqlite_file = replicate_sqlite_file


class Replicator(object):
    """Generate read-only snapshot files from the primary SQLite file.

    Lifecycle: create a Replicator for the primary path, call snapshot() to
    materialize the old replica, let the primary receive writes and advance
    its version, then call snapshot() again for the asynchronously updated
    replica.  Snapshot files are chmod'ed read-only after copying.
    """

    def __init__(self, primary_path: Union[str, os.PathLike]):
        self.primary_path = os.path.abspath(os.fspath(primary_path))

    def snapshot(self,
                 target_path: Union[str, os.PathLike],
                 *,
                 readonly: bool = True) -> str:
        target = replicate_sqlite_file(self.primary_path, target_path)
        if readonly:
            os.chmod(target, 0o444)
        return target

    def refresh(self,
               replica_path: Union[str, os.PathLike],
               *,
               readonly: bool = True) -> str:
        """Re-copy the primary over an existing replica and re-lock it."""
        replica = os.path.abspath(os.fspath(replica_path))
        if os.path.exists(replica):
            os.chmod(replica, 0o644)
        return self.snapshot(replica, readonly=readonly)


@dataclass
class Source(object):
    """A concrete SQLite file that can serve business reads."""

    name: str
    path: str
    role: str = SourceRole.REPLICA
    readonly: bool = True
    priority: int = 100
    version: Optional[int] = None
    healthy: bool = True
    last_error: Optional[str] = None
    version_probe: Optional[Callable[[str], Optional[int]]] = None
    tags: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.path = os.path.abspath(os.fspath(self.path))

    @property
    def is_primary(self) -> bool:
        return self.role == SourceRole.PRIMARY


@dataclass
class CandidateView(object):
    name: str
    path: str
    role: str
    version: Optional[int]
    eligible: bool
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'path': self.path,
            'role': self.role,
            'version': self.version,
            'eligible': self.eligible,
            'reason': self.reason,
        }


@dataclass
class RouteDecision:
    """One routing choice for one business-read attempt."""

    business_id: str
    attempt: int
    reason: str
    selected_name: str
    selected_path: str
    selected_role: str
    requested_min_version: Optional[int] = None
    observed_version: Optional[int] = None
    candidates: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    time_iso: str = field(default_factory=lambda: time.strftime(
        '%Y-%m-%dT%H:%M:%S', time.localtime()))
    thread_id: int = field(default_factory=threading.get_ident)
    status: str = 'selected'
    error: Optional[str] = None
    driver_path: Optional[str] = None
    connection_id: Optional[int] = None
    duration_ms: Optional[float] = None
    source: Optional[Source] = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'business_id': self.business_id,
            'attempt': self.attempt,
            'reason': self.reason,
            'selected_name': self.selected_name,
            'selected_path': self.selected_path,
            'selected_role': self.selected_role,
            'requested_min_version': self.requested_min_version,
            'observed_version': self.observed_version,
            'candidates': list(self.candidates),
            'timestamp': self.timestamp,
            'time_iso': self.time_iso,
            'thread_id': self.thread_id,
            'status': self.status,
            'error': self.error,
            'driver_path': self.driver_path,
            'connection_id': self.connection_id,
            'duration_ms': self.duration_ms,
        }


class RouteLog(object):
    """Thread-safe, queryable audit trail of routing decisions.

    Retries share a business_id and increment attempt; for_business
    reconstructs exactly which file served every try.
    """

    def __init__(self, capacity: Optional[int] = None):
        self._records: List[RouteDecision] = []
        self._lock = threading.RLock()
        self._capacity = capacity

    def add(self, decision: RouteDecision) -> RouteDecision:
        with self._lock:
            self._records.append(decision)
            if self._capacity is not None and len(self._records) > self._capacity:
                del self._records[:len(self._records) - self._capacity]
        return decision

    def records(self) -> List[RouteDecision]:
        with self._lock:
            return list(self._records)

    def all(self) -> List[RouteDecision]:
        return self.records()

    def __iter__(self):
        return iter(self.records())

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)

    def __bool__(self) -> bool:
        return len(self) > 0

    def latest(self) -> Optional[RouteDecision]:
        with self._lock:
            return self._records[-1] if self._records else None

    def for_business(self, business_id: str) -> List[RouteDecision]:
        with self._lock:
            return [d for d in self._records if d.business_id == business_id]

    def attempts(self, business_id: str) -> List[RouteDecision]:
        return self.for_business(business_id)

    def by_source(self, source_name: str) -> List[RouteDecision]:
        with self._lock:
            return [d for d in self._records if d.selected_name == source_name]

    def by_status(self, status: str) -> List[RouteDecision]:
        with self._lock:
            return [d for d in self._records if d.status == status]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def to_dicts(self) -> List[Dict[str, Any]]:
        return [d.to_dict() for d in self.records()]

    def write_jsonl(self, path: Union[str, os.PathLike]) -> str:
        path = os.path.abspath(os.fspath(path))
        with open(path, 'w', encoding='utf-8') as handle:
            for decision in self.records():
                handle.write(json.dumps(decision.to_dict(), ensure_ascii=False) + chr(10))
        return path


RouteRecorder = RouteLog


class RoutePolicy(object):
    """Choose a source for a business read.

    Replicas are considered in registration/priority order.  The first
    replica whose observed version satisfies min_version is chosen
    (lightweight snapshot read).  When no replica satisfies the barrier --
    or no replica exists -- the primary is used (回主).
    """

    def __init__(self,
                 version_probe: Optional[VersionProbe] = None,
                 allow_primary_fallback: bool = True):
        self.version_probe = version_probe or ChainedVersionProbe([
            MetaTableVersionProbe(), PragmaVersionProbe()])
        self.allow_primary_fallback = allow_primary_fallback

    def probe_version(self, source: Source) -> Optional[int]:
        probe = source.version_probe or self.version_probe
        try:
            if hasattr(probe, 'read'):
                return probe.read(source.path)
            return probe(source.path)
        except Exception:
            return None

    def evaluate_replica(self,
                         source: Source,
                         version: Optional[int],
                         min_version: Optional[int]):
        if not source.healthy:
            return False, 'source-unhealthy'
        if min_version is None:
            return True, 'snapshot-preferred'
        if version is None:
            return False, 'version-unknown'
        if version < min_version:
            return False, 'version-below-min'
        return True, 'min-version-satisfied'

    def select(self,
               sources: Sequence[Source],
               min_version: Optional[int] = None,
               *,
               excluded: Optional[Sequence[str]] = None,
               business_id: str = '',
               attempt: int = 1) -> RouteDecision:
        excluded_set = set(excluded or ())
        candidates: List[Dict[str, Any]] = []
        chosen: Optional[Source] = None
        chosen_reason: Optional[str] = None
        chosen_version: Optional[int] = None

        replicas = [s for s in sources
                    if s.role != SourceRole.PRIMARY and s.name not in excluded_set]
        primary = next((s for s in sources
                        if s.role == SourceRole.PRIMARY
                        and s.name not in excluded_set), None)

        for source in replicas:
            version = self.probe_version(source)
            source.version = version
            eligible, reason = self.evaluate_replica(source, version, min_version)
            candidates.append(CandidateView(
                source.name, source.path, source.role, version,
                eligible, reason).to_dict())
            if chosen is None and eligible:
                chosen = source
                chosen_reason = reason
                chosen_version = version

        if chosen is None and primary is not None and self.allow_primary_fallback:
            primary_version = self.probe_version(primary)
            primary.version = primary_version
            candidates.append(CandidateView(
                primary.name, primary.path, primary.role,
                primary_version, True, 'primary-available').to_dict())
            chosen = primary
            chosen_version = primary_version
            if min_version is None:
                chosen_reason = 'fallback-primary' if replicas else 'primary-default'
            else:
                barrier_failed = any(c['reason'] == 'version-below-min'
                                      for c in candidates)
                chosen_reason = ('fallback-primary-stale-snapshot'
                                 if barrier_failed
                                 else 'fallback-primary')

        if chosen is None:
            raise NoEligibleSource(
                'No eligible SQLite source for business %s (min_version=%r, '
                'excluded=%s).' % (business_id, min_version, sorted(excluded_set)))

        return RouteDecision(
            business_id=business_id,
            attempt=attempt,
            reason=chosen_reason or 'selected',
            selected_name=chosen.name,
            selected_path=chosen.path,
            selected_role=chosen.role,
            requested_min_version=min_version,
            observed_version=chosen_version,
            candidates=candidates,
            source=chosen)


class SnapshotRouter(SqliteDatabase):
    """A Peewee SQLite database that pins each business read to one file.

    Parameters: primary is the path or Source of the writable primary
    SQLite file; replicas is an ordered sequence of read-only snapshot
    paths or Source objects; route_log is an optional shared RouteLog;
    audit_path is an optional JSONL file receiving every decision.
    """

    def __init__(self,
                 primary: Union[str, os.PathLike, Source],
                 replicas: Sequence[Union[str, os.PathLike, Source]] = (),
                 *,
                 name: str = 'snapshot-router',
                 route_log: Optional[RouteLog] = None,
                 policy: Optional[RoutePolicy] = None,
                 version_probe: Optional[VersionProbe] = None,
                 audit_path: Optional[Union[str, os.PathLike]] = None,
                 observers: Sequence[Callable[..., None]] = (),
                 pragmas: Optional[Sequence[tuple]] = None,
                 connect_timeout: int = 5,
                 **kwargs: Any):
        self.router_name = name
        self._sources: List[Source] = []
        self._sources_by_name: Dict[str, Source] = {}
        self._route_lock = threading.RLock()
        self._pin: contextvars.ContextVar[Optional[RouteDecision]] = (
            contextvars.ContextVar('snapshot_router_pin_%s' % uuid.uuid4().hex,
                                   default=None))

        primary_source = self._coerce_source(
            primary, role=SourceRole.PRIMARY, readonly=False,
            default_name='primary')
        if not isinstance(primary, Source):
            primary_source.name = 'primary'
        self._register_source(primary_source)
        for index, replica in enumerate(replicas):
            source = self._coerce_source(
                replica, role=SourceRole.REPLICA, readonly=True,
                default_name='replica-%d' % (index + 1))
            if source.name in self._sources_by_name:
                source.name = '%s-%d' % (source.name, index + 1)
            self._register_source(source)

        self.route_log = route_log if route_log is not None else RouteLog()
        self.audit_path = (os.path.abspath(os.fspath(audit_path))
                           if audit_path is not None else None)
        probe = version_probe or ChainedVersionProbe([
            MetaTableVersionProbe(), PragmaVersionProbe()])
        self.version_probe = probe
        self.policy = policy or RoutePolicy(version_probe=probe)
        self.observers: List[Callable[..., None]] = list(observers)
        self.default_attempts = int(kwargs.pop('default_attempts', 1))

        pragma_list = list(pragmas or ())
        if not any(isinstance(item, (tuple, list)) and item[0] == 'foreign_keys'
                   for item in pragma_list):
            pragma_list.append(('foreign_keys', 'ON'))

        super(SnapshotRouter, self).__init__(
            primary_source.path, pragmas=pragma_list,
            timeout=connect_timeout, **kwargs)

    @staticmethod
    def _coerce_source(value: Any,
                       *,
                       role: str,
                       readonly: bool,
                       default_name: str) -> Source:
        if isinstance(value, Source):
            if role == SourceRole.PRIMARY and value.role != SourceRole.PRIMARY:
                value.role = role
                value.readonly = readonly
            return value
        if isinstance(value, (str, os.PathLike)):
            path = os.path.abspath(os.fspath(value))
            return Source(name=Path(path).stem or default_name,
                          path=path, role=role, readonly=readonly)
        raise TypeError('Unsupported source descriptor: %r' % (value,))

    def _register_source(self, source: Source) -> Source:
        self._sources.append(source)
        self._sources_by_name[source.name] = source
        return source

    def add_replica(self, replica: Union[str, os.PathLike, Source],
                    *, name: Optional[str] = None) -> Source:
        source = self._coerce_source(
            replica, role=SourceRole.REPLICA, readonly=True,
            default_name=name or ('replica-%d' % (len(self._sources),)))
        if name:
            source.name = name
        if source.name in self._sources_by_name:
            source.name = '%s-%s' % (source.name, uuid.uuid4().hex[:6])
        return self._register_source(source)

    @property
    def sources(self) -> List[Source]:
        return list(self._sources)

    @property
    def primary(self) -> Source:
        return self._sources[0]

    @property
    def replicas(self) -> List[Source]:
        return [s for s in self._sources if s.role != SourceRole.PRIMARY]

    def get_source(self, name: str) -> Source:
        try:
            return self._sources_by_name[name]
        except KeyError:
            raise KeyError('Unknown routed source %r; known: %s' % (
                name, sorted(self._sources_by_name)))

    @property
    def decisions(self) -> List[RouteDecision]:
        return self.route_log.records()

    @property
    def active_decision(self) -> Optional[RouteDecision]:
        return self._pin.get()

    @staticmethod
    def _driver_main_file(conn: sqlite3.Connection) -> Optional[str]:
        try:
            for row in conn.execute('PRAGMA database_list'):
                if row[1] == 'main':
                    return normalize_db_path(row[2])
        except sqlite3.Error:
            return None
        return None

    def _connect(self):
        if sqlite3 is None:
            raise ImproperlyConfigured('SQLite driver not installed!')
        decision = self._pin.get()
        source = decision.source if decision is not None else self.primary
        path = os.path.abspath(source.path)
        if source.readonly:
            target = sqlite_readonly_uri(path)
            conn = sqlite3.connect(target, timeout=self._timeout,
                                   isolation_level=None, uri=True,
                                   **self.connect_params)
        else:
            conn = sqlite3.connect(path, timeout=self._timeout,
                                  isolation_level=None,
                                  **self.connect_params)
        try:
            self._add_conn_hooks(conn)
            if source.role == SourceRole.REPLICA:
                conn.execute('PRAGMA query_only=ON')
            driver_path = self._driver_main_file(conn)
        except Exception:
            conn.close()
            raise
        state = self._state
        state.connected_path = driver_path
        state.route_path = path
        if decision is not None:
            decision.driver_path = driver_path
            decision.connection_id = id(conn)
        for listener in tuple(self.observers):
            try:
                listener('connection_opened', source=source, conn=conn,
                         driver_path=driver_path)
            except Exception:
                pass
        return conn

    def _bind_thread_connection(self, source: Source) -> None:
        state = self._state
        desired = os.path.abspath(source.path)
        with self._route_lock:
            if not state.closed and getattr(state, 'route_path', None) != desired:
                if state.transactions or state.ctx:
                    raise RuntimeError(
                        'Cannot switch the routed SQLite file while a '
                        'transaction or connection context is active; keep '
                        'the whole business read inside one route().')
                if state.conn is not None:
                    try:
                        self._close(state.conn)
                    finally:
                        state.reset()
            state.route_path = desired

    def _record(self, decision: RouteDecision) -> RouteDecision:
        self.route_log.add(decision)
        return decision

    def _write_audit(self, decision: RouteDecision) -> None:
        if self.audit_path:
            with open(self.audit_path, 'a', encoding='utf-8') as handle:
                handle.write(json.dumps(decision.to_dict(), ensure_ascii=False) + chr(10))

    def _explicit_decision(self,
                            source: Source,
                            reason: str,
                            business_id: str,
                            attempt: int,
                            min_version: Optional[int]) -> RouteDecision:
        version = self.policy.probe_version(source)
        source.version = version
        decision = RouteDecision(
            business_id=business_id,
            attempt=attempt,
            reason=reason,
            selected_name=source.name,
            selected_path=source.path,
            selected_role=source.role,
            requested_min_version=min_version,
            observed_version=version,
            candidates=[CandidateView(
                source.name, source.path, source.role, version,
                True, reason).to_dict()],
            source=source)
        return self._record(decision)

    @contextmanager
    def route(self,
              min_version: Optional[int] = None,
              *,
              source: Union[str, os.PathLike, Source, None] = None,
              source_name: Optional[str] = None,
              reason: Optional[str] = None,
              business_id: Optional[str] = None,
              attempt: int = 1,
              excluded: Optional[Sequence[str]] = None):
        """Pin one source for the wrapped business read.

        With no explicit source the policy chooses using min_version.  All
        Peewee work inside the block -- relation loads, prefetch and
        atomic -- uses the pinned file.
        """
        business_id = business_id or ('biz-%s' % uuid.uuid4().hex[:12])
        if source_name is not None:
            pinned = self.get_source(source_name)
            decision = self._explicit_decision(
                pinned, reason or 'explicit-source-pin', business_id,
                attempt, min_version)
        elif source is not None:
            if isinstance(source, Source):
                pinned = source
            else:
                pinned = self._coerce_source(
                    source, role=SourceRole.REPLICA, readonly=True,
                    default_name='pinned-source')
            decision = self._explicit_decision(
                pinned, reason or 'explicit-source-pin', business_id,
                attempt, min_version)
        else:
            decision = self.policy.select(
                self.sources, min_version=min_version,
                excluded=excluded, business_id=business_id,
                attempt=attempt)
            self._record(decision)

        token = self._pin.set(decision)
        state = self._state
        started = time.perf_counter()
        try:
            self._bind_thread_connection(decision.source)
            if not state.closed and state.conn is not None:
                decision.driver_path = getattr(state, 'connected_path', None)
                decision.connection_id = id(state.conn)
            yield decision
        except BaseException as exc:
            if decision.status == 'selected':
                decision.status = 'failed'
                decision.error = '%s: %s' % (type(exc).__name__, exc)
            raise
        else:
            if decision.status == 'selected':
                decision.status = 'succeeded'
        finally:
            decision.duration_ms = round(
                (time.perf_counter() - started) * 1000.0, 3)
            if not state.closed:
                decision.driver_path = getattr(state, 'connected_path', None)
                if state.conn is not None:
                    decision.connection_id = id(state.conn)
            self._pin.reset(token)
            self._write_audit(decision)

    @contextmanager
    def write(self, *,
              business_id: Optional[str] = None,
              reason: str = 'write-primary'):
        """Pin the writable primary file for a create/modify block."""
        with self.route(source=self.primary, reason=reason,
                        business_id=business_id) as decision:
            yield decision

    write_primary = write

    @contextmanager
    def read_snapshot(self,
                      min_version: Optional[int] = None,
                      **kwargs: Any):
        """Alias for route with a version barrier."""
        with self.route(min_version=min_version, **kwargs) as decision:
            yield decision

    def run_business_read(self,
                          operation: Callable[['SnapshotRouter', RouteDecision], Any],
                          *,
                          min_version: Optional[int] = None,
                          business_id: Optional[str] = None,
                          attempts: int = 1,
                          retry_errors: Sequence[type] = (sqlite3.OperationalError,
                                                          PeeweeOperationalError),
                          failover: bool = True,
                          backoff: float = 0.0,
                          **route_kwargs: Any) -> Any:
        """Run a business read with routing and retry auditing.

        Each attempt enters a fresh route selection and records a
        RouteDecision sharing business_id with an incremented attempt.
        Retryable errors trigger another attempt; when failover is set the
        failed replica is excluded so the retry can move to another
        snapshot or the primary.
        """
        business_id = business_id or ('biz-%s' % uuid.uuid4().hex[:12])
        excluded: set = set()
        retry_types = tuple(retry_errors)
        for attempt in range(1, max(1, int(attempts)) + 1):
            try:
                with self.route(min_version=min_version,
                                business_id=business_id,
                                attempt=attempt,
                                excluded=excluded or None,
                                **route_kwargs) as decision:
                    return operation(self, decision)
            except Exception as exc:
                if attempt >= attempts or not isinstance(exc, retry_types):
                    raise
                if backoff:
                    time.sleep(backoff)
                if failover:
                    prior = self.route_log.for_business(business_id)
                    failed_decision = prior[-1] if prior else None
                    if (failed_decision is not None
                            and failed_decision.selected_role != SourceRole.PRIMARY):
                        excluded.add(failed_decision.selected_name)
        raise RuntimeError('Unreachable: retry loop exhausted')


ReadReplicaRouter = SnapshotRouter
ReadReplicaDatabase = SnapshotRouter
ReplicaRouter = SnapshotRouter
SnapshotDatabase = SnapshotRouter


default_route_log = RouteLog()


def get_default_route_log() -> RouteLog:
    return default_route_log


def create_snapshot_router(primary: Union[str, os.PathLike, Source],
                           replicas: Sequence[Union[str, os.PathLike, Source]] = (),
                           **kwargs: Any) -> SnapshotRouter:
    return SnapshotRouter(primary, replicas, **kwargs)


create_read_router = create_snapshot_router
build_router = create_snapshot_router


@contextmanager
def snapshot_read(router: SnapshotRouter,
                  min_version: Optional[int] = None,
                  **kwargs: Any):
    """Functional wrapper around SnapshotRouter.route."""
    with router.route(min_version=min_version, **kwargs) as decision:
        yield decision


def run_business_read(router: SnapshotRouter,
                      operation: Callable[[SnapshotRouter, RouteDecision], Any],
                      **kwargs: Any) -> Any:
    """Functional wrapper around SnapshotRouter.run_business_read."""
    return router.run_business_read(operation, **kwargs)
