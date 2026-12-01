"""Online shard-count migration for FanoutCache.

A FanoutCache distributes keys across shard sub-directories (000, 001, ...)
using disk.hash(key) % shards. Changing the shard count changes the home
shard of most keys, so the existing shard directories cannot simply be
reopened with a new count.

This module provides an explicit, resumable migration entry point that moves
a shared fanout directory from one shard count to another while ordinary
get/set/delete traffic continues against the old layout.

Visible phases
--------------

prepare:
    Acquire a cross-process migration lock, create the durable state file,
    install change-journal triggers on the source shard databases and create
    the staged destination shards.

copy:
    Copy rows (including the absolute expire_time, tag and file-backed
    values) into staged destination shards in short batches. Progress is
    checkpointed after every batch, so an interrupted migration reopens and
    continues instead of restarting.

reconcile:
    Replay the change journal recorded by the source triggers. Deletes and
    updates that race with copying are applied to the staged shards using
    per-key / short transactions.

verify:
    Stream source and destination rows in short batches and repair
    mismatches. A destination row whose key no longer exists in its old home
    shard is removed, which prevents a deleted key from being resurrected
    from a copied snapshot.

switch:
    Hold brief write locks on the source shard databases, drain the journal
    one final time, then rename the old shard directories into a backup area
    and install the staged shards as the canonical 000..N directories. A
    marker file records the new layout.

done:
    Migration finished. Reopen the directory with the new shard count to
    serve the migrated data.

The migration never uses one long transaction that blocks all operations:
copying, reconciliation and verification use short batches, and the only
locks held across the cutover are brief source-database write locks for the
final journal drain and directory renames.

Typical usage::

    from diskcache.migrate import migrate_shards

    # The two workers keep serving the old layout while this runs.
    report = migrate_shards('/path/to/shared-cache', new_shards=3)

    # Then reopen (or rolling-restart) the workers with shards=3.
    from diskcache import FanoutCache
    cache = FanoutCache('/path/to/shared-cache', shards=3)

A live FanoutCache can also run the migration and rebind itself::

    cache = FanoutCache('/path/to/shared-cache', shards=2)
    report = cache.migrate_shards(3)
    assert cache._count == 3
"""

import contextlib as cl
import json
import logging
import os
import os.path as op
import shutil
import sqlite3
import threading
import time

from .core import DEFAULT_SETTINGS, DBNAME, Cache, Disk

try:  # pragma: no cover - platform specific
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

logger = logging.getLogger(__name__)

MIGRATION_DIRNAME = '.shard-migration'
STATE_FILENAME = 'state.json'
MARKER_FILENAME = 'marker.json'
LOCK_FILENAME = 'lock'

PHASE_PREPARE = 'prepare'
PHASE_COPY = 'copy'
PHASE_RECONCILE = 'reconcile'
PHASE_VERIFY = 'verify'
PHASE_SWITCH = 'switch'
PHASE_DONE = 'done'

MIGRATION_PHASES = (
    PHASE_PREPARE,
    PHASE_COPY,
    PHASE_RECONCILE,
    PHASE_VERIFY,
    PHASE_SWITCH,
    PHASE_DONE,
)

_ROW_COLUMNS = (
    'key',
    'raw',
    'store_time',
    'expire_time',
    'access_time',
    'access_count',
    'tag',
    'size',
    'mode',
    'filename',
    'value',
)

_SELECT_ROW = 'SELECT rowid, %s FROM Cache' % ', '.join(_ROW_COLUMNS)

_JOURNAL_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS MigrationJournal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    op TEXT NOT NULL,
    db_key BLOB,
    raw INTEGER,
    rowid INTEGER,
    ts REAL NOT NULL
)
"""

_JOURNAL_TRIGGER_SQL = (
    """
    CREATE TRIGGER IF NOT EXISTS MigrationJournal_insert
    AFTER INSERT ON Cache FOR EACH ROW BEGIN
        INSERT INTO MigrationJournal(op, db_key, raw, rowid, ts)
        VALUES ('insert', NEW.key, NEW.raw, NEW.rowid,
                CAST(strftime('%s', 'now') AS REAL));
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS MigrationJournal_update
    AFTER UPDATE ON Cache FOR EACH ROW BEGIN
        INSERT INTO MigrationJournal(op, db_key, raw, rowid, ts)
        VALUES ('update', NEW.key, NEW.raw, NEW.rowid,
                CAST(strftime('%s', 'now') AS REAL));
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS MigrationJournal_delete
    AFTER DELETE ON Cache FOR EACH ROW BEGIN
        INSERT INTO MigrationJournal(op, db_key, raw, rowid, ts)
        VALUES ('delete', OLD.key, OLD.raw, OLD.rowid,
                CAST(strftime('%s', 'now') AS REAL));
    END
    """,
)


class MigrationError(Exception):
    """Base class for shard migration errors."""


class MigrationInProgress(MigrationError):
    """Another migration is already running on the cache directory."""


class MigrationPhase:
    """Named, visible migration phases."""

    PREPARE = PHASE_PREPARE
    COPY = PHASE_COPY
    RECONCILE = PHASE_RECONCILE
    VERIFY = PHASE_VERIFY
    SWITCH = PHASE_SWITCH
    DONE = PHASE_DONE
    ALL = MIGRATION_PHASES


class MigrationEvent:
    """Progress event emitted by ShardMigration.

    Callbacks receive an event for every phase transition and batch. The
    kind attribute is one of 'phase', 'batch', 'key', 'journal', 'verify'
    or 'done'. Event attributes that do not apply to a particular kind are
    None.

    A callback may block (for example on a threading.Event) to pause the
    migration at a deterministic point; the copy loop holds no database
    transaction while invoking key/batch callbacks.
    """

    __slots__ = (
        'kind',
        'phase',
        'message',
        'migration_id',
        'old_shards',
        'new_shards',
        'source_shard',
        'destination_shard',
        'batch',
        'batch_rows',
        'copied',
        'total',
        'key',
        'seq',
        'state',
    )

    def __init__(self, **values):
        for name in self.__slots__:
            setattr(self, name, values.get(name))

    def to_dict(self):
        """Return the event fields as a dictionary."""
        return {name: getattr(self, name) for name in self.__slots__}

    def __repr__(self):
        return 'MigrationEvent(%r)' % (self.to_dict(),)


class MigrationReport(dict):
    """Result of a migration run. Mapping and attribute access supported."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name) from None


class _MigrationLock:
    """Cross-process exclusive lock for a migration directory."""

    def __init__(self, path):
        self.path = path
        self._fd = None
        self._mkdir = False

    def acquire(self):
        meta_dir = op.dirname(self.path)
        os.makedirs(meta_dir, exist_ok=True)

        if fcntl is not None:
            self._fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o644)
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                os.close(self._fd)
                self._fd = None
                raise MigrationInProgress(
                    'another shard migration is active for %s' % meta_dir
                ) from error
            return

        # Fallback for platforms without fcntl: atomic directory lock.
        lock_dir = self.path + '.d'
        for _ in range(2):
            try:
                os.mkdir(lock_dir)
                break
            except FileExistsError:
                pid_path = op.join(lock_dir, 'pid')
                with cl.suppress(OSError), open(pid_path, encoding='utf-8') as fh:
                    pid = int(fh.read().strip())
                alive = True
                try:
                    os.kill(pid, 0)
                except OSError:
                    alive = False
                if alive:
                    raise MigrationInProgress(
                        'another shard migration is active for %s' % meta_dir
                    )
                shutil.rmtree(lock_dir, ignore_errors=True)
        else:  # pragma: no cover
            raise MigrationInProgress('could not acquire migration lock')
        self._mkdir = True
        with open(op.join(lock_dir, 'pid'), 'w', encoding='utf-8') as fh:
            fh.write(str(os.getpid()))

    def release(self):
        if self._fd is not None:
            with cl.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            with cl.suppress(OSError):
                os.close(self._fd)
            self._fd = None
        if self._mkdir:
            shutil.rmtree(self.path + '.d', ignore_errors=True)
            self._mkdir = False


class ShardMigration:
    """Migrate a shared FanoutCache directory between shard counts.

    The migration is online (ordinary get/set/delete continue against the
    old shards during the copy phases), resumable after a failure before the
    switch, and reports progress through phase state and callbacks.

    :param str directory: shared FanoutCache directory
    :param int new_shards: target number of shards (default 3)
    :param int old_shards: current number of shards; auto-detected when
        omitted
    :param int batch_size: rows copied/replayed per short batch
    :param float timeout: SQLite busy timeout in seconds for migrations
    :param disk: Disk subclass used by the source cache
    :param bool verify: run the streaming verify/repair phase (default True)
    :param bool keep_backup: retain the renamed old shard directories under
        .shard-migration/backups after switch (default True)
    :param callback: callable invoked with a MigrationEvent for every phase
        and batch; may block to pause the migration
    :param on_phase: optional callable(phase, event) phase callback
    :param on_batch: optional callable invoked with a batch MigrationEvent
    :param on_key: optional callable invoked with a key MigrationEvent after
        each key is copied into staging
    :param progress/progress_callback/on_progress/progress_cb/hook:
        additional aliases for callback
    """

    def __init__(
        self,
        directory,
        new_shards=3,
        old_shards=None,
        *,
        shards=None,
        target_shards=None,
        batch_size=256,
        timeout=0.010,
        disk=Disk,
        verify=True,
        keep_backup=True,
        callback=None,
        progress=None,
        progress_callback=None,
        on_progress=None,
        progress_cb=None,
        hook=None,
        on_phase=None,
        on_batch=None,
        on_key=None,
    ):
        if shards is not None:
            new_shards = shards
        if target_shards is not None:
            new_shards = target_shards

        self.directory = op.expandvars(
            op.expanduser(os.fspath(directory))
        )
        self.new_shards = int(new_shards)
        self.old_shards = None if old_shards is None else int(old_shards)
        self.batch_size = max(1, int(batch_size))
        self.timeout = float(timeout)
        self.disk = disk
        self.verify = bool(verify)
        self.keep_backup = bool(keep_backup)

        self.meta_dir = op.join(self.directory, MIGRATION_DIRNAME)
        self.state_path = op.join(self.meta_dir, STATE_FILENAME)
        self.marker_path = op.join(self.meta_dir, MARKER_FILENAME)
        self.lock_path = op.join(self.meta_dir, LOCK_FILENAME)

        self._callbacks = []
        for candidate in (
            callback,
            progress,
            progress_callback,
            on_progress,
            progress_cb,
            hook,
        ):
            if callable(candidate):
                self._callbacks.append(candidate)
        self._phase_callback = on_phase if callable(on_phase) else None
        self._batch_callback = on_batch if callable(on_batch) else None
        self._key_callback = on_key if callable(on_key) else None

        self._gate = threading.Event()
        self._gate.set()

        self.state = None
        self.migration_id = None
        self._lock = None
        self._source_conns = []
        self._source_settings = []
        self._dest_caches = []
        self._guard_conns = []
        self._route_disk = None
        self._total_rows = 0

    @property
    def phase(self):
        """Current persisted phase name, or None before run."""
        return None if self.state is None else self.state.get('phase')

    def status(self):
        """Return a copy of the durable migration state dictionary."""
        return json.loads(json.dumps(self.state))

    def pause(self):
        """Pause batch processing at the next row/batch boundary."""
        self._gate.clear()

    def resume(self):
        """Release a pause requested with pause."""
        self._gate.set()

    def _wait_gate(self):
        self._gate.wait()

    def run(self):
        """Run the migration to completion, resuming any prior attempt.

        :return: MigrationReport
        :raises MigrationError: if the directory is not a compatible
            FanoutCache or the migration cannot proceed
        """
        lock = _MigrationLock(self.lock_path)
        lock.acquire()
        self._lock = lock
        try:
            self._load_or_create_state()
            if self.state['phase'] == PHASE_DONE and self._marker_matches():
                self._emit('done', message='migration already complete')
                return self._build_report()

            self._prepare()

            if self.state['phase'] != PHASE_SWITCH:
                self._copy()
                self._reconcile()
                if self.verify:
                    self._verify()
                else:
                    self._set_phase(PHASE_VERIFY, 'verify skipped by request')
                self._switch()
            else:
                # Resuming an attempt that reached the cutover phase.
                self._switch()

            return self._finish()
        except BaseException as error:
            self._record_error(error)
            raise
        finally:
            self._close_resources()

    # Convenience aliases.
    migrate = run
    execute = run

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._close_resources()

    # ------------------------------------------------------------------ state

    def _load_or_create_state(self):
        os.makedirs(self.meta_dir, exist_ok=True)

        if op.isfile(self.state_path):
            with open(self.state_path, encoding='utf-8') as fh:
                state = json.load(fh)
            if int(state.get('new_shards', -1)) != self.new_shards:
                raise MigrationError(
                    'state file %s records %s shards but %s requested'
                    % (self.state_path, state.get('new_shards'),
                       self.new_shards)
                )
            if self.old_shards is not None and int(
                state.get('old_shards', -1)
            ) != self.old_shards:
                raise MigrationError(
                    'state file %s records %s old shards but %s requested'
                    % (self.state_path, state.get('old_shards'),
                       self.old_shards)
                )
            self.state = state
            self.migration_id = state['id']
            self.old_shards = int(state['old_shards'])
            self.new_shards = int(state['new_shards'])
            return

        old_shards = self.old_shards
        if old_shards is None:
            old_shards = self._detect_old_shards()
        if not isinstance(old_shards, int) or old_shards < 1:
            raise MigrationError('old_shards must be a positive integer')
        if self.new_shards < 1:
            raise MigrationError('new_shards must be a positive integer')

        migration_id = (
            time.strftime('%Y%m%d%H%M%S') + '-' + os.urandom(4).hex()
        )
        stage_root = op.join(self.meta_dir, 'stage', migration_id)
        backup_root = op.join(self.meta_dir, 'backups', migration_id)
        state = {
            'version': 1,
            'id': migration_id,
            'directory': self.directory,
            'old_shards': old_shards,
            'new_shards': self.new_shards,
            'disk': '%s.%s' % (self.disk.__module__, self.disk.__qualname__),
            'batch_size': self.batch_size,
            'phase': PHASE_PREPARE,
            'created_at': time.time(),
            'updated_at': time.time(),
            'error': None,
            'sources': [
                {
                    'index': index,
                    'path': op.join(self.directory, '%03d' % index),
                    'last_rowid': 0,
                    'copied': 0,
                    'journal_seq': 0,
                    'batches': 0,
                    'copy_done': False,
                    'journal_ready': False,
                }
                for index in range(old_shards)
            ],
            'dest_paths': [
                op.join(stage_root, '%03d' % index)
                for index in range(self.new_shards)
            ],
            'stage_root': stage_root,
            'backup_root': backup_root,
            'cutover': {
                'drained': False,
                'old_moved': [],
                'new_installed': [],
                'marker': False,
            },
            'counts': {
                'copied': 0,
                'reconciled': 0,
                'deleted': 0,
                'repaired': 0,
                'removed': 0,
            },
            'phases_seen': [PHASE_PREPARE],
        }
        self.state = state
        self.migration_id = migration_id
        self.old_shards = old_shards
        self._save_state()

    def _detect_old_shards(self):
        names = []
        for name in os.listdir(self.directory):
            if len(name) == 3 and name.isdigit():
                shard_dir = op.join(self.directory, name)
                if op.isdir(shard_dir) and op.isfile(
                    op.join(shard_dir, DBNAME)
                ):
                    names.append(int(name))
        if not names:
            raise MigrationError(
                'no FanoutCache shard directories (000, 001, ...) found in '
                '%s; pass old_shards explicitly' % self.directory
            )
        expected = list(range(len(names)))
        if sorted(names) != expected:
            raise MigrationError(
                'shard directories %r are not contiguous from 0; pass '
                'old_shards explicitly' % sorted(names)
            )
        return len(names)

    def _save_state(self):
        self.state['updated_at'] = time.time()
        tmp_path = '%s.tmp.%d' % (self.state_path, os.getpid())
        with open(tmp_path, 'w', encoding='utf-8') as fh:
            json.dump(self.state, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self.state_path)

    def _record_error(self, error):
        if self.state is None:
            return
        with cl.suppress(Exception):
            self.state['error'] = '%s: %s' % (type(error).__name__, error)
            self.state['error_at'] = time.time()
            self._save_state()
        logger.warning(
            'shard migration %s failed at phase %s: %s',
            self.migration_id, self.phase, error,
        )

    def _set_phase(self, phase, message=None):
        self.state['phase'] = phase
        seen = self.state.setdefault('phases_seen', [])
        if phase not in seen:
            seen.append(phase)
        self._save_state()
        self._emit('phase', message=message)

    def _marker_matches(self):
        if not op.isfile(self.marker_path):
            return False
        try:
            with open(self.marker_path, encoding='utf-8') as fh:
                marker = json.load(fh)
        except (OSError, ValueError):
            return False
        return int(marker.get('shards', -1)) == self.new_shards

    # ------------------------------------------------------------- events

    def _emit(self, kind, **fields):
        event = MigrationEvent(
            kind=kind,
            phase=self.phase,
            migration_id=self.migration_id,
            old_shards=self.old_shards,
            new_shards=self.new_shards,
            state=self.state,
            **fields,
        )
        for callback in self._callbacks:
            callback(event)
        if kind == 'phase' and self._phase_callback is not None:
            self._phase_callback(event.phase, event)
        elif kind == 'batch' and self._batch_callback is not None:
            self._batch_callback(event)
        elif kind == 'key' and self._key_callback is not None:
            self._key_callback(event)
        logger.info(
            'migration %s [%s] %s',
            self.migration_id, kind, fields.get('message', ''),
        )
        return event

    # ------------------------------------------------------------- prepare

    def _prepare(self):
        self._set_phase(
            PHASE_PREPARE, 'acquiring journal and staging shards'
        )

        self._source_conns = []
        self._source_settings = []
        for info in self.state['sources']:
            db_path = op.join(info['path'], DBNAME)
            if not op.isfile(db_path):
                raise MigrationError(
                    'source shard database not found: %s' % db_path
                )
            con = sqlite3.connect(
                db_path, timeout=self.timeout, isolation_level=None
            )
            self._source_conns.append(con)
            settings = dict(con.execute('SELECT key, value FROM Settings'))
            self._source_settings.append(settings)
            con.execute(_JOURNAL_TABLE_SQL)
            for trigger_sql in _JOURNAL_TRIGGER_SQL:
                con.execute(trigger_sql)
            info['journal_ready'] = True

        self._route_disk = self._build_route_disk()

        source_settings = self._source_settings[0]
        dest_settings = {
            key: value
            for key, value in source_settings.items()
            if key in DEFAULT_SETTINGS
        }

        self._dest_caches = []
        for dest_path in self.state['dest_paths']:
            cache = Cache(
                dest_path,
                timeout=self.timeout,
                disk=self.disk,
                **dest_settings,
            )
            self._dest_caches.append(cache)

        self._total_rows = sum(
            con.execute('SELECT COUNT(*) FROM Cache').fetchone()[0]
            for con in self._source_conns
        )
        self._save_state()

    def _build_route_disk(self):
        settings = self._source_settings[0] if self._source_settings else {}
        kwargs = {
            key[5:]: value
            for key, value in settings.items()
            if key.startswith('disk_')
        }
        try:
            return self.disk(self.directory, **kwargs)
        except Exception:  # pragma: no cover - defensive
            logger.debug('routing disk construction failed', exc_info=True)
            return Disk(self.directory)

    def _route(self, key):
        return self._route_disk.hash(key) % self.new_shards

    def _key_from_row(self, row):
        return self._route_disk.get(row[1], row[2])

    # --------------------------------------------------------------- copy

    def _copy(self):
        self._set_phase(PHASE_COPY, 'copying rows in short batches')

        for source_index, info in enumerate(self.state['sources']):
            if info.get('copy_done'):
                continue

            con = self._source_conns[source_index]
            while True:
                self._wait_gate()
                cursor = int(info['last_rowid'])
                rows = con.execute(
                    _SELECT_ROW + ' WHERE rowid > ? ORDER BY rowid LIMIT ?',
                    (cursor, self.batch_size),
                ).fetchall()
                if not rows:
                    info['copy_done'] = True
                    self._save_state()
                    break

                prepared = self._prepare_rows(source_index, rows)
                self._upsert_grouped(prepared)

                info['last_rowid'] = rows[-1][0]
                info['copied'] = int(info.get('copied', 0)) + len(rows)
                info['batches'] = int(info.get('batches', 0)) + 1
                self.state['counts']['copied'] += len(rows)
                self._save_state()

                self._emit(
                    'batch',
                    source_shard=source_index,
                    batch=info['batches'],
                    batch_rows=len(rows),
                    copied=self.state['counts']['copied'],
                    total=self._total_rows,
                )
                for destination_index, key, _row in prepared:
                    self._emit(
                        'key',
                        key=key,
                        source_shard=source_index,
                        destination_shard=destination_index,
                    )
                self._wait_gate()

    def _prepare_rows(self, source_index, rows):
        source_dir = self.state['sources'][source_index]['path']
        prepared = []
        for row in rows:
            key = self._key_from_row(row)
            destination_index = self._route(key)
            filename = row[10]
            if filename is not None:
                self._copy_value_file(
                    op.join(source_dir, filename),
                    op.join(
                        self.state['dest_paths'][destination_index], filename
                    ),
                )
            prepared.append((destination_index, key, row))
        return prepared

    @staticmethod
    def _copy_value_file(source_path, destination_path):
        os.makedirs(op.dirname(destination_path), exist_ok=True)
        shutil.copyfile(source_path, destination_path)

    def _upsert_grouped(self, prepared):
        groups = {}
        order = []
        for destination_index, _key, row in prepared:
            if destination_index not in groups:
                groups[destination_index] = []
                order.append(destination_index)
            groups[destination_index].append(row)

        orphans = []
        for destination_index in order:
            cache = self._dest_caches[destination_index]
            con = cache._con
            con.execute('BEGIN IMMEDIATE')
            try:
                for row in groups[destination_index]:
                    old_filename = self._upsert_row(con, row)
                    new_filename = row[10]
                    if (
                        old_filename is not None
                        and old_filename != new_filename
                    ):
                        orphans.append((destination_index, old_filename))
                con.execute('COMMIT')
            except BaseException:
                with cl.suppress(sqlite3.Error):
                    con.execute('ROLLBACK')
                raise
        for destination_index, filename in orphans:
            self._dest_caches[destination_index].disk.remove(filename)

    @staticmethod
    def _upsert_row(con, row):
        """Insert or update one full Cache row. Return old filename."""
        (
            _,
            key,
            raw,
            store_time,
            expire_time,
            access_time,
            access_count,
            tag,
            size,
            mode,
            filename,
            value,
        ) = row
        existing = con.execute(
            'SELECT rowid, filename FROM Cache WHERE key = ? AND raw = ?',
            (key, raw),
        ).fetchone()
        if existing is not None:
            destination_rowid, old_filename = existing
            con.execute(
                'UPDATE Cache SET store_time = ?, expire_time = ?,'
                ' access_time = ?, access_count = ?, tag = ?, size = ?,'
                ' mode = ?, filename = ?, value = ? WHERE rowid = ?',
                (
                    store_time,
                    expire_time,
                    access_time,
                    access_count,
                    tag,
                    size,
                    mode,
                    filename,
                    value,
                    destination_rowid,
                ),
            )
            return old_filename

        con.execute(
            'INSERT INTO Cache ('
            'key, raw, store_time, expire_time, access_time, access_count,'
            ' tag, size, mode, filename, value) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (
                key,
                raw,
                store_time,
                expire_time,
                access_time,
                access_count,
                tag,
                size,
                mode,
                filename,
                value,
            ),
        )
        return None

    def _upsert_one(self, destination_index, row):
        cache = self._dest_caches[destination_index]
        con = cache._con
        con.execute('BEGIN IMMEDIATE')
        try:
            old_filename = self._upsert_row(con, row)
            con.execute('COMMIT')
        except BaseException:
            with cl.suppress(sqlite3.Error):
                con.execute('ROLLBACK')
            raise
        new_filename = row[10]
        if old_filename is not None and old_filename != new_filename:
            cache.disk.remove(old_filename)

    def _dest_delete(self, destination_index, db_key, raw):
        cache = self._dest_caches[destination_index]
        con = cache._con
        filename = None
        con.execute('BEGIN IMMEDIATE')
        try:
            found = con.execute(
                'SELECT rowid, filename FROM Cache WHERE key = ? AND raw = ?',
                (db_key, raw),
            ).fetchone()
            if found is not None:
                rowid, filename = found
                con.execute('DELETE FROM Cache WHERE rowid = ?', (rowid,))
            con.execute('COMMIT')
        except BaseException:
            with cl.suppress(sqlite3.Error):
                con.execute('ROLLBACK')
            raise
        if filename is not None:
            cache.disk.remove(filename)

    # ----------------------------------------------------------- reconcile

    def _reconcile(self):
        self._set_phase(PHASE_RECONCILE, 'replaying change journal')
        for source_index in range(len(self.state['sources'])):
            applied = self._drain_journal(source_index)
            if applied:
                self._emit(
                    'journal',
                    source_shard=source_index,
                    seq=self.state['sources'][source_index]['journal_seq'],
                    batch_rows=applied,
                )

    def _drain_journal(self, source_index):
        info = self.state['sources'][source_index]
        applied = 0
        while True:
            self._wait_gate()
            cursor = int(info['journal_seq'])
            entries = self._source_conns[source_index].execute(
                'SELECT seq, op, db_key, raw FROM MigrationJournal '
                'WHERE seq > ? ORDER BY seq LIMIT ?',
                (cursor, self.batch_size),
            ).fetchall()
            if not entries:
                return applied
            for seq, operation, db_key, raw in entries:
                self._apply_journal_entry(
                    source_index, operation, db_key, raw
                )
                info['journal_seq'] = seq
            applied += len(entries)
            self.state['counts']['reconciled'] += len(entries)
            self._save_state()

    def _apply_journal_entry(self, source_index, operation, db_key, raw):
        try:
            key = self._route_disk.get(db_key, raw)
        except Exception:
            key = db_key
        destination_index = self._route(key)

        if operation == 'delete':
            self._dest_delete(destination_index, db_key, raw)
            self.state['counts']['deleted'] += 1
            return

        row = self._source_conns[source_index].execute(
            _SELECT_ROW + ' WHERE key = ? AND raw = ?', (db_key, raw)
        ).fetchone()
        if row is None:
            self._dest_delete(destination_index, db_key, raw)
            self.state['counts']['deleted'] += 1
            return

        destination_index = self._route(self._key_from_row(row))
        filename = row[10]
        if filename is not None:
            self._copy_value_file(
                op.join(
                    self.state['sources'][source_index]['path'], filename
                ),
                op.join(
                    self.state['dest_paths'][destination_index], filename
                ),
            )
        self._upsert_one(destination_index, row)

    # --------------------------------------------------------------- verify

    def _verify(self):
        self._set_phase(PHASE_VERIFY, 'verifying and repairing rows')
        self._verify_forward()
        self._verify_backward()

    def _verify_forward(self):
        compared = 0
        for source_index, info in enumerate(self.state['sources']):
            cursor = 0
            while True:
                self._wait_gate()
                rows = self._source_conns[source_index].execute(
                    _SELECT_ROW + ' WHERE rowid > ? ORDER BY rowid LIMIT ?',
                    (cursor, self.batch_size),
                ).fetchall()
                if not rows:
                    break
                cursor = rows[-1][0]
                for row in rows:
                    key = self._key_from_row(row)
                    destination_index = self._route(key)
                    cache = self._dest_caches[destination_index]
                    current = cache._con.execute(
                        'SELECT store_time, expire_time, access_time,'
                        ' access_count, tag, size, mode, filename, value '
                        'FROM Cache WHERE key = ? AND raw = ?',
                        (row[1], row[2]),
                    ).fetchone()
                    expected = row[3:]
                    if current != expected:
                        filename = row[10]
                        if filename is not None:
                            self._copy_value_file(
                                op.join(info['path'], filename),
                                op.join(
                                    self.state['dest_paths'][destination_index],
                                    filename,
                                ),
                            )
                        self._upsert_one(destination_index, row)
                        self.state['counts']['repaired'] += 1
                    compared += 1
                self._emit(
                    'verify',
                    source_shard=source_index,
                    batch_rows=len(rows),
                    copied=compared,
                )

    def _verify_backward(self):
        for destination_index, cache in enumerate(self._dest_caches):
            cursor = 0
            while True:
                self._wait_gate()
                rows = cache._con.execute(
                    'SELECT rowid, key, raw FROM Cache '
                    'WHERE rowid > ? ORDER BY rowid LIMIT ?',
                    (cursor, self.batch_size),
                ).fetchall()
                if not rows:
                    break
                cursor = rows[-1][0]
                for _rowid, db_key, raw in rows:
                    try:
                        key = self._route_disk.get(db_key, raw)
                        old_index = self._route_with_count(
                            key, self.old_shards
                        )
                    except Exception:
                        continue
                    exists = self._source_conns[old_index].execute(
                        'SELECT 1 FROM Cache WHERE key = ? AND raw = ?',
                        (db_key, raw),
                    ).fetchone()
                    if exists is None:
                        self._dest_delete(destination_index, db_key, raw)
                        self.state['counts']['removed'] += 1

    def _route_with_count(self, key, shard_count):
        return self._route_disk.hash(key) % shard_count

    # -------------------------------------------------------------- switch

    def _switch(self):
        self._set_phase(PHASE_SWITCH, 'final drain and directory cutover')
        cutover = self.state.setdefault('cutover', {})
        cutover.setdefault('drained', False)
        cutover.setdefault('old_moved', [])
        cutover.setdefault('new_installed', [])
        cutover.setdefault('marker', False)
        self._save_state()

        if not cutover['drained']:
            guards = []
            try:
                for con in self._source_conns:
                    self._begin_immediate(con)
                    guards.append(con)
                self._guard_conns = guards

                for source_index in range(len(self.state['sources'])):
                    self._drain_journal(source_index)

                for cache in self._dest_caches:
                    cache.close()

                cutover['drained'] = True
                self._save_state()
            except BaseException:
                for con in guards:
                    with cl.suppress(sqlite3.Error):
                        con.execute('ROLLBACK')
                self._guard_conns = []
                raise
        else:
            for cache in self._dest_caches:
                cache.close()

        self._swap_directories()

        for con in self._guard_conns:
            with cl.suppress(sqlite3.Error):
                con.execute('COMMIT')
        self._guard_conns = []

        self._write_marker()
        cutover['marker'] = True
        self.state['switched_at'] = time.time()
        self._save_state()

    @staticmethod
    def _begin_immediate(con, deadline_seconds=60.0):
        deadline = time.time() + deadline_seconds
        while True:
            try:
                con.execute('BEGIN IMMEDIATE')
                return
            except sqlite3.OperationalError as error:
                if (
                    str(error) != 'database is locked'
                    or time.time() > deadline
                ):
                    raise MigrationError(
                        'timed out waiting for source shard write lock'
                    ) from error
                time.sleep(0.005)

    def _swap_directories(self):
        cutover = self.state['cutover']
        backup_root = self.state['backup_root']
        stage_root = self.state['stage_root']
        markers_dir = op.join(stage_root, '_markers')
        os.makedirs(backup_root, exist_ok=True)
        os.makedirs(markers_dir, exist_ok=True)

        for source_index in range(self.old_shards):
            if source_index in cutover['old_moved']:
                continue
            canonical = op.join(self.directory, '%03d' % source_index)
            backup = op.join(backup_root, '%03d' % source_index)
            if op.isdir(canonical):
                if op.exists(backup):
                    raise MigrationError(
                        'backup target already exists: %s' % backup
                    )
                os.rename(canonical, backup)
            elif op.isdir(backup):
                pass  # Moved by a previous attempt before state was saved.
            else:
                raise MigrationError(
                    'missing source shard directory: %s' % canonical
                )
            cutover['old_moved'].append(source_index)
            self._save_state()

        for destination_index in range(self.new_shards):
            if destination_index in cutover['new_installed']:
                continue
            stage = self.state['dest_paths'][destination_index]
            canonical = op.join(self.directory, '%03d' % destination_index)
            ready_marker = op.join(
                markers_dir, '%03d.ready' % destination_index
            )

            if op.isdir(canonical):
                if op.isfile(ready_marker) and op.isfile(
                    op.join(canonical, DBNAME)
                ):
                    if op.isdir(stage):
                        shutil.rmtree(stage, ignore_errors=True)
                else:
                    raise MigrationError(
                        'canonical shard path %s exists and is not a '
                        'staged migration shard; refusing to overwrite'
                        % canonical
                    )
            else:
                if not op.isdir(stage):
                    raise MigrationError(
                        'staged shard directory missing: %s' % stage
                    )
                with open(ready_marker, 'w', encoding='utf-8') as fh:
                    fh.write(self.migration_id or '')
                os.rename(stage, canonical)

            cutover['new_installed'].append(destination_index)
            self._save_state()

        if not self.keep_backup:
            shutil.rmtree(backup_root, ignore_errors=True)

    def _write_marker(self):
        marker = {
            'version': 1,
            'migration_id': self.migration_id,
            'directory': self.directory,
            'old_shards': self.old_shards,
            'shards': self.new_shards,
            'disk': self.state.get('disk'),
            'switched_at': time.time(),
        }
        tmp_path = self.marker_path + '.tmp'
        with open(tmp_path, 'w', encoding='utf-8') as fh:
            json.dump(marker, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self.marker_path)

    def _finish(self):
        self.state['finished_at'] = time.time()
        self._set_phase(PHASE_DONE, 'migration complete')
        return self._build_report()

    def _build_report(self):
        return MigrationReport(
            migration_id=self.migration_id,
            phase=PHASE_DONE,
            directory=self.directory,
            old_shards=self.old_shards,
            new_shards=self.new_shards,
            marker=self.marker_path,
            backup=self.state['backup_root'],
            meta=self.meta_dir,
            counts=dict(self.state.get('counts', {})),
            phases=list(MIGRATION_PHASES),
            phases_seen=list(self.state.get('phases_seen', [])),
            state=self.status(),
        )

    def _close_resources(self):
        for cache in getattr(self, '_dest_caches', []):
            with cl.suppress(Exception):
                cache.close()
        for con in getattr(self, '_source_conns', []):
            with cl.suppress(sqlite3.Error):
                con.close()
        self._guard_conns = []
        if self._lock is not None:
            self._lock.release()
            self._lock = None


def migration_status(directory):
    """Return the durable migration state for directory or None.

    :param str directory: FanoutCache directory
    :return: state dictionary, or None when no migration was started
    """
    state_path = op.join(
        op.expandvars(op.expanduser(os.fspath(directory))),
        MIGRATION_DIRNAME,
        STATE_FILENAME,
    )
    if not op.isfile(state_path):
        return None
    with open(state_path, encoding='utf-8') as fh:
        return json.load(fh)


def migrate_shards(directory, new_shards=3, old_shards=None, **options):
    """Migrate a FanoutCache directory to a new shard count.

    This is the explicit migration entry point. It creates a ShardMigration
    and runs it to completion. A FanoutCache instance may be passed as
    directory, in which case its FanoutCache.migrate_shards method is used
    and the live handle is rebound to the new shard count.

    See ShardMigration for the full list of options and callback hooks, and
    the module documentation for the phase protocol.

    :param directory: cache directory path or a FanoutCache instance
    :param int new_shards: target shard count (default 3)
    :param int old_shards: current shard count (auto-detected if omitted)
    :return: MigrationReport
    """
    if hasattr(directory, '_shards') and hasattr(directory, 'directory'):
        return directory.migrate_shards(
            new_shards=new_shards, old_shards=old_shards, **options
        )
    migration = ShardMigration(
        directory,
        new_shards=new_shards,
        old_shards=old_shards,
        **options,
    )
    return migration.run()


# Descriptive aliases for the explicit entry point.
migrate = migrate_shards
reshard = migrate_shards
change_shards = migrate_shards
migrate_fanout = migrate_shards
migrate_fanout_cache = migrate_shards
reshard_fanout = migrate_shards
rehash_shards = migrate_shards
FanoutShardMigration = ShardMigration
ShardMigrator = ShardMigration
FanoutMigrator = ShardMigration
Migration = ShardMigration
Migrator = ShardMigration


def main(argv=None):
    """Command-line entry point: python -m diskcache.migrate."""
    import argparse

    parser = argparse.ArgumentParser(
        prog='python -m diskcache.migrate',
        description='Migrate a FanoutCache directory to a new shard count.',
    )
    parser.add_argument('directory', help='shared FanoutCache directory')
    parser.add_argument(
        'old_shards_pos', nargs='?', type=int, default=None,
        help='current shard count (optional positional)',
    )
    parser.add_argument(
        'new_shards_pos', nargs='?', type=int, default=None,
        help='target shard count (optional positional, default 3)',
    )
    parser.add_argument(
        '--from-shards', type=int, default=None,
        help='current shard count (auto-detected when omitted)',
    )
    parser.add_argument(
        '--to-shards', type=int, default=None,
        help='target shard count (default: 3)',
    )
    parser.add_argument('--batch-size', type=int, default=256)
    parser.add_argument('--timeout', type=float, default=0.010)
    parser.add_argument(
        '--no-verify', action='store_true',
        help='skip the streaming verify/repair phase',
    )
    parser.add_argument(
        '--remove-backup', action='store_true',
        help='delete old shard directories after switch',
    )
    args = parser.parse_args(argv)
    old_shards = args.from_shards
    if old_shards is None:
        old_shards = args.old_shards_pos
    new_shards = args.to_shards
    if new_shards is None:
        new_shards = args.new_shards_pos if args.new_shards_pos else 3

    def print_event(event):
        if event.kind == 'phase':
            print(
                '[migration] %-10s %s'
                % (event.phase, event.message or ''),
                flush=True,
            )
        elif event.kind == 'batch' and event.batch == 1:
            print(
                '[migration] source shard %s: copying (%s rows/batch)'
                % (event.source_shard, event.batch_rows),
                flush=True,
            )

    report = migrate_shards(
        args.directory,
        new_shards=new_shards,
        old_shards=old_shards,
        batch_size=args.batch_size,
        timeout=args.timeout,
        verify=not args.no_verify,
        keep_backup=not args.remove_backup,
        callback=print_event,
    )
    print(
        '[migration] complete: %s -> %s shards (id=%s)'
        % (
            report['old_shards'],
            report['new_shards'],
            report['migration_id'],
        ),
        flush=True,
    )
    return 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
