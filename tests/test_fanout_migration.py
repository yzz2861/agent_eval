"""Tests for online FanoutCache shard-count migration."""

import json
import os
import os.path as op
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

import pytest

import diskcache as dc
from diskcache.migrate import (
    FanoutMigrator,
    FanoutShardMigration,
    ShardMigrator,
    ShardMigration,
    main as migrate_main,
    migrate as migrate_alias,
    migration_status,
    reshard as reshard_alias,
)

REPO_ROOT = op.dirname(op.dirname(op.abspath(__file__)))


def run_in_thread(target, *args, **kwargs):
    errors = []

    def wrapper():
        try:
            target(*args, **kwargs)
        except BaseException:  # pragma: no cover - surfaced by tests
            errors.append(traceback.format_exc())

    thread = threading.Thread(target=wrapper)
    thread.start()
    return thread, errors


def test_phase_constants_and_aliases():
    assert dc.MigrationPhase.ALL == (
        'prepare',
        'copy',
        'reconcile',
        'verify',
        'switch',
        'done',
    )
    assert dc.ShardMigration is ShardMigration
    assert ShardMigrator is ShardMigration
    assert FanoutShardMigration is ShardMigration
    assert FanoutMigrator is ShardMigration
    assert migrate_alias is dc.migrate_shards
    assert reshard_alias is dc.migrate_shards


def test_migration_preserves_data_tags_expiry_and_phases(tmp_path):
    directory = str(tmp_path / 'fanout')
    cache = dc.FanoutCache(
        directory, shards=2, timeout=2.0, tag_index=True
    )
    big_bytes = b'q' * (cache.disk_min_file_size * 2 + 7)
    big_text = 't' * (cache.disk_min_file_size + 3)
    keys = {
        0: 0,
        123456: 'int-key',
        'str': 'value',
        b'bytes': b'raw-bytes',
        'big-bytes': big_bytes,
        'big-text': big_text,
        ('tuple', 'key', 3): ('tuple', 'value'),
        1.5: 2.5,
    }
    for key, value in keys.items():
        cache.set(key, value, tag='tag-a')

    cache.set('expiring', 'soon', expire=3600, tag='exp')
    expire_before = cache.get('expiring', expire_time=True, tag=True)
    # Disable automatic culling so the already-expired row is retained and
    # copied verbatim; expiry is then exercised through get/expire.
    cache.reset('cull_limit', 0)
    cache.set('already-expired', 'gone', expire=-10)

    for index in range(120):
        cache.set(
            'tagged-%03d' % index,
            index,
            tag='red' if index % 2 else 'blue',
        )

    assert len(cache) == 130
    cache.close()

    seen_phases = []
    event_kinds = set()

    def callback(event):
        event_kinds.add(event.kind)
        if event.kind == 'phase':
            seen_phases.append(event.phase)

    report = dc.migrate_shards(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=13,
        timeout=2.0,
        callback=callback,
    )

    assert report['phase'] == 'done'
    assert report['old_shards'] == 2
    assert report['new_shards'] == 3
    assert report['counts']['copied'] == 130
    assert seen_phases == list(dc.MigrationPhase.ALL)
    assert {'phase', 'batch', 'key', 'verify'} <= event_kinds

    for name in ('000', '001', '002'):
        assert op.isdir(op.join(directory, name))
    assert not op.exists(op.join(directory, '003'))

    marker_path = Path(directory) / '.shard-migration' / 'marker.json'
    marker = json.loads(marker_path.read_text(encoding='utf-8'))
    assert marker['old_shards'] == 2
    assert marker['shards'] == 3

    state = migration_status(directory)
    assert state['phase'] == 'done'
    assert state['cutover']['marker'] is True

    migrated = dc.FanoutCache(
        directory, shards=3, timeout=2.0, tag_index=True
    )

    for key, value in keys.items():
        assert migrated.get(key) == value, key

    assert migrated.get('expiring', tag=True) == ('soon', 'exp')
    expire_after = migrated.get(
        'expiring', expire_time=True, tag=True
    )
    assert expire_after[1] == expire_before[1]
    assert expire_after[2] == 'exp'
    assert migrated.get('already-expired') is None
    assert migrated.expire(retry=True) >= 1
    assert migrated.get('already-expired') is None

    red_count = 0
    blue_count = 0
    for index in range(120):
        assert migrated.get('tagged-%03d' % index) == index
        _value, tag = migrated.get('tagged-%03d' % index, tag=True)
        if tag == 'red':
            red_count += 1
        else:
            blue_count += 1
    assert (red_count, blue_count) == (60, 60)

    assert migrated.evict('red', retry=True) == 60
    assert migrated.evict('red', retry=True) == 0
    for index in range(120):
        if index % 2:
            assert migrated.get('tagged-%03d' % index) is None
        else:
            assert migrated.get('tagged-%03d' % index) == index

    assert migrated.check() == []
    migrated.close()


def test_pause_copy_delete_source_key_no_resurrection(tmp_path):
    """Pause after the special key is copied, delete the source key, resume.

    After the switch the key must be absent from the new shards and must not
    be resurrected by the old (backup / still-open) replica.
    """
    directory = str(tmp_path / 'fanout')
    cache = dc.FanoutCache(directory, shards=2, timeout=2.0)
    special = 'special-deleted-while-copying'
    cache.set(special, b'V' * 200_000, tag='special-tag', expire=3600)
    for index in range(160):
        cache.set('key-%04d' % index, index)
    cache.set(('tuple', 'key'), {'nested': [1, 2, 3]})

    copied_special = threading.Event()
    release_copy = threading.Event()

    def callback(event):
        if event.kind == 'key' and event.key == special:
            if copied_special.is_set():
                return
            copied_special.set()
            assert release_copy.wait(20), 'test release timed out'

    thread, errors = run_in_thread(
        dc.migrate_shards,
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=7,
        timeout=2.0,
        callback=callback,
    )

    assert copied_special.wait(20), 'migration never reached special key'

    # The copy of the special key is already committed in staging. Delete
    # the source key through the active old-layout worker.
    assert cache.delete(special, retry=True) is True
    assert special not in cache

    release_copy.set()
    thread.join(60)
    assert not thread.is_alive()
    assert not errors, errors[0]

    # The still-open old worker handle reads the old replica; the delete was
    # durable there too, so the key is not resurrected.
    assert cache.get(special, default='ABSENT') == 'ABSENT'
    cache.close()

    migrated = dc.FanoutCache(directory, shards=3, timeout=2.0)
    assert special not in migrated
    assert migrated.get(special) is None
    for index in range(160):
        assert migrated.get('key-%04d' % index) == index
    assert migrated.get(('tuple', 'key')) == {'nested': [1, 2, 3]}
    assert migrated.check() == []
    migrated.close()

    backup_root = Path(directory, '.shard-migration', 'backups')
    backups = list(backup_root.glob('*'))
    assert len(backups) == 1
    old_index = dc.Disk(directory).hash(special) % 2
    old_replica_dir = backups[0] / ('%03d' % old_index)
    with dc.Cache(str(old_replica_dir), timeout=2.0) as old_replica:
        assert old_replica.get(special, default='ABSENT') == 'ABSENT'

    state = migration_status(directory)
    assert state['phase'] == 'done'
    assert state['counts']['deleted'] >= 1


def test_resume_after_failure_before_switch(tmp_path):
    directory = str(tmp_path / 'fanout')
    cache = dc.FanoutCache(directory, shards=2, timeout=2.0)
    for index in range(240):
        cache.set('item-%03d' % index, index)
    cache.close()

    batches = {'count': 0}

    def failing_callback(event):
        if event.kind == 'batch':
            batches['count'] += 1
            if batches['count'] == 6:
                raise RuntimeError('injected copy failure')

    migrator = ShardMigration(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=10,
        timeout=2.0,
        callback=failing_callback,
    )
    with pytest.raises(RuntimeError, match='injected copy failure'):
        migrator.run()

    state = migration_status(directory)
    assert state['phase'] == 'copy'
    assert 'injected copy failure' in state['error']
    assert any(source['last_rowid'] for source in state['sources'])
    assert not op.isfile(
        op.join(directory, '.shard-migration', 'marker.json')
    )

    # Reopening the explicit entry continues from the checkpointed state.
    report = dc.migrate_shards(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=10,
        timeout=2.0,
    )
    assert report['phase'] == 'done'

    reopened = dc.FanoutCache(directory, shards=3, timeout=2.0)
    assert len(reopened) == 240
    for index in range(240):
        assert reopened.get('item-%03d' % index) == index
    assert reopened.check() == []
    reopened.close()

    # A completed migration entry is idempotent.
    again = dc.migrate_shards(directory, new_shards=3)
    assert again['phase'] == 'done'


def test_migrator_pause_and_resume_controls(tmp_path):
    directory = str(tmp_path / 'fanout')
    with dc.FanoutCache(directory, shards=2) as cache:
        for index in range(60):
            cache.set('pause-%03d' % index, index)

    holder = {}
    paused = threading.Event()

    def callback(event):
        if (
            event.kind == 'batch'
            and event.source_shard == 0
            and event.batch == 1
        ):
            holder['migrator'].pause()
            paused.set()

    with ShardMigration(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=1,
        timeout=2.0,
        callback=callback,
    ) as migrator:
        holder['migrator'] = migrator
        thread = threading.Thread(target=migrator.run)
        thread.start()
        assert paused.wait(20)
        time.sleep(0.3)
        assert thread.is_alive()
        assert migrator.phase == 'copy'
        migrator.resume()
        thread.join(30)
        assert not thread.is_alive()
        assert migrator.phase == 'done'

    with dc.FanoutCache(directory, shards=3) as migrated:
        for index in range(60):
            assert migrated.get('pause-%03d' % index) == index


def test_two_active_workers_write_during_migration(tmp_path):
    directory = str(tmp_path / 'shared')
    worker_a = dc.FanoutCache(directory, shards=2, timeout=2.0)
    worker_b = dc.FanoutCache(directory, shards=2, timeout=2.0)

    for index in range(40):
        worker_a.set('base-%03d' % index, index)

    errors = []

    def worker_loop(cache, prefix, count):
        try:
            for index in range(count):
                cache.set(
                    '%s-key-%04d' % (prefix, index),
                    index,
                    retry=True,
                )
                if index % 5 == 0:
                    tmp_key = '%s-tmp-%04d' % (prefix, index)
                    cache.set(tmp_key, b'temp-value', retry=True)
                    cache.delete(tmp_key, retry=True)
        except BaseException:  # pragma: no cover - failure reporting
            errors.append(traceback.format_exc())

    threads = [
        threading.Thread(target=worker_loop, args=(worker_a, 'a', 250)),
        threading.Thread(target=worker_loop, args=(worker_b, 'b', 250)),
    ]
    for thread in threads:
        thread.start()

    def on_phase(phase, _event):
        if phase == 'switch':
            # Drain the active workers before the guarded final journal drain.
            for thread in threads:
                thread.join(30)

    report = dc.migrate_shards(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=16,
        timeout=2.0,
        on_phase=on_phase,
    )

    for thread in threads:
        thread.join(10)
    assert not any(thread.is_alive() for thread in threads)
    assert not errors, errors[0]
    assert report['phase'] == 'done'

    worker_a.close()
    worker_b.close()

    migrated = dc.FanoutCache(directory, shards=3, timeout=2.0)
    for index in range(40):
        assert migrated.get('base-%03d' % index) == index
    for prefix in ('a', 'b'):
        for index in range(250):
            assert migrated.get(
                '%s-key-%04d' % (prefix, index)
            ) == index
        for index in range(0, 250, 5):
            assert migrated.get(
                '%s-tmp-%04d' % (prefix, index)
            ) is None
    assert migrated.check() == []
    migrated.close()


def test_module_entry_accepts_live_cache_and_rebinds(tmp_path):
    directory = str(tmp_path / 'fanout')
    cache = dc.FanoutCache(directory, shards=2, timeout=2.0)
    for index in range(80):
        cache.set('live-%03d' % index, index)

    report = dc.migrate_shards(cache, new_shards=3, batch_size=16,
                               timeout=2.0)
    assert report['new_shards'] == 3
    assert cache._count == 3
    assert len(cache._shards) == 3

    for index in range(80):
        assert cache.get('live-%03d' % index) == index

    cache.set('after-switch', 'ok')
    assert cache.get('after-switch') == 'ok'
    cache.close()

    with dc.FanoutCache(directory, shards=3, timeout=2.0) as reopened:
        assert reopened.get('after-switch') == 'ok'
        assert reopened.get('live-079') == 79


def test_json_disk_routing_and_values(tmp_path):
    directory = str(tmp_path / 'json')
    cache = dc.FanoutCache(
        directory, shards=2, disk=dc.JSONDisk, timeout=2.0
    )
    cache.set('object', {'x': [1, 2, 3]})
    cache.set(1, 'integer-key')
    cache.set('big', 'z' * 40_000)
    cache.close()

    report = dc.migrate_shards(
        directory,
        new_shards=3,
        old_shards=2,
        disk=dc.JSONDisk,
        timeout=2.0,
    )
    assert report['phase'] == 'done'

    migrated = dc.FanoutCache(
        directory, shards=3, disk=dc.JSONDisk, timeout=2.0
    )
    assert migrated.get('object') == {'x': [1, 2, 3]}
    assert migrated.get(1) == 'integer-key'
    assert migrated.get('big') == 'z' * 40_000
    migrated.close()


def test_migration_lock_blocks_second_migrator(tmp_path):
    directory = str(tmp_path / 'fanout')
    with dc.FanoutCache(directory, shards=2) as cache:
        cache.set('lock-key', 1)

    entered = threading.Event()
    release = threading.Event()

    def callback(event):
        if event.kind == 'key' and event.key == 'lock-key':
            entered.set()
            assert release.wait(20)

    migrator = ShardMigration(
        directory, 3, 2, batch_size=1, timeout=2.0, callback=callback
    )
    thread = threading.Thread(target=migrator.run)
    thread.start()
    assert entered.wait(20)

    with pytest.raises(dc.MigrationInProgress):
        dc.migrate_shards(directory, new_shards=3, old_shards=2)

    release.set()
    thread.join(30)
    assert not thread.is_alive()


def test_options_skip_verify_and_drop_backup(tmp_path):
    directory = str(tmp_path / 'fanout')
    with dc.FanoutCache(directory, shards=2) as cache:
        for index in range(30):
            cache.set(index, index)

    report = dc.migrate_shards(
        directory,
        new_shards=3,
        old_shards=2,
        batch_size=5,
        timeout=2.0,
        verify=False,
        keep_backup=False,
    )
    assert report['phase'] == 'done'
    backups = Path(directory, '.shard-migration', 'backups')
    assert list(backups.glob('*')) == []

    with dc.FanoutCache(directory, shards=3) as migrated:
        for index in range(30):
            assert migrated.get(index) == index


def test_status_helper_and_error_paths(tmp_path):
    assert migration_status(str(tmp_path / 'missing')) is None

    empty = tmp_path / 'empty'
    empty.mkdir()
    with pytest.raises(dc.MigrationError):
        ShardMigration(str(empty), new_shards=3).run()

    directory = str(tmp_path / 'fanout')
    with dc.FanoutCache(directory, shards=2) as cache:
        cache.set('a', 1)
    dc.migrate_shards(directory, new_shards=3, old_shards=2)

    with pytest.raises(dc.MigrationError):
        ShardMigration(directory, new_shards=4, old_shards=2).run()


def test_cli_main_in_process(tmp_path, capsys):
    directory = tmp_path / 'cli-cache'
    with dc.FanoutCache(str(directory), shards=2) as cache:
        for index in range(20):
            cache.set(index, index * 2)

    exit_code = migrate_main(
        [str(directory), '--to-shards', '3', '--batch-size', '8']
    )
    assert exit_code == 0
    output = capsys.readouterr().out
    assert 'complete: 2 -> 3' in output
    assert 'prepare' in output and 'switch' in output

    with dc.FanoutCache(str(directory), shards=3) as migrated:
        for index in range(20):
            assert migrated.get(index) == index * 2


def test_failure_at_switch_phase_resumes(tmp_path):
    directory = str(tmp_path / 'fanout')
    with dc.FanoutCache(directory, shards=2) as cache:
        for index in range(60):
            cache.set('sw-%03d' % index, index)

    def fail_switch(event):
        if event.kind == 'phase' and event.phase == 'switch':
            raise RuntimeError('injected switch failure')

    migrator = ShardMigration(
        directory, new_shards=3, old_shards=2, batch_size=8,
        timeout=2.0, callback=fail_switch,
    )
    with pytest.raises(RuntimeError, match='injected switch failure'):
        migrator.run()

    state = migration_status(directory)
    assert state['phase'] == 'switch'
    assert state['cutover']['drained'] is False
    assert state['cutover']['old_moved'] == []
    assert not op.exists(
        op.join(directory, '.shard-migration', 'marker.json')
    )
    assert op.isdir(op.join(directory, '000'))
    assert op.isdir(op.join(directory, '001'))

    report = dc.migrate_shards(
        directory, new_shards=3, old_shards=2, batch_size=8, timeout=2.0
    )
    assert report['phase'] == 'done'

    with dc.FanoutCache(directory, shards=3) as migrated:
        for index in range(60):
            assert migrated.get('sw-%03d' % index) == index
        assert migrated.check() == []


def test_cli_subprocess_entry_point(tmp_path):
    directory = tmp_path / 'subprocess-cache'
    with dc.FanoutCache(str(directory), shards=2) as cache:
        for index in range(12):
            cache.set('cli-%d' % index, index)

    env = dict(os.environ)
    env['PYTHONPATH'] = REPO_ROOT
    env['PYTHONDONTWRITEBYTECODE'] = '1'

    result = subprocess.run(
        [
            sys.executable,
            '-m',
            'diskcache.migrate',
            str(directory),
            '--from-shards',
            '2',
            '--to-shards',
            '3',
            '--batch-size',
            '4',
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=90,
    )
    assert result.returncode == 0, result.stderr
    assert 'complete: 2 -> 3' in result.stdout

    with dc.FanoutCache(str(directory), shards=3) as migrated:
        for index in range(12):
            assert migrated.get('cli-%d' % index) == index
