"""Tests for durable, resumable key snapshot cursors."""

import json
import os
import pickle
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import diskcache as dc

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def cache(tmp_path):
    with dc.Cache(str(tmp_path / 'cache')) as cache:
        yield cache


def make_keys(count, prefix='key-'):
    return ['%s%04d' % (prefix, index) for index in range(count)]


def drain(cursor, batch_size=17):
    keys = []
    for batch in cursor.batches(batch_size):
        keys.extend(batch)
    return keys


def test_snapshot_matches_iterkeys_and_checkpoints_state(cache):
    keys = [3, 1, 2, 'alpha', b'beta', (1, 2), 1.5, None]
    for key in keys:
        cache[key] = 'value'

    expected = list(cache.iterkeys())
    cursor = cache.create_key_snapshot(ttl=60)

    assert cursor.total == len(expected)
    assert cursor.take(2) == expected[:2]

    state = json.loads(cursor.export_state())
    assert state['position'] == 2
    assert state['total'] == len(expected)
    assert state['token'] == cursor.token
    assert len(cursor.export_state()) < 4096

    resumed = cache.resume_key_snapshot(state)
    assert resumed.position == 2
    assert resumed.take(3) == expected[2:5]
    assert drain(resumed, batch_size=2) == expected[5:]
    assert resumed.done
    assert resumed.take(10) == []


def test_reverse_snapshot_resumes_in_descending_order(cache):
    keys = make_keys(24, 'reverse-')
    for key in keys:
        cache[key] = key

    cursor = cache.create_key_snapshot(ttl=60, reverse=True)
    assert cursor.reverse is True
    assert cursor.take(4) == sorted(keys, reverse=True)[:4]

    resumed = cache.resume_key_cursor(cursor.token)
    remaining = list(resumed)

    assert remaining == sorted(keys, reverse=True)[4:]
    assert resumed.done


def test_pause_mutations_reopen_compact_cursor_and_wal_checkpoint(tmp_path):
    directory = tmp_path / 'inventory'
    original = make_keys(460)
    deleted_during_pause = original[:50]
    inserted_during_pause = make_keys(50, 'insert-')

    with dc.Cache(directory) as cache:
        for key in original:
            cache[key] = key

        cursor = cache.create_key_snapshot(ttl=30)
        assert cursor.take(7) == original[:7]
        token = cursor.token
        checkpoint = cursor.export_state()
        pickled_cursor = pickle.dumps(cursor)

        assert len(token.encode('utf-8')) < 4096
        assert len(checkpoint) < 4096
        assert len(pickled_cursor) < 4096

        for key in deleted_during_pause:
            assert cache.delete(key)
        for key in inserted_during_pause:
            cache[key] = key

        assert cache._con.in_transaction is False

        external = sqlite3.connect(directory / 'cache.db', timeout=10)
        try:
            checkpoint_result = external.execute(
                'PRAGMA wal_checkpoint(TRUNCATE)'
            ).fetchone()
        finally:
            external.close()

        assert checkpoint_result[0] == 0
        wal_path = directory / 'cache.db-wal'
        assert not wal_path.exists() or wal_path.stat().st_size == 0
        cache.close()

    with dc.Cache(directory) as reopened:
        resumed = reopened.resume_key_cursor(token)
        assert isinstance(resumed, dc.KeySnapshotCursor)
        assert resumed.position == 7
        assert resumed.total == 460

        remaining = drain(resumed, batch_size=37)

        assert remaining == original[7:]
        assert len(remaining) == 453
        assert original[10] in remaining
        assert not any(key in remaining for key in inserted_during_pause)
        assert resumed.done


def test_concurrent_writers_during_pause_do_not_change_snapshot(cache):
    keys = make_keys(120, 'concurrent-')
    for key in keys:
        cache[key] = key

    cursor = cache.create_key_snapshot(ttl=60)
    assert cursor.take(10) == keys[:10]
    token = cursor.token
    errors = []

    def mutate():
        try:
            with dc.Cache(cache.directory) as writer:
                for key in keys[:40]:
                    writer.delete(key)
                for index in range(40):
                    writer['extra-%03d' % index] = index
        except BaseException as error:  # pragma: no cover - reported below
            errors.append(error)

    worker = threading.Thread(target=mutate)
    worker.start()
    worker.join()

    assert errors == []
    resumed = cache.resume_key_cursor(token)
    assert drain(resumed, batch_size=13) == keys[10:]


def test_expired_snapshot_raises_explicit_error(cache):
    keys = make_keys(20, 'ttl-')
    for key in keys:
        cache[key] = key

    cursor = cache.create_key_snapshot(ttl=0.02)
    assert cursor.take(3) == keys[:3]
    time.sleep(0.04)

    assert cursor.expired is True
    with pytest.raises(dc.SnapshotExpired, match='expired'):
        cache.resume_key_snapshot(cursor.token)

    with pytest.raises(dc.SnapshotExpired):
        cursor.take(1)

    assert cache.purge_expired_key_snapshots() >= 1
    with pytest.raises(dc.SnapshotCursorInvalid):
        cache.resume_key_snapshot(cursor.token)


def test_invalid_and_discarded_cursor_is_explicitly_invalid(cache):
    with pytest.raises(dc.SnapshotCursorInvalid):
        cache.resume_key_cursor('not-a-cursor-token')

    unknown_token = dc.encode_cursor_token('missing-cursor')
    with pytest.raises(dc.SnapshotCursorInvalid):
        cache.resume_key_cursor(unknown_token)

    cursor = cache.create_key_snapshot(ttl=60)
    token = cursor.token
    cursor.discard()

    with pytest.raises(dc.SnapshotCursorInvalid):
        cache.resume_key_cursor(token)

    with pytest.raises(ValueError):
        cache.create_key_snapshot(ttl=0)
    with pytest.raises(ValueError):
        cache.create_key_snapshot(expires_at=time.time() - 1)


def test_cursor_aliases_and_pickle_checkpoint(cache):
    keys = make_keys(30, 'alias-')
    for key in keys:
        cache[key] = key

    assert type(cache).create_key_cursor is type(cache).create_key_snapshot
    assert type(cache).resume_key_cursor is type(cache).resume_key_snapshot

    cursor = cache.create_key_cursor(ttl=60)
    assert cursor.take(5) == keys[:5]

    data = pickle.dumps(cursor)
    assert len(data) < 4096
    restored = pickle.loads(data)
    assert restored.position == 5
    assert restored.take(4) == keys[5:9]

    resumed = cache.restore_key_snapshot(pickle.dumps(cursor))
    assert resumed.position == 9
    assert drain(resumed, batch_size=6) == keys[9:]


def test_convenience_aliases_and_batch_methods(cache):
    keys = make_keys(12, 'alias-method-')
    for key in keys:
        cache[key] = key

    assert dc.KeySnapshot is dc.KeySnapshotCursor
    assert dc.ResumableKeyIterator is dc.KeySnapshotCursor
    assert dc.CursorExpired is dc.SnapshotExpired
    assert dc.CursorInvalid is dc.SnapshotCursorInvalid
    assert type(cache).snapshot is type(cache).create_key_snapshot
    assert type(cache).resume_snapshot is type(cache).resume_key_snapshot

    cursor = cache.snapshot(ttl=60)
    assert cursor.next_batch(3) == keys[:3]
    assert cursor.get_batch(2) == keys[3:5]
    assert cursor.read_batch(1) == keys[5:6]
    assert cursor.to_bytes() == cursor.export_state()
    assert cursor.dump_checkpoint() == cursor.export_state()

    resumed = cache.resume_snapshot(cursor.token)
    assert resumed.position == 6
    assert resumed.fetch_batch(4) == keys[6:10]
    assert drain(resumed, batch_size=10) == keys[10:]


def test_cursor_context_seek_and_repr(cache):
    keys = make_keys(10, 'lifecycle-')
    for key in keys:
        cache[key] = key

    with cache.create_key_snapshot(ttl=60) as cursor:
        assert cursor.take(2) == keys[:2]
        assert 'KeySnapshotCursor' in repr(cursor)
        assert cursor.seek(5) is cursor
        assert cursor.position == 5
        assert cursor.take(2) == keys[5:7]

    assert cursor.position == 7
    resumed = cache.resume_key_cursor(cursor.token)
    assert resumed.position == 7
    assert drain(resumed, batch_size=3) == keys[7:]


def test_token_resumes_in_a_separate_process(tmp_path):
    directory = tmp_path / 'process-cache'
    code_lines = [
        'import diskcache as dc',
        'cache = dc.Cache(' + repr(str(directory)) + ')',
        'for index in range(460):',
        "    cache['key-{:04d}'.format(index)] = index",
        'cursor = cache.create_key_snapshot(ttl=60)',
        'cursor.take(17)',
        'print(cursor.token)',
        'cache.close()',
    ]
    create_code = chr(10).join(code_lines) + chr(10)
    environment = dict(os.environ)
    environment['PYTHONPATH'] = (
        str(ROOT) + os.pathsep + environment.get('PYTHONPATH', '')
    )

    created = subprocess.run(
        [sys.executable, '-c', create_code],
        cwd=str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    token = created.stdout.strip().splitlines()[-1]
    expected = make_keys(460)[17:]

    with dc.Cache(directory) as cache:
        for index in range(50):
            cache.delete('key-%04d' % index)
        for index in range(50):
            cache['insert-%04d' % index] = index

        resumed = cache.resume_key_cursor(token)
        assert drain(resumed, batch_size=50) == expected
