"""Test lazy local archive mounts for diskcache.Cache."""

import json
import os
import os.path as op
import shutil

import pytest

import diskcache as dc
from diskcache.core import ARCHIVE_MANIFEST


def val_files(directory):
    """Return all file-backed value paths under ``directory``."""
    paths = []

    for dirpath, _, files in os.walk(directory):
        paths.extend(
            op.join(dirpath, name)
            for name in files
            if name.endswith('.val')
        )

    return paths


def test_lazy_mount_entry_list(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    big = b'large' * 2**18
    source.set('big', big, expire=3600, tag='artifact')
    source.set('meta', {'done': True})
    _, expire_time = source.get('big', expire_time=True)
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    mounted = live.mount(archive)

    assert mounted == 2
    assert 'big' in live
    assert set(live) == {'big', 'meta'}
    assert val_files(live.directory) == []

    value, db_expire_time, tag = live.get(
        'big', expire_time=True, tag=True
    )
    assert value == big
    assert db_expire_time == expire_time
    assert tag == 'artifact'
    assert len(val_files(live.directory)) == 1

    live.close()
    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    assert live['big'] == big
    assert live['meta'] == {'done': True}
    assert len(live.check()) == 0
    live.close()


def test_online_value_wins_same_key(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'archived' * 2**18
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=1024)
    live['big'] = b'online-before-mount'
    assert live.mount(archive) == 0
    assert live['big'] == b'online-before-mount'
    assert val_files(live.directory) == []

    # Restoring one value then updating it online must leave one value only.
    assert live.get('big') == b'online-before-mount'
    live.set('big', b'online-after-restore')
    assert live['big'] == b'online-after-restore'
    assert val_files(live.directory) == []

    live.set('big', b'online-large' * 2**18)
    assert live['big'] == b'online-large' * 2**18
    assert len(val_files(live.directory)) == 1
    assert len(live.check()) == 0
    live.close()


def test_corrupt_archive_is_read_failure(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'payload' * 2**18
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    with open(op.join(archive, ARCHIVE_MANIFEST)) as reader:
        manifest = json.load(reader)

    filename = next(
        entry['filename']
        for entry in manifest['entries']
        if entry['filename'] is not None
    )

    with open(op.join(archive, filename), 'wb') as writer:
        writer.write(b'corrupt')

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(archive)

    with pytest.warns(dc.CorruptFileWarning):
        assert live.get('big') is None

    assert live.corrupt

    with pytest.raises(dc.CorruptFileError):
        live['big']

    live.close()


def test_partial_restore_reopen_and_remount(tmp_path, monkeypatch):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['one'] = b'one' * 2**18
    source['two'] = b'two' * 2**18
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(archive)
    assert live['one'] == b'one' * 2**18
    live.close()

    # Reopen after only half of the file-backed values were restored.
    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    assert live['two'] == b'two' * 2**18
    assert len(live.check()) == 0
    live.close()

    # An interrupted mount rolls back atomically and can be repeated.
    broken = dc.Cache(str(tmp_path / 'broken'), disk_min_file_size=0)
    put = broken.disk.put
    calls = [0]

    def flaky_put(key):
        calls[0] += 1

        if calls[0] > 1:
            raise RuntimeError('interrupted restore')

        return put(key)

    with monkeypatch.context() as patch:
        patch.setattr(broken.disk, 'put', flaky_put)

        with pytest.raises(RuntimeError):
            broken.mount(archive)

    assert len(broken) == 0
    assert broken.mount(archive) == 2
    broken.close()


def test_archive_move_keeps_expiry(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source.set('big', b'expiry' * 2**18, expire=12345, tag='keep')
    _, expire_time = source.get('big', expire_time=True)
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    moved = str(tmp_path / 'moved')
    shutil.copytree(archive, moved)
    shutil.rmtree(archive)

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(moved)
    value, moved_expire_time, tag = live.get(
        'big', expire_time=True, tag=True
    )
    assert value == b'expiry' * 2**18
    assert moved_expire_time == expire_time
    assert tag == 'keep'

    # A live cache and its sibling archive moved together still work.
    live.close()
    first = tmp_path / 'first'
    second = tmp_path / 'second'
    first.mkdir()
    first_archive = str(first / 'archive')
    source = dc.Cache(str(first / 'source'), disk_min_file_size=0)
    source['big'] = b'relative' * 2**18
    source.archive(first_archive)
    source.close()
    first_live = dc.Cache(str(first / 'live'), disk_min_file_size=0)
    first_live.mount(first_archive)
    first_live.close()
    shutil.copytree(first, second)
    shutil.rmtree(first)

    second_live = dc.Cache(str(second / 'live'), disk_min_file_size=0)
    assert second_live['big'] == b'relative' * 2**18
    second_live.close()


def test_archive_api_aliases(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'alias' * 2**18
    archive = dc.archive(source, str(tmp_path / 'archive'))
    assert len(dc.Archive(archive)) == 1
    source.close()

    live = dc.ArchiveCache(
        str(tmp_path / 'live'), archive=dc.LocalArchive(archive)
    )
    assert live['big'] == b'alias' * 2**18
    assert live.archives == [archive]
    assert live.unmount_archive(archive) == 1
    assert live.archives == []
    live.close()

    live = dc.mount(archive, str(tmp_path / 'mounted'))
    assert live['big'] == b'alias' * 2**18
    live.close()

    live = dc.Cache.from_archive(archive, str(tmp_path / 'from'))
    assert live['big'] == b'alias' * 2**18
    live.close()


def test_mount_database_without_manifest(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'database' * 2**18
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    os.remove(op.join(archive, ARCHIVE_MANIFEST))

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    assert live.mount(archive) == 1
    assert live['big'] == b'database' * 2**18
    live.close()


def test_read_pop_peek_and_pull_from_archive(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'read' * 2**18
    source.push(b'queued' * 2**18, prefix='jobs')
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(archive)

    with live.read('big') as reader:
        assert reader.read() == b'read' * 2**18

    key, value = live.peek(prefix='jobs')
    assert value == b'queued' * 2**18
    key, value = live.pull(prefix='jobs')
    assert value == b'queued' * 2**18

    assert live.pop('big') == b'read' * 2**18
    live.close()


def test_check_reports_corrupt_archive(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'check' * 2**18
    archive = source.archive(str(tmp_path / 'archive'))
    source.close()

    with open(op.join(archive, ARCHIVE_MANIFEST)) as reader:
        manifest = json.load(reader)

    filename = next(
        entry['filename']
        for entry in manifest['entries']
        if entry['filename'] is not None
    )

    with open(op.join(archive, filename), 'ab') as writer:
        writer.write(b'extra')

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(archive)

    warns = live.check()
    assert any(isinstance(w.message, dc.CorruptFileWarning) for w in warns)
    assert live.get('big') is None
    live.close()


def test_archive_of_mounted_cache(tmp_path):
    source = dc.Cache(str(tmp_path / 'source'), disk_min_file_size=0)
    source['big'] = b'nested' * 2**18
    first = source.archive(str(tmp_path / 'first'))
    source.close()

    mounted = dc.Cache(str(tmp_path / 'mounted'), disk_min_file_size=0)
    mounted.mount(first)
    second = mounted.archive(str(tmp_path / 'second'))
    mounted.close()

    live = dc.Cache(str(tmp_path / 'live'), disk_min_file_size=0)
    live.mount(second)
    assert live['big'] == b'nested' * 2**18
    assert len(live.check()) == 0
    live.close()
