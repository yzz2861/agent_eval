"""Tests for explicit content deduplication in ``diskcache.Cache``.

The headline scenario mirrors the archive-preview use case: several keys
reference the same large binary, so disk stores one blob while each key keeps
its own expiration and tag. The lifecycle checks cover deletion, reopen,
eviction, overwrite, clear, expiration, rollback and concurrent first writes
from multiple processes.
"""

import os
import pathlib
import subprocess
import sys
import time

import pytest

import diskcache as dc

pytestmark = pytest.mark.filterwarnings(
    'ignore', category=dc.EmptyDirWarning
)

# Large enough to be stored as a file (default ``disk_min_file_size`` is 32k).
LARGE = (b'archive-preview-binary-0123456789-' * 4096)[: 200_000]
OTHER = (b'other-archive-content-abcdefghijklmnop-' * 4096)[: 100_000]

assert len(LARGE) >= dc.DEFAULT_SETTINGS['disk_min_file_size']
assert len(OTHER) >= dc.DEFAULT_SETTINGS['disk_min_file_size']

REPO_ROOT = str(pathlib.Path(dc.__file__).resolve().parent.parent)


def val_files(directory):
    """Return regular ``.val`` files currently under `directory`."""
    return sorted(
        path
        for path in pathlib.Path(directory).rglob('*.val')
        if path.is_file()
    )


def non_empty_dir_warnings(warnings):
    return [
        warning
        for warning in warnings
        if not issubclass(warning.category, dc.EmptyDirWarning)
    ]


def test_dedup_headline_delete_reopen_evict(tmp_path):
    directory = str(tmp_path / 'dedup-headline')

    with dc.Cache(directory, dedup=True) as cache:
        assert cache.set(
            'preview:one', LARGE, expire=3600, tag='preview-a'
        )
        assert cache.set(
            'preview:two', LARGE, expire=7200, tag='preview-b'
        )

        value1, expire1, tag1 = cache.get(
            'preview:one', expire_time=True, tag=True
        )
        value2, expire2, tag2 = cache.get(
            'preview:two', expire_time=True, tag=True
        )

        assert value1 == LARGE
        assert value2 == LARGE
        assert tag1 == 'preview-a'
        assert tag2 == 'preview-b'
        assert expire2 - expire1 > 1000  # each key keeps its own deadline

        blobs = cache.dedup_blobs()
        assert len(blobs) == 1
        digest, mode, size, filename, refs = blobs[0]
        assert mode == dc.MODE_BINARY
        assert size == len(LARGE)
        assert refs == 2

        files = val_files(directory)
        assert len(files) == 1  # only one physical value on disk
        assert files[0].read_bytes() == LARGE  # directory value is readable
        assert cache.check() == []

        # Delete one of the two same-value keys.
        assert cache.delete('preview:one')
        assert cache.dedup_stats() == (1, len(LARGE), 1)
        assert val_files(directory) == files  # shared blob survives
        assert cache.get('preview:two') == LARGE

    # Reopen the database without passing the flag; the setting is persisted.
    with dc.Cache(directory) as cache:
        assert cache.dedup_enabled is True
        assert cache.get('preview:two') == LARGE
        assert cache.get('preview:two', tag=True)[1] == 'preview-b'

        # Evict the remaining key by its own tag.
        assert cache.evict('preview-b') == 1
        assert cache.dedup_stats() == (0, 0, 0)
        assert val_files(directory) == []  # blob and empty dirs cleaned
        assert cache.check() == []


def test_dedup_distinguishes_same_bytes_different_decoding(tmp_path):
    directory = str(tmp_path / 'dedup-decoding')
    text_value = LARGE.decode('ascii')  # UTF-8 bytes equal LARGE

    with dc.DedupCache(directory) as cache:
        cache.set('bytes-key', LARGE, tag='binary')
        cache.set('text-key', text_value, tag='text')

        blobs = cache.dedup_blobs()
        assert len(blobs) == 2  # decoding modes are distinct identities
        assert sorted(blob[1] for blob in blobs) == [
            dc.MODE_BINARY,
            dc.MODE_TEXT,
        ]
        assert len({blob[3] for blob in blobs}) == 2

        assert cache['bytes-key'] == LARGE
        assert isinstance(cache['bytes-key'], bytes)
        assert cache['text-key'] == text_value
        assert isinstance(cache['text-key'], str)
        assert cache.check() == []

        assert cache.delete('bytes-key')
        assert cache['text-key'] == text_value
        assert len(val_files(directory)) == 1

        assert cache.clear() == 1
        assert val_files(directory) == []
        assert cache.check() == []


def test_dedup_filelike_and_pickle_share(tmp_path):
    import io

    directory = str(tmp_path / 'dedup-formats')
    pickled_value = {'archive': LARGE, 'index': [1, 2, 3]}

    with dc.Cache(directory, dedup=True) as cache:
        cache.set('raw-bytes', LARGE)
        cache.set('file-like', io.BytesIO(LARGE), read=True)
        cache.set('pickle-one', pickled_value)
        cache.set('pickle-two', pickled_value)

        assert cache['raw-bytes'] == LARGE
        assert cache['file-like'] == LARGE
        assert cache['pickle-one'] == pickled_value
        assert cache['pickle-two'] == pickled_value

        blob_count, blob_bytes, refs = cache.dedup_stats()
        assert blob_count == 2  # one MODE_BINARY blob, one MODE_PICKLE blob
        assert refs == 4
        assert len(val_files(directory)) == 2
        assert cache.check() == []


def test_dedup_overwrite_reclaims_superseded_blob(tmp_path):
    directory = str(tmp_path / 'dedup-overwrite')

    with dc.Cache(directory, dedup=True) as cache:
        cache.set('a', LARGE, tag='a1')
        cache.set('b', LARGE, tag='b1')
        shared = val_files(directory)
        assert len(shared) == 1

        # Overwrite `a` with different content: old blob still owned by `b`.
        cache.set('a', OTHER, tag='a2')
        assert cache['a'] == OTHER
        assert cache['b'] == LARGE
        assert cache.dedup_stats()[0] == 2
        assert len(val_files(directory)) == 2
        assert cache.check() == []

        # Overwrite `a` back to the shared value: the OTHER blob loses its
        # last reference and is reclaimed in the same transaction.
        cache.set('a', LARGE, tag='a3')
        assert cache['a'] == LARGE
        assert cache['b'] == LARGE
        assert cache.dedup_stats() == (1, len(LARGE), 2)
        assert val_files(directory) == shared
        assert cache.get('a', tag=True)[1] == 'a3'  # new tag kept
        assert cache.check() == []

        # Overwriting with the identical value is a no-op for the blob.
        cache.set('b', LARGE, tag='b2')
        assert cache.dedup_stats() == (1, len(LARGE), 2)
        assert cache.get('b', tag=True)[1] == 'b2'
        assert val_files(directory) == shared


def test_dedup_clear_and_expire(tmp_path):
    directory = str(tmp_path / 'dedup-clear')

    with dc.Cache(directory, dedup=True) as cache:
        for index in range(4):
            cache.set(
                'shared-%d' % index,
                LARGE,
                expire=0.05 if index < 2 else None,
                tag='group',
            )
        cache.set('distinct', OTHER, tag='other')

        assert cache.dedup_stats()[0] == 2
        time.sleep(0.15)

        assert cache.expire() == 2  # the two expired shared keys
        # The expired pair shared one blob; two references removed.
        assert cache.dedup_stats() == (2, len(LARGE) + len(OTHER), 3)
        assert cache['shared-2'] == LARGE
        assert cache['distinct'] == OTHER

        assert cache.clear() == 3
        assert cache.dedup_stats() == (0, 0, 0)
        assert val_files(directory) == []
        assert cache.check() == []


def test_dedup_cull_batch_keeps_shared_blob_lifecycle(tmp_path):
    directory = str(tmp_path / 'dedup-cull')
    unit = b'D%05d-' % 0  # 7 bytes
    distinct_size = len(unit) * 9000

    with dc.Cache(directory, dedup=True) as cache:
        shared = b'C' * 120_000
        for index in range(6):
            cache.set('shared-%d' % index, shared, tag='shared')
        for index in range(6):
            cache.set('distinct-%d' % index, (b'D%05d-' % index) * 9000)

        assert cache.dedup_stats()[0] == 7  # one shared + six distinct blobs

        cache.reset('size_limit', 500_000)
        removed = cache.cull()

        # Oldest ten rows go first: six shared keys plus distinct-0..3.
        assert removed == 10
        assert len(cache) == 2
        assert sorted(cache.iterkeys()) == ['distinct-4', 'distinct-5']
        assert cache['distinct-4'] == (b'D%05d-' % 4) * 9000
        assert cache['distinct-5'] == (b'D%05d-' % 5) * 9000

        # The six-reference shared blob was reaped with its last rows; only
        # the two surviving distinct blobs remain on disk and in the table.
        assert cache.dedup_stats() == (2, 2 * distinct_size, 2)
        assert len(val_files(directory)) == 2
        assert non_empty_dir_warnings(cache.check()) == []

        assert cache.clear() == 2
        assert cache.dedup_stats() == (0, 0, 0)
        assert val_files(directory) == []
        assert cache.check() == []


def test_dedup_pop_and_add_lifecycle(tmp_path):
    directory = str(tmp_path / 'dedup-pop-add')

    with dc.Cache(directory, dedup=True) as cache:
        cache.set('a', LARGE)
        cache.set('b', LARGE)

        # Pop one of two references: value is returned and the blob stays.
        assert cache.pop('a') == LARGE
        assert cache['b'] == LARGE
        assert cache.dedup_stats() == (1, len(LARGE), 1)
        assert len(val_files(directory)) == 1

        # Pop the last reference: the value is fetched before file release.
        assert cache.pop('b') == LARGE
        assert cache.dedup_stats() == (0, 0, 0)
        assert val_files(directory) == []

        # add() on an existing live key rejects the new value and removes
        # only the staged artifact; it never disturbs the existing blob.
        assert cache.set('k', LARGE) is True
        assert cache.add('k', OTHER) is False
        assert cache['k'] == LARGE
        assert cache.dedup_stats() == (1, len(LARGE), 1)
        assert len(val_files(directory)) == 1

        # add() of the same content under a new key joins the blob.
        assert cache.add('k2', LARGE) is True
        assert cache.dedup_stats() == (1, len(LARGE), 2)
        assert cache.check() == []


def test_dedup_rollback_never_deletes_live_blob(tmp_path, monkeypatch):
    directory = str(tmp_path / 'dedup-rollback')

    with dc.Cache(directory, dedup=True) as cache:
        cache.set('k1', LARGE, tag='keep')
        cache.set('k2', LARGE, tag='keep')
        live_blob = val_files(directory)
        assert len(live_blob) == 1

        def failing_cull(_now, _sql, _cleanup):
            raise RuntimeError('injected cull failure')

        monkeypatch.setattr(cache, '_cull', failing_cull)

        with pytest.raises(RuntimeError, match='injected cull failure'):
            cache.set('k3', OTHER, tag='new')

        # The rolled-back transaction must not have removed the old shared
        # blob: both committed keys and the physical file are intact.
        assert len(cache) == 2
        assert cache['k1'] == LARGE
        assert cache['k2'] == LARGE
        assert pathlib.Path(live_blob[0]).exists()

        monkeypatch.undo()

        # Orphaned staging/published files from the failed attempt are
        # reclaimed by check(fix=True); the healthy cache then checks clean.
        cache.check(fix=True)
        warnings = non_empty_dir_warnings(cache.check())
        assert warnings == []
        assert cache['k1'] == LARGE
        assert cache['k2'] == LARGE
        assert len(val_files(directory)) == 1


@pytest.mark.parametrize(
    'factory',
    [
        lambda d: dc.Cache(d, dedup=True),
        lambda d: dc.Cache(d, dedupe=True),
        lambda d: dc.DedupCache(d),
        lambda d: dc.Cache(d, disk=dc.DedupDisk),
        lambda d: dc.Cache(d, disk=dc.DeduplicatingDisk),
    ],
    ids=['dedup', 'dedupe-alias', 'DedupCache', 'DedupDisk', 'alias-disk'],
)
def test_dedup_public_entry_points(tmp_path, factory):
    directory = str(tmp_path / 'dedup-entry')
    with factory(directory) as cache:
        assert cache.dedup_enabled is True
        cache.set('key-a', LARGE)
        cache.set('key-b', LARGE)
        assert cache['key-a'] == LARGE
        assert cache['key-b'] == LARGE
        assert cache.dedup_stats() == (1, len(LARGE), 2)
        assert len(val_files(directory)) == 1
        assert cache.check() == []


def test_dedup_disabled_by_default_keeps_legacy_layout(tmp_path):
    directory = str(tmp_path / 'no-dedup')

    with dc.Cache(directory) as cache:
        assert cache.dedup_enabled is False
        cache.set('a', LARGE)
        cache.set('b', LARGE)
        assert cache.dedup_blobs() == []
        assert len(val_files(directory)) == 2  # one random file per key
        assert cache['a'] == LARGE
        assert cache['b'] == LARGE
        assert cache.check() == []


WORKER_SOURCE = """
import os
import sys

sys.path.insert(0, os.environ['DC_REPO'])

import diskcache as dc

PAYLOAD = (b'archive-preview-binary-0123456789-' * 4096)[:200000]

directory = sys.argv[1]
index = int(sys.argv[2])
mode = sys.argv[3]

with dc.Cache(directory, dedup=True) as cache:
    key = 'mp-key-%d' % index if mode == 'distinct' else 'mp-same-key'
    assert cache.set(key, PAYLOAD, tag='mp-tag-%d' % index, retry=True)
    assert cache[key] == PAYLOAD
"""


def _run_worker(worker_path, directory, index, mode):
    env = dict(os.environ)
    env['DC_REPO'] = REPO_ROOT
    return subprocess.Popen(
        [sys.executable, str(worker_path), directory, str(index), mode],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def test_dedup_multiprocess_first_concurrent_write(tmp_path):
    worker_path = tmp_path / 'dedup_worker.py'
    worker_path.write_text(WORKER_SOURCE)
    directory = str(tmp_path / 'dedup-mp')
    process_count = 6

    # Several processes simultaneously write DIFFERENT keys with the same
    # value for the first time: exactly one blob must result.
    processes = [
        _run_worker(worker_path, directory, index, 'distinct')
        for index in range(process_count)
    ]
    for process in processes:
        output, _ = process.communicate(timeout=240)
        assert process.returncode == 0, output

    with dc.Cache(directory) as cache:
        assert cache.dedup_enabled is True  # persisted by the workers
        assert len(cache) == process_count
        for index in range(process_count):
            assert cache['mp-key-%d' % index] == LARGE

        assert cache.dedup_stats() == (1, len(LARGE), process_count)
        files = val_files(directory)
        assert len(files) == 1
        assert files[0].read_bytes() == LARGE
        assert cache.check() == []

        # Delete half the keys, reopen semantics are covered by the same
        # connection close/reopen below; then evict the rest via clear.
        for index in range(0, process_count, 2):
            assert cache.delete('mp-key-%d' % index)

    with dc.Cache(directory) as cache:
        assert cache.dedup_stats() == (1, len(LARGE), process_count // 2)
        for index in range(1, process_count, 2):
            assert cache['mp-key-%d' % index] == LARGE
        assert cache.clear() == process_count // 2
        assert cache.dedup_stats() == (0, 0, 0)
        assert val_files(directory) == []
        assert cache.check() == []

    # Many processes racing on the SAME key/value also converge to one row
    # and one blob instead of corrupting or duplicating the file.
    same_directory = str(tmp_path / 'dedup-mp-same-key')
    processes = [
        _run_worker(worker_path, same_directory, index, 'same')
        for index in range(process_count)
    ]
    for process in processes:
        output, _ = process.communicate(timeout=240)
        assert process.returncode == 0, output

    with dc.Cache(same_directory) as cache:
        assert len(cache) == 1
        assert cache['mp-same-key'] == LARGE
        assert cache.dedup_stats() == (1, len(LARGE), 1)
        assert len(val_files(same_directory)) == 1
        assert cache.check() == []
