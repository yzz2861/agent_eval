"""Point-in-time scan snapshot and bounded first-item memory tests."""

import os
import shutil
import sys
import tempfile
import tracemalloc

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb.memtable import _HAVE_SORTEDCONTAINERS  # noqa: E402


IMPLS = ["skiplist"] + (["sorteddict"] if _HAVE_SORTEDCONTAINERS else [])
N_KEYS = 480
MEMORY_LIMIT = 256 * 1024


def _key(index):
    return b"k%06d" % index


def _initial_value(index):
    return b"init-%06d" % index


def _changed_value(index):
    return b"changed-%06d" % index


def _open_db(path, impl, **options):
    options.setdefault("sync", False)
    options.setdefault("memtable_impl", impl)
    return lsmdb.open(path, options=lsmdb.Options(**options))


@pytest.mark.parametrize("impl", IMPLS)
def test_paused_scan_keeps_start_commit_view_while_new_scan_sees_writes(impl):
    path = tempfile.mkdtemp(prefix="lsm-snapshot-scan-")
    db = _open_db(path, impl)
    try:
        for index in range(N_KEYS):
            db.put(_key(index), _initial_value(index))

        old_scan = db.scan()
        first = next(old_scan)
        assert first == (_key(0), _initial_value(0))

        changed_indices = list(range(0, N_KEYS, 3))
        for index in changed_indices:
            db.put(_key(index), _changed_value(index))

        inserted = [b"new%06d" % offset for offset in range(len(changed_indices))]
        for offset, key in enumerate(inserted):
            db.put(key, b"inserted-%06d" % offset)
        db.put(b"write-while-old-scan-open", b"visible-to-new-scan")

        new_scan = db.scan()
        new_first = next(new_scan)
        assert new_first == (_key(0), _changed_value(0))

        old_rows = [first] + list(old_scan)
        assert [key for key, _ in old_rows] == [_key(i) for i in range(N_KEYS)]
        assert dict(old_rows) == {
            _key(i): _initial_value(i) for i in range(N_KEYS)
        }

        new_rows = [new_first] + list(new_scan)
        expected = {
            _key(i): (
                _changed_value(i)
                if i in set(changed_indices)
                else _initial_value(i)
            )
            for i in range(N_KEYS)
        }
        expected.update({
            key: b"inserted-%06d" % offset
            for offset, key in enumerate(inserted)
        })
        expected[b"write-while-old-scan-open"] = b"visible-to-new-scan"
        assert dict(new_rows) == expected
        assert len(new_rows) == len(expected)

        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.mark.parametrize("impl", IMPLS)
def test_first_scan_item_has_small_additional_heap(impl):
    path = tempfile.mkdtemp(prefix="lsm-snapshot-memory-")
    db = _open_db(path, impl)
    try:
        for index in range(N_KEYS):
            db.put(_key(index), b"value-%06d" % index)

        tracemalloc.start(25)
        try:
            cursor = db.scan()
            first = next(cursor)
            current, peak = tracemalloc.get_traced_memory()
            assert first == (_key(0), b"value-000000")
            assert current < MEMORY_LIMIT, current
            assert peak < MEMORY_LIMIT, peak
            cursor.close()
        finally:
            tracemalloc.stop()

        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.mark.parametrize("impl", IMPLS)
def test_snapshot_remains_stable_across_flush_and_compaction(impl):
    path = tempfile.mkdtemp(prefix="lsm-snapshot-sst-")
    db = _open_db(path, impl, block_size=512)
    try:
        for index in range(N_KEYS):
            db.put(_key(index), _initial_value(index))
        db.flush()

        old_scan = db.scan()
        first = next(old_scan)
        assert first == (_key(0), _initial_value(0))

        for index in range(0, N_KEYS, 3):
            db.put(_key(index), _changed_value(index))
        db.flush()

        with db._lock:
            db._force_l0()

        old_rows = [first] + list(old_scan)
        assert dict(old_rows) == {
            _key(i): _initial_value(i) for i in range(N_KEYS)
        }

        current = dict(db.scan())
        for index in range(0, N_KEYS, 3):
            assert current[_key(index)] == _changed_value(index)
        for index in range(1, N_KEYS, 3):
            assert current[_key(index)] == _initial_value(index)

        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    for impl in IMPLS:
        test_paused_scan_keeps_start_commit_view_while_new_scan_sees_writes(impl)
        test_first_scan_item_has_small_additional_heap(impl)
        test_snapshot_remains_stable_across_flush_and_compaction(impl)
    print("ALL snapshot tests passed")
