"""Regression test: a failed manifest publish during compaction must NOT
change the in-memory committed view.

Scenario (reported by ops): a merge wrote its output files, then the
directory publish (manifest commit) failed. The running instance lost sight
of the old keys, while a database copied at fault time and opened
independently still had them. After a commit exception, the in-service and
independently-reopened committed views must agree; a retry must publish
normally; cleanup may only delete files that are actually unreferenced; and
serving the first committed key afterwards must not require a re-merge.
"""

import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb import manifest as _manifest  # noqa: E402

SEGMENTS = 3
PER_SEGMENT = 90
FIRST_KEY_LATENCY_S = 0.050


def _opt():
    # trigger=4 so the 3 flushed segments are NOT auto-compacted
    return lsmdb.Options(memtable_max_bytes=1 << 20, l0_compaction_trigger=4,
                         block_size=256, sync=False)


def _key(seg, i):
    return b"seg%d:k%04d" % (seg, i)


def _value(seg, i):
    return b"value-%d-%04d" % (seg, i)


def _build_three_segment_db(path):
    db = lsmdb.open(path, options=_opt())
    for seg in range(SEGMENTS):
        for i in range(PER_SEGMENT):
            db.put(_key(seg, i), _value(seg, i))
        db.flush()  # one L0 SSTable per segment
    return db


def _copy_db_dir(src):
    """Copy the on-disk state the way an ops file-level backup would."""
    dst = tempfile.mkdtemp(prefix="lsm-compact-copy-")
    for name in os.listdir(src):
        if name == "lsmdb.LOCK":
            continue
        shutil.copy2(os.path.join(src, name), os.path.join(dst, name))
    return dst


def _view(db):
    return sorted((k, v) for k, v in db.scan(None, None))


def test_failed_compaction_commit_keeps_committed_view():
    path = tempfile.mkdtemp(prefix="lsm-compact-commit-")
    copy_path = None
    try:
        db = _build_three_segment_db(path)
        expected = _view(db)
        assert len(expected) == SEGMENTS * PER_SEGMENT
        assert db.stats()["levels"][0]["files"] == SEGMENTS

        # Arm a directory-publish failure for the manifest commit only:
        # merge output files are written successfully, then the publish
        # fails inside Manifest.save().
        real_fsync_dir = _manifest._fsync_dir

        def boom(_dir):
            raise OSError("injected directory write failure")

        _manifest._fsync_dir = boom
        try:
            try:
                db.compact()
                raise AssertionError("expected injected publish failure")
            except OSError:
                pass
        finally:
            _manifest._fsync_dir = real_fsync_dir

        # 1) The failed commit must not mutate the in-memory committed view:
        #    still 3 L0 segments, every old key still readable in-service.
        assert db.stats()["levels"][0]["files"] == SEGMENTS
        assert _view(db) == expected
        assert db.get(_key(1, 45)) == _value(1, 45)

        # 2) An independent open of a copy taken at fault time sees the same
        #    committed view as the running instance.
        copy_path = _copy_db_dir(path)
        copy_db = lsmdb.open(copy_path, options=_opt())
        try:
            assert _view(copy_db) == expected
        finally:
            copy_db.close()

        # 3) Fault released: querying the whole database needs no re-merge
        #    and delivers the first committed key well within 50 ms.
        iterator = db.scan(None, None)
        start = time.perf_counter()
        try:
            first = next(iterator)
            elapsed = time.perf_counter() - start
        finally:
            iterator.close()
        assert first == expected[0]
        assert elapsed < FIRST_KEY_LATENCY_S, (
            "first committed key took %.1f ms" % (elapsed * 1000))
        # still no merge was needed to answer: L0 shape unchanged
        assert db.stats()["levels"][0]["files"] == SEGMENTS

        # 4) Re-running compaction after the fault publishes normally.
        db.compact()
        assert _view(db) == expected
        assert db.stats()["levels"][0]["files"] == 0

        db.close()

        # 5) Cleanup only ever deletes unreferenced files: every file the
        #    committed manifest references is present, orphans are gone, and
        #    a fresh reopen serves the full committed view.
        referenced = set()
        for m in _manifest.Manifest.load(path).all_metas():
            referenced.add(m.filename())
        on_disk = {n for n in os.listdir(path) if n.endswith(".sst")}
        assert referenced <= on_disk, "a referenced data file was deleted"

        db = lsmdb.open(path, options=_opt())  # open runs orphan GC
        try:
            on_disk_after = {n for n in os.listdir(path)
                             if n.endswith(".sst")}
            assert on_disk_after == referenced, (
                "GC must leave exactly the referenced files")
            assert _view(db) == expected
            assert db.get(_key(2, 89)) == _value(2, 89)
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)
        if copy_path is not None:
            shutil.rmtree(copy_path, ignore_errors=True)


if __name__ == "__main__":
    test_failed_compaction_commit_keeps_committed_view()
    print("PASS test_failed_compaction_commit_keeps_committed_view")
