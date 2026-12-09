"""DB-level recovery/maintenance tests: orphan GC, stale .tmp cleanup,
manifest reconstruction from SSTable footers, directory lock, stats."""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402


def _opt():
    return lsmdb.Options(memtable_max_bytes=2048, l0_compaction_trigger=3,
                         block_size=256, sync=False)


def _fresh_db():
    path = tempfile.mkdtemp(prefix="lsm-dbrec-")
    db = lsmdb.open(path, options=_opt())
    for i in range(500):
        db.put(b"k%04d" % i, b"v" * 30)
    db.flush()
    return path, db


def test_orphan_sst_gc():
    path, db = _fresh_db()
    try:
        db.close()
        ssts = [f for f in os.listdir(path) if f.endswith(".sst")]
        orphan = os.path.join(path, "sst_999999.sst")
        shutil.copy(os.path.join(path, ssts[0]), orphan)
        db = lsmdb.open(path, options=_opt())
        assert not os.path.exists(orphan), "orphan SST should be GC'd on open"
        assert db.get(b"k0123") == b"v" * 30
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_stale_tmp_cleanup():
    path, db = _fresh_db()
    try:
        db.close()
        tmp = os.path.join(path, "sst_888888.sst.tmp")
        with open(tmp, "wb") as f:
            f.write(b"garbage partial write")
        db = lsmdb.open(path, options=_opt())
        assert not os.path.exists(tmp), "stale .tmp should be cleaned up"
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_manifest_reconstruction():
    path, db = _fresh_db()
    try:
        db.close()
        os.remove(os.path.join(path, "MANIFEST"))
        bak = os.path.join(path, "MANIFEST.bak")
        if os.path.exists(bak):
            os.remove(bak)
        # both manifests gone -> reconstruct from SSTable footers
        db = lsmdb.open(path, options=_opt())
        for i in (0, 42, 123, 499):
            assert db.get(b"k%04d" % i) == b"v" * 30, i
        assert sum(1 for _ in db.scan(None, None)) == 500
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_manifest_bak_fallback():
    """If primary MANIFEST is corrupt, load should fall back to MANIFEST.bak."""
    path, db = _fresh_db()
    try:
        # cause a second manifest save so a .bak exists
        db.put(b"extra", b"1")
        db.flush()
        db.close()
        assert os.path.exists(os.path.join(path, "MANIFEST.bak"))
        # corrupt the primary
        with open(os.path.join(path, "MANIFEST"), "wb") as f:
            f.write(b"{ this is not valid json")
        db = lsmdb.open(path, options=_opt())
        # data from before the corruption-causing op must still be present
        assert db.get(b"k0001") == b"v" * 30
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_directory_lock():
    path = tempfile.mkdtemp(prefix="lsm-lock-")
    try:
        db1 = lsmdb.open(path)
        db1.put(b"a", b"1")
        raised = False
        try:
            lsmdb.open(path)
        except lsmdb.DatabaseLockedError:
            raised = True
        assert raised, "second concurrent open must raise DatabaseLockedError"
        db1.close()
        # after close, reopen works
        db2 = lsmdb.open(path)
        assert db2.get(b"a") == b"1"
        db2.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_closed_db_raises():
    path = tempfile.mkdtemp(prefix="lsm-closed-")
    try:
        db = lsmdb.open(path)
        db.put(b"a", b"1")
        db.close()
        for fn in (lambda: db.put(b"x", b"y"),
                   lambda: db.delete(b"x"),
                   lambda: db.flush(),
                   lambda: db.stats()):
            try:
                fn()
                assert False, "expected ClosedError"
            except lsmdb.ClosedError:
                pass
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_context_manager():
    path = tempfile.mkdtemp(prefix="lsm-ctx-")
    try:
        with lsmdb.open(path) as db:
            db.put(b"a", b"1")
        # lock released on exit -> can reopen
        with lsmdb.open(path) as db:
            assert db.get(b"a") == b"1"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_empty_value_and_binary_keys():
    path = tempfile.mkdtemp(prefix="lsm-bin-")
    try:
        db = lsmdb.open(path, options=_opt())
        db.put(b"", b"empty-key")             # empty key
        db.put(b"k", b"")                      # empty value
        db.put(b"\x00\xff\n\r", b"\x00\x01")   # binary key + value
        db.flush()
        db.close()
        db = lsmdb.open(path, options=_opt())
        assert db.get(b"") == b"empty-key"
        assert db.get(b"k") == b""
        assert db.get(b"\x00\xff\n\r") == b"\x00\x01"
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_unreadable_tombstone_segment_fails_closed():
    """A lost newest segment must not resurrect explicitly deleted keys.

    Healthy intervals outside the quarantined segment still return exact data;
    a point/range that the missing segment could have affected raises an
    UnavailableDataError with the offending interval.
    """
    path = tempfile.mkdtemp(prefix="lsm-degraded-")
    try:
        opt = lsmdb.Options(
            memtable_max_bytes=1 << 20, block_size=128, sync=False,
            l0_compaction_trigger=1000,
        )
        db = lsmdb.open(path, options=opt)
        for i in range(160):
            db.put(b"k%04d" % i, b"v%02d" % i)
        db.flush()
        for i in range(40, 80):
            db.delete(b"k%04d" % i)
        db.flush()
        db.close()

        bad = max(f for f in os.listdir(path) if f.endswith(".sst"))
        bad_path = os.path.join(path, bad)
        with open(bad_path, "wb") as f:
            f.write(b"broken")  # shorter than a footer

        db = lsmdb.open(path, options=opt)
        assert db.stats()["degraded"] is True
        ranges = db.unavailable_ranges()
        assert len(ranges) == 1
        assert ranges[0].min_key == b"k0040"
        assert ranges[0].max_key == b"k0079"

        # Outside the bad interval: exact, ordinary reads.
        assert db.get(b"k0010") == b"v10"
        assert len(list(db.scan(b"k0010", b"k0020"))) == 10
        assert len(list(db.scan(b"k0100", b"k0110"))) == 10

        # Inside the bad interval the answer is unprovable, not "missing".
        try:
            db.get(b"k0050")
            assert False, "expected unavailable-data failure"
        except lsmdb.UnavailableDataError as exc:
            assert exc.key == b"k0050"
            assert exc.ranges
        try:
            list(db.scan(b"k0050", b"k0060"))
            assert False, "expected unavailable-data failure"
        except lsmdb.UnavailableDataError as exc:
            assert exc.lo == b"k0050" and exc.hi == b"k0060"

        # A newer healthy record can still be proven against the bad seqno.
        db.put(b"k0050", b"new")
        assert db.get(b"k0050") == b"new"

        # The damaged file is evidence: GC must not delete it on open/close.
        assert os.path.exists(bad_path)
        db.close()
        db = lsmdb.open(path, options=opt)
        assert len(db.unavailable_ranges()) == 1
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print("ALL db-recovery tests passed")
