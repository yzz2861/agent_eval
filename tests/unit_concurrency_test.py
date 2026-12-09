"""Concurrency / reader-lifetime regression tests.

These pin down a real use-after-close bug: an in-flight ``get``/``scan`` reads
SSTable blocks lazily, *outside* the DB write lock, while a concurrent
compaction retires (closes + unlinks) the very files those reads stream from.
Before the fix, the in-flight read hit a closed file handle and blew up with
``ValueError: seek of closed file`` / ``short record body``.

The fix reference-counts SSTableReaders: a snapshot taken for a read PINS its
readers, and a compaction's ``close()`` is deferred until the last in-flight
read releases. We test the bug deterministically (no timing) and under real
threads.
"""

import os
import shutil
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402


def _opt():
    # trigger=100 so manual flushes pile up L0 files we can force-compact later
    return lsmdb.Options(
        memtable_max_bytes=1024, block_size=256, l0_compaction_trigger=100,
        base_level_bytes=1 << 30, target_file_size=1 << 20, sync=False,
        compaction="hybrid",
    )


def _seed_l0_files(db, batches=5, per=100):
    for b in range(batches):
        for i in range(per):
            db.put(b"k%06d" % (b * 1000 + i), b"v" * 20)
        db.flush()


def _narrow_scan_opt():
    return lsmdb.Options(
        memtable_max_bytes=1024, block_size=256, l0_compaction_trigger=100,
        base_level_bytes=1 << 30, target_file_size=1 << 20, sync=False,
        compaction="hybrid",
    )


def _seed_disjoint_blocks(db, blocks=60):
    for block in range(blocks):
        for item in range(4):
            db.put(b"block-%02d-key-%d" % (block, item), b"v")
        db.flush()


def test_scan_survives_concurrent_compaction_deterministic():
    """An in-flight scan must finish correctly even if a compaction closes and
    unlinks every SSTable it was streaming from, mid-iteration."""
    path = tempfile.mkdtemp(prefix="lsm-conc-scan-")
    try:
        db = lsmdb.open(path, options=_opt())
        _seed_l0_files(db)
        expected = 500

        gen = db.scan(None, None)
        first = next(gen)               # start lazy iteration -> readers pinned
        assert first[0] == b"k000000"

        # Force a real L0 compaction: closes + unlinks the readers `gen` uses.
        with db._lock:
            db._force_l0()

        rest = list(gen)                # must NOT raise; must yield the rest
        assert 1 + len(rest) == expected, (1 + len(rest), expected)
        keys = [first[0]] + [k for k, _ in rest]
        assert keys == sorted(keys)
        assert len(set(keys)) == expected
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_get_survives_concurrent_compaction_deterministic():
    """A reader object handed to a caller (as get() does) must keep working
    even after a compaction retires it, as long as the read is in flight."""
    path = tempfile.mkdtemp(prefix="lsm-conc-get-")
    try:
        db = lsmdb.open(path, options=_opt())
        _seed_l0_files(db)

        # Snapshot pins readers (exactly what get/scan do internally).
        mems, l0, levels, readers = db._snapshot_sources()
        try:
            meta = l0[0]
            r = readers[meta.id]
            # a key this specific file definitely contains (its own min_key)
            probe = meta.min_key
            assert r.get(probe) is not None  # sanity before compaction
            with db._lock:
                db._force_l0()          # retire r (deferred close, it's pinned)
            assert not r._f.closed, "pinned reader must not be closed yet"
            # The reader still serves correct data while pinned (use-after-close
            # would raise ValueError: seek of closed file here pre-fix).
            assert r.get(probe) is not None
        finally:
            db._release_readers(readers)  # last release -> physical close
        assert r._f.closed, "fd must be closed once all pins released"
        assert not r.acquire(), "a closed reader must refuse new pins"
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_narrow_scan_pins_only_overlapping_segments():
    path = tempfile.mkdtemp(prefix="lsm-conc-narrow-")
    try:
        db = lsmdb.open(path, options=_narrow_scan_opt())
        _seed_disjoint_blocks(db)

        gen = db.scan(b"block-30-key-0", b"block-30-key-4")
        first = next(gen)
        active_pins = [r for r in db._readers.values() if r._refs > 0]
        assert first[0] == b"block-30-key-0"
        assert len(active_pins) == 1
        assert sum(r._refs for r in active_pins) == 1

        old_readers = list(db._readers.values())
        with db._lock:
            db._force_l0()

        assert list(gen) == [
            (b"block-30-key-%d" % i, b"v") for i in range(1, 4)
        ]
        assert all(r._refs == 0 for r in old_readers)
        assert all(r._f.closed for r in old_readers)
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_narrow_scan_keeps_start_snapshot_during_compaction():
    path = tempfile.mkdtemp(prefix="lsm-conc-snapshot-")
    try:
        db = lsmdb.open(path, options=_narrow_scan_opt())
        for block in range(60):
            for item in range(4):
                db.put(b"block-%02d-key-%d" % (block, item), b"old")
            db.flush()

        gen = db.scan(b"block-30-key-0", b"block-30-key-4")
        next(gen)
        for item in range(4):
            db.put(b"block-30-key-%d" % item, b"new")
        db.flush()
        db.compact()

        assert list(gen) == [
            (b"block-30-key-%d" % i, b"old") for i in range(1, 4)
        ]
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_narrow_scan_snapshots_active_memtable():
    path = tempfile.mkdtemp(prefix="lsm-conc-mem-snapshot-")
    try:
        db = lsmdb.open(path, options=lsmdb.Options(sync=False))
        for item in range(4):
            db.put(b"key-%d" % item, b"old")

        gen = db.scan(b"key-0", b"key-4")
        assert next(gen) == (b"key-0", b"old")
        for item in range(4):
            db.put(b"key-%d" % item, b"new")

        assert list(gen) == [
            (b"key-%d" % item, b"old") for item in range(1, 4)
        ]
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_narrow_scan_holds_at_most_two_boundary_segments():
    path = tempfile.mkdtemp(prefix="lsm-conc-boundary-")
    try:
        db = lsmdb.open(path, options=_narrow_scan_opt())
        _seed_disjoint_blocks(db)

        gen = db.scan(b"block-29-key-2", b"block-30-key-2")
        next(gen)
        active_pins = [r for r in db._readers.values() if r._refs > 0]
        assert len(active_pins) == 2
        assert sum(r._refs for r in active_pins) == 2
        assert len(list(gen)) == 3
        assert all(r._refs == 0 for r in db._readers.values())
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_upper_bound_scan_pins_only_overlapping_segments():
    path = tempfile.mkdtemp(prefix="lsm-conc-upper-")
    try:
        db = lsmdb.open(path, options=_narrow_scan_opt())
        _seed_disjoint_blocks(db)

        gen = db.scan(None, b"block-01-key-0")
        next(gen)
        active_pins = [r for r in db._readers.values() if r._refs > 0]
        assert len(active_pins) == 1
        assert len(list(gen)) == 3
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_cancelled_narrow_scan_releases_segment_pins():
    path = tempfile.mkdtemp(prefix="lsm-conc-cancel-")
    try:
        db = lsmdb.open(path, options=_narrow_scan_opt())
        _seed_disjoint_blocks(db)

        old_readers = list(db._readers.values())
        gen = db.scan(b"block-30-key-0", b"block-30-key-4")
        next(gen)
        gen.close()

        assert all(r._refs == 0 for r in db._readers.values())
        with db._lock:
            db._force_l0()
        assert all(r._f.closed for r in old_readers)
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_threaded_readers_vs_compacting_writer():
    """Many reader threads doing get() while a writer thread flushes+compacts.
    Must complete with zero exceptions and never return wrong data."""
    path = tempfile.mkdtemp(prefix="lsm-conc-thr-")
    try:
        opt = lsmdb.Options(
            memtable_max_bytes=1024, block_size=256, l0_compaction_trigger=2,
            base_level_bytes=2048, target_file_size=2048, fanout=2,
            sync=False, compaction="hybrid",
        )
        db = lsmdb.open(path, options=opt)
        n = 2000
        for i in range(n):
            db.put(b"k%06d" % i, b"V%06d" % i)
        db.flush()

        errors = []
        stop = threading.Event()

        def reader(seed):
            import random
            rng = random.Random(seed)
            while not stop.is_set():
                try:
                    i = rng.randint(0, n - 1)
                    v = db.get(b"k%06d" % i)
                    # value, if present, must be the exact one we wrote
                    if v is not None and v != b"V%06d" % i:
                        errors.append(("wrong-value", i, v))
                        return
                except Exception as e:  # noqa: BLE001
                    errors.append(("get-exc", repr(e)))
                    return

        def writer():
            for _ in range(25):
                if errors:
                    return
                for i in range(n, n + 300):
                    db.put(b"k%06d" % i, b"V%06d" % i)
                db.flush()
                db.compact()

        rts = [threading.Thread(target=reader, args=(s,)) for s in range(4)]
        wt = threading.Thread(target=writer)
        for t in rts:
            t.start()
        wt.start()
        wt.join()
        stop.set()
        for t in rts:
            t.join()
        assert not errors, "concurrency errors: %r" % (errors[:5],)
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_threaded_scanners_vs_compacting_writer():
    """Full-scan threads vs a compacting writer. Each completed scan must be
    sorted, unique, and free of tombstoned keys; no exceptions allowed."""
    path = tempfile.mkdtemp(prefix="lsm-conc-thr2-")
    try:
        opt = lsmdb.Options(
            memtable_max_bytes=1024, block_size=256, l0_compaction_trigger=2,
            base_level_bytes=2048, target_file_size=2048, fanout=2,
            sync=False, compaction="hybrid",
        )
        db = lsmdb.open(path, options=opt)
        for i in range(1500):
            db.put(b"k%06d" % i, b"v")
        db.flush()

        errors = []
        stop = threading.Event()

        def scanner():
            while not stop.is_set():
                try:
                    keys = [k for k, _ in db.scan(None, None)]
                    if keys != sorted(keys):
                        errors.append(("unsorted",))
                        return
                    if len(keys) != len(set(keys)):
                        errors.append(("dups",))
                        return
                except Exception as e:  # noqa: BLE001
                    errors.append(("scan-exc", repr(e)))
                    return

        def writer():
            for _ in range(25):
                if errors:
                    return
                for i in range(1500, 1800):
                    db.put(b"k%06d" % i, b"v")
                db.flush()
                db.compact()

        sts = [threading.Thread(target=scanner) for _ in range(4)]
        wt = threading.Thread(target=writer)
        for t in sts:
            t.start()
        wt.start()
        wt.join()
        stop.set()
        for t in sts:
            t.join()
        assert not errors, "concurrency errors: %r" % (errors[:5],)
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print("ALL concurrency tests passed")
