"""Recovery resource budget + restartability tests.

The budget is tied to the original workload scale: 2,800 acknowledged 1 KiB
put records living only in the WAL must not grow startup Python heap by more
than 2 MiB.  Also covers torn tails, retrying a crash *during* recovery, and
never re-consuming successfully published WAL segments.
"""

import os
import shutil
import sys
import tempfile
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb.manifest import Manifest  # noqa: E402
from lsmdb.record import OP_PUT, encode  # noqa: E402
from lsmdb.wal import WALWriter  # noqa: E402

RECORDS = 2800
VALUE = b"x" * 1024
BUDGET = 2 << 20


def _wal_only(path, records=RECORDS, value=VALUE, seqno_base=0):
    writer = WALWriter(os.path.join(path, "wal_000000.log"), sync=False)
    try:
        for i in range(records):
            writer.append(encode(OP_PUT, seqno_base + i, b"k%06d" % i, value))
    finally:
        writer.close()


def _tmp_dir():
    return tempfile.mkdtemp(prefix="lsm-recmem-")


def test_2800_kib_records_open_under_2mib():
    path = _tmp_dir()
    try:
        _wal_only(path)
        started_tracing = not tracemalloc.is_tracing()
        if started_tracing:
            tracemalloc.start()
        base, _ = tracemalloc.get_traced_memory()
        db = lsmdb.open(path)
        _, peak = tracemalloc.get_traced_memory()
        if started_tracing:
            tracemalloc.stop()
        assert peak - base <= BUDGET, "recovery peak %d > %d" % (peak - base, BUDGET)
        report = db.recovery_report
        assert report["complete_records"] == RECORDS
        assert report["replayed"] is True
        assert report["torn_tail"] is False
        snapshot = dict(db.scan(None, None))
        assert len(snapshot) == RECORDS
        assert snapshot[b"k000000"] == VALUE
        assert snapshot[b"k002799"] == VALUE
        db.close()

        # The first successful recovery published these WAL frames.  Reopening
        # must not replay/consume the same published batch again.
        db = lsmdb.open(path)
        try:
            assert db.recovery_report["replayed"] is False
            assert db.recovery_report["complete_records"] == 0
            assert dict(db.scan(None, None)) == snapshot
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_torn_tail_is_distinguished_and_complete_prefix_kept():
    path = _tmp_dir()
    try:
        writer = WALWriter(os.path.join(path, "wal_000000.log"), sync=False)
        try:
            for i in range(5):
                writer.append(encode(OP_PUT, i, b"k%03d" % i, b"v%d" % i))
        finally:
            writer.close()
        wal = os.path.join(path, "wal_000000.log")
        with open(wal, "ab") as f:
            f.write(b"\x01\x02\x03")  # incomplete trailing header
        db = lsmdb.open(path)
        try:
            report = db.recovery_report
            assert report["complete_records"] == 5
            assert report["torn_tail"] is True
            assert report["truncated_bytes"] == 3
            assert dict(db.scan(None, None)) == {
                b"k%03d" % i: b"v%d" % i for i in range(5)
            }
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_recovery_crash_before_manifest_commit_is_restartable():
    path = _tmp_dir()
    try:
        records = 300
        value = b"y" * 64
        _wal_only(path, records=records, value=value)
        expected = {b"k%06d" % i: value for i in range(records)}

        original_save = Manifest.save
        calls = {"n": 0}

        def fail_once(manifest_self):
            calls["n"] += 1
            # First save publishes the reconstructed empty catalog; second is
            # the recovery commit we want to interrupt.
            if calls["n"] == 2:
                raise RuntimeError("injected crash during recovery commit")
            return original_save(manifest_self)

        Manifest.save = fail_once
        try:
            try:
                lsmdb.open(path)
                assert False, "injected failure should abort the open"
            except RuntimeError:
                pass
        finally:
            Manifest.save = original_save

        orphans = {
            n for n in os.listdir(path)
            if n.startswith("sst_") and n.endswith(".sst")
        }
        assert orphans, "the interrupted recovery should leave orphan runs"

        db = lsmdb.open(path)
        try:
            assert db.recovery_report["complete_records"] == records
            assert dict(db.scan(None, None)) == expected
            # Partially recovered runs are orphans, not a published prefix.
            assert all(not os.path.exists(os.path.join(path, n)) for n in orphans)
            assert sum(lv["entries"] for lv in db.stats()["levels"]) == records
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_small_recovery_runs_preserve_newest_versions():
    path = _tmp_dir()
    try:
        writer = WALWriter(os.path.join(path, "wal_000000.log"), sync=False)
        oracle = {}
        try:
            for i in range(400):
                key = b"k%03d" % (i % 300)
                value = b"v%04d" % i
                writer.append(encode(OP_PUT, i, key, value))
                oracle[key] = value
        finally:
            writer.close()
        opt = lsmdb.Options(sync=False, recovery_buffer_bytes=4096)
        db = lsmdb.open(path, options=opt)
        try:
            assert db.recovery_report["sstables"] > 1
            assert dict(db.scan(None, None)) == oracle
            assert all(db.get(k) == v for k, v in oracle.items())
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_writes_after_recovery_survive_another_crash():
    path = _tmp_dir()
    try:
        _wal_only(path, records=50, value=b"a" * 32)
        db = lsmdb.open(path)
        assert db._wal_id >= db._manifest.log_number
        for i in range(100):
            db.put(b"new%03d" % i, b"b" * 32)

        # Simulate a power loss without close (close would flush).
        db._wal.close()
        db._wal = None
        db._release_lock()
        db._closed = True

        db = lsmdb.open(path)
        try:
            assert db.get(b"k000000") == b"a" * 32
            for i in range(100):
                assert db.get(b"new%03d" % i) == b"b" * 32
        finally:
            db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print("ALL recovery budget tests passed")
