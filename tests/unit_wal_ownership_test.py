"""WAL ownership recovery tests.

Reproduces the "two database directories were merged together" failure: a
parseable WAL copied in from another database must not be replayed over this
database's records.  Headerless legacy logs are also untrusted: they are
reported, ignored and left on disk.  Inspecting an uncertain log is bounded
to 4 KiB.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb.record import OP_PUT, encode  # noqa: E402
from lsmdb.wal import (  # noqa: E402
    WAL_PROBE_BYTES,
    WALReader,
    WALWriter,
    probe_wal,
)


def _opt():
    # One WAL per database: no automatic flush during the 96 writes.
    return lsmdb.Options(memtable_max_bytes=1 << 20, sync=False)


def _crash_detach(db):
    """Release file handles/lock without flushing or deleting the live WAL."""
    db._wal.close()
    db._release_lock()
    db._closed = True


def _wal_name(path):
    names = [n for n in os.listdir(path) if n.startswith("wal_") and n.endswith(".log")]
    assert len(names) == 1, names
    return names[0]


def _write_legacy(path, records):
    w = WALWriter(path, sync=False)  # no db_id -> headerless, old format
    for seqno, key, value in records:
        w.append(encode(OP_PUT, seqno, key, value))
    w.close()


def test_merged_directories_keep_own_records_and_shared_name():
    a = tempfile.mkdtemp(prefix="lsm-own-a-")
    b = tempfile.mkdtemp(prefix="lsm-own-b-")
    try:
        da = lsmdb.open(a, options=_opt())
        db = lsmdb.open(b, options=_opt())
        try:
            for i in range(95):
                da.put(b"k%03d" % i, b"A%03d" % i)
            da.put(b"shared", b"from-A")

            for i in range(94):
                db.put(b"k%03d" % i, b"B%03d" % i)
            db.put(b"b-only", b"only-in-B")
            db.put(b"shared", b"from-B")
        finally:
            # Simulate power loss: do not flush/delete either live WAL.
            _crash_detach(da)
            _crash_detach(db)

        # Consolidate B's parseable WAL into A's working directory, then add
        # two unrelated legacy logs (both try to change the shared name).
        shutil.copyfile(os.path.join(b, _wal_name(b)),
                        os.path.join(a, "wal_000900.log"))
        _write_legacy(os.path.join(a, "wal_000901.log"),
                      [(900, b"shared", b"from-legacy-1"),
                       (901, b"legacy-only-1", b"x")])
        _write_legacy(os.path.join(a, "wal_000902.log"),
                      [(902, b"shared", b"from-legacy-2")])

        report = lsmdb.open(a, options=_opt())
        try:
            # This database's 96 records recover, and the shared name keeps
            # this database's value despite the later-sorting foreign logs.
            assert report.get(b"shared") == b"from-A"
            for i in range(95):
                assert report.get(b"k%03d" % i) == b"A%03d" % i
            assert report.get(b"b-only") is None
            assert report.get(b"legacy-only-1") is None
            assert len(list(report.scan(None, None))) == 96

            rep = report.recovery_report
            assert len(rep.confirmed) == 1
            assert len(rep.foreign) == 1
            assert len(rep.unconfirmed) == 2
            assert rep.replayed_records == 96
            assert rep.has_unconfirmed and not rep.clean

            # Ownership is decided from a bounded prefix: a foreign WAL is
            # recognized from its header alone, legacy logs are probed <=4 KiB.
            assert rep.foreign[0].format == "v2"
            assert rep.foreign[0].bytes_read <= WAL_PROBE_BYTES
            for info in rep.unconfirmed:
                assert info.format == "legacy"
                assert info.parseable
                assert info.bytes_read <= WAL_PROBE_BYTES

            # Unconfirmed content stays put even after being visible in a
            # report and after queries have run.
            for name in ("wal_000900.log", "wal_000901.log", "wal_000902.log"):
                assert os.path.exists(os.path.join(a, name)), name
            assert report.get(b"shared") == b"from-A"
            for name in ("wal_000900.log", "wal_000901.log", "wal_000902.log"):
                assert os.path.exists(os.path.join(a, name)), name
        finally:
            report.close()

        # ... and a second recovery still reports them instead of deleting.
        report2 = lsmdb.open(a, options=_opt())
        try:
            assert report2.get(b"shared") == b"from-A"
            assert len(report2.recovery_report.foreign) == 1
            assert len(report2.recovery_report.unconfirmed) == 2
            for name in ("wal_000900.log", "wal_000901.log", "wal_000902.log"):
                assert os.path.exists(os.path.join(a, name)), name
        finally:
            report2.close()
    finally:
        shutil.rmtree(a, ignore_errors=True)
        shutil.rmtree(b, ignore_errors=True)


def test_legacy_probe_reads_at_most_4k_and_does_not_modify():
    d = tempfile.mkdtemp(prefix="lsm-own-probe-")
    try:
        path = os.path.join(d, "wal_000123.log")
        _write_legacy(path, [(i, b"k%05d" % i, b"v" * 64) for i in range(2000)])
        before = os.path.getsize(path)
        assert before > WAL_PROBE_BYTES

        info = probe_wal(path, "00" * 16)
        assert info.kind == "unconfirmed"
        assert info.format == "legacy"
        assert info.parseable
        assert info.bytes_read <= WAL_PROBE_BYTES
        assert info.truncated
        assert os.path.getsize(path) == before, "probe must not modify the log"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_wal_reader_refuses_wrong_owner():
    d = tempfile.mkdtemp(prefix="lsm-own-reader-")
    try:
        path = os.path.join(d, "wal_000000.log")
        owner = "11" * 16
        other = "22" * 16
        w = WALWriter(path, sync=False, db_id=owner)
        w.append(encode(OP_PUT, 1, b"a", b"1"))
        w.close()

        assert list(WALReader(path)) == [(OP_PUT, 1, b"a", b"1")]
        assert list(WALReader(path, db_id=owner)) == [(OP_PUT, 1, b"a", b"1")]
        assert list(WALReader(path, db_id=other)) == []
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_non_owned_logs_below_log_floor_are_not_deleted():
    """A low numeric id must not make a foreign/legacy WAL look obsolete."""
    a = tempfile.mkdtemp(prefix="lsm-own-floor-a-")
    b = tempfile.mkdtemp(prefix="lsm-own-floor-b-")
    try:
        da = lsmdb.open(a, options=_opt())
        db = lsmdb.open(b, options=_opt())
        try:
            for i in range(10):
                da.put(b"a%02d" % i, b"A")
            da.flush()  # advances log_number past wal_000000
            for i in range(10):
                db.put(b"b%02d" % i, b"B")
        finally:
            _crash_detach(da)
            _crash_detach(db)

        shutil.copyfile(os.path.join(b, _wal_name(b)),
                        os.path.join(a, "wal_000000.log"))
        _write_legacy(os.path.join(a, "wal_000005.log"),
                      [(500, b"legacy", b"value")])

        r = lsmdb.open(a, options=_opt())
        try:
            assert r.get(b"a00") == b"A"
            assert r.get(b"b00") is None
            assert r.get(b"legacy") is None
            assert list(r.recovery_report.foreign) == ["wal_000000.log"]
            assert list(r.recovery_report.unconfirmed) == ["wal_000005.log"]
            assert os.path.exists(os.path.join(a, "wal_000000.log"))
            assert os.path.exists(os.path.join(a, "wal_000005.log"))
        finally:
            r.close()
    finally:
        shutil.rmtree(a, ignore_errors=True)
        shutil.rmtree(b, ignore_errors=True)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("PASS", name)
    print("ALL WAL ownership tests passed")
