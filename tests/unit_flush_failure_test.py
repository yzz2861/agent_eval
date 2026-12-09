"""Regression tests for background flush publication failures.

The scenario is a low-volume write drill: 100 acknowledged old keys are in
the middle of an SST segment publication when a fault is injected at a
publication boundary. A second batch of single-key writes must still be
accepted, the failed old segment must remain readable in the live process,
and a reopen must recover both generations.
"""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb import db as db_module  # noqa: E402
from lsmdb.sstable import SSTableWriter  # noqa: E402


def _options():
    return lsmdb.Options(
        memtable_max_bytes=1 << 20,
        block_size=256,
        sync=False,
    )


def _old_key(index):
    return ("old-%03d" % index).encode("ascii")


def _old_value(index):
    return ("old-value-%03d-" % index).encode("ascii") * 4


def _new_key(index):
    return ("new-%03d" % index).encode("ascii")


def _new_value(index):
    return ("new-value-%03d" % index).encode("ascii")


class _BoundaryFault:
    """Block at one publication boundary, then raise once."""

    def __init__(self, boundary):
        self.boundary = boundary
        self.entered = threading.Event()
        self.release = threading.Event()
        self.armed = True
        self.calls = 0
        self.original_finalize = SSTableWriter.finalize
        self.original_save = db_module.Manifest.save

    def install(self, monkeypatch):
        fault = self

        def faulty_finalize(self_writer, bloom):
            fault.calls += 1
            if fault.boundary != "sst" or not fault.armed:
                return fault.original_finalize(self_writer, bloom)
            fault.armed = False
            fault.entered.set()
            if not fault.release.wait(5):
                raise RuntimeError("timed out waiting for test release")
            raise OSError("injected SST publication failure")

        def faulty_save(self_manifest):
            fault.calls += 1
            if fault.boundary != "manifest" or not fault.armed:
                return fault.original_save(self_manifest)
            fault.armed = False
            fault.entered.set()
            if not fault.release.wait(5):
                raise RuntimeError("timed out waiting for test release")
            raise OSError("injected manifest publication failure")

        monkeypatch.setattr(SSTableWriter, "finalize", faulty_finalize)
        monkeypatch.setattr(db_module.Manifest, "save", faulty_save)

    def finish(self):
        self.release.set()


@pytest.mark.parametrize("boundary", ["sst", "manifest"])
def test_failed_publication_keeps_acked_data_and_allows_new_writes(
    boundary, tmp_path, monkeypatch
):
    path = str(tmp_path / "db")
    db = lsmdb.open(path, options=_options())

    for index in range(100):
        db.put(_old_key(index), _old_value(index))

    fault = _BoundaryFault(boundary)
    fault.install(monkeypatch)

    flush_errors = []

    def run_flush():
        try:
            db.flush()
        except Exception as exc:  # noqa: BLE001
            flush_errors.append(exc)

    flush_thread = threading.Thread(target=run_flush, name="faulty-flush")
    flush_thread.start()
    assert fault.entered.wait(2.0), "flush never reached the fault boundary"

    # The old segment is still in its publication phase. These single-key
    # writes must not wait for the failed flush or its lock-held cleanup.
    write_started = time.perf_counter()
    for index in range(10):
        db.put(_new_key(index), _new_value(index))
    write_elapsed_ms = (time.perf_counter() - write_started) * 1000.0
    assert write_elapsed_ms < 1000.0

    fault.finish()
    flush_thread.join(5.0)
    assert not flush_thread.is_alive()
    assert len(flush_errors) == 1
    assert isinstance(flush_errors[0], OSError)

    # Failure handling has returned; the live frozen segment answers fast and
    # does not require closing or reopening the instance.
    started = time.perf_counter()
    assert db.get(_old_key(0)) == _old_value(0)
    read_elapsed_ms = (time.perf_counter() - started) * 1000.0
    assert read_elapsed_ms < 30.0, read_elapsed_ms

    for index in range(100):
        assert db.get(_old_key(index)) == _old_value(index), index
    for index in range(10):
        assert db.get(_new_key(index)) == _new_value(index), index

    # The fault is one-shot in the wrapper; monkeypatch undo restores the
    # real boundary implementations before retry/close/reopen.
    monkeypatch.undo()
    db.flush()
    db.close()

    reopened = lsmdb.open(path, options=_options())
    try:
        for index in range(100):
            assert reopened.get(_old_key(index)) == _old_value(index), (
                "old key lost after reopen: %d" % index
            )
        for index in range(10):
            assert reopened.get(_new_key(index)) == _new_value(index), (
                "new key lost after reopen: %d" % index
            )
    finally:
        reopened.close()


def test_failed_flush_does_not_advance_recovery_floor(tmp_path, monkeypatch):
    """A persistent SST failure leaves the source WAL as the recovery source."""
    path = str(tmp_path / "db")
    db = lsmdb.open(path, options=_options())
    for index in range(100):
        db.put(_old_key(index), _old_value(index))

    def always_fail_finalize(self_writer, bloom):
        raise OSError("persistent SST boundary failure")

    monkeypatch.setattr(SSTableWriter, "finalize", always_fail_finalize)
    with pytest.raises(OSError, match="persistent SST boundary"):
        db.flush()

    assert db.get(_old_key(42)) == _old_value(42)
    db.put(_new_key(0), _new_value(0))

    # Closing must be safe even while the injected boundary still fails. The
    # retained WALs are sufficient for the next process to recover.
    db.close()

    monkeypatch.undo()
    reopened = lsmdb.open(path, options=_options())
    try:
        for index in range(100):
            assert reopened.get(_old_key(index)) == _old_value(index), index
        assert reopened.get(_new_key(0)) == _new_value(0)
    finally:
        reopened.close()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
