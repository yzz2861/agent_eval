"""Group-commit batching and failure-propagation regression tests."""

import os
import shutil
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lsmdb  # noqa: E402
from lsmdb.db import _WriteRequest  # noqa: E402
from lsmdb.record import OP_PUT  # noqa: E402


def _options():
    return lsmdb.Options(
        sync=True,
        memtable_max_bytes=1 << 20,
        group_commit_interval=0.001,
        group_commit_max_records=8,
    )


def test_concurrent_writes_share_wal_syncs():
    path = tempfile.mkdtemp(prefix="lsm-group-", dir=os.environ["TMPDIR"])
    try:
        db = lsmdb.open(path, options=_options())
        db.put(b"seed", b"v")
        sync_count = 0

        def counted_flush_sync():
            nonlocal sync_count
            sync_count += 1

        db._wal.flush_sync = counted_flush_sync
        first_ack_latency = None
        requests = []
        for record_id in range(5):
            for thread_id in range(8):
                key = b"k-%02d-%02d" % (thread_id, record_id)
                requests.append(_WriteRequest(OP_PUT, key, b"v"))
        for batch_start in range(0, len(requests), 8):
            batch = requests[batch_start:batch_start + 8]
            start = time.perf_counter()
            db._commit_write_batch(batch)
            if batch_start == 0:
                first_ack_latency = (time.perf_counter() - start) * 1000
            for request in batch:
                assert request.event.is_set()

        assert sync_count == 5
        assert first_ack_latency < 45, first_ack_latency
        for thread_id in range(8):
            for record_id in range(5):
                key = b"k-%02d-%02d" % (thread_id, record_id)
                assert db.get(key) == b"v"
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_sync_failure_fails_every_unconfirmed_batch_write():
    path = tempfile.mkdtemp(prefix="lsm-group-fail-", dir=os.environ["TMPDIR"])
    try:
        db = lsmdb.open(path, options=_options())

        def failing_flush_sync():
            raise OSError("simulated WAL sync failure")

        db._wal.flush_sync = failing_flush_sync
        ready = threading.Barrier(8)
        errors = []

        def writer(thread_id):
            ready.wait()
            try:
                db.put(b"failed-%d" % thread_id, b"v")
            except OSError as error:
                errors.append(error)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        db._writer_thread.join()

        assert len(errors) == 8
        later_write_rejected = False
        try:
            db.put(b"after-failure", b"v")
        except OSError:
            later_write_rejected = True
        else:
            raise AssertionError("failed writer must reject later writes")
        assert later_write_rejected
        reopened = lsmdb.open(path, options=_options())
        try:
            for thread_id in range(8):
                assert reopened.get(b"failed-%d" % thread_id) is None
        finally:
            reopened.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_public_puts_share_group_syncs():
    path = tempfile.mkdtemp(prefix="lsm-group-public-", dir=os.environ["TMPDIR"])
    try:
        db = lsmdb.open(path, options=_options())
        db.put(b"seed", b"v")
        sync_count = 0
        original_flush_sync = db._wal.flush_sync

        def counted_flush_sync():
            nonlocal sync_count
            sync_count += 1
            return original_flush_sync()

        db._wal.flush_sync = counted_flush_sync
        errors = []

        def worker(thread_id):
            try:
                for record_id in range(5):
                    db.put(b"p-%02d-%02d" % (thread_id, record_id), b"v")
            except OSError as error:
                errors.append(error)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert sync_count <= 16
        for thread_id in range(8):
            for record_id in range(5):
                key = b"p-%02d-%02d" % (thread_id, record_id)
                assert db.get(key) == b"v"
        db.close()
    finally:
        shutil.rmtree(path, ignore_errors=True)


if __name__ == "__main__":
    test_concurrent_writes_share_wal_syncs()
    test_sync_failure_fails_every_unconfirmed_batch_write()
    test_public_puts_share_group_syncs()
    print("ALL group commit tests passed")
