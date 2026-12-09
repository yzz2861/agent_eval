import multiprocessing as mp
import os
import time

import pytest

from soonerdb import SoonerDB
from soonerdb.locking import DatabaseLockedError, DirectoryLock


BATCH_SIZES = (59, 60)


def _write_batch(root, writer_id, count, memtable_limit, barrier, queue):
    db = SoonerDB(root, memtable_items_limit=memtable_limit)
    barrier.wait(10)

    keys = []
    for index in range(count):
        key = f"writer-{writer_id}-key-{index:03d}"
        value = f"writer-{writer_id}-value-{index}"
        db.set(key, value)
        keys.append(key)

    db.close()
    queue.put(keys)
    queue.close()
    queue.join_thread()


def _crash_after_batch(root, count):
    db = SoonerDB(root, memtable_items_limit=60)
    for index in range(count):
        db.set(f"crashed-{index:03d}", f"crashed-value-{index}")
    os._exit(137)


def test_two_processes_keep_all_confirmed_keys(tmp_path):
    root = str(tmp_path / "shared-index")
    context = mp.get_context("spawn")
    queue = context.Queue()
    barrier = context.Barrier(len(BATCH_SIZES))
    processes = []

    for writer_id, count in enumerate(BATCH_SIZES):
        process = context.Process(
            target=_write_batch,
            args=(root, writer_id, count, 60, barrier, queue),
        )
        process.start()
        processes.append(process)

    receipts = []
    for _ in BATCH_SIZES:
        receipts.extend(queue.get(timeout=30))

    for process in processes:
        process.join(30)
        assert process.exitcode == 0

    expected_keys = set(receipts)
    db = SoonerDB(root, memtable_items_limit=60)
    try:
        actual = dict(db.items())
        assert set(actual) == expected_keys
        for writer_id, count in enumerate(BATCH_SIZES):
            for index in range(count):
                key = f"writer-{writer_id}-key-{index:03d}"
                assert db.get(key) == f"writer-{writer_id}-value-{index}"
    finally:
        db.close()


def test_crashed_writer_allows_fast_takeover(tmp_path):
    root = str(tmp_path / "crash-index")
    context = mp.get_context("spawn")
    process = context.Process(target=_crash_after_batch, args=(root, 59))
    process.start()
    process.join(10)

    assert process.exitcode == 137

    started_at = time.monotonic()
    db = SoonerDB(root, memtable_items_limit=60)
    reopen_ms = (time.monotonic() - started_at) * 1000

    assert reopen_ms < 100
    assert len({key for key, _ in db.items()}) == 59

    for index in range(60):
        db.set(f"takeover-{index:03d}", f"takeover-value-{index}")
    db.close()

    reopened = SoonerDB(root, memtable_items_limit=60)
    try:
        keys = {key for key, _ in reopened.items()}
        expected = {f"crashed-{index:03d}" for index in range(59)}
        expected.update(f"takeover-{index:03d}" for index in range(60))
        assert keys == expected
        assert reopened.get("crashed-000") == "crashed-value-0"
        assert reopened.get("takeover-059") == "takeover-value-59"
    finally:
        reopened.close()


def test_two_handles_alternate_batches(tmp_path):
    root = tmp_path / "alternating-index"
    first = SoonerDB(root, memtable_items_limit=60)
    second = SoonerDB(root, memtable_items_limit=60)
    expected = {}

    for index in range(60):
        first_key = f"first-{index:03d}"
        first_value = f"first-value-{index}"
        first.set(first_key, first_value)
        expected[first_key] = first_value

        if index < 59:
            second_key = f"second-{index:03d}"
            second_value = f"second-value-{index}"
            second.set(second_key, second_value)
            expected[second_key] = second_value

    first.close()
    second.close()

    db = SoonerDB(root, memtable_items_limit=60)
    try:
        actual = dict(db.items())
        assert actual == expected
    finally:
        db.close()


def test_nonblocking_directory_lock_reports_conflict(tmp_path):
    root = tmp_path / "locked-index"
    root.mkdir()

    holder = DirectoryLock(root)
    holder.acquire(blocking=False)

    contender = DirectoryLock(root)
    with pytest.raises(DatabaseLockedError):
        contender.acquire(blocking=False)

    holder.close()
    contender.acquire(blocking=False)
    contender.close()


def test_torn_wal_tail_is_removed_before_takeover_writes(tmp_path):
    root = tmp_path / "torn-wal-index"
    writer = SoonerDB(root, memtable_items_limit=60)
    for index in range(59):
        writer.set(f"complete-{index:03d}", f"complete-value-{index}")
    writer.close()

    wal_path = root / "wal.dat"
    complete_size = wal_path.stat().st_size
    with wal_path.open("ab") as wal_file:
        wal_file.write(b"\x10\x00\x00\x00partial-key")

    recovered = SoonerDB(root, memtable_items_limit=60)
    try:
        assert len({key for key, _ in recovered.items()}) == 59
        assert wal_path.stat().st_size == complete_size

        for index in range(60):
            recovered.set(f"takeover-{index:03d}", f"takeover-value-{index}")
    finally:
        recovered.close()

    reopened = SoonerDB(root, memtable_items_limit=60)
    try:
        keys = {key for key, _ in reopened.items()}
        expected = {f"complete-{index:03d}" for index in range(59)}
        expected.update(f"takeover-{index:03d}" for index in range(60))
        assert keys == expected
    finally:
        reopened.close()
