"""Interleaving guarantees for an in-progress flush.

A flush isolates the memtable batch it is writing.  Writes that arrive while
the old SSTable is being generated must be acknowledged into a fresh
memtable/WAL barrier, remain visible while the flush is paused, and survive
both completion and reopening.  A failed flush must roll the barrier back to
the still-recoverable original WAL instead of abandoning the new batch.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

import lsm.engine as engine
from lsm.engine import LSMTree
from lsm.manifest import Manifest

OLD_BATCH_SIZE = 130
FLUSH_PAUSE_SECONDS = 0.100
WRITE_BUDGET_SECONDS = 0.050
READ_BATCH_BUDGET_SECONDS = 0.050


def old_key(index: int) -> bytes:
    return f"old-{index:04d}".encode()


def old_value(index: int) -> bytes:
    return f"old-value-{index}".encode()


def assert_old_batch_present(db: LSMTree) -> None:
    for index in range(OLD_BATCH_SIZE):
        assert db.get(old_key(index)) == old_value(index)


def test_write_during_paused_flush_survives_completion_and_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    for index in range(OLD_BATCH_SIZE):
        db.put(old_key(index), old_value(index))

    pause_entered = threading.Event()
    real_write_sstable = engine.write_sstable

    def paused_write_sstable(path: Path, entries: list[tuple[bytes, bytes | None]]) -> None:
        if len(entries) == OLD_BATCH_SIZE:
            pause_entered.set()
            time.sleep(FLUSH_PAUSE_SECONDS)
        real_write_sstable(path, entries)

    monkeypatch.setattr(engine, "write_sstable", paused_write_sstable)

    flush_error: list[BaseException] = []

    def flush_worker() -> None:
        try:
            db.flush()
        except BaseException as exc:  # pragma: no cover - reported below
            flush_error.append(exc)

    flush_thread = threading.Thread(target=flush_worker, name="paused-flush")
    flush_started = time.perf_counter()
    flush_thread.start()
    assert pause_entered.wait(2.0)

    read_started = time.perf_counter()
    for index in range(OLD_BATCH_SIZE):
        assert db.get(old_key(index)) == old_value(index)
    read_elapsed = time.perf_counter() - read_started
    assert read_elapsed < READ_BATCH_BUDGET_SECONDS

    write_started = time.perf_counter()
    db.put(b"new-during-flush", b"new-value")
    write_elapsed = time.perf_counter() - write_started
    assert write_elapsed < WRITE_BUDGET_SECONDS

    flush_thread.join(2.0)
    flush_elapsed = time.perf_counter() - flush_started

    assert not flush_thread.is_alive()
    assert flush_error == []
    assert flush_elapsed >= FLUSH_PAUSE_SECONDS * 0.9

    assert db.get(b"new-during-flush") == b"new-value"
    assert_old_batch_present(db)
    db.close()

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    try:
        assert restarted.get(b"new-during-flush") == b"new-value"
        assert_old_batch_present(restarted)
    finally:
        restarted.close()


def test_failed_flush_after_interleaved_write_keeps_new_batch_recoverable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    for index in range(OLD_BATCH_SIZE):
        db.put(old_key(index), old_value(index))

    pause_entered = threading.Event()
    interleaved_write_committed = threading.Event()
    real_write_sstable = engine.write_sstable

    def failing_write_sstable(path: Path, entries: list[tuple[bytes, bytes | None]]) -> None:
        if len(entries) == OLD_BATCH_SIZE:
            pause_entered.set()
            assert interleaved_write_committed.wait(2.0)
            raise OSError("injected flush failure")
        real_write_sstable(path, entries)

    monkeypatch.setattr(engine, "write_sstable", failing_write_sstable)

    flush_error: list[BaseException] = []

    def flush_worker() -> None:
        try:
            db.flush()
        except BaseException as exc:
            flush_error.append(exc)

    flush_thread = threading.Thread(target=flush_worker, name="failed-flush")
    flush_thread.start()
    assert pause_entered.wait(2.0)

    db.put(b"new-before-failed-flush", b"new-value")
    interleaved_write_committed.set()
    flush_thread.join(2.0)

    assert not flush_thread.is_alive()
    assert len(flush_error) == 1
    assert isinstance(flush_error[0], OSError)

    assert db.get(b"new-before-failed-flush") == b"new-value"
    assert_old_batch_present(db)

    # The rolled-back engine continues to use the original WAL segment.
    db.put(b"after-failed-flush", b"after-value")
    assert db.get(b"after-failed-flush") == b"after-value"
    db.close()

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    try:
        assert restarted.get(b"new-before-failed-flush") == b"new-value"
        assert restarted.get(b"after-failed-flush") == b"after-value"
        assert_old_batch_present(restarted)
    finally:
        restarted.close()


def test_failed_manifest_commit_restores_original_wal_position(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    for index in range(OLD_BATCH_SIZE):
        db.put(old_key(index), old_value(index))

    def failing_manifest_save(self: Manifest) -> None:
        raise OSError("injected manifest commit failure")

    monkeypatch.setattr(Manifest, "save", failing_manifest_save)

    with pytest.raises(OSError, match="injected manifest commit failure"):
        db.flush()

    assert_old_batch_present(db)
    db.put(b"after-manifest-failure", b"manifest-recovery-value")
    db.close()

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000)
    try:
        assert restarted.get(b"after-manifest-failure") == b"manifest-recovery-value"
        assert_old_batch_present(restarted)
    finally:
        restarted.close()
