"""Crash safety: these tests never call LSMTree.close() before "restarting"
(opening a fresh LSMTree on the same directory), which is exactly what a
`kill -9` followed by a process restart looks like from the engine's
point of view -- there is no graceful shutdown hook to rely on.
"""

import os
import subprocess
import sys
import tracemalloc
from pathlib import Path

import pytest

from lsm.engine import LSMTree
from lsm.wal import _HEADER, _encode, WalCorruptionError


def _append_torn_tail(path: Path, key: bytes = b"torn-tail", value: bytes = b"partial") -> None:
    record = _encode(key, value)
    with open(path, "ab") as handle:
        handle.write(record[: len(record) // 2])
        handle.flush()
        os.fsync(handle.fileno())


def test_unflushed_writes_survive_a_restart(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"a", b"1")
    db.put(b"b", b"2")
    db.delete(b"a")
    # No db.close() -- simulates the process dying right here.

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    with pytest.raises(KeyError):
        restarted.get(b"a")
    assert restarted.get(b"b") == b"2"
    restarted.close()


def test_flushed_and_unflushed_data_both_survive_a_restart(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=1000)
    for i in range(30):  # enough to force at least one flush
        db.put(f"flushed-{i:03d}".encode(), f"v{i}".encode())
    assert len(db.manifest.sstables) >= 1
    for i in range(5):  # stays in the memtable/WAL only
        db.put(f"unflushed-{i}".encode(), f"v{i}".encode())
    # No close(): simulated crash with both a committed SSTable and a live WAL.

    restarted = LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=1000)
    for i in range(30):
        assert restarted.get(f"flushed-{i:03d}".encode()) == f"v{i}".encode()
    for i in range(5):
        assert restarted.get(f"unflushed-{i}".encode()) == f"v{i}".encode()
    restarted.close()


def test_orphaned_sstable_file_is_swept_on_open(tmp_path: Path):
    db = LSMTree(tmp_path)
    db.put(b"a", b"1")
    db.flush()
    db.close()

    # Simulate a crash between "SSTable file written" and "manifest committed"
    # by dropping an unreferenced .sst file into the directory by hand.
    orphan = tmp_path / "sstable-9999999999.sst"
    orphan.write_bytes(b"not a real sstable, should never be opened")

    restarted = LSMTree(tmp_path)
    assert not orphan.exists()
    assert restarted.get(b"a") == b"1"
    restarted.close()


def test_torn_wal_write_loses_only_the_incomplete_record(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"a", b"1")  # this record's fsync fully lands
    wal_path = tmp_path / db.manifest.current_wal
    complete_length = wal_path.stat().st_size
    db.put(b"b", b"2")  # this one we'll pretend only partially landed
    full_length = wal_path.stat().st_size
    db.close()

    torn_length = complete_length + (full_length - complete_length) // 2
    data = wal_path.read_bytes()
    wal_path.write_bytes(data[:torn_length])

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    assert restarted.get(b"a") == b"1"
    with pytest.raises(KeyError):
        restarted.get(b"b")
    restarted.close()


def test_replaying_an_empty_wal_starts_clean(tmp_path: Path):
    db = LSMTree(tmp_path)
    db.close()
    restarted = LSMTree(tmp_path)
    with pytest.raises(KeyError):
        restarted.get(b"anything")
    restarted.close()


def test_torn_tail_repair_makes_post_recovery_mutations_survive_restart(
    tmp_path: Path,
):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"old-key", b"old-value")
    db.put(b"keep-key", b"keep-value")
    wal_path = tmp_path / db.manifest.current_wal
    db.close()
    _append_torn_tail(wal_path)

    operator = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    assert operator.get(b"old-key") == b"old-value"
    operator.put(b"added-key", b"added-value")
    operator.delete(b"old-key")
    assert operator.get(b"added-key") == b"added-value"
    with pytest.raises(KeyError):
        operator.get(b"old-key")

    # No operator.close(): this fresh opening models the second forced exit.
    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    assert restarted.get(b"added-key") == b"added-value"
    assert restarted.get(b"keep-key") == b"keep-value"
    with pytest.raises(KeyError):
        restarted.get(b"old-key")

    restarted.close()
    operator.close()


def test_post_repair_mutations_survive_real_sigkill(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"old-key", b"old-value")
    wal_path = tmp_path / db.manifest.current_wal
    db.close()
    _append_torn_tail(wal_path)

    repo_root = Path(__file__).resolve().parents[1]
    worker = """
import os
import sys
repo_root, directory = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo_root)
from lsm.engine import LSMTree
db = LSMTree(directory, memtable_max_bytes=1 << 30)
db.put(b"added-key", b"added-value")
db.delete(b"old-key")
print("ready", flush=True)
os.kill(os.getpid(), 9)
"""
    result = subprocess.run(
        [sys.executable, "-c", worker, str(repo_root), str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )

    assert result.returncode == -9, result.stderr
    assert "ready" in result.stdout

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    assert restarted.get(b"added-key") == b"added-value"
    with pytest.raises(KeyError):
        restarted.get(b"old-key")
    restarted.close()


def test_middle_complete_corruption_raises_and_preserves_wal(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"before", b"one")
    db.put(b"middle", b"bad-value")
    db.put(b"after", b"two")
    wal_path = tmp_path / db.manifest.current_wal
    db.close()

    first_record_len = len(_encode(b"before", b"one"))
    data = bytearray(wal_path.read_bytes())
    corrupt_offset = first_record_len + _HEADER.size + 12
    data[corrupt_offset] ^= 0xFF
    wal_path.write_bytes(bytes(data))
    preserved = wal_path.read_bytes()

    with pytest.raises(WalCorruptionError, match="offset"):
        LSMTree(tmp_path, memtable_max_bytes=1 << 30)

    assert wal_path.read_bytes() == preserved


def test_hot_key_16mib_torn_recovery_stays_under_2mib_python_allocations(
    tmp_path: Path,
):
    key = b"hot-archive-key"
    value_size = 64 * 1024
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    for index in range(256):
        db.put(key, bytes([index & 0xFF]) * value_size)
    latest_value = bytes([255]) * value_size
    wal_path = tmp_path / db.manifest.current_wal
    db.close()
    _append_torn_tail(wal_path, key=b"final-torn-record", value=b"tail")

    tracemalloc.start(25)
    try:
        recovered = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
        assert recovered.get(key) == latest_value
        _, peak = tracemalloc.get_traced_memory()
        assert peak < 2 * 1024 * 1024, f"Python allocation peak was {peak} bytes"
        recovered.close()
    finally:
        tracemalloc.stop()
