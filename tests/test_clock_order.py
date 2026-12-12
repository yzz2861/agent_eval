import datetime as dt
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from soonerdb import SoonerDB  # noqa: E402
import soonerdb.io as io_module  # noqa: E402
import soonerdb.sstable as sstable_module  # noqa: E402
import soonerdb.wal as wal_module  # noqa: E402
from soonerdb.memtable import MemTable  # noqa: E402
from soonerdb.sstable import SSTable  # noqa: E402


KEY_COUNT = 1025
KEYS = [f"key_{index:04d}" for index in range(KEY_COUNT)]


class ControlledClock:
    def __init__(self, value):
        self.value = value

    def utcnow(self):
        return self.value


@pytest.fixture
def data_record_counter(monkeypatch):
    original_read_pairs = io_module.read_pairs
    state = {"records": 0, "calls": 0}

    def counting_read_pairs(read_fn):
        state["calls"] += 1
        for key, value in original_read_pairs(read_fn):
            state["records"] += 1
            yield key, value

    monkeypatch.setattr(sstable_module, "read_pairs", counting_read_pairs)
    monkeypatch.setattr(wal_module, "read_pairs", counting_read_pairs)
    return state


def create_two_full_batches(path, clock_mode, monkeypatch, merge_interval=100.0):
    base_time = dt.datetime(2026, 1, 1, 0, 0, 0)
    if clock_mode == "backward":
        second_time = base_time - dt.timedelta(minutes=1)
    elif clock_mode == "forward":
        second_time = base_time + dt.timedelta(minutes=1)
    else:
        second_time = base_time

    clock = ControlledClock(base_time)
    monkeypatch.setattr(sstable_module, "datetime", clock)

    db = SoonerDB(
        path,
        memtable_items_limit=KEY_COUNT,
        merge_interval=merge_interval,
    )
    for key in KEYS:
        db.set(key, "v1")

    clock.value = second_time
    for key in KEYS:
        db.set(key, "v2")

    db.close()
    return path


@pytest.mark.parametrize("clock_mode", ["backward", "forward", "same"])
def test_recovery_queries_follow_commit_order_with_bounded_decoding(
    tmp_path, monkeypatch, data_record_counter, clock_mode
):
    create_two_full_batches(tmp_path, clock_mode, monkeypatch)
    data_record_counter["records"] = 0
    data_record_counter["calls"] = 0

    db = SoonerDB(
        tmp_path,
        memtable_items_limit=KEY_COUNT,
        merge_interval=100.0,
        startup_merge_max_records=0,
    )
    try:
        assert db.get(KEYS[0]) == "v2"
        assert db.get(KEYS[-1]) == "v2"
        assert data_record_counter["records"] <= 16
        assert [table.sequence for table in db._sstables] == [1, 2]
    finally:
        db.close()


def test_compaction_and_reopen_preserve_latest_values(
    tmp_path, monkeypatch, data_record_counter
):
    create_two_full_batches(tmp_path, "backward", monkeypatch, merge_interval=0.01)

    db = SoonerDB(
        tmp_path,
        memtable_items_limit=KEY_COUNT,
        merge_interval=0.01,
        startup_merge_max_records=0,
    )
    try:
        assert db.get(KEYS[0]) == "v2"
        assert db.get(KEYS[-1]) == "v2"
        db.merge()
        assert len(db._sstables) == 1
        assert all(db.get(key) == "v2" for key in KEYS)
    finally:
        db.close()

    reopened = SoonerDB(tmp_path, memtable_items_limit=KEY_COUNT)
    try:
        assert all(reopened.get(key) == "v2" for key in KEYS)
    finally:
        reopened.close()


def test_legacy_timestamp_segments_keep_creation_order(tmp_path):
    older_named_first = tmp_path / "sst_2026-01-01T00_00_00.dat"
    newer_named_second = tmp_path / "sst_2025-12-31T23_59_00.dat"

    SSTable(
        older_named_first,
        MemTable([("key_0000", "v1"), ("key_1024", "v1")]),
    )
    SSTable(
        newer_named_second,
        MemTable([("key_0000", "v2"), ("key_1024", "v2")]),
    )

    db = SoonerDB(
        tmp_path,
        merge_interval=100.0,
        startup_merge_max_records=0,
    )
    try:
        assert [table.sequence for table in db._sstables] == [1, 2]
        assert db.get("key_0000") == "v2"
        assert db.get("key_1024") == "v2"
        db.merge()
        assert db.get("key_0000") == "v2"
        assert db.get("key_1024") == "v2"
    finally:
        db.close()

    reopened = SoonerDB(tmp_path, merge_interval=100.0)
    try:
        assert reopened.get("key_0000") == "v2"
        assert reopened.get("key_1024") == "v2"
    finally:
        reopened.close()
