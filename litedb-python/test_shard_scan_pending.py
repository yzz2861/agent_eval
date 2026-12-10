"""Regression tests for wide snapshot scans around durable 2PC intents."""

from mvcc import _HI_CHAR
from shard_store import _INTENT_PREFIX, ShardStore
from sstable import SSTableReader


def _seed_committed_devices(store: ShardStore, count: int = 100, ts: int = 10) -> None:
    writes = [[f"device:{index:03d}", f"reading-{index:03d}"] for index in range(count)]
    store.apply({"ts": ts, "writes": writes})


def test_wide_scan_skips_intents_and_first_page_matches_full_snapshot(tmp_path):
    store = ShardStore(str(tmp_path / "shard"))
    try:
        _seed_committed_devices(store)
        for index in range(8):
            store.apply({
                "op": "prepare",
                "txn_id": f"pending-{index:02d}",
                "commit_ts": 20 + index,
                "writes": [[f"device:pending-{index:02d}", "pending-body-" + "x" * 1024]],
            })

        snapshot_ts = store.snapshot_ts()
        assert snapshot_ts == 10

        full = store.scan("", _HI_CHAR, snapshot_ts)
        partial = store.scan("device:020", "device:060", snapshot_ts)
        expected_partial = [row for row in full if "device:020" <= row[0] <= "device:060"]
        first_page = store.scan("", _HI_CHAR, snapshot_ts, limit=20)

        assert len(full) == 100
        assert partial == expected_partial
        assert first_page == full[:20]
        assert [key for key, _value in first_page] == [f"device:{index:03d}" for index in range(20)]
        assert store.scan("", _HI_CHAR, snapshot_ts, limit=0) == []
        assert store.read("device:049", snapshot_ts) == "reading-049"
        for key, value in partial:
            assert store.read(key, snapshot_ts) == value
        assert not any(key.startswith(_INTENT_PREFIX) for key, _value in full)
        assert all("pending-" not in key for key, _value in full)
    finally:
        store.close()


def test_snapshot_full_partial_and_point_use_same_visibility(tmp_path):
    store = ShardStore(str(tmp_path / "versions"))
    try:
        store.apply({"ts": 5, "writes": [[f"device:{index:03d}", f"v1-{index:03d}"] for index in range(100)]})
        updates = [[f"device:{index:03d}", f"v2-{index:03d}"] for index in range(0, 100, 3)]
        updates.append(["device:050", None])
        store.apply({"ts": 10, "writes": updates})
        store.apply({
            "op": "prepare",
            "txn_id": "future",
            "commit_ts": 20,
            "writes": [["device:099", "future-value"]],
        })

        snapshot_ts = 10
        full = store.scan("", _HI_CHAR, snapshot_ts)
        partial = store.scan("device:020", "device:060", snapshot_ts)

        assert len(full) == 99
        assert store.read("device:048", snapshot_ts) == "v2-048"
        assert store.read("device:049", snapshot_ts) == "v1-049"
        assert store.read("device:050", snapshot_ts) is None
        assert store.read("device:052", snapshot_ts) == "v1-052"
        assert store.read("device:099", snapshot_ts) == "v2-099"
        assert partial == [row for row in full if "device:020" <= row[0] <= "device:060"]
        assert ("device:050", None) not in full
        assert all(value is not None for _key, value in full)
        assert store.scan("", _HI_CHAR, snapshot_ts, limit=20) == full[:20]
        for key, value in partial:
            assert store.read(key, snapshot_ts) == value
    finally:
        store.close()


def test_prepared_intents_survive_restart_and_can_recover(tmp_path):
    data_dir = str(tmp_path / "recovery")
    store = ShardStore(data_dir)
    try:
        store.apply({"ts": 10, "writes": [["device:001", "one"], ["device:002", "two"]]})
        store.apply({
            "op": "prepare",
            "txn_id": "commit-txn",
            "commit_ts": 20,
            "writes": [["device:001", "new-one"], ["device:new", "new"]],
        })
        store.apply({
            "op": "prepare",
            "txn_id": "abort-txn",
            "commit_ts": 21,
            "writes": [["device:002", "aborted"]],
        })
    finally:
        store.close()

    reopened = ShardStore(data_dir)
    try:
        assert reopened.intent_locking("device:001", exclude_txn="") == "commit-txn"
        assert reopened.intent_locking("device:002", exclude_txn="") == "abort-txn"
        assert reopened.scan("", _HI_CHAR, 10) == [
            ("device:001", "one"),
            ("device:002", "two"),
        ]

        reopened.apply({"op": "commit", "txn_id": "commit-txn"})
        reopened.apply({"op": "abort", "txn_id": "abort-txn"})

        assert reopened.read("device:001", 20) == "new-one"
        assert reopened.read("device:new", 20) == "new"
        assert reopened.read("device:002", 21) == "two"
        assert reopened.intent_locking("device:001", exclude_txn="") is None
        assert reopened.intent_locking("device:002", exclude_txn="") is None
    finally:
        reopened.close()

    recovered = ShardStore(data_dir)
    try:
        assert recovered.read("device:001", 20) == "new-one"
        assert recovered.read("device:new", 20) == "new"
        assert recovered.read("device:002", 21) == "two"
        assert recovered.intent_locking("device:002", exclude_txn="") is None
    finally:
        recovered.close()


def test_first_page_budget_counts_no_uncommitted_bodies(tmp_path, monkeypatch):
    store = ShardStore(str(tmp_path / "budget"))
    try:
        _seed_committed_devices(store)
        pending_body = "p" * 4096
        for index in range(10):
            store.apply({
                "op": "prepare",
                "txn_id": f"budget-pending-{index:02d}",
                "commit_ts": 20 + index,
                "writes": [[f"device:budget-{index:02d}", pending_body]],
            })
        store.engine.flush()

        original_read_entry = SSTableReader._read_entry
        stats = {"intent_bytes": 0}

        def counted_read_entry(reader, handle):
            entry = original_read_entry(reader, handle)
            if entry is not None and entry[0].startswith(_INTENT_PREFIX):
                stats["intent_bytes"] += len(entry[1].encode("utf-8"))
            return entry

        monkeypatch.setattr(SSTableReader, "_read_entry", counted_read_entry)
        page = store.scan("", _HI_CHAR, 10, limit=20)

        assert len(page) == 20
        assert stats["intent_bytes"] <= 16 * 1024
    finally:
        store.close()
