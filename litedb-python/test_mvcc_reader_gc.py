"""Regression tests for snapshot-safe MVCC garbage collection."""

import threading
import time

from btree_engine import BTreeEngine
from mvcc import MVCCEngine
from transactions import MVCCStore


def _physical_90_versions(tmp_path):
    engine = BTreeEngine(str(tmp_path / "mvcc-db"))
    mvcc = MVCCEngine(engine)

    first = mvcc.begin()
    first.put("page", "v1")
    first.commit()

    long_reader = mvcc.begin()
    for version in range(2, 91):
        txn = mvcc.begin()
        txn.put("page", f"v{version}")
        txn.commit()

    return engine, mvcc, long_reader


def test_physical_vacuum_preserves_long_snapshot(tmp_path):
    engine, mvcc, long_reader = _physical_90_versions(tmp_path)

    assert long_reader.read_ts == 1
    assert long_reader.get("page") == "v1"
    assert mvcc.vacuum(mvcc.last_commit_ts()) == 88
    assert mvcc.version_count() == 2
    assert long_reader.get("page") == "v1"

    fresh_reader = mvcc.begin()
    assert fresh_reader.get("page") == "v90"
    fresh_reader.rollback()

    long_reader.rollback()
    assert mvcc.vacuum(mvcc.last_commit_ts()) == 1
    assert mvcc.version_count() == 1

    current_reader = mvcc.begin()
    assert current_reader.get("page") == "v90"
    current_reader.rollback()
    engine.close()


def test_memory_store_uses_snapshot_not_transaction_id():
    store = MVCCStore()

    first = store.begin_transaction()
    first.set("page", "v1")
    assert first.commit()

    long_reader = store.begin_transaction()
    for version in range(2, 91):
        txn = store.begin_transaction()
        txn.set("page", f"v{version}")
        assert txn.commit()

    assert store.vacuum() == 88
    assert long_reader.get("page") == "v1"

    fresh_reader = store.begin_transaction()
    assert fresh_reader.get("page") == "v90"
    fresh_reader.abort()

    long_reader.commit()
    assert store.vacuum() == 1
    assert store.version_count()["page"] == 1


class _SlowDeleteEngine:
    def __init__(self, engine):
        self._engine = engine
        self.delete_started = threading.Event()
        self._delete_count = 0

    def scan(self, start_key, end_key):
        return self._engine.scan(start_key, end_key)

    def write_batch(self, ops):
        return self._engine.write_batch(ops)

    def delete(self, key):
        self._delete_count += 1
        if self._delete_count == 1:
            self.delete_started.set()
        time.sleep(0.002)
        self._engine.delete(key)

    def close(self):
        self._engine.close()


def test_vacuum_does_not_block_lightweight_reads_beyond_50ms(tmp_path):
    engine = _SlowDeleteEngine(BTreeEngine(str(tmp_path / "slow-db")))
    mvcc = MVCCEngine(engine)

    first = mvcc.begin()
    first.put("page", "v1")
    first.commit()
    long_reader = mvcc.begin()

    for version in range(2, 91):
        txn = mvcc.begin()
        txn.put("page", f"v{version}")
        txn.commit()

    outcome = {}
    vacuum_thread = threading.Thread(
        target=lambda: outcome.setdefault("deleted", mvcc.vacuum())
    )
    vacuum_thread.start()
    assert engine.delete_started.wait(2.0)

    read_latencies_ms = []
    for _ in range(30):
        started = time.perf_counter()
        reader = mvcc.begin()
        assert reader.get("page") == "v90"
        reader.rollback()
        read_latencies_ms.append((time.perf_counter() - started) * 1000)

    vacuum_thread.join(5.0)
    assert not vacuum_thread.is_alive()
    assert outcome["deleted"] == 88
    assert max(read_latencies_ms) < 50
    assert long_reader.get("page") == "v1"

    long_reader.rollback()
    engine.close()
