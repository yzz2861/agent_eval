import threading
import time

import pytest

from shard_store import ShardStore, TransactionIdentityConflict


def prepare_txn(store: ShardStore, txn_id: str, writes: list[list], commit_ts: int) -> None:
    store.apply({
        "op": "prepare",
        "txn_id": txn_id,
        "commit_ts": commit_ts,
        "writes": writes,
    })


def commit_txn(store: ShardStore, txn_id: str) -> None:
    store.apply({"op": "commit", "txn_id": txn_id})


def test_commit_retry_after_failed_batch_keeps_prepared_data_and_lock(tmp_path, monkeypatch):
    store = ShardStore(str(tmp_path / "shard"))
    txn_id = "txn-commit-retry"
    writes = [["account:1", "42"], ["account:2", "7"]]
    prepare_txn(store, txn_id, writes, 100)

    original_write_batch = store.engine.write_batch
    batch_calls = 0

    def fail_first_batch(ops):
        nonlocal batch_calls
        batch_calls += 1
        if batch_calls == 1:
            raise OSError("local write temporarily unavailable")
        return original_write_batch(ops)

    monkeypatch.setattr(store.engine, "write_batch", fail_first_batch)

    with pytest.raises(OSError, match="temporarily unavailable"):
        commit_txn(store, txn_id)

    assert store.txn_status(txn_id)["state"] == "prepared"
    assert store.intent_locking("account:1", "other-txn") == txn_id
    assert store.read("account:1", 100) is None

    commit_txn(store, txn_id)

    assert batch_calls == 2
    assert store.read("account:1", 100) == "42"
    assert store.read("account:2", 100) == "7"
    assert store.newest_committed_ts("account:1") == 100
    status = store.txn_status(txn_id)
    assert status["state"] == "committed"
    assert status["commit_ts"] == 100
    assert status["item_count"] == 2
    assert store.intent_locking("account:1", "other-txn") is None

    commit_txn(store, txn_id)
    assert batch_calls == 2
    assert store.read("account:1", 100) == "42"
    assert store.read("account:2", 100) == "7"
    store.close()

    reopened = ShardStore(str(tmp_path / "shard"))
    try:
        assert reopened.read("account:1", 100) == "42"
        assert reopened.read("account:2", 100) == "7"
        reopened_status = reopened.txn_status(txn_id)
        assert reopened_status["state"] == "committed"
        assert reopened_status["item_count"] == 2
        commit_txn(reopened, txn_id)
        assert reopened.txn_status(txn_id)["state"] == "committed"
        assert reopened.intent_locking("account:1", "other-txn") is None
    finally:
        reopened.close()


def test_ninety_item_batch_recovers_and_reads_all_acks_within_150ms(tmp_path, monkeypatch):
    store = ShardStore(str(tmp_path / "shard"))
    batch_id = "batch-90"
    keys = [f"batch:item:{index:03d}" for index in range(90)]
    writes = [[key, f"value-{index}"] for index, key in enumerate(keys)]
    prepare_txn(store, batch_id, writes, 1_000)

    original_write_batch = store.engine.write_batch
    batch_calls = 0

    def fail_first_batch(ops):
        nonlocal batch_calls
        batch_calls += 1
        if batch_calls == 1:
            raise OSError("commit write failed before retry")
        return original_write_batch(ops)

    monkeypatch.setattr(store.engine, "write_batch", fail_first_batch)
    with pytest.raises(OSError):
        commit_txn(store, batch_id)

    started = time.perf_counter()
    commit_txn(store, batch_id)
    values = [store.read(key, 1_000) for key in keys]
    elapsed_ms = (time.perf_counter() - started) * 1_000

    assert elapsed_ms < 150
    assert values == [f"value-{index}" for index in range(90)]
    confirmations = store.batch_confirmations(writes, 1_000)
    assert confirmations["confirmed"] is True
    assert confirmations["confirmed_count"] == 90
    status = store.txn_status(batch_id)
    assert status["state"] == "committed"
    assert status["item_count"] == 90
    assert len(status["keys"]) == 90
    assert all(store.intent_locking(key, "other-txn") is None for key in keys)
    store.close()


def test_unrelated_abort_is_not_blocked_by_recovering_batch(tmp_path, monkeypatch):
    store = ShardStore(str(tmp_path / "shard"))
    batch_id = "blocked-batch"
    batch_keys = [f"batch:key:{index:03d}" for index in range(90)]
    prepare_txn(store, batch_id, [[key, str(index)] for index, key in enumerate(batch_keys)], 2_000)

    cancel_id = "cancel-other-txn"
    cancel_key = "cancel:key"
    prepare_txn(store, cancel_id, [[cancel_key, "cancel-me"]], 2_001)

    original_write_batch = store.engine.write_batch
    batch_entered = threading.Event()
    release_batch = threading.Event()
    batch_intent_key = ShardStore._intent_key(batch_id)

    def block_batch_commit(ops):
        if any(operation.key == batch_intent_key for operation in ops):
            batch_entered.set()
            assert release_batch.wait(timeout=2.0)
        return original_write_batch(ops)

    monkeypatch.setattr(store.engine, "write_batch", block_batch_commit)

    commit_errors: list[Exception] = []

    def run_blocked_commit() -> None:
        try:
            commit_txn(store, batch_id)
        except Exception as exc:  # pragma: no cover - failure is reported by the assertion
            commit_errors.append(exc)

    commit_thread = threading.Thread(target=run_blocked_commit, daemon=True)
    commit_thread.start()
    assert batch_entered.wait(timeout=2.0)

    started = time.perf_counter()
    store.apply({"op": "abort", "txn_id": cancel_id})
    abort_elapsed_ms = (time.perf_counter() - started) * 1_000

    assert abort_elapsed_ms < 150
    assert store.txn_status(cancel_id)["state"] == "aborted"
    assert store.intent_locking(cancel_key, "unrelated") is None
    assert store.txn_status(batch_id)["state"] == "prepared"
    assert store.intent_locking(batch_keys[42], "unrelated") == batch_id

    release_batch.set()
    commit_thread.join(timeout=2.0)
    assert not commit_thread.is_alive()
    assert commit_errors == []
    assert all(store.read(key, 2_000) == str(index) for index, key in enumerate(batch_keys))
    assert store.txn_status(batch_id)["state"] == "committed"
    store.close()


class _FakeTxnLog:
    def __init__(self, records):
        self.records = {record["txn_id"]: record for record in records}
        self.removed = []

    def read(self, txn_id):
        return self.records.get(txn_id)

    def pending(self):
        return list(self.records.values())

    def remove(self, txn_id):
        self.removed.append(txn_id)
        self.records.pop(txn_id, None)


def test_coordinator_recover_now_retries_failed_shard_and_collects_acks():
    from node import NodeServer

    coordinator = object.__new__(NodeServer)
    txn_id = "coordinator-batch-072"
    record = {
        "txn_id": txn_id,
        "status": "committing",
        "participants": [["old-leader", "shard-a"], ["old-leader", "shard-b"]],
        "commit_ts": 42,
    }
    coordinator.txnlog = _FakeTxnLog([record])
    calls = []

    def leader_of(shard, retries=1):
        return f"leader-{shard}"

    def call(leader, method, payload):
        calls.append((leader, method, payload["shard"]))
        if payload["shard"] == "shard-a" and sum(item[2] == "shard-a" for item in calls) == 1:
            return {"ok": False, "error": "temporary_write_failure"}
        return {"ok": True, "state": "committed", "items": 90}

    coordinator._leader_of = leader_of
    coordinator._call = call

    details = coordinator.recover_txn_now(txn_id, immediate_retries=1)

    assert details["ok"] is True
    assert details["resolved"] is True
    assert details["elapsed_ms"] < 150
    assert details["acks"]["shard-a"]["items"] == 90
    assert details["acks"]["shard-b"]["items"] == 90
    assert coordinator.txnlog.removed == [txn_id]
    assert sum(item[2] == "shard-a" for item in calls) == 2
    assert sum(item[2] == "shard-b" for item in calls) == 1


def test_sweep_recovery_threads_do_not_block_unrelated_cancel(tmp_path):
    from events import EventLog
    from node import NodeServer

    coordinator = object.__new__(NodeServer)
    coordinator.events = EventLog()
    coordinator._recovery_inflight = set()
    coordinator._recovery_lock = threading.Lock()

    slow_record = {"txn_id": "slow-batch", "status": "committing", "participants": []}
    cancel_record = {"txn_id": "cancel-other", "status": "aborted", "participants": []}
    coordinator.txnlog = _FakeTxnLog([slow_record, cancel_record])

    slow_entered = threading.Event()
    release_slow = threading.Event()
    cancel_finished = threading.Event()

    def drive(record):
        if record["txn_id"] == "slow-batch":
            slow_entered.set()
            assert release_slow.wait(timeout=2.0)
            return True
        cancel_finished.set()
        return True

    coordinator._drive_txn = drive
    coordinator._sweep_once()

    assert slow_entered.wait(timeout=2.0)
    assert cancel_finished.wait(timeout=0.15)

    release_slow.set()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and coordinator._recovery_inflight:
        time.sleep(0.01)
    assert coordinator._recovery_inflight == set()


def test_duplicate_prepare_after_commit_does_not_resurrect_lock(tmp_path):
    store = ShardStore(str(tmp_path / "shard"))
    txn_id = "late-prepare-072"
    writes = [["late:key", "late-value"]]
    prepare_txn(store, txn_id, writes, 3_000)
    commit_txn(store, txn_id)

    prepare_txn(store, txn_id, writes, 3_000)
    assert store.txn_status(txn_id)["state"] == "committed"
    assert store.intent_locking("late:key", "new-transaction") is None
    assert store.read("late:key", 3_000) == "late-value"

    with pytest.raises(TransactionIdentityConflict):
        prepare_txn(store, txn_id, [["late:key", "different"]], 3_000)

    store.apply({"op": "abort", "txn_id": txn_id})
    assert store.txn_status(txn_id)["state"] == "committed"
    assert store.read("late:key", 3_000) == "late-value"
    store.close()

    reopened = ShardStore(str(tmp_path / "shard"))
    try:
        assert reopened.txn_status(txn_id)["state"] == "committed"
        assert reopened.batch_confirmations(writes, 3_000)["confirmed"] is True
        assert reopened.intent_locking("late:key", "new-transaction") is None
    finally:
        reopened.close()
