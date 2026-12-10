"""
Regression tests for redelivered 2PC messages after connection recovery.

The queue may replay old PREPARE/COMMIT/CANCEL messages. A participant must answer from the
transaction's durable terminal state and request-content fingerprint instead of recreating an
intent after a successful commit. These tests use ShardStore directly (no sockets), plus the
ShardReplica fast-replay path.
"""

import time

from hlc import HLC
from shard_replica import ShardReplica
from shard_store import ShardStore

KEY_COUNT = 140
COMMIT_TS = 2026121001


def _writes(prefix: str = "queue") -> list[list[str]]:
    return [[f"{prefix}-key-{index:03d}", f"{prefix}-value-{index}"]
            for index in range(KEY_COUNT)]


def _prepare_command(txn_id: str, writes: list[list[str]], commit_ts: int = COMMIT_TS) -> dict:
    return {
        "op": "prepare",
        "txn_id": txn_id,
        "commit_ts": commit_ts,
        "read_ts": commit_ts,
        "writes": writes,
    }


def test_three_late_messages_after_140_key_commit_are_fast_and_do_not_relock(tmp_path):
    data_dir = tmp_path / "shard"
    store = ShardStore(str(data_dir))
    txn_id = "txn-queue-140"
    writes = _writes()
    expected = {key: value for key, value in writes}

    first_prepare = store.apply(_prepare_command(txn_id, writes))
    assert first_prepare["ok"] is True
    assert first_prepare["idempotent"] is False
    committed = store.apply({"op": "commit", "txn_id": txn_id})
    assert committed["ok"] is True
    assert committed["status"] == "committed"
    assert committed["key_count"] == KEY_COUNT
    store.close()

    # Recovery must rebuild the confirmed terminal ledger before any redelivery is processed.
    store = ShardStore(str(data_dir))
    assert store.terminal_status(txn_id) == "committed"
    assert all(store.intent_locking(key, "") is None for key, _value in writes)

    late_messages = [
        {"type": "prepare", "txn_id": txn_id, "commit_ts": COMMIT_TS, "writes": writes},
        {"op": "commit", "txn_id": txn_id},
        {"type": "cancel", "txn_id": txn_id},
    ]

    started = time.perf_counter()
    results = [store.handle_message(message) for message in late_messages]
    elapsed_ms = (time.perf_counter() - started) * 1000

    assert elapsed_ms < 100.0, f"three replays took {elapsed_ms:.3f} ms"
    assert [result["ok"] for result in results] == [True, True, True]
    assert results[0]["status"] == "committed"
    assert results[0]["terminal_status"] == "committed"
    assert results[0]["key_count"] == KEY_COUNT
    assert results[0]["idempotent"] is True
    assert results[1]["status"] == "committed"
    assert results[1]["idempotent"] is True
    assert results[2]["status"] == "committed"
    assert results[2]["applied"] is False
    assert results[2]["requested_status"] == "aborted"

    for key, value in expected.items():
        assert store.intent_locking(key, "") is None
        assert store.read(key, COMMIT_TS) == value

    snapshot = store.replay_snapshot(txn_id)
    assert snapshot == {
        "txn_id": txn_id,
        "has_intent": False,
        "intent_keys": [],
        "terminal_status": "committed",
        "commit_ts": COMMIT_TS,
        "key_count": KEY_COUNT,
    }
    store.close()

    # A second restart must still expose the terminal state and no reacquired locks.
    restarted = ShardStore(str(data_dir))
    try:
        assert restarted.terminal_status(txn_id) == "committed"
        assert all(restarted.intent_locking(key, "") is None for key, _value in writes)

        new_txn = "txn-normal-after-replay"
        new_prepare = restarted.apply(_prepare_command(
            new_txn, [["new-key", "new-value"]], commit_ts=COMMIT_TS + 1))
        assert new_prepare["ok"] is True
        assert restarted.intent_locking("new-key", "") == new_txn

        new_commit = restarted.apply({"op": "commit", "txn_id": new_txn})
        assert new_commit["ok"] is True
        assert restarted.read("new-key", COMMIT_TS + 1) == "new-value"
        assert restarted.intent_locking("new-key", "") is None
    finally:
        restarted.close()


def test_same_identity_with_different_content_gets_explicit_conflict(tmp_path):
    store = ShardStore(str(tmp_path / "content"))
    txn_id = "txn-content-identity"
    writes = [["account-a", "100"], ["account-b", "200"]]

    assert store.apply(_prepare_command(txn_id, writes))["ok"] is True
    assert store.apply({"op": "commit", "txn_id": txn_id})["ok"] is True

    changed_prepare = store.handle_message({
        "op": "prepare",
        "txn_id": txn_id,
        "commit_ts": COMMIT_TS,
        "writes": [["account-a", "999"], ["account-b", "200"]],
    })
    assert changed_prepare["ok"] is False
    assert changed_prepare["error"] == "request_identity_conflict"
    assert changed_prepare["code"] == "idempotency_key_content_mismatch"
    assert changed_prepare["terminal_status"] == "committed"
    assert changed_prepare["existing_fingerprint"] != changed_prepare["received_fingerprint"]

    assert store.terminal_status(txn_id) == "committed"
    assert store.read("account-a", COMMIT_TS) == "100"
    assert store.intent_locking("account-a", "") is None

    same_prepare = store.handle_message(_prepare_command(txn_id, writes))
    assert same_prepare["ok"] is True
    assert same_prepare["status"] == "committed"

    active_txn = "txn-active-content"
    active_writes = [["locked-key", "original"]]
    assert store.apply(_prepare_command(active_txn, active_writes, COMMIT_TS + 2))["ok"] is True
    conflicting = store.apply(_prepare_command(
        active_txn, [["locked-key", "changed"]], COMMIT_TS + 2))
    assert conflicting["ok"] is False
    assert conflicting["error"] == "request_identity_conflict"
    assert store.intent_locking("locked-key", "") == active_txn

    duplicate = store.apply(_prepare_command(active_txn, active_writes, COMMIT_TS + 2))
    assert duplicate["ok"] is True
    assert duplicate["idempotent"] is True
    assert store.apply({"op": "abort", "txn_id": active_txn})["ok"] is True
    assert store.intent_locking("locked-key", "") is None
    store.close()


def test_late_commit_after_abort_preserves_aborted_terminal(tmp_path):
    data_dir = tmp_path / "aborted"
    store = ShardStore(str(data_dir))
    txn_id = "txn-aborted-terminal"
    writes = [["cancel-key", "should-not-commit"]]

    assert store.apply(_prepare_command(txn_id, writes, COMMIT_TS + 3))["ok"] is True
    abort_result = store.apply({"op": "abort", "txn_id": txn_id})
    assert abort_result["ok"] is True
    assert abort_result["status"] == "aborted"
    store.close()

    restarted = ShardStore(str(data_dir))
    try:
        late_prepare = restarted.handle_message(_prepare_command(txn_id, writes, COMMIT_TS + 3))
        assert late_prepare["ok"] is False
        assert late_prepare["error"] == "transaction_aborted"

        late_commit = restarted.apply({"op": "commit", "txn_id": txn_id})
        assert late_commit["ok"] is False
        assert late_commit["error"] == "terminal_state_conflict"

        late_cancel = restarted.handle_message({"type": "cancel", "txn_id": txn_id})
        assert late_cancel["ok"] is True
        assert late_cancel["status"] == "aborted"
        assert late_cancel["idempotent"] is True

        assert restarted.terminal_status(txn_id) == "aborted"
        assert restarted.intent_locking("cancel-key", "") is None
        assert restarted.read("cancel-key", COMMIT_TS + 3) is None
    finally:
        restarted.close()


def test_shard_replica_fast_replay_uses_terminal_result(tmp_path):
    def forbidden_send(*_args, **_kwargs):
        raise AssertionError("terminal replay must not propose another Raft entry")

    replica = ShardReplica(
        node_id="node-test",
        shard_id="shard-replay",
        peers=[],
        send_fn=forbidden_send,
        data_dir=str(tmp_path / "replica"),
        hlc=HLC(),
    )
    try:
        txn_id = "txn-replica-terminal"
        writes = {"replica-a": "A", "replica-b": "B"}
        commit_ts = COMMIT_TS + 4
        replica.store.apply(_prepare_command(
            txn_id, [[key, value] for key, value in writes.items()], commit_ts))
        replica.store.apply({"op": "commit", "txn_id": txn_id})

        prepare_replay = replica.prepare(txn_id, writes, commit_ts, commit_ts,
                                         coordinator="queue")
        assert prepare_replay["ok"] is True
        assert prepare_replay["status"] == "committed"
        assert prepare_replay["idempotent"] is True

        commit_replay = replica.commit_prepared(txn_id)
        assert commit_replay["ok"] is True
        assert commit_replay["status"] == "committed"

        cancel_replay = replica.abort_prepared(txn_id)
        assert cancel_replay["ok"] is True
        assert cancel_replay["status"] == "committed"
        assert cancel_replay["applied"] is False

        mismatched = replica.prepare(
            txn_id, {"replica-a": "different"}, commit_ts, commit_ts, coordinator="queue")
        assert mismatched["ok"] is False
        assert mismatched["error"] == "request_identity_conflict"
    finally:
        replica.stop()
