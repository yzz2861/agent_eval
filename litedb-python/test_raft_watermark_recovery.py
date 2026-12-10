"""Regression tests for distinct Raft log, applied and queryable watermarks."""

import pytest

from raft_node import RaftGroup
from shard_store import ShardStore


def make_entries(total: int) -> list[dict]:
    return [
        {
            "term": 1,
            "index": index,
            "command": {
                "ts": 1000 + index,
                "writes": [[f"device-{index:03d}", f"reading-{index:03d}"]],
            },
        }
        for index in range(1, total + 1)
    ]


def append_envelope(entries: list[dict], previous: int = 0, commit: int = 0) -> dict:
    return {
        "term": 1,
        "leader_id": "leader",
        "prev_log_index": previous,
        "prev_log_term": 1 if previous else 0,
        "entries": entries,
        "leader_commit": commit,
    }


def open_raft(data_dir, apply_fn) -> RaftGroup:
    raft = RaftGroup(
        node_id="follower",
        group_id="unit",
        peers=["leader"],
        send_fn=lambda *_args: None,
        apply_fn=apply_fn,
        data_dir=str(data_dir),
    )
    raft._log_fh = open(raft._log_path, "a", encoding="utf-8")
    return raft


class FlakyStateMachine:
    def __init__(self, failure_index: int):
        self.failure_index = failure_index
        self.failure_delivered = False
        self.calls: list[int] = []
        self.values: dict[str, str] = {}

    def apply(self, index: int, command: dict) -> None:
        self.calls.append(index)
        if index == self.failure_index and not self.failure_delivered:
            self.failure_delivered = True
            raise OSError("temporary state-store failure")
        key, value = command["writes"][0]
        self.values[key] = value


@pytest.mark.parametrize(
    ("total", "failure_index", "applied_prefix"),
    [(7, 3, 2), (130, 65, 64)],
)
def test_retry_resumes_after_failed_middle_without_replaying_prefix(
    tmp_path, total: int, failure_index: int, applied_prefix: int
):
    state = FlakyStateMachine(failure_index)
    raft = open_raft(tmp_path / "raft", state.apply)
    entries = make_entries(total)

    with pytest.raises(OSError, match="temporary state-store failure"):
        raft.handle_append(append_envelope(entries, commit=total))

    assert state.calls == list(range(1, failure_index + 1))
    assert raft.last_applied == applied_prefix
    assert raft.queryable_index == applied_prefix
    assert raft.watermarks() == {
        "log_confirmed": total,
        "committed": total,
        "applied": applied_prefix,
        "queryable": applied_prefix,
    }
    assert set(state.values) == {f"device-{index:03d}" for index in range(1, applied_prefix + 1)}

    response = raft.handle_append(append_envelope([], previous=total, commit=total))

    assert response["success"] is True
    assert state.calls == list(range(1, failure_index + 1)) + list(range(failure_index, total + 1))
    assert raft.last_applied == total
    assert raft.queryable_index == total
    assert raft.watermarks() == {
        "log_confirmed": total,
        "committed": total,
        "applied": total,
        "queryable": total,
    }
    assert state.values == {
        f"device-{index:03d}": f"reading-{index:03d}" for index in range(1, total + 1)
    }
    raft.stop()


def test_restart_recovers_applied_watermark_and_only_replays_suffix(tmp_path):
    total = 130
    failure_index = 65
    raft_dir = tmp_path / "raft"
    state_dir = tmp_path / "state"

    store = ShardStore(str(state_dir))
    first_calls: list[int] = []
    failure_delivered = False

    def apply_before_restart(index: int, command: dict) -> None:
        nonlocal failure_delivered
        first_calls.append(index)
        if index == failure_index and not failure_delivered:
            failure_delivered = True
            raise OSError("temporary state-store failure")
        store.apply(command)

    raft = open_raft(raft_dir, apply_before_restart)
    with pytest.raises(OSError, match="temporary state-store failure"):
        raft.handle_append(append_envelope(make_entries(total), commit=total))
    assert raft.last_applied == 64
    raft.stop()
    store.close()

    recovered_store = ShardStore(str(state_dir))
    retry_calls: list[int] = []

    def apply_after_restart(index: int, command: dict) -> None:
        retry_calls.append(index)
        recovered_store.apply(command)

    recovered_raft = open_raft(raft_dir, apply_after_restart)
    assert (
        recovered_raft.commit_index,
        recovered_raft.last_applied,
        recovered_raft.queryable_index,
    ) == (total, 64, 64)

    response = recovered_raft.handle_append(append_envelope([], previous=total, commit=total))

    assert response["success"] is True
    assert retry_calls == list(range(failure_index, total + 1))
    assert recovered_raft.last_applied == total
    for index in range(1, total + 1):
        assert recovered_store.read(f"device-{index:03d}", 1000 + total) == f"reading-{index:03d}"

    recovered_raft.stop()
    recovered_store.close()
