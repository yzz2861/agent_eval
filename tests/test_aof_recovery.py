import threading

import pytest

from redis.aof_recovery import (
    DEFAULT_AOF_TAIL_BUDGET,
    AofTransactionConflictError,
    AofTransactionReconciler,
    encode_aof_transaction_group,
    encode_resp_command,
    inspect_aof_transaction,
    recover_aof_transaction,
    replay_aof_transaction,
    transaction_manifest,
    transaction_marker_key,
)

TRANSACTION_ID = "batch-033"
OPERATIONS = [("group-left", "new"), ("group-right", "new")]


class FakePipeline:
    def __init__(self, client: "FakeRedis") -> None:
        self.client = client
        self.commands: list[tuple[str, str, str]] = []

    def set(self, key: str, value: str) -> "FakePipeline":
        self.commands.append(("SET", key, value))
        return self

    def execute(self) -> list[bool]:
        with self.client.lock:
            for _, key, value in self.commands:
                self.client.store[key] = value
        return [True] * len(self.commands)


class FakeRedis:
    def __init__(self, initial: dict[str, str] | None = None) -> None:
        self.lock = threading.RLock()
        self.store = dict(initial or {})
        self.pipeline_count = 0

    def get(self, key: str) -> str | None:
        with self.lock:
            return self.store.get(key)

    def mget(self, *keys: str) -> list[str | None]:
        with self.lock:
            return [self.store.get(key) for key in keys]

    def pipeline(self, transaction: bool = True) -> FakePipeline:
        assert transaction is True
        self.pipeline_count += 1
        return FakePipeline(self)


def write_group(path, *, transaction_id=TRANSACTION_ID, operations=OPERATIONS) -> bytes:
    payload = encode_aof_transaction_group(transaction_id, operations)
    path.write_bytes(payload)
    return payload


def test_complete_group_is_committed_with_two_key_state(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    payload = write_group(aof_path)

    report = inspect_aof_transaction(
        aof_path, TRANSACTION_ID, expected_operations=OPERATIONS
    )

    assert report.status == "committed"
    assert report.persisted is True
    assert report.expected_matches is True
    assert report.file_size == len(payload)
    assert report.boundary_offset == len(payload)
    assert report.bytes_read == len(payload)
    assert report.group is not None
    assert report.group.transaction_id == TRANSACTION_ID
    assert report.group.marker_key == transaction_marker_key(TRANSACTION_ID)
    assert report.group.keys == ("group-left", "group-right")
    assert report.group.state() == dict(OPERATIONS)
    assert [frame.command for frame in report.group.frames] == [
        "MULTI",
        "SET",
        "SET",
        "SET",
        "EXEC",
    ]

    reconciler = AofTransactionReconciler(aof_path, TRANSACTION_ID)
    assert reconciler.inspect().status == "committed"


@pytest.mark.parametrize(
    ("truncated_bytes", "damage_reason"),
    [(4, "truncated_resp_frame"), (14, "missing_transaction_commit")],
)
def test_half_written_group_is_not_persisted_but_prefix_is_verifiable(
    tmp_path, truncated_bytes, damage_reason
):
    aof_path = tmp_path / "appendonly.aof"
    payload = write_group(aof_path)
    aof_path.write_bytes(payload[:-truncated_bytes])

    report = inspect_aof_transaction(
        aof_path, TRANSACTION_ID, expected_operations=OPERATIONS
    )

    assert report.status == "not_persisted"
    assert report.persisted is False
    assert report.expected_matches is True
    assert report.group is not None
    assert report.group.complete is False
    assert report.group.state() == dict(OPERATIONS)
    assert report.group.keys == ("group-left", "group-right")
    assert report.boundary_offset == report.group.safe_offset
    assert report.damage is not None
    assert report.damage.reason == damage_reason
    assert all(frame.command != "EXEC" for frame in report.confirmed_prefix)
    assert [operation.key for operation in report.group.operations] == [
        "group-left",
        "group-right",
    ]


def test_plain_pipeline_group_matches_known_operations_without_marker(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    raw = b"".join(
        [
            encode_resp_command("MULTI"),
            encode_resp_command("SET", "group-left", "new"),
            encode_resp_command("SET", "group-right", "new"),
            encode_resp_command("EXEC"),
        ]
    )
    aof_path.write_bytes(raw)

    report = inspect_aof_transaction(
        aof_path, TRANSACTION_ID, expected_operations=OPERATIONS
    )
    assert report.status == "committed"
    assert report.group.identity_source == "operations"
    assert report.group.state() == dict(OPERATIONS)

    aof_path.write_bytes(raw[:-4])
    truncated = inspect_aof_transaction(
        aof_path, TRANSACTION_ID, expected_operations=OPERATIONS
    )
    assert truncated.status == "not_persisted"
    assert truncated.group.identity_source == "operations"
    assert truncated.group.state() == dict(OPERATIONS)
    assert truncated.damage.reason == "truncated_resp_frame"

    client = FakeRedis(initial={"earlier": "steady"})
    recovery = recover_aof_transaction(client, aof_path, TRANSACTION_ID, OPERATIONS)
    assert recovery.action == "replayed"
    assert recovery.state == dict(OPERATIONS)
    assert client.pipeline_count == 1


def test_partial_group_keeps_identity_and_confirmed_first_operation(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    marker = encode_aof_transaction_group(TRANSACTION_ID, OPERATIONS)
    manifest_start = marker.index(transaction_marker_key(TRANSACTION_ID).encode())
    assert manifest_start > 0

    complete_prefix = (
        encode_resp_command("MULTI")
        + encode_resp_command(
            "SET",
            transaction_marker_key(TRANSACTION_ID),
            transaction_manifest(TRANSACTION_ID, OPERATIONS),
        )
        + encode_resp_command("SET", "group-left", "new")
    )
    partial_second_set = encode_resp_command("SET", "group-right", "new")[:-3]
    aof_path.write_bytes(complete_prefix + partial_second_set)

    report = inspect_aof_transaction(aof_path, TRANSACTION_ID)

    assert report.status == "not_persisted"
    assert report.group is not None
    assert report.group.transaction_id == TRANSACTION_ID
    assert [operation.key for operation in report.group.operations] == ["group-left"]
    assert report.confirmed_prefix[-1].command == "SET"
    assert report.damage is not None
    assert report.damage.reason == "truncated_resp_frame"
    assert report.boundary_offset == len(complete_prefix)


def test_absent_transaction_identity_reports_absent(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    aof_path.write_bytes(
        encode_resp_command("SET", "earlier", "steady")
        + encode_aof_transaction_group("another-batch", OPERATIONS)
    )

    report = inspect_aof_transaction(aof_path, TRANSACTION_ID)

    assert report.status == "absent"
    assert report.group is None
    assert report.confirmed_prefix == ()
    assert report.boundary_offset is None


def test_inspect_accepts_redis_aof_directory(tmp_path):
    aof_dir = tmp_path / "appendonlydir"
    aof_dir.mkdir()
    aof_path = aof_dir / "appendonly.aof.1.incr.aof"
    write_group(aof_path)

    report = inspect_aof_transaction(aof_dir, TRANSACTION_ID)

    assert report.status == "committed"
    assert report.path == str(aof_path)
    assert report.group.state() == dict(OPERATIONS)


def test_large_old_state_uses_only_bounded_tail_segment(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    old_value = b"steady:" + b"x" * (64 * 1024 * 1024 - len(b"steady:"))
    old_frame = encode_resp_command("SET", "earlier", old_value)
    group = encode_aof_transaction_group(TRANSACTION_ID, OPERATIONS)
    aof_path.write_bytes(old_frame + group)
    file_size = aof_path.stat().st_size

    report = inspect_aof_transaction(
        aof_path, TRANSACTION_ID, read_budget_bytes=DEFAULT_AOF_TAIL_BUDGET
    )

    assert report.status == "committed"
    assert report.group.state() == dict(OPERATIONS)
    assert report.bytes_read <= 512 * 1024
    assert report.bytes_read == DEFAULT_AOF_TAIL_BUDGET
    assert report.tail_offset == file_size - DEFAULT_AOF_TAIL_BUDGET

    with aof_path.open("r+b") as handle:
        handle.truncate(file_size - 4)
    client = FakeRedis(initial={"earlier": "steady"})
    recovery = recover_aof_transaction(
        client,
        aof_path,
        TRANSACTION_ID,
        OPERATIONS,
        read_budget_bytes=DEFAULT_AOF_TAIL_BUDGET,
    )

    assert recovery.report.status == "not_persisted"
    assert recovery.report.bytes_read <= 512 * 1024
    assert recovery.action == "replayed"
    assert recovery.state == dict(OPERATIONS)
    assert client.store["earlier"] == "steady"
    assert client.pipeline_count == 1

    second_replay = replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)
    assert second_replay.action == "already_committed"
    assert client.pipeline_count == 1


def test_replay_is_idempotent_and_conflicts_on_different_payload():
    client = FakeRedis()

    first = replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)
    assert first.action == "replayed"
    assert first.state == dict(OPERATIONS)
    assert client.pipeline_count == 1

    second = replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)
    assert second.action == "already_committed"
    assert second.state == dict(OPERATIONS)
    assert client.pipeline_count == 1

    with pytest.raises(AofTransactionConflictError, match="different marker"):
        replay_aof_transaction(client, TRANSACTION_ID, [("group-left", "changed")])


def test_recover_committed_group_verifies_without_another_pipeline(tmp_path):
    aof_path = tmp_path / "appendonly.aof"
    write_group(aof_path)
    client = FakeRedis(
        initial={
            "earlier": "steady",
            "group-left": "new",
            "group-right": "new",
            transaction_marker_key(TRANSACTION_ID): transaction_manifest(
                TRANSACTION_ID, OPERATIONS
            ),
        }
    )

    result = recover_aof_transaction(client, aof_path, TRANSACTION_ID, OPERATIONS)

    assert result.action == "verified"
    assert result.report.status == "committed"
    assert result.state == dict(OPERATIONS)
    assert result.replay is None
    assert client.pipeline_count == 0


def test_other_connections_keep_reading_during_replay():
    client = FakeRedis(initial={"earlier": "steady"})
    errors: list[Exception] = []
    stop = threading.Event()

    def reader() -> None:
        while not stop.is_set():
            try:
                values = client.mget("earlier", "group-left", "group-right")
                assert values[0] == "steady"
                assert values[1:] in ([None, None], ["new", "new"])
            except Exception as error:  # pragma: no cover - reported by thread
                errors.append(error)

    readers = [threading.Thread(target=reader) for _ in range(4)]
    for thread in readers:
        thread.start()

    result = replay_aof_transaction(client, TRANSACTION_ID, OPERATIONS)

    stop.set()
    for thread in readers:
        thread.join(timeout=2)

    assert errors == []
    assert result.state == dict(OPERATIONS)
    assert client.store["earlier"] == "steady"
    assert all(not thread.is_alive() for thread in readers)


def test_invalid_arguments_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="transaction_id"):
        inspect_aof_transaction(tmp_path, "")
    with pytest.raises(ValueError, match="read_budget"):
        inspect_aof_transaction(tmp_path, TRANSACTION_ID, read_budget_bytes=0)
    with pytest.raises(ValueError, match="at least one"):
        replay_aof_transaction(FakeRedis(), TRANSACTION_ID, [])
