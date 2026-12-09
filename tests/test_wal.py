import json
import tracemalloc

from pydb import Database
from pydb.wal import WAL


def crash(db):
    """Drop the process state without a checkpoint, as a kill -9 would."""
    db.rows.close()
    db.index.close()
    db.wal.close()


def test_committed_inserts_are_redone_after_a_crash(tmp_path):
    db = Database(str(tmp_path))
    for i in range(1, 6):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    crash(db)
    assert (tmp_path / "mydb.db").stat().st_size == 0  # nothing was checkpointed

    recovered = Database(str(tmp_path))
    assert recovered.recovered == 5
    assert [recovered.get(i)[1] for i in range(1, 6)] == [f"user{i}" for i in range(1, 6)]
    assert recovered.find_by_email("user3@example.com")[0] == 3


def test_a_start_without_commit_is_discarded(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "kept", "kept@example.com")
    crash(db)
    with open(tmp_path / "wal.log", "a") as wal:
        wal.write(json.dumps({"txn_id": 2, "status": "START", "action": "INSERT",
                              "data": {"id": 2, "user": "lost", "email": "lost@example.com"}}) + "\n")

    recovered = Database(str(tmp_path))
    assert recovered.recovered == 1
    assert recovered.get(1) is not None
    assert recovered.get(2) is None
    assert recovered.find_by_email("lost@example.com") is None


def test_uncommitted_insert_stays_invisible_after_new_write_and_checkpoint(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "kept", "kept@example.com")
    crash(db)
    with open(tmp_path / "wal.log", "a") as wal_file:
        wal_file.write(json.dumps({"txn_id": 2, "status": "START", "action": "INSERT",
                                   "data": {"id": 2, "user": "lost", "email": "lost@example.com"}}) + "\n")

    recovered = Database(str(tmp_path))
    recovered.insert(3, "new", "new@example.com")
    recovered.close()

    reopened = Database(str(tmp_path))
    assert reopened.get(1) is not None
    assert reopened.get(3) is not None
    assert reopened.get(2) is None
    assert reopened.find_by_email("lost@example.com") is None


def test_a_torn_final_record_is_ignored(tmp_path):
    db = Database(str(tmp_path))
    for i in range(1, 4):
        db.insert(i, f"user{i}", f"user{i}@example.com")
    crash(db)
    with open(tmp_path / "wal.log", "a") as wal:
        wal.write('{"txn_id": 4, "status": "STA')  # the process died mid-write

    recovered = Database(str(tmp_path))
    assert recovered.recovered == 3
    assert recovered.get(3) is not None and recovered.get(4) is None


def test_recovery_checkpoints_so_a_second_restart_has_nothing_to_redo(tmp_path):
    db = Database(str(tmp_path))
    db.insert(1, "a", "a@example.com")
    crash(db)

    crash(Database(str(tmp_path)))  # recovers, then dies again
    third = Database(str(tmp_path))
    assert third.recovered == 0
    assert third.get(1) == (1, "a", "a@example.com")


def test_committed_rows_are_applied_in_commit_order(tmp_path, monkeypatch):
    db = Database(str(tmp_path))
    db.insert(1, "first", "first@example.com")
    db.insert(2, "second", "second@example.com")
    db.wal.close()

    with open(tmp_path / "wal.log", "w") as wal_file:
        wal_file.write(json.dumps({"txn_id": 1, "status": "START", "action": "INSERT",
                                   "data": {"id": 1, "user": "first", "email": "first@example.com"}}) + "\n")
        wal_file.write(json.dumps({"txn_id": 2, "status": "START", "action": "INSERT",
                                   "data": {"id": 2, "user": "second", "email": "second@example.com"}}) + "\n")
        wal_file.write(json.dumps({"txn_id": 2, "status": "COMMIT"}) + "\n")
        wal_file.write(json.dumps({"txn_id": 1, "status": "COMMIT"}) + "\n")

    applied = []
    original_apply = Database._apply

    def track_apply(self, row_id, username, email):
        applied.append(row_id)
        return original_apply(self, row_id, username, email)

    monkeypatch.setattr(Database, "_apply", track_apply)
    Database(str(tmp_path))
    assert applied == [2, 1]


def test_uncommitted_wal_bodies_do_not_remain_in_recovery_heap(tmp_path):
    committed_count = 600
    pending_count = 700

    with open(tmp_path / "wal.log", "w") as wal_file:
        for i in range(1, committed_count + 1):
            wal_file.write(json.dumps({
                "txn_id": i,
                "status": "START",
                "action": "INSERT",
                "data": {
                    "id": i,
                    "user": f"committed-{i:04d}-" + "u" * 16,
                    "email": f"committed-{i:04d}-" + "e" * 220 + "@example.com",
                },
            }) + "\n")
            wal_file.write(json.dumps({"txn_id": i, "status": "COMMIT"}) + "\n")

        for i in range(committed_count + 1, committed_count + pending_count + 1):
            wal_file.write(json.dumps({
                "txn_id": i,
                "status": "START",
                "action": "INSERT",
                "data": {
                    "id": i,
                    "user": f"pending-{i:04d}-" + "u" * 16,
                    "email": f"pending-{i:04d}-" + "e" * 220 + "@example.com",
                },
            }) + "\n")

    tracemalloc.start()
    before = tracemalloc.take_snapshot()
    wal = WAL(str(tmp_path / "wal.log"))
    recovered = wal.committed_count()
    streamed = 0
    for data in wal.committed():
        streamed += 1
        assert data["id"] <= committed_count
    after = tracemalloc.take_snapshot()
    allocated = sum(stat.size_diff for stat in after.compare_to(before, "lineno"))
    tracemalloc.stop()

    db = Database(str(tmp_path))

    assert streamed == committed_count
    assert recovered == committed_count
    assert db.recovered == committed_count
    assert db.get(committed_count) is not None
    assert db.get(committed_count + pending_count) is None
    assert allocated <= 300 * 1024


def test_recovery_reads_wal_bodies_no_more_than_twice(tmp_path, monkeypatch):
    committed_count = 2
    pending_count = 3
    with open(tmp_path / "wal.log", "a") as wal_file:
        for i in range(1, committed_count + 1):
            wal_file.write(json.dumps({"txn_id": i, "status": "START", "action": "INSERT",
                                       "data": {"id": i, "user": f"kept{i}",
                                                "email": f"kept{i}@example.com"}}) + "\n")
            wal_file.write(json.dumps({"txn_id": i, "status": "COMMIT"}) + "\n")
        for i in range(committed_count + 1, committed_count + pending_count + 1):
            wal_file.write(json.dumps({"txn_id": i, "status": "START", "action": "INSERT",
                                       "data": {"id": i, "user": f"lost{i}",
                                                "email": f"lost{i}@example.com"}}) + "\n")

    total_records = committed_count * 2 + pending_count
    reads = 0
    original_readline = WAL._readline

    def count_reads(self):
        nonlocal reads
        reads += 1
        return original_readline(self)

    monkeypatch.setattr(WAL, "_readline", count_reads)
    Database(str(tmp_path))
    assert total_records + committed_count <= reads <= total_records * 2
    assert reads < total_records * 2
