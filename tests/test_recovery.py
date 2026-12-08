import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

from click.testing import CliRunner

from sqlite_diffable.cli import cli
from sqlite_diffable.recovery import (
    STAGE_PREFIX,
    restore_snapshot,
)


TABLES = ("source_a", "source_b")
COLUMNS = ["id", "seq", "payload"]
SCHEMA = (
    "CREATE TABLE [{name}] (\n"
    "   [id] INTEGER PRIMARY KEY,\n"
    "   [seq] INTEGER,\n"
    "   [payload] TEXT\n"
    ")"
)


def write_snapshot(root, row_count=24, *, corrupt_second_tail=False):
    snapshot = root / "snapshot"
    snapshot.mkdir(parents=True, exist_ok=True)

    for table in TABLES:
        metadata = {
            "name": table,
            "columns": COLUMNS,
            "schema": SCHEMA.format(name=table),
        }
        (snapshot / f"{table}.metadata.json").write_text(
            json.dumps(metadata, indent=4), encoding="utf-8"
        )
        with (snapshot / f"{table}.ndjson").open("w", encoding="utf-8") as handle:
            for index in range(1, row_count + 1):
                row = [index, index, f"new-{table}-{index:04d}"]
                handle.write(json.dumps(row, separators=(",", ":")) + "\n")

    second_data = snapshot / f"{TABLES[1]}.ndjson"
    good_second = root / f"{TABLES[1]}.good.ndjson"
    shutil.copy2(second_data, good_second)
    if corrupt_second_tail:
        second_data.write_bytes(second_data.read_bytes()[:-12])

    return snapshot, good_second


def create_previous_database(path, row_count):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    for table in TABLES:
        conn.execute(SCHEMA.format(name=table))
        conn.executemany(
            f'INSERT INTO "{table}" (id, seq, payload) VALUES (?, ?, ?)',
            [(index, index, f"old-{table}-{index:04d}") for index in range(row_count)],
        )
    conn.commit()
    conn.close()


def table_rows(conn, table):
    return conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]


def table_payload_bounds(conn, table):
    return conn.execute(f'SELECT MIN(payload), MAX(payload) FROM "{table}"').fetchone()


def stage_table_names(conn):
    return [
        name
        for (name,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
        if isinstance(name, str) and name.startswith(STAGE_PREFIX)
    ]


def test_corrupt_tail_fails_closed_and_repaired_input_publishes_pair(tmp_path):
    snapshot, good_second = write_snapshot(
        tmp_path, row_count=24, corrupt_second_tail=True
    )
    database = tmp_path / "main.db"
    create_previous_database(database, 24)
    runner = CliRunner()

    failed = runner.invoke(cli, ["load", str(database), str(snapshot), "--replace"])
    assert failed.exit_code == 1
    assert "Cannot verify table 'source_b'" in failed.output
    assert "line 24" in failed.output

    check = sqlite3.connect(database)
    try:
        for table in TABLES:
            assert table_rows(check, table) == 24
            assert table_payload_bounds(check, table) == (
                f"old-{table}-0000",
                f"old-{table}-0023",
            )
        assert stage_table_names(check) == []
    finally:
        check.close()

    shutil.copy2(good_second, snapshot / "source_b.ndjson")
    succeeded = runner.invoke(
        cli,
        [
            "load",
            str(database),
            str(snapshot),
            "--replace",
            "--batch-size",
            "8",
        ],
    )
    assert succeeded.exit_code == 0, succeeded.output
    receipt = json.loads(succeeded.output)
    assert receipt["status"] == "complete"
    assert {item["name"]: item["rows"] for item in receipt["tables"]} == {
        "source_a": 24,
        "source_b": 24,
    }
    assert Path(receipt["receipt_file"]).is_file()

    new_reader = sqlite3.connect(database)
    try:
        new_reader.execute("BEGIN")
        for table in TABLES:
            assert table_rows(new_reader, table) == 24
            assert table_payload_bounds(new_reader, table) == (
                f"new-{table}-0001",
                f"new-{table}-0024",
            )
        new_reader.rollback()
    finally:
        new_reader.close()

    verified = runner.invoke(cli, ["verify", str(snapshot)])
    assert verified.exit_code == 0, verified.output
    verification = json.loads(verified.output)
    assert verification["status"] == "verified"
    assert {item["name"]: item["rows"] for item in verification["tables"]} == {
        "source_a": 24,
        "source_b": 24,
    }


def test_1536_row_pair_and_existing_long_reader_keep_original_snapshot(tmp_path):
    snapshot, _good = write_snapshot(tmp_path, row_count=1536)
    database = tmp_path / "main.db"
    create_previous_database(database, 1536)

    old_reader = sqlite3.connect(database, timeout=10)
    old_reader.execute("PRAGMA busy_timeout = 10000")
    old_reader.execute("BEGIN")
    old_cursor = old_reader.execute("SELECT id, payload FROM source_a ORDER BY id")
    first_twelve = old_cursor.fetchmany(12)
    assert len(first_twelve) == 12
    assert first_twelve[0] == (0, "old-source_a-0000")
    assert first_twelve[-1] == (11, "old-source_a-0011")

    receipt = restore_snapshot(
        database,
        snapshot,
        replace=True,
        batch_size=64,
        busy_timeout_ms=10000,
    )
    assert receipt.status == "complete"
    assert [table.rows for table in receipt.tables] == [1536, 1536]

    new_reader = sqlite3.connect(database)
    try:
        for table in TABLES:
            assert table_rows(new_reader, table) == 1536
            assert table_payload_bounds(new_reader, table) == (
                f"new-{table}-0001",
                f"new-{table}-1536",
            )
    finally:
        new_reader.close()

    remaining = old_cursor.fetchall()
    assert len(remaining) == 1524
    assert remaining[0] == (12, "old-source_a-0012")
    assert remaining[-1] == (1535, "old-source_a-1535")
    old_reader.commit()
    old_reader.close()


MEMORY_PROBE = """
import tracemalloc
import sys

from sqlite_diffable.recovery import SnapshotCorruptError, restore_snapshot

database, snapshot = sys.argv[1], sys.argv[2]
tracemalloc.start(25)
try:
    restore_snapshot(database, snapshot, replace=True, batch_size=64)
except SnapshotCorruptError:
    pass
else:
    raise SystemExit("truncated snapshot was accepted")

_current, peak = tracemalloc.get_traced_memory()
print(f"PEAK={peak}")
"""


def test_corrupt_tail_handling_uses_less_than_one_mib_python_memory(tmp_path):
    snapshot, _good = write_snapshot(
        tmp_path / "memory-fixture", row_count=1536, corrupt_second_tail=True
    )
    database = tmp_path / "memory.db"
    repository_root = Path(__file__).resolve().parents[1]
    environment = os.environ.copy()
    environment["PYTHONPATH"] = (
        str(repository_root) + os.pathsep + environment.get("PYTHONPATH", "")
    )

    process = subprocess.run(
        [sys.executable, "-c", MEMORY_PROBE, str(database), str(snapshot)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert process.returncode == 0, process.stderr
    match = re.search(r"PEAK=([0-9]+)", process.stdout)
    assert match is not None, process.stdout
    assert int(match.group(1)) < 1024 * 1024


def test_clean_writer_continues_during_atomic_restores(tmp_path):
    snapshot, _good = write_snapshot(tmp_path, row_count=256)
    database = tmp_path / "live.db"
    admin = sqlite3.connect(database)
    admin.execute("PRAGMA journal_mode = WAL")
    admin.execute("CREATE TABLE write_log (id INTEGER PRIMARY KEY, value TEXT)")
    admin.commit()
    admin.close()

    stop = threading.Event()
    errors = []
    write_latencies_ms = []

    def writer():
        connection = sqlite3.connect(database, timeout=10, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 10000")
        sequence = 0
        while not stop.is_set():
            sequence += 1
            started = time.perf_counter()
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "INSERT INTO write_log (value) VALUES (?)",
                    (f"write-{sequence}",),
                )
                connection.execute("COMMIT")
                write_latencies_ms.append((time.perf_counter() - started) * 1000)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)
                break
        connection.close()

    writer_thread = threading.Thread(target=writer)
    writer_thread.start()
    time.sleep(0.02)
    try:
        for _ in range(5):
            restore_snapshot(
                database,
                snapshot,
                replace=True,
                batch_size=32,
                busy_timeout_ms=10000,
            )
    finally:
        stop.set()
        writer_thread.join(timeout=10)

    assert not writer_thread.is_alive()
    assert errors == []
    assert len(write_latencies_ms) > 50
    ordered = sorted(write_latencies_ms)
    p95 = ordered[int(0.95 * (len(ordered) - 1))]
    assert p95 < 2000

    check = sqlite3.connect(database)
    try:
        assert table_rows(check, "write_log") == len(write_latencies_ms)
    finally:
        check.close()


def test_stale_stage_tables_from_interrupted_attempt_are_removed(tmp_path):
    snapshot, _good = write_snapshot(tmp_path, row_count=8)
    database = tmp_path / "restart.db"
    setup = sqlite3.connect(database)
    setup.execute(
        f"CREATE TABLE {STAGE_PREFIX}crashed_generation_0 (id INTEGER PRIMARY KEY)"
    )
    setup.execute(f"INSERT INTO {STAGE_PREFIX}crashed_generation_0 (id) VALUES (1)")
    setup.commit()
    setup.close()

    receipt = restore_snapshot(database, snapshot, replace=True)
    assert receipt.status == "complete"

    check = sqlite3.connect(database)
    try:
        assert stage_table_names(check) == []
        for table in TABLES:
            assert table_rows(check, table) == 8
    finally:
        check.close()
