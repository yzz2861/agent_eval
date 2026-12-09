import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlite_source_migration.migration import (  # noqa: E402
    SourceMigration,
    checksum_legacy_rows,
    connect_sqlite,
    database_status,
    seed_checksum,
    seed_database,
)
from sqlite_source_migration.writer import WriterConfig, run_writer, writer_payload  # noqa: E402


def test_seed_dataset_is_180_rows_of_2_kib(tmp_path: Path) -> None:
    db_path = tmp_path / "wal-source.db"
    seed_database(db_path)

    connection = connect_sqlite(db_path)
    try:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        assert count == 180
        sizes = connection.execute(
            "SELECT DISTINCT length(payload) FROM records"
        ).fetchall()
        assert [row[0] for row in sizes] == [2048]
        total_bytes = connection.execute(
            "SELECT SUM(length(payload)) FROM records"
        ).fetchone()[0]
        assert total_bytes == 180 * 2048
    finally:
        connection.close()


def test_batched_progress_resumes_from_persistent_cursor(tmp_path: Path) -> None:
    db_path = tmp_path / "resume.db"
    seed_database(db_path)

    first = SourceMigration(db_path, batch_rows=3)
    first_report = first.run(max_batches=5)
    first.close()

    assert first_report.state == "copying"
    assert first_report.batch_count == 5
    assert first_report.cursor_id == 15
    assert database_status(db_path)["state"]["cursor_id"] == 15

    second = SourceMigration(db_path, batch_rows=4)
    final_report = second.run()
    second.close()

    assert final_report.state == "published"
    assert final_report.recovered is True

    connection = connect_sqlite(db_path)
    try:
        columns = [row["name"] for row in connection.execute("PRAGMA table_info(records)")]
        archive_columns = [
            row["name"] for row in connection.execute("PRAGMA table_info(records_v1)")
        ]
        assert columns == ["id", "payload", "updated_at", "source"]
        assert archive_columns == ["id", "payload", "updated_at"]
        assert dict(
            connection.execute("SELECT source, COUNT(*) FROM records GROUP BY source")
        ) == {"backfill": 180}
        old_rows = connection.execute(
            "SELECT id, payload, updated_at FROM records_v1 ORDER BY id"
        ).fetchall()
        new_rows = connection.execute(
            "SELECT id, payload, updated_at FROM records ORDER BY id"
        ).fetchall()
        assert checksum_legacy_rows(old_rows) == seed_checksum()
        assert checksum_legacy_rows(new_rows) == seed_checksum()
    finally:
        connection.close()


def test_subprocess_crash_injection_can_resume(tmp_path: Path) -> None:
    db_path = tmp_path / "crash.db"
    seed_database(db_path)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT) + os.pathsep + environment.get("PYTHONPATH", "")

    crashed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sqlite_source_migration",
            "migrate",
            "--db",
            str(db_path),
            "--batch-rows",
            "1",
            "--crash-after-batches",
            "7",
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert crashed.returncode == 7, crashed.stderr

    state = database_status(db_path)["state"]
    assert state["state"] == "copying"
    assert state["batch_count"] == 7
    assert state["cursor_id"] == 7

    result_path = tmp_path / "resume-result.json"
    resumed = subprocess.run(
        [
            sys.executable,
            "-m",
            "sqlite_source_migration",
            "migrate",
            "--db",
            str(db_path),
            "--batch-rows",
            "4",
            "--result-path",
            str(result_path),
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert resumed.returncode == 0, resumed.stderr
    report = json.loads(result_path.read_text(encoding="utf-8"))
    assert report["state"] == "published"
    assert report["recovered"] is True


def test_concurrent_writer_and_old_read_transaction(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent.db"
    seed_database(db_path)

    reader = connect_sqlite(db_path)
    reader.execute("BEGIN")
    before_rows = reader.execute(
        "SELECT id, payload, updated_at FROM records ORDER BY id"
    ).fetchall()
    before_checksum = checksum_legacy_rows(before_rows)

    writer_events: list[dict] = []
    writer_errors: list[BaseException] = []

    def writer_work() -> None:
        try:
            run_writer(
                WriterConfig(
                    db_path=db_path,
                    operations=120,
                    interval_ms=2.0,
                    payload_size=2048,
                ),
                event_sink=writer_events.append,
            )
        except BaseException as error:  # pragma: no cover - propagated via assertion
            writer_errors.append(error)

    writer_thread = threading.Thread(target=writer_work, daemon=True)
    writer_thread.start()

    migration_events: list[dict] = []
    migration = SourceMigration(
        db_path,
        batch_rows=2,
        batch_delay_ms=1.0,
        event_sink=migration_events.append,
    )
    report = migration.run()
    migration.close()

    writer_thread.join(timeout=20)
    assert not writer_thread.is_alive()
    assert writer_errors == []

    after_rows = reader.execute(
        "SELECT id, payload, updated_at FROM records ORDER BY id"
    ).fetchall()
    after_checksum = checksum_legacy_rows(after_rows)
    reader.execute("COMMIT")
    reader.close()

    assert before_checksum == after_checksum == seed_checksum()

    migration_lock_ms = max(
        float(event["lock_hold_ms"])
        for event in migration_events
        if event.get("event") in {"batch", "published"}
    )
    writer_lock_ms = max(float(event["lock_hold_ms"]) for event in writer_events)
    assert migration_lock_ms <= 50.0
    assert writer_lock_ms <= 50.0
    assert report.state == "published"

    connection = connect_sqlite(db_path)
    try:
        final_rows = {
            row["id"]: row
            for row in connection.execute(
                "SELECT id, payload, updated_at, source FROM records"
            ).fetchall()
        }
        blank_sources = connection.execute(
            "SELECT COUNT(*) FROM records WHERE source IS NULL OR length(source) = 0"
        ).fetchone()[0]
    finally:
        connection.close()

    assert blank_sources == 0
    expected_latest: dict[int, tuple[bytes, int]] = {}
    insert_count = 0
    for event in writer_events:
        payload = writer_payload(int(event["seq"]), int(event["payload_size"]))
        expected_latest[int(event["id"])] = (payload, int(event["updated_at"]))
        if event["operation"] == "insert":
            insert_count += 1

    assert insert_count == 24
    assert len(final_rows) == 180 + insert_count
    for row_id, (payload, updated_at) in expected_latest.items():
        row = final_rows[row_id]
        assert bytes(row["payload"]) == payload
        assert int(row["updated_at"]) == updated_at
        assert row["source"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
