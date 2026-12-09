import json
import sqlite3

import pytest

from sqlite_diffable import migration as mig


MANIFEST_ROWS = 4000
READING_ROWS = 4000


def manifest_row(index):
    return index, f"M{index:04d}", "x" * 80


def reading_row(index):
    return index, index % MANIFEST_ROWS + 1, index, index * 0.25, "r" * 20 + str(index)


def build_full_scenario(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        "CREATE TABLE manifest ("
        "id INTEGER PRIMARY KEY, code TEXT NOT NULL, payload TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE readings ("
        "id INTEGER PRIMARY KEY, manifest_id INTEGER, seq INTEGER, "
        "value REAL, note TEXT)"
    )
    connection.executemany(
        "INSERT INTO manifest VALUES (?, ?, ?)",
        [manifest_row(i) for i in range(MANIFEST_ROWS)],
    )
    connection.executemany(
        "INSERT INTO readings VALUES (?, ?, ?, ?, ?)",
        [reading_row(i) for i in range(READING_ROWS)],
    )
    connection.commit()
    connection.close()

    checkpoint = sqlite3.connect(path)
    checkpoint.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    checkpoint.close()
    return path


def test_additive_migration_serves_old_and_new_readers(tmp_path):
    db_path = tmp_path / "offline.db"
    build_full_scenario(db_path)

    old_query = mig.connect_database(db_path)
    old_query.execute("BEGIN")
    old_cursor = old_query.execute(
        "SELECT id, manifest_id, seq, value, note FROM readings ORDER BY id"
    )
    old_first = old_cursor.fetchone()

    old_verifier = mig.connect_database(db_path)
    old_verifier.execute("BEGIN")
    old_verifier.execute("SELECT COUNT(*) FROM manifest").fetchone()

    baseline_connection = mig.connect_database(db_path)
    baseline = [
        mig.capture_table_receipt(baseline_connection, "readings"),
        mig.capture_table_receipt(baseline_connection, "manifest"),
    ]
    baseline_connection.close()

    result = mig.migrate_database(
        db_path,
        "readings",
        "quality",
        column_type="TEXT",
        default="normal",
        preserve_tables=["manifest"],
        receipt_path=tmp_path / "migration-receipt.json",
        measure_wal=True,
    )

    assert result.status == "completed"
    assert result.verification["ok"] is True
    assert all(table["ok"] for table in result.verification["tables"])
    assert result.verification["added_column"]["default_sql_ok"] is True
    assert result.verification["added_column"]["non_default_row_count"] == 0
    assert (tmp_path / "migration-receipt.json").is_file()

    new_connection = sqlite3.connect(db_path)
    columns = mig.column_infos(new_connection, "readings")
    assert [column.name for column in columns] == [
        "id",
        "manifest_id",
        "seq",
        "value",
        "note",
        "quality",
    ]
    assert columns[-1].default == "'normal'"
    assert new_connection.execute("SELECT COUNT(*) FROM readings").fetchone()[0] == 4000
    assert (
        new_connection.execute(
            "SELECT COUNT(*) FROM readings WHERE quality = 'normal'"
        ).fetchone()[0]
        == 4000
    )
    assert new_connection.execute("SELECT COUNT(*) FROM manifest").fetchone()[0] == 4000
    new_connection.close()

    assert old_first == reading_row(0)
    assert [description[0] for description in old_cursor.description] == [
        "id",
        "manifest_id",
        "seq",
        "value",
        "note",
    ]
    assert old_cursor.fetchmany(2) == [reading_row(1), reading_row(2)]
    old_report = mig.verify_receipts(old_verifier, baseline)
    assert old_report.ok is True
    assert {table.table: table.ok for table in old_report.tables} == {
        "readings": True,
        "manifest": True,
    }
    with pytest.raises(sqlite3.OperationalError):
        old_query.execute("SELECT quality FROM readings").fetchone()

    old_query.close()
    old_verifier.close()

    repeated = mig.migrate_database(
        db_path,
        "readings",
        "quality",
        default="normal",
        preserve_tables=["manifest"],
    )
    assert repeated.status == "already_completed"
    assert repeated.verification["ok"] is True

    status = mig.migration_status(db_path, "readings", "quality")
    assert status["migration_states"][-1]["status"] == "completed"

    tamper = sqlite3.connect(db_path)
    tamper.execute("UPDATE manifest SET payload = ? WHERE id = 1", ("changed",))
    tamper.commit()
    tamper.close()
    tamper_connection = mig.connect_database(db_path)
    corrupted_report = mig.verify_receipts(tamper_connection, baseline)
    tamper_connection.close()
    assert corrupted_report.ok is False
    manifest_report = next(
        table for table in corrupted_report.tables if table.table == "manifest"
    )
    assert manifest_report.ok is False
    assert manifest_report.mismatches


def test_interrupted_plan_can_be_recovered_after_reopening(tmp_path):
    db_path = tmp_path / "recovery.db"
    build_full_scenario(db_path)

    plan = mig.prepare_migration(
        db_path,
        "readings",
        "quality",
        default="normal",
        preserve_tables=["manifest"],
    )
    receipt_path = tmp_path / "row-receipts.json"
    mig.save_table_receipts(receipt_path, plan.baseline)
    assert mig.get_column(mig.connect_database(db_path), "readings", "quality") is None

    crashed = sqlite3.connect(db_path, isolation_level=None)
    crashed.execute("BEGIN")
    crashed.execute("ALTER TABLE readings ADD COLUMN quality TEXT DEFAULT 'normal'")
    crashed.close()

    reopened = mig.connect_database(db_path)
    assert mig.get_column(reopened, "readings", "quality") is None
    state = mig.get_latest_state(reopened, "readings", "quality")
    assert state["status"] == "planned"
    reopened.close()

    recovered = mig.recover_migration(db_path, "readings", "quality")
    assert recovered.status == "completed"
    assert recovered.verification["ok"] is True

    connection = sqlite3.connect(db_path)
    assert connection.execute(
        "SELECT quality FROM readings WHERE id = 7"
    ).fetchone() == ("normal",)
    connection.close()

    again = mig.recover_migration(db_path, "readings", "quality")
    assert again.status == "already_completed"
    assert again.verification["ok"] is True
    assert plan.plan_id == again.plan_id

    detailed_receipts = mig.load_table_receipts(receipt_path)
    verifier = mig.connect_database(db_path, read_only=True)
    try:
        detailed_report = mig.verify_receipts(verifier, detailed_receipts)
    finally:
        verifier.close()
    assert detailed_report.ok is True


def test_peak_wal_is_at_least_half_lower_than_full_replacement(tmp_path):
    legacy_db = tmp_path / "legacy.db"
    build_full_scenario(legacy_db)
    legacy_old = sqlite3.connect(legacy_db)
    legacy_old.execute("BEGIN")
    legacy_cursor = legacy_old.execute(
        "SELECT id, manifest_id, seq, value, note FROM readings ORDER BY id"
    )
    legacy_cursor.fetchone()
    legacy_before = mig.WalStats.read(legacy_db)

    writer = sqlite3.connect(legacy_db, isolation_level=None)
    writer.execute("PRAGMA busy_timeout = 30000")
    writer.execute("BEGIN IMMEDIATE")
    writer.execute("DROP TABLE manifest")
    writer.execute(
        "CREATE TABLE manifest ("
        "id INTEGER PRIMARY KEY, code TEXT NOT NULL, payload TEXT NOT NULL)"
    )
    writer.executemany(
        "INSERT INTO manifest VALUES (?, ?, ?)",
        [manifest_row(i) for i in range(MANIFEST_ROWS)],
    )
    writer.execute("COMMIT")

    writer.execute("BEGIN IMMEDIATE")
    writer.execute("DROP TABLE readings")
    writer.execute(
        "CREATE TABLE readings ("
        "id INTEGER PRIMARY KEY, manifest_id INTEGER, seq INTEGER, "
        "value REAL, note TEXT, quality TEXT DEFAULT 'normal')"
    )
    writer.executemany(
        "INSERT INTO readings (id, manifest_id, seq, value, note) "
        "VALUES (?, ?, ?, ?, ?)",
        [reading_row(i) for i in range(READING_ROWS)],
    )
    writer.execute("COMMIT")
    legacy_wal = mig.WalStats.read(legacy_db)
    writer.close()
    legacy_old.close()

    assert legacy_before.size_bytes == 0
    assert legacy_wal.size_bytes > 600_000
    assert legacy_cursor.description is not None

    optimized_db = tmp_path / "optimized.db"
    build_full_scenario(optimized_db)
    optimized_old = sqlite3.connect(optimized_db)
    optimized_old.execute("BEGIN")
    optimized_cursor = optimized_old.execute(
        "SELECT id, manifest_id, seq, value, note FROM readings ORDER BY id"
    )
    optimized_cursor.fetchone()

    result = mig.migrate_database(
        optimized_db,
        "readings",
        "quality",
        default="normal",
        preserve_tables=["manifest"],
        measure_wal=True,
    )
    optimized_old.close()

    assert result.verification["ok"] is True
    optimized_wal_bytes = result.wal["peak_wal_bytes"]
    assert optimized_wal_bytes <= legacy_wal.size_bytes // 2
    assert optimized_wal_bytes < 100_000
    assert optimized_cursor.description is not None


def test_migrate_snapshot_directory_applies_only_added_column(tmp_path):
    db_path = tmp_path / "snapshot-source.db"
    connection = sqlite3.connect(db_path)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        "CREATE TABLE manifest (id INTEGER PRIMARY KEY, code TEXT, payload TEXT)"
    )
    connection.execute(
        "CREATE TABLE readings (id INTEGER PRIMARY KEY, value REAL, note TEXT)"
    )
    connection.executemany(
        "INSERT INTO manifest VALUES (?, ?, ?)",
        [(1, "m1", "same"), (2, "m2", "same-2")],
    )
    connection.executemany(
        "INSERT INTO readings VALUES (?, ?, ?)",
        [(1, 1.5, "one"), (2, 2.5, "two")],
    )
    connection.commit()
    connection.close()

    snapshot = tmp_path / "dump"
    snapshot.mkdir()
    manifest_schema = (
        "CREATE TABLE [manifest] (\n"
        "   [id] INTEGER PRIMARY KEY,\n"
        "   [code] TEXT,\n"
        "   [payload] TEXT\n"
        ")"
    )
    readings_schema = (
        "CREATE TABLE [readings] (\n"
        "   [id] INTEGER PRIMARY KEY,\n"
        "   [value] REAL,\n"
        "   [note] TEXT,\n"
        "   [quality] TEXT DEFAULT 'normal'\n"
        ")"
    )
    (snapshot / "manifest.metadata.json").write_text(
        json.dumps(
            {
                "name": "manifest",
                "columns": ["id", "code", "payload"],
                "schema": manifest_schema,
            }
        ),
        encoding="utf-8",
    )
    (snapshot / "manifest.ndjson").write_text(
        "\n".join(json.dumps(row) for row in [[1, "m1", "same"], [2, "m2", "same-2"]])
        + "\n",
        encoding="utf-8",
    )
    (snapshot / "readings.metadata.json").write_text(
        json.dumps(
            {
                "name": "readings",
                "columns": ["id", "value", "note", "quality"],
                "schema": readings_schema,
            }
        ),
        encoding="utf-8",
    )
    (snapshot / "readings.ndjson").write_text(
        "\n".join(
            json.dumps(row)
            for row in [
                [1, 1.5, "one", "normal"],
                [2, 2.5, "two", "normal"],
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    payload = mig.migrate_snapshot_directory(db_path, snapshot)
    assert payload["status"] == "complete"
    actions = {
        (action["table"], action["action"]): action for action in payload["actions"]
    }
    assert ("manifest", "unchanged_verified") in actions
    assert ("readings", "added_column") in actions
    assert payload["verification"]["ok"] is True

    verify_report = mig.verify_snapshot_directory(db_path, snapshot)
    assert verify_report.ok is True

    connection = sqlite3.connect(db_path)
    assert connection.execute(
        "SELECT id, quality FROM readings ORDER BY id"
    ).fetchall() == [(1, "normal"), (2, "normal")]
    assert connection.execute("SELECT COUNT(*) FROM manifest").fetchone()[0] == 2
    connection.close()


def test_cli_migrate_command(tmp_path):
    pytest.importorskip("click")
    pytest.importorskip("sqlite_utils")
    from click.testing import CliRunner
    from sqlite_diffable.cli import cli

    db_path = tmp_path / "cli.db"
    connection = sqlite3.connect(db_path)
    connection.execute("CREATE TABLE manifest (id INTEGER PRIMARY KEY)")
    connection.execute("CREATE TABLE readings (id INTEGER PRIMARY KEY, value REAL)")
    connection.executemany("INSERT INTO manifest VALUES (?)", [(i,) for i in range(20)])
    connection.executemany(
        "INSERT INTO readings VALUES (?, ?)", [(i, i * 0.5) for i in range(20)]
    )
    connection.commit()
    connection.close()

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "migrate",
            str(db_path),
            "--table",
            "readings",
            "--column",
            "quality",
            "--default",
            "normal",
            "--preserve",
            "manifest",
            "--measure-wal",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "completed"
    assert payload["verification"]["ok"] is True
    assert payload["wal"]["after"]["frame_count"] <= 10
