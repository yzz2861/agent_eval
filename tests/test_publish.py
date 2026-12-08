import json
import os
import pathlib
import sqlite_utils
from sqlite_diffable import cli


def _large_table_db(path, payload_size):
    db = sqlite_utils.Database(path)
    db["large_table"].create(
        {"id": int, "payload": str},
        pk="id",
    )
    row_size = payload_size // 64
    db["large_table"].insert_all(
        [{"id": row_id, "payload": "x" * row_size} for row_id in range(1, 65)],
    )
    db["small_table"].insert(
        {"id": 1, "name": "first"},
        pk="id",
    )
    return db


def _directory_bytes(path):
    seen = set()
    total = 0
    for root, _, files in os.walk(path):
        for filename in files:
            file_path = pathlib.Path(root) / filename
            stat = file_path.stat()
            identity = (stat.st_dev, stat.st_ino)
            if identity in seen:
                continue
            seen.add(identity)
            total += stat.st_blocks * 512
    return total


def test_failed_publish_keeps_previous_snapshot_and_recovery_publishes_staged_update(
    tmpdir,
):
    db_path = tmpdir / "source.db"
    _large_table_db(db_path, 20 * 1024 * 1024)
    output_dir = tmpdir / "export"
    storage_dir = output_dir.parent / (output_dir.name + cli.STORAGE_SUFFIX)

    cli._dump_database(str(db_path), str(output_dir), (), True, ())
    initial_version = os.readlink(output_dir)
    initial_data = (output_dir / "large_table.ndjson").read_text()
    initial_small = (output_dir / "small_table.ndjson").read_text()
    assert (output_dir / "manifest.json").is_file()

    db = sqlite_utils.Database(db_path)
    db["small_table"].update(1, {"name": "first-updated"})
    db["small_table"].insert({"id": 2, "name": "second"})

    try:
        cli._dump_database(
            str(db_path),
            str(output_dir),
            (),
            True,
            (),
            fail_after_rows=13,
            fail_table="large_table",
        )
    except RuntimeError as exc:
        assert "Simulated storage connection failure" in str(exc)
    else:
        raise AssertionError("Expected the interrupted publish to fail")

    assert os.readlink(output_dir) == initial_version
    assert (output_dir / "large_table.ndjson").read_text() == initial_data
    assert (output_dir / "small_table.ndjson").read_text() == initial_small
    interrupted_versions = [
        path
        for path in (storage_dir / "versions").iterdir()
        if path.name != pathlib.Path(initial_version).name
    ]
    assert len(interrupted_versions) == 1
    assert json.loads(
        (interrupted_versions[0] / "state.json").read_text()
    ) == {"state": "preparing"}

    bytes_after_failure = _directory_bytes(storage_dir)
    cli._dump_database(str(db_path), str(output_dir), (), True, ())
    bytes_after_recovery = _directory_bytes(storage_dir)

    assert os.readlink(output_dir) != initial_version
    recovered_version = (
        storage_dir
        / "versions"
        / pathlib.Path(os.readlink(output_dir)).name
    )
    assert json.loads(
        (recovered_version / "state.json").read_text()
    ) == {"state": "published"}
    recovered_manifest = json.loads(
        (recovered_version / "manifest.json").read_text()
    )
    assert len(recovered_manifest["tables"]) == 2
    assert [
        json.loads(line)[0]
        for line in (output_dir / "large_table.ndjson").open()
    ] == list(range(1, 65))
    assert [
        json.loads(line) for line in (output_dir / "small_table.ndjson").open()
    ] == [[1, "first-updated"], [2, "second"]]
    assert bytes_after_recovery - bytes_after_failure <= 1024 * 1024


def test_successful_publish_reuses_unchanged_content_within_disk_budget(tmpdir):
    db_path = tmpdir / "source.db"
    _large_table_db(db_path, 20 * 1024 * 1024)
    output_dir = tmpdir / "export"
    cli._dump_database(str(db_path), str(output_dir), (), True, ())
    storage_dir = output_dir.parent / (output_dir.name + cli.STORAGE_SUFFIX)
    initial_bytes = _directory_bytes(storage_dir)

    db = sqlite_utils.Database(db_path)
    db["small_table"].insert({"id": 2, "name": "second"})
    cli._dump_database(str(db_path), str(output_dir), (), True, ())

    assert (
        _directory_bytes(storage_dir) - initial_bytes <= 1024 * 1024
    )
    assert len(list((storage_dir / "versions").iterdir())) == 2


def test_successful_publish_with_changed_large_table_stays_within_one_copy_budget(
    tmpdir,
):
    db_path = tmpdir / "source.db"
    _large_table_db(db_path, 20 * 1024 * 1024)
    output_dir = tmpdir / "export"
    cli._dump_database(str(db_path), str(output_dir), (), True, ())
    storage_dir = output_dir.parent / (output_dir.name + cli.STORAGE_SUFFIX)
    initial_bytes = _directory_bytes(storage_dir)

    row_size = 20 * 1024 * 1024 // 64
    db = sqlite_utils.Database(db_path)
    db.conn.executemany(
        "UPDATE large_table SET payload=? WHERE id=?",
        [("y" * row_size, row_id) for row_id in range(1, 65)],
    )
    db.conn.commit()
    cli._dump_database(str(db_path), str(output_dir), (), True, ())

    assert (
        _directory_bytes(storage_dir) - initial_bytes
        <= 20 * 1024 * 1024 + 1024 * 1024
    )


def test_dump_uses_a_sqlite_read_transaction(tmpdir):
    db_path = tmpdir / "source.db"
    db = sqlite_utils.Database(db_path)
    db["one_table"].insert_all(
        [{"id": 1, "name": "Stacey"}, {"id": 2, "name": "Tilda"}],
        pk="id",
    )
    statements = []
    db.conn.set_trace_callback(statements.append)
    output_dir = tmpdir / "export"
    cli._dump_database(str(db_path), str(output_dir), (), True, ())

    assert not db.conn.in_transaction
    assert statements.count("BEGIN DEFERRED") == 1
    assert statements.count("ROLLBACK") == 1
    assert statements.index("BEGIN DEFERRED") < statements.index("ROLLBACK")
    assert [
        json.loads(line) for line in (output_dir / "one_table.ndjson").open()
    ] == [[1, "Stacey"], [2, "Tilda"]]


def test_load_uses_published_manifest(tmpdir):
    source_db = tmpdir / "source.db"
    db = sqlite_utils.Database(source_db)
    db["one_table"].insert({"id": 1, "name": "Stacey"}, pk="id")
    output_dir = tmpdir / "export"
    cli._dump_database(str(source_db), str(output_dir), (), True, ())

    restored_db = tmpdir / "restored.db"
    result = cli.load.callback(str(restored_db), str(output_dir), False)

    assert result is None
    restored = sqlite_utils.Database(restored_db)
    assert list(restored["one_table"].rows) == [{"id": 1, "name": "Stacey"}]


def test_published_snapshot_remains_readable_after_next_publish(tmpdir):
    source_db = tmpdir / "source.db"
    db = sqlite_utils.Database(source_db)
    db["one_table"].insert({"id": 1, "name": "Stacey"}, pk="id")
    output_dir = tmpdir / "export"
    cli._dump_database(str(source_db), str(output_dir), (), True, ())
    old_snapshot = pathlib.Path(os.readlink(output_dir))
    old_snapshot_path = output_dir.parent / old_snapshot
    old_data = (output_dir / "one_table.ndjson").read_text()

    db["one_table"].insert({"id": 2, "name": "Tilda"})
    cli._dump_database(str(source_db), str(output_dir), (), True, ())

    assert pathlib.Path(os.readlink(output_dir)) != old_snapshot
    assert (old_snapshot_path / "one_table.ndjson").read_text() == old_data
