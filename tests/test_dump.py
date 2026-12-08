import json
import math
import multiprocessing
import os
import sqlite3
import time
import tracemalloc

from click.testing import CliRunner
from sqlite_diffable import cli
import sqlite_utils


def _make_versioned_db(path, row_count=10000):
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, version INTEGER NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE readings (id INTEGER PRIMARY KEY, version INTEGER NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO items VALUES (?, 0)",
        ((row_id,) for row_id in range(row_count)),
    )
    conn.executemany(
        "INSERT INTO readings VALUES (?, 0)",
        ((row_id,) for row_id in range(row_count)),
    )
    conn.commit()
    conn.close()


def _versions(path, table):
    conn = sqlite3.connect(str(path))
    try:
        quoted_table = '"' + table.replace('"', '""') + '"'
        return dict(
            conn.execute("SELECT id, version FROM {}".format(quoted_table))
        )
    finally:
        conn.close()


def _dump_versions(output_dir):
    item_versions = {
        row[0]: row[1]
        for line in (output_dir / "items.ndjson").open()
        for row in [json.loads(line)]
    }
    reading_versions = {
        row[0]: row[1]
        for line in (output_dir / "readings.ndjson").open()
        for row in [json.loads(line)]
    }
    return item_versions, reading_versions


def _write_versions_process(
    db_path, snapshot_started, writer_finished, write_latencies
):
    conn = sqlite3.connect(str(db_path), timeout=30, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=30000")
    snapshot_started.wait(10)
    latencies = []
    for write_id in range(128):
        row_id = write_id * 10
        started = time.perf_counter()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE items SET version = ? WHERE id = ?",
            (write_id + 1, row_id),
        )
        conn.execute(
            "UPDATE readings SET version = ? WHERE id = ?",
            (write_id + 1, row_id),
        )
        conn.commit()
        latencies.append((time.perf_counter() - started) * 1000)
    conn.close()
    write_latencies.put(latencies)
    writer_finished.set()


def test_dump(one_table_db, tmpdir):
    output_dir = tmpdir / "out"
    result = CliRunner().invoke(
        cli.cli, ["dump", one_table_db, str(output_dir), "one_table"]
    )
    assert result.exit_code == 0, result.output
    # out/ should now have a single file in it
    ndjson = output_dir / "one_table.ndjson"
    metadata = output_dir / "one_table.metadata.json"
    assert ndjson.exists()
    assert metadata.exists()
    assert [[1, "Stacey"], [2, "Tilda"], [3, "Bartek"]] == [
        json.loads(line) for line in ndjson.open()
    ]
    assert {
        "name": "one_table",
        "columns": ["id", "name"],
        "schema": "CREATE TABLE [one_table] (\n   [id] INTEGER PRIMARY KEY,\n   [name] TEXT\n)",
    } == json.load(metadata)


def test_dump_all(two_tables_db, tmpdir):
    output_dir = tmpdir / "out"
    result = CliRunner().invoke(
        cli.cli, ["dump", two_tables_db, str(output_dir), "--all"]
    )
    assert result.exit_code == 0, result.output
    assert (output_dir / "one_table.ndjson").exists()
    assert (output_dir / "one_table.metadata.json").exists()
    assert (output_dir / "second_table.ndjson").exists()
    assert (output_dir / "second_table.metadata.json").exists()


def test_dump_exclude(two_tables_db, tmpdir):
    output_dir = tmpdir / "out"
    result = CliRunner().invoke(
        cli.cli, ["dump", two_tables_db, str(output_dir), "--all", "--exclude", "second_table"]
    )
    assert result.exit_code == 0, result.output
    assert (output_dir / "one_table.ndjson").exists()
    assert (output_dir / "one_table.metadata.json").exists()
    assert not (output_dir / "second_table.ndjson").exists()
    assert not (output_dir / "second_table.metadata.json").exists()


def test_dump_uses_one_snapshot_while_writer_commits(tmpdir):
    db_path = tmpdir / "versioned.db"
    output_dir = tmpdir / "out"
    _make_versioned_db(db_path)
    first_dump = tmpdir / "first"
    cli.dump_database(str(db_path), first_dump, all_tables=True)

    context = multiprocessing.get_context("spawn")
    snapshot_started = context.Event()
    writer_finished = context.Event()
    write_latencies = context.Queue()
    process = context.Process(
        target=_write_versions_process,
        args=(db_path, snapshot_started, writer_finished, write_latencies),
    )
    process.start()

    def row_callback(table, row):
        if table == "items" and row[0] == 0:
            snapshot_started.set()
            if not writer_finished.wait(10):
                process.terminate()
                raise AssertionError("writer process did not finish")

    cli.dump_database(
        str(db_path),
        output_dir,
        all_tables=True,
        row_callback=row_callback,
    )
    process.join(10)
    assert process.exitcode == 0
    latencies = write_latencies.get(timeout=10)
    item_versions, reading_versions = _dump_versions(output_dir)
    assert len(item_versions) == 10000
    assert len(reading_versions) == 10000
    assert item_versions == reading_versions
    previous_item_versions, previous_reading_versions = _dump_versions(first_dump)
    assert item_versions == previous_item_versions
    assert reading_versions == previous_reading_versions
    assert _versions(db_path, "items") == _versions(db_path, "readings")
    p95_index = max(0, math.ceil(len(latencies) * 0.95) - 1)
    assert sorted(latencies)[p95_index] <= 15


def test_failed_dump_keeps_previous_complete_output(tmpdir, monkeypatch):
    db_path = tmpdir / "versioned.db"
    output_dir = tmpdir / "out"
    _make_versioned_db(db_path)
    cli.dump_database(str(db_path), output_dir, all_tables=True)

    original_dumps = json.dumps
    calls = 0

    def fail_mid_dump(value, default=None):
        nonlocal calls
        calls += 1
        if calls == 100:
            raise RuntimeError("export interrupted")
        return original_dumps(value, default=default)

    monkeypatch.setattr(cli.json, "dumps", fail_mid_dump)
    try:
        cli.dump_database(str(db_path), output_dir, all_tables=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("dump should have been interrupted")

    item_versions, reading_versions = _dump_versions(output_dir)
    assert set(item_versions.values()) == {0}
    assert set(reading_versions.values()) == {0}
    published_target = os.readlink(output_dir)
    staging_prefix = ".{}.--".format(output_dir.basename)
    leftovers = [
        path
        for path in output_dir.parent.glob("{}*.staging".format(staging_prefix))
        if path.name != published_target
    ]
    assert leftovers == []


def test_dump_streams_rows_when_snapshot_size_doubles(tmpdir):
    small_db = tmpdir / "small.db"
    large_db = tmpdir / "large.db"
    _make_versioned_db(small_db, 1000)
    _make_versioned_db(large_db, 2000)
    small_output = tmpdir / "small-out"
    large_output = tmpdir / "large-out"

    tracemalloc.start()
    cli.dump_database(str(small_db), small_output, all_tables=True)
    _, small_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    cli.dump_database(str(large_db), large_output, all_tables=True)
    _, large_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert large_peak < small_peak * 2


def test_load(two_tables_db, tmpdir):
    output_dir = tmpdir / "out"
    restore_db = tmpdir / "restore.db"
    result = CliRunner().invoke(
        cli.cli, ["dump", str(two_tables_db), str(output_dir), "--all"]
    )
    assert result.exit_code == 0, result.output
    # Now load it again
    result2 = CliRunner().invoke(cli.cli, ["load", str(restore_db), str(output_dir)])
    assert result2.exit_code == 0, result2.output
    db = sqlite_utils.Database(str(restore_db))
    assert set(db.table_names()) == {"second_table", "one_table"}
    assert list(db["one_table"].rows) == [
        {"id": 1, "name": "Stacey"},
        {"id": 2, "name": "Tilda"},
        {"id": 3, "name": "Bartek"},
    ]
    assert list(db["second_table"].rows) == [
        {"id": 1, "name": "Cleo"},
    ]
    # Running load a second time should error
    result3 = CliRunner().invoke(cli.cli, ["load", str(restore_db), str(output_dir)])
    assert result3.exit_code == 1
    assert (
        "already exists\n\nUse the --replace option to over-write existing tables\n"
    ) in result3.output
    # Using --replace should work correctly
    (output_dir / "one_table.ndjson").write_text(
        '[1, "Stacey"]\n[2, "Tilda"]\n', "utf-8"
    )
    result4 = CliRunner().invoke(
        cli.cli, ["load", str(restore_db), str(output_dir), "--replace"]
    )
    assert result4.exit_code == 0
    assert list(db["one_table"].rows) == [
        {"id": 1, "name": "Stacey"},
        {"id": 2, "name": "Tilda"},
    ]
