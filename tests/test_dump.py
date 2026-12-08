from click.testing import CliRunner
from sqlite_diffable import cli
import sqlite_utils
import json
import sqlite3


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
        cli.cli,
        ["dump", two_tables_db, str(output_dir), "--all", "--exclude", "second_table"],
    )
    assert result.exit_code == 0, result.output
    assert (output_dir / "one_table.ndjson").exists()
    assert (output_dir / "one_table.metadata.json").exists()
    assert not (output_dir / "second_table.ndjson").exists()
    assert not (output_dir / "second_table.metadata.json").exists()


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


def test_dump_writes_complete_snapshot_manifest(one_table_db, tmpdir):
    output_dir = tmpdir / "out"
    result = CliRunner().invoke(
        cli.cli, ["dump", one_table_db, str(output_dir), "one_table"]
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads((output_dir / "_snapshot.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "complete"
    assert isinstance(manifest["schema_version"], int)
    assert len(manifest["tables"]) == 1
    table = manifest["tables"][0]
    assert table["name"] == "one_table"
    assert table["columns"] == ["id", "name"]
    assert (
        table["schema"]
        == "CREATE TABLE [one_table] (\n   [id] INTEGER PRIMARY KEY,\n   [name] TEXT\n)"
    )
    assert table["ndjson"] == "one_table.ndjson"
    assert table["metadata"] == "one_table.metadata.json"
    assert table["rows"] == 3
    assert table["bytes"] > 0
    assert len(table["sha256"]) == 64


def test_load_refuses_partial_snapshot(tmpdir):
    output_dir = tmpdir / "out"
    output_dir.mkdir()
    (output_dir / "_snapshot.json").write_text(
        json.dumps({"format": "sqlite-diffable-snapshot", "status": "failed"}),
        encoding="utf-8",
    )
    restore_db = tmpdir / "restore.db"
    result = CliRunner().invoke(cli.cli, ["load", str(restore_db), str(output_dir)])
    assert result.exit_code == 1
    assert "status is 'failed'" in result.output


def test_load_refuses_rows_with_missing_values(tmpdir):
    output_dir = tmpdir / "out"
    output_dir.mkdir()
    (output_dir / "t.metadata.json").write_text(
        json.dumps(
            {
                "name": "t",
                "columns": ["id", "name", "extra"],
                "schema": "CREATE TABLE [t] ([id] INTEGER PRIMARY KEY, [name] TEXT, [extra] TEXT DEFAULT 'x')",
            }
        ),
        encoding="utf-8",
    )
    (output_dir / "t.ndjson").write_text('[1, "Stacey"]\n', encoding="utf-8")
    restore_db = tmpdir / "restore.db"
    result = CliRunner().invoke(cli.cli, ["load", str(restore_db), str(output_dir)])
    assert result.exit_code == 1
    assert "refusing to fill missing values with defaults" in result.output
    conn = sqlite3.connect(str(restore_db))
    assert (
        conn.execute(
            "select 1 from sqlite_master where type = 'table' and name = 't'"
        ).fetchone()
        is None
    )
    conn.close()
