import json
import os
import click
import pytest
import sqlite_utils

from sqlite_diffable import cli


def test_legacy_flat_directory_is_published_as_version_zero(tmpdir):
    db_path = tmpdir / "source.db"
    db = sqlite_utils.Database(db_path)
    db["one_table"].insert(
        {"id": 1, "name": "Stacey"},
        pk="id",
    )
    output_dir = tmpdir / "export"
    output_dir.mkdir()
    metadata = {
        "name": "one_table",
        "columns": ["id", "name"],
        "schema": (
            "CREATE TABLE [one_table] (\n   [id] INTEGER PRIMARY KEY,"
            "\n   [name] TEXT)"
        ),
    }
    (output_dir / "one_table.metadata.json").write_text(json.dumps(metadata))
    (output_dir / "one_table.ndjson").write_text('[1, "Stacey"]\n')

    cli._dump_database(str(db_path), str(output_dir), (), True, ())

    assert output_dir.is_symlink()
    storage_dir = output_dir.parent / (output_dir.name + cli.STORAGE_SUFFIX)
    version_path = storage_dir / "versions" / str(0).zfill(20)
    assert json.loads((version_path / "manifest.json").read_text())[
        "version"
    ] == 0
    assert json.loads(
        (output_dir / "one_table.ndjson").read_text().strip()
    ) == [1, "Stacey"]
    assert os.readlink(output_dir).endswith("0" * 20)


def test_non_manifest_directory_is_rejected(tmpdir):
    output_dir = tmpdir / "export"
    output_dir.mkdir()
    (output_dir / "unrelated.txt").write_text("not an export")

    with pytest.raises(click.ClickException):
        cli._dump_database(
            str(tmpdir / "source.db"),
            str(output_dir),
            (),
            True,
            (),
        )
