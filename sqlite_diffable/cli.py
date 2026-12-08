import click
import hashlib
import json
import os
import pathlib
import sqlite3
import sys

SNAPSHOT_FILENAME = "_snapshot.json"
BUSY_TIMEOUT_MS = 5_000


class DumpError(Exception):
    pass


def quote_identifier(name):
    return '"{}"'.format(name.replace('"', '""'))


def write_json(path, value):
    """Write JSON to path, replacing the old file only after a complete write."""
    tmp_path = path.with_name(path.name + ".tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as fp:
            json.dump(value, fp, indent=4)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def connect_for_snapshot(dbpath):
    """Open a WAL connection and start a read transaction that fixes one snapshot."""
    conn = sqlite3.connect(
        str(dbpath), timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None
    )
    try:
        conn.execute("PRAGMA busy_timeout = {}".format(BUSY_TIMEOUT_MS))
        journal_mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower()
        if journal_mode not in ("wal", "memory"):
            raise DumpError(
                "could not enable WAL journaling (database is in {} mode)".format(
                    journal_mode
                )
            )
        # A deferred transaction takes its snapshot from the first read. Taking
        # the schema version here makes sure every later read uses that snapshot.
        conn.execute("BEGIN")
        conn.execute("PRAGMA schema_version").fetchone()
    except Exception:
        conn.close()
        raise
    return conn


def table_names(conn):
    return [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]


def table_columns(conn, table):
    return [
        row[0]
        for row in conn.execute(
            "SELECT name FROM pragma_table_info(?) ORDER BY cid", (table,)
        )
    ]


def table_schema(conn, table):
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    if not row or row[0] is None:
        raise DumpError("table {!r} has no CREATE TABLE schema".format(table))
    return row[0]


def output_stem(table):
    return table.replace("/", "")


def snapshot_manifest(conn, tables):
    return {
        "format": "sqlite-diffable-snapshot",
        "format_version": 1,
        "status": "in_progress",
        "schema_version": conn.execute("PRAGMA schema_version").fetchone()[0],
        "tables": [{"name": table} for table in tables],
    }


def dump_table(conn, table, filepath, metapath):
    columns = table_columns(conn, table)
    if not columns:
        raise DumpError("table {!r} has no columns".format(table))
    schema = table_schema(conn, table)
    select_sql = "SELECT {} FROM {}".format(
        ", ".join(quote_identifier(column) for column in columns),
        quote_identifier(table),
    )
    digest = hashlib.sha256()
    byte_count = 0
    row_count = 0
    # Line buffering makes the first row visible to an observer before the
    # rest of the table has been read, while still never building a table in
    # Python memory.
    with filepath.open("w", encoding="utf-8", buffering=1) as fp:
        for row in conn.execute(select_sql):
            line = json.dumps(list(row), default=repr) + "\n"
            encoded = line.encode("utf-8")
            fp.write(line)
            digest.update(encoded)
            byte_count += len(encoded)
            row_count += 1
    write_json(
        metapath,
        {
            "name": table,
            "columns": columns,
            "schema": schema,
        },
    )
    return {
        "name": table,
        "columns": columns,
        "schema": schema,
        "ndjson": filepath.name,
        "metadata": metapath.name,
        "rows": row_count,
        "bytes": byte_count,
        "sha256": digest.hexdigest(),
    }


@click.group()
@click.version_option()
def cli():
    "Tools for dumping/loading a SQLite database to diffable directory structure"
    pass


@cli.command()
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.argument(
    "output", type=click.Path(file_okay=False, dir_okay=True), required=True
)
@click.argument("tables", nargs=-1, required=False)
@click.option("--all", is_flag=True, help="Dump all tables")
@click.option("--exclude", multiple=True, help="Tables to exclude from the dump")
def dump(dbpath, output, tables, all, exclude):
    """
    Dump a SQLite database out as flat files in the directory

    Usage:

        sqlite-diffable dump my.db output/ --all

    --all dumps every table. Or specify tables like this:

        sqlite-diffable dump my.db output/ entries tags

    Exclude specific tables:

        sqlite-diffable dump my.db output/ --all --exclude table1 --exclude table2
    """
    if not tables and not all:
        raise click.ClickException("You must pass --all or specify some tables")

    output = pathlib.Path(output)
    output.mkdir(exist_ok=True)
    snapshot_path = output / SNAPSHOT_FILENAME
    manifest = None
    conn = None
    created_files = []
    try:
        conn = connect_for_snapshot(dbpath)
        available = table_names(conn)
        if all:
            selected = [table for table in available if table not in exclude]
        else:
            missing = [table for table in tables if table not in available]
            if missing:
                raise DumpError(
                    "table(s) not present in the snapshot: {}".format(
                        ", ".join(repr(table) for table in missing)
                    )
                )
            selected = [table for table in tables if table not in exclude]

        seen_stems = {}
        for table in selected:
            stem = output_stem(table)
            if not stem:
                raise DumpError("table {!r} has an empty output name".format(table))
            if stem in seen_stems:
                raise DumpError(
                    "tables {!r} and {!r} map to the same output file {!r}".format(
                        seen_stems[stem], table, stem
                    )
                )
            seen_stems[stem] = table

        manifest = snapshot_manifest(conn, selected)
        write_json(snapshot_path, manifest)

        for index, table in enumerate(selected):
            stem = seen_stems[table]
            filepath = output / "{}.ndjson".format(stem)
            metapath = output / "{}.metadata.json".format(stem)
            created_files.extend((filepath, metapath))
            manifest["tables"][index] = dump_table(conn, table, filepath, metapath)
            write_json(snapshot_path, manifest)

        manifest["status"] = "complete"
        write_json(snapshot_path, manifest)
    except Exception as ex:
        if manifest is not None:
            manifest["status"] = "failed"
            manifest["error"] = str(ex)
        else:
            manifest = {
                "format": "sqlite-diffable-snapshot",
                "format_version": 1,
                "status": "failed",
                "error": str(ex),
                "tables": [],
            }
        try:
            write_json(snapshot_path, manifest)
        except Exception:
            pass
        for path in created_files:
            try:
                path.unlink()
            except OSError:
                pass
        raise click.ClickException("Dump failed: {}".format(ex))
    finally:
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            conn.close()


def read_metadata(path):
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as ex:
        raise click.ClickException(
            "Load failed: {} is not valid JSON: {}".format(path.name, ex)
        )
    if not isinstance(info, dict):
        raise click.ClickException(
            "Load failed: {} must contain a JSON object".format(path.name)
        )
    for key in ("name", "columns", "schema"):
        if key not in info:
            raise click.ClickException(
                "Load failed: {} is missing {!r}".format(path.name, key)
            )
    if not isinstance(info["name"], str) or not info["name"]:
        raise click.ClickException(
            "Load failed: {} has an invalid table name".format(path.name)
        )
    if not isinstance(info["columns"], list) or not all(
        isinstance(column, str) for column in info["columns"]
    ):
        raise click.ClickException(
            "Load failed: {} has invalid columns".format(path.name)
        )
    if not isinstance(info["schema"], str):
        raise click.ClickException(
            "Load failed: {} has an invalid schema".format(path.name)
        )
    return info


def validate_snapshot_manifest(directory):
    path = directory / SNAPSHOT_FILENAME
    if not path.exists():
        return None
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as ex:
        raise click.ClickException(
            "Load failed: {} is not valid JSON: {}".format(path.name, ex)
        )
    status = info.get("status") if isinstance(info, dict) else None
    if status != "complete":
        raise click.ClickException(
            "Load failed: dump snapshot status is {!r}, not 'complete';".format(status)
            + " refusing to restore a partial export"
        )
    return info


def ndjson_path_for(metadata_path):
    return metadata_path.with_name(
        metadata_path.name.replace(".metadata.json", ".ndjson")
    )


def iter_rows(path, columns):
    with path.open(encoding="utf-8") as fp:
        for line_number, line in enumerate(fp, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as ex:
                raise click.ClickException(
                    "Load failed: {} line {} is not valid JSON: {}".format(
                        path.name, line_number, ex
                    )
                )
            if not isinstance(row, list):
                raise click.ClickException(
                    "Load failed: {} line {} must be a JSON array, not {}".format(
                        path.name, line_number, type(row).__name__
                    )
                )
            if len(row) != len(columns):
                raise click.ClickException(
                    "Load failed: {} line {} has {} values but {} columns are declared;".format(
                        path.name, line_number, len(row), len(columns)
                    )
                    + " refusing to fill missing values with defaults"
                )
            yield line_number, row


def sqlite_value(value):
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=repr)
    if isinstance(value, bool):
        return int(value)
    return value


@cli.command()
@click.argument(
    "dbpath",
    type=click.Path(file_okay=True, allow_dash=False, dir_okay=False),
)
@click.argument(
    "directory",
    type=click.Path(file_okay=False, dir_okay=True),
)
@click.option("--replace", is_flag=True, help="Replace tables if they exist already")
def load(dbpath, directory, replace):
    """
    Load flat files from a directory into a SQLite database

    Usage:

        sqlite-diffable load my.db dump-location/
    """
    directory = pathlib.Path(directory)
    manifest = validate_snapshot_manifest(directory)
    manifest_tables = {}
    if manifest is not None:
        manifest_tables = {
            table.get("name"): table
            for table in manifest.get("tables", [])
            if isinstance(table, dict) and table.get("name")
        }

    metadatas = sorted(directory.glob("*.metadata.json"))
    expected_ndjson = set()
    pending = []
    for metadata_path in metadatas:
        info = read_metadata(metadata_path)
        ndjson_path = ndjson_path_for(metadata_path)
        if not ndjson_path.exists():
            raise click.ClickException(
                "Load failed: {} has no matching {}".format(
                    metadata_path.name, ndjson_path.name
                )
            )
        expected_ndjson.add(ndjson_path.name)
        if manifest is not None:
            snapshot_table = manifest_tables.get(info["name"])
            if snapshot_table is None:
                raise click.ClickException(
                    "Load failed: {} is not part of the complete snapshot".format(
                        info["name"]
                    )
                )
            for key in ("columns", "schema"):
                if snapshot_table.get(key) != info[key]:
                    raise click.ClickException(
                        "Load failed: {} disagrees with the snapshot manifest for {!r}".format(
                            metadata_path.name, key
                        )
                    )
        pending.append((metadata_path, ndjson_path, info))

    for ndjson_path in sorted(directory.glob("*.ndjson")):
        if ndjson_path.name not in expected_ndjson:
            raise click.ClickException(
                "Load failed: {} has no matching .metadata.json file".format(
                    ndjson_path.name
                )
            )

    # Validate the complete row stream before creating any tables. This
    # catches a metadata/data generation mismatch before SQLite gets a chance
    # to substitute column defaults.
    for metadata_path, ndjson_path, info in pending:
        for _ in iter_rows(ndjson_path, info["columns"]):
            pass

    conn = sqlite3.connect(
        str(dbpath), timeout=BUSY_TIMEOUT_MS / 1000, isolation_level=None
    )
    try:
        conn.execute("PRAGMA busy_timeout = {}".format(BUSY_TIMEOUT_MS))
        conn.execute("BEGIN")
        for metadata_path, ndjson_path, info in pending:
            name = info["name"]
            columns = info["columns"]
            schema = info["schema"]
            existing = conn.execute(
                "SELECT type FROM sqlite_master WHERE name = ? AND type IN ('table', 'view')",
                (name,),
            ).fetchone()
            if existing:
                if not replace:
                    msg = "table {} already exists".format(name)
                    msg += "\n\nUse the --replace option to over-write existing tables"
                    raise click.ClickException(msg)
                if existing[0] == "view":
                    conn.execute("DROP VIEW {}".format(quote_identifier(name)))
                else:
                    conn.execute("DROP TABLE {}".format(quote_identifier(name)))
            conn.execute(schema)
            actual_columns = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM pragma_table_info(?) ORDER BY cid", (name,)
                )
            ]
            if actual_columns != columns:
                raise click.ClickException(
                    "Load failed: {} columns {} do not match the schema columns {}".format(
                        metadata_path.name, columns, actual_columns
                    )
                )
            insert_sql = "INSERT INTO {} ({}) VALUES ({})".format(
                quote_identifier(name),
                ", ".join(quote_identifier(column) for column in columns),
                ", ".join("?" for _ in columns),
            )
            for _line_number, row in iter_rows(ndjson_path, columns):
                conn.execute(insert_sql, [sqlite_value(value) for value in row])
        conn.execute("COMMIT")
    except click.ClickException:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise
    except Exception as ex:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise click.ClickException("Load failed: {}".format(ex))
    finally:
        conn.close()


@cli.command()
@click.argument(
    "filepath",
    type=click.Path(file_okay=True, allow_dash=False, dir_okay=False, exists=True),
)
@click.option(
    "-o",
    "--output",
    type=click.Path(file_okay=True, allow_dash=True, dir_okay=False),
)
@click.option(
    "--array",
    is_flag=True,
    help="Output JSON array instead of newline-delimited objects",
)
def objects(filepath, output, array):
    """
    Output rows from a .ndjson file as newline-delimited JSON objects

    Usage:

        sqlite-diffable objects dump-location/mytable.ndjson

    This will read the column names from the accompanying .metadata.json file.
    """
    if not filepath.endswith(".ndjson"):
        raise click.ClickException("Must be a .ndjson file")
    path = pathlib.Path(filepath)
    metadata = path.parent / (path.stem + ".metadata.json")
    if not metadata.exists():
        raise click.ClickException("No accompanying .metadata.json file")
    # Read the column names
    info = read_metadata(metadata)
    columns = info["columns"]
    # Output the rows
    out = sys.stdout if output is None else open(output, "w")
    if array:
        out.write("[")
    first = True
    try:
        for _line_number, row in iter_rows(path, columns):
            if array and not first:
                out.write(",\n")
            else:
                out.write("\n")
            out.write(json.dumps(dict(zip(columns, row))))
            first = False
        if array:
            out.write("\n]\n")
        else:
            out.write("\n")
    finally:
        if output is not None:
            out.close()
