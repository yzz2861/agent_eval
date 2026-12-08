import click
import json
import os
import pathlib
import shutil
import sqlite_utils
import sqlite3
import sys
import tempfile


def _quote_identifier(name):
    return '"' + name.replace('"', '""') + '"'


def _connect_snapshot(dbpath):
    conn = sqlite3.connect(str(dbpath), timeout=30, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
    except Exception:
        conn.close()
        raise
    return conn


def _table_names(conn):
    return [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]


def _table_metadata(conn, table):
    columns = [
        row[1]
        for row in conn.execute(
            "PRAGMA table_info({})".format(_quote_identifier(table))
        )
    ]
    schema = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()[0]
    return columns, schema


def _dump_table(conn, table, staging, row_callback=None):
    columns, schema = _table_metadata(conn, table)
    tablename = table.replace("/", "")
    filepath = staging / "{}.ndjson".format(tablename)
    metapath = staging / "{}.metadata.json".format(tablename)
    with filepath.open("w", encoding="utf-8") as fp:
        cursor = conn.execute(
            "SELECT * FROM {}".format(_quote_identifier(table))
        )
        for row in cursor:
            fp.write(json.dumps(row, default=repr) + "\n")
            if row_callback is not None:
                row_callback(table, row)
    metapath.write_text(
        json.dumps(
            {
                "name": table,
                "columns": columns,
                "schema": schema,
            },
            indent=4,
        ),
        encoding="utf-8",
    )


def _temporary_link(output, staging):
    fd, candidate = tempfile.mkstemp(
        prefix=".{}.--".format(output.name),
        suffix=".link",
        dir=str(output.parent),
    )
    os.close(fd)
    os.unlink(candidate)
    os.symlink(staging.name, candidate)
    return pathlib.Path(candidate)


def _publish_dump(output, staging):
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.is_symlink():
        link_target = os.readlink(output)
        old_target = (
            pathlib.Path(link_target)
            if os.path.isabs(link_target)
            else output.parent / link_target
        )
        candidate = _temporary_link(output, staging)
        os.replace(candidate, output)
        try:
            if (
                old_target.parent == output.parent
                and old_target.name.startswith(".{}.--".format(output.name))
                and old_target != staging
            ):
                shutil.rmtree(old_target)
        except FileNotFoundError:
            pass
        return

    if output.exists():
        backup = output.parent / ".{}.--backup".format(output.name)
        os.rename(output, backup)
        try:
            candidate = _temporary_link(output, staging)
            os.replace(candidate, output)
        except Exception:
            if not output.exists():
                os.rename(backup, output)
            raise
        shutil.rmtree(backup)
    else:
        candidate = _temporary_link(output, staging)
        os.replace(candidate, output)


def dump_database(
    dbpath, output, tables=None, all_tables=False, exclude=(), row_callback=None
):
    if not tables and not all_tables:
        raise click.ClickException("You must pass --all or specify some tables")
    output = pathlib.Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = pathlib.Path(
        tempfile.mkdtemp(
            prefix=".{}.--".format(output.name),
            suffix=".staging",
            dir=str(output.parent),
        )
    )
    try:
        conn = _connect_snapshot(dbpath)
        export_failed = False
        try:
            if all_tables:
                selected_tables = [
                    table
                    for table in _table_names(conn)
                    if table not in set(exclude)
                ]
            else:
                existing_tables = set(_table_names(conn))
                missing = sorted(set(tables) - existing_tables)
                if missing:
                    raise click.ClickException(
                        "No such table: {}".format(", ".join(missing))
                    )
                selected_tables = sorted(set(tables) - set(exclude))
            for table in selected_tables:
                _dump_table(conn, table, staging, row_callback=row_callback)
            conn.commit()
        except Exception:
            export_failed = True
            raise
        finally:
            if export_failed:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                shutil.rmtree(staging, ignore_errors=True)
            conn.close()
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _publish_dump(output, staging)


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
    dump_database(
        dbpath,
        output,
        tables=tables,
        all_tables=all,
        exclude=exclude,
    )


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
    db = sqlite_utils.Database(dbpath)
    directory = pathlib.Path(directory)
    metadatas = directory.glob("*.metadata.json")
    for metadata in metadatas:
        info = json.loads(metadata.read_text())
        columns = info["columns"]
        schema = info["schema"]
        if db[info["name"]].exists() and replace:
            db[info["name"]].drop()
        try:
            db.execute(schema)
        except sqlite3.OperationalError as ex:
            msg = str(ex)
            if "already exists" in msg:
                msg += "\n\nUse the --replace option to over-write existing tables"
            raise click.ClickException(msg)
        # Now insert the rows
        ndjson = metadata.parent / metadata.stem.replace(".metadata", ".ndjson")
        rows = (
            dict(zip(columns, json.loads(line)))
            for line in ndjson.open()
            if line.strip()
        )
        db[info["name"]].insert_all(rows)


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
    info = json.loads(metadata.read_text())
    columns = info["columns"]
    # Output the rows
    out = sys.stdout if output is None else open(output, "w")
    if array:
        out.write("[")
    first = True
    for line in path.open():
        row = json.loads(line)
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
