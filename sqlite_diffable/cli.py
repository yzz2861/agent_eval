import click
import json
import pathlib
import sqlite_utils
import sqlite3
import sys

from .migration import (
    MISSING,
    MigrationError,
    connect_database,
    load_table_receipts,
    migrate_database,
    migrate_snapshot_directory,
    migration_status,
    recover_migration,
    verify_receipts,
    verify_snapshot_directory,
)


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
    conn = sqlite_utils.Database(dbpath)
    if all:
        tables = set(conn.table_names()) - set(exclude)
    else:
        tables = set(tables) - set(exclude)
    for table in tables:
        tablename = table.replace("/", "")
        filepath = output / "{}.ndjson".format(tablename)
        metapath = output / "{}.metadata.json".format(tablename)
        # Dump rows to filepath
        with filepath.open("w") as fp:
            for row in conn[table].rows:
                fp.write(json.dumps(list(row.values()), default=repr) + "\n")
            fp.close()
        # Dump out metadata
        metapath.open("w").write(
            json.dumps(
                {
                    "name": table,
                    "columns": [c.name for c in conn[table].columns],
                    "schema": conn[table].schema,
                },
                indent=4,
            )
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


@cli.command(name="migrate")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.option("--table", required=True, help="Table receiving the added column")
@click.option("--column", required=True, help="New column name")
@click.option("--type", "column_type", default="TEXT", show_default=True)
@click.option(
    "--default",
    "default_value",
    default=None,
    help="String default for existing rows (use --default-json for other types)",
)
@click.option(
    "--default-json",
    "default_json",
    default=None,
    help='JSON default, such as 0, true, null, or "normal"',
)
@click.option("--not-null", is_flag=True, help="Add a NOT NULL column")
@click.option(
    "--preserve",
    multiple=True,
    default=("manifest",),
    show_default=True,
    help="Unchanged tables to fingerprint and verify",
)
@click.option(
    "--receipt",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
    help="Write the JSON migration receipt to this path",
)
@click.option(
    "--measure-wal", is_flag=True, help="Include WAL frame metrics in the receipt"
)
def migrate_command(
    dbpath,
    table,
    column,
    column_type,
    default_value,
    default_json,
    not_null,
    preserve,
    receipt,
    measure_wal,
):
    """Add one column with ALTER TABLE without rewriting preserved tables."""
    if default_json is not None:
        try:
            default = json.loads(default_json)
        except json.JSONDecodeError as exc:
            raise click.ClickException(f"Invalid --default-json: {exc}") from exc
    elif default_value is not None:
        default = default_value
    else:
        default = MISSING
    try:
        result = migrate_database(
            dbpath,
            table,
            column,
            column_type=column_type,
            default=default,
            not_null=not_null,
            preserve_tables=preserve,
            receipt_path=receipt,
            measure_wal=measure_wal,
        )
    except MigrationError as exc:
        raise click.ClickException(str(exc)) from exc
    except sqlite3.Error as exc:
        raise click.ClickException(f"SQLite migration failed: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(f"Migration could not access files: {exc}") from exc
    click.echo(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
    )


@cli.command(name="migration-status")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.option("--table", default=None)
@click.option("--column", default=None)
def migration_status_command(dbpath, table, column):
    """Show persisted migration plans and the current column state."""
    try:
        payload = migration_status(dbpath, table, column)
    except MigrationError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


@cli.command(name="recover-migration")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.option("--table", default=None)
@click.option("--column", default=None)
def recover_migration_command(dbpath, table, column):
    """Resume a planned additive migration after the process was interrupted."""
    try:
        result = recover_migration(dbpath, table, column)
    except MigrationError as exc:
        raise click.ClickException(str(exc)) from exc
    except sqlite3.Error as exc:
        raise click.ClickException(f"SQLite recovery failed: {exc}") from exc
    click.echo(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
    )


@cli.command(name="verify-snapshot")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.argument(
    "directory",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    required=True,
)
def verify_snapshot_command(dbpath, directory):
    """Verify every metadata/NDJSON table against a SQLite database."""
    try:
        report = verify_snapshot_directory(dbpath, directory)
    except MigrationError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
    )
    if not report.ok:
        raise click.ClickException("Snapshot verification failed")


@cli.command(name="verify-receipt")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.argument(
    "receipt",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
def verify_receipt_command(dbpath, receipt):
    """Verify saved row-level receipts after reopening a database."""
    try:
        receipts = load_table_receipts(receipt)
        connection = connect_database(dbpath, read_only=True)
        try:
            report = verify_receipts(connection, receipts)
        finally:
            connection.close()
    except (MigrationError, OSError, json.JSONDecodeError, sqlite3.Error) as exc:
        raise click.ClickException(f"Receipt verification failed: {exc}") from exc
    click.echo(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
    )
    if not report.ok:
        raise click.ClickException("Row-level receipt verification failed")


@cli.command(name="migrate-snapshot")
@click.argument(
    "dbpath",
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    required=True,
)
@click.argument(
    "directory",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    required=True,
)
@click.option(
    "--receipt",
    type=click.Path(file_okay=True, dir_okay=False),
    default=None,
)
def migrate_snapshot_command(dbpath, directory, receipt):
    """Apply one additive column described by a diffable snapshot directory."""
    try:
        payload = migrate_snapshot_directory(dbpath, directory, receipt_path=receipt)
    except MigrationError as exc:
        raise click.ClickException(str(exc)) from exc
    except sqlite3.Error as exc:
        raise click.ClickException(f"SQLite snapshot migration failed: {exc}") from exc
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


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
