import copy
import dataclasses
import json
import pathlib
import sqlite3
import sys

import click
import sqlite_utils

from .recovery import RecoveryError, restore_snapshot, scan_snapshot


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
@click.option(
    "--batch-size",
    type=click.IntRange(1, 100000),
    default=256,
    show_default=True,
    help="Number of rows in each staged insert batch",
)
@click.option(
    "--receipt",
    type=click.Path(file_okay=True, dir_okay=False, allow_dash=False),
    default=None,
    help="Write the JSON completion receipt to this path",
)
def load(dbpath, directory, replace, batch_size, receipt):
    """
    Load flat files from a directory into a SQLite database

    Usage:

        sqlite-diffable load my.db dump-location/

    All tables are staged and published in one atomic generation. A corrupt
    tail record prevents the swap and leaves the previously published tables
    unchanged.
    """
    _run_restore(
        dbpath,
        directory,
        replace=replace,
        batch_size=batch_size,
        receipt=receipt,
    )


def _run_restore(dbpath, directory, replace, batch_size, receipt):
    try:
        result = restore_snapshot(
            dbpath,
            directory,
            replace=replace,
            batch_size=batch_size,
            receipt_path=receipt,
        )
    except RecoveryError as exc:
        raise click.ClickException(str(exc)) from exc
    except sqlite3.Error as exc:
        raise click.ClickException(f"SQLite restore failed: {exc}") from exc
    except OSError as exc:
        raise click.ClickException(f"Restore could not access files: {exc}") from exc
    click.echo(
        json.dumps(
            dataclasses.asdict(result),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )


@cli.command(name="restore")
@click.argument(
    "dbpath",
    type=click.Path(file_okay=True, allow_dash=False, dir_okay=False),
    required=True,
)
@click.argument(
    "directory",
    type=click.Path(file_okay=False, dir_okay=True),
    required=True,
)
@click.option(
    "--replace/--no-replace",
    default=True,
    help="Atomically replace the tables named by the snapshot",
)
@click.option(
    "--batch-size",
    type=click.IntRange(1, 100000),
    default=256,
    show_default=True,
    help="Number of rows in each staged insert batch",
)
@click.option(
    "--receipt",
    type=click.Path(file_okay=True, dir_okay=False, allow_dash=False),
    default=None,
    help="Write the JSON completion receipt to this path",
)
def restore_command(dbpath, directory, replace, batch_size, receipt):
    """Atomically recover all tables from a diffable snapshot directory."""
    _run_restore(
        dbpath,
        directory,
        replace=replace,
        batch_size=batch_size,
        receipt=receipt,
    )


recover_command = copy.copy(cli.commands["restore"])
recover_command.name = "recover"
cli.add_command(recover_command)


@cli.command(name="verify")
@click.argument(
    "directory",
    type=click.Path(file_okay=False, dir_okay=True),
    required=True,
)
def verify_snapshot_command(directory):
    """Validate all snapshot records, including the final tail record."""
    try:
        result = scan_snapshot(directory)
    except RecoveryError as exc:
        raise click.ClickException(str(exc)) from exc
    except OSError as exc:
        raise click.ClickException(f"Snapshot verification failed: {exc}") from exc
    click.echo(
        json.dumps(
            dataclasses.asdict(result),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )


verify_snapshot_command_alias = copy.copy(cli.commands["verify"])
verify_snapshot_command_alias.name = "verify-snapshot"
cli.add_command(verify_snapshot_command_alias)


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
