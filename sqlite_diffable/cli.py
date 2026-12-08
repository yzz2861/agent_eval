import click
import hashlib
import json
import os
import pathlib
import shutil
import sqlite_utils
import sqlite3
import sys
import tempfile


VERSIONS_DIRNAME = "versions"
MANIFEST_FILENAME = "manifest.json"
STATE_FILENAME = "state.json"
BLOB_DIRNAME = "blobs"
STORAGE_SUFFIX = ".storage"


def _resolve_directory(path):
    path = pathlib.Path(path)
    return path.resolve() if path.is_symlink() else path


def _json_write(path, value):
    path.write_text(json.dumps(value, indent=4), encoding="utf-8")


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _replace_file(source, destination):
    try:
        os.replace(source, destination)
    except OSError:
        if destination.exists():
            destination.unlink()
        os.replace(source, destination)


def _blob_path(storage_root, digest):
    return (
        storage_root
        / BLOB_DIRNAME
        / digest[:2]
        / digest[2:4]
        / digest[4:6]
        / digest
    )


def _store_existing_blob(storage_root, source):
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    destination = _blob_path(storage_root, digest)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        os.link(source, destination)
    return destination, digest


def _cleanup_temporary_blobs(storage_root):
    for temporary_path in (storage_root / BLOB_DIRNAME).rglob(".blob-*"):
        temporary_path.unlink(missing_ok=True)


def _store_payload(storage_root, payload):
    digest_value = hashlib.sha256(payload).hexdigest()
    blob_path = _blob_path(storage_root, digest_value)
    if blob_path.is_file():
        return blob_path, digest_value
    blob_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".blob-", dir=storage_root / BLOB_DIRNAME
    )
    os.close(descriptor)
    temporary_path = pathlib.Path(temporary_name)
    try:
        temporary_path.write_bytes(payload)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise
    _replace_file(temporary_path, blob_path)
    _sync_directory(blob_path.parent)
    return blob_path, digest_value


def _version_id(path):
    name = path.name
    if len(name) != 20 or not name.isdigit():
        return None
    return int(name)


def _version_manifest(version_path):
    manifest_path = version_path / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return None
    try:
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _manifest_complete(manifest):
    if not isinstance(manifest, dict) or not isinstance(
        manifest.get("tables"), list
    ):
        return False
    for table in manifest["tables"]:
        if not isinstance(table, dict):
            return False
        for key in ("name", "metadata", "data", "metadata_sha256", "data_sha256"):
            if not isinstance(table.get(key), str):
                return False
    return True


def _initialize_output(output):
    output = pathlib.Path(output)
    storage_root = output.parent / (output.name + STORAGE_SUFFIX)
    versions_path = storage_root / VERSIONS_DIRNAME
    if versions_path.is_dir():
        return output, storage_root, versions_path, False
    if not output.exists():
        storage_root.mkdir(parents=True, exist_ok=True)
        versions_path.mkdir()
        return output, storage_root, versions_path, False
    if not output.is_dir():
        raise click.ClickException("Output path is not a directory")
    if not any(output.iterdir()):
        output.rmdir()
        storage_root.mkdir(parents=True, exist_ok=True)
        versions_path.mkdir()
        return output, storage_root, versions_path, False

    metadata_paths = list(output.glob("*.metadata.json"))
    if not metadata_paths:
        raise click.ClickException(
            "Refusing to publish into a non-empty directory without a manifest"
        )
    legacy_path = output.parent / ".{}.legacy-{}".format(output.name, os.getpid())
    output.rename(legacy_path)
    storage_root.mkdir(parents=True, exist_ok=True)
    versions_path.mkdir()
    (storage_root / BLOB_DIRNAME).mkdir()
    version_path = versions_path / str(0).zfill(20)
    version_path.mkdir()
    legacy_files = sorted(legacy_path.iterdir())
    for source in legacy_files:
        os.link(source, version_path / source.name)
    tables = []
    for metadata_path in sorted(version_path.glob("*.metadata.json")):
        info = json.loads(metadata_path.read_text(encoding="utf-8"))
        data_path = version_path / (
            metadata_path.name[: -len(".metadata.json")] + ".ndjson"
        )
        metadata_blob, metadata_digest = _store_existing_blob(
            storage_root, metadata_path
        )
        data_blob, data_digest = _store_existing_blob(storage_root, data_path)
        metadata_path.unlink()
        data_path.unlink()
        metadata_path.symlink_to(
            os.path.relpath(metadata_blob, metadata_path.parent)
        )
        data_path.symlink_to(os.path.relpath(data_blob, data_path.parent))
        tables.append(
            {
                "name": info["name"],
                "metadata": metadata_path.name,
                "data": data_path.name,
                "metadata_sha256": metadata_digest,
                "data_sha256": data_digest,
            }
        )
    manifest = {"version": 0, "tables": tables}
    _json_write(version_path / MANIFEST_FILENAME, manifest)
    _json_write(version_path / STATE_FILENAME, {"state": "published"})
    temporary_link = output.parent / ".{}.link-{}".format(output.name, os.getpid())
    temporary_link.symlink_to(
        os.path.relpath(version_path, temporary_link.parent)
    )
    temporary_link.replace(output)
    shutil.rmtree(legacy_path)
    return output, storage_root, versions_path, True


def _next_version_path(versions_path):
    version_ids = [
        version_id
        for path in versions_path.iterdir()
        if path.is_dir() and (version_id := _version_id(path)) is not None
    ]
    next_id = (max(version_ids) + 1) if version_ids else 0
    return versions_path / str(next_id).zfill(20)


def _current_version_path(output):
    if not output.is_symlink():
        return None
    target = pathlib.Path(os.readlink(output))
    return target if target.is_absolute() else output.parent / target


def _publish_version(output, version_path):
    temporary_link = output.parent / ".{}.link-{}".format(output.name, os.getpid())
    if temporary_link.exists() or temporary_link.is_symlink():
        temporary_link.unlink()
    temporary_link.symlink_to(
        os.path.relpath(version_path, temporary_link.parent)
    )
    temporary_link.replace(output)
    _sync_directory(output.parent)
    state_path = version_path / STATE_FILENAME
    _json_write(state_path, {"state": "published"})
    _sync_directory(version_path)


def _verify_manifest(version_path, manifest):
    for table in manifest["tables"]:
        pairs = (
            (table["metadata"], table["metadata_sha256"]),
            (table["data"], table["data_sha256"]),
        )
        for filename, expected_digest in pairs:
            path = version_path / filename
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != expected_digest:
                raise click.ClickException("Export manifest checksum mismatch")


def _recover_or_prepare(output, versions_path):
    current_path = _current_version_path(output)
    version_paths = sorted(
        path for path in versions_path.iterdir() if path.is_dir()
    )
    for version_path in version_paths:
        if (
            current_path is not None
            and version_path.resolve() == current_path.resolve()
        ):
            continue
        manifest = _version_manifest(version_path)
        if not manifest or not _manifest_complete(manifest):
            continue
        state_path = version_path / STATE_FILENAME
        if not state_path.is_file():
            continue
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = {}
        if state.get("state") != "staged":
            continue
        _verify_manifest(version_path, manifest)
        _publish_version(output, version_path)
        return version_path, manifest, True
    preparing_path = None
    for version_path in version_paths:
        state_path = version_path / STATE_FILENAME
        if not state_path.is_file():
            continue
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = {}
        if state.get("state") == "preparing":
            preparing_path = version_path
            break
    if preparing_path is None:
        version_path = _next_version_path(versions_path)
        version_path.mkdir()
    else:
        version_path = preparing_path
    _json_write(version_path / STATE_FILENAME, {"state": "preparing"})
    current_manifest = None
    if current_path is not None:
        current_manifest = _version_manifest(current_path)
    return version_path, current_manifest, False


def _dump_table(
    conn, table, version_path, storage_root, previous_manifest, row_hook=None
):
    tablename = table.replace("/", "")
    metadata_filename = "{}.metadata.json".format(tablename)
    data_filename = "{}.ndjson".format(tablename)
    metadata_link = version_path / metadata_filename
    data_link = version_path / data_filename
    if metadata_link.exists() or data_link.exists():
        raise click.ClickException(
            "Table file names collide after path sanitization: {}".format(table)
        )
    metadata_value = {
        "name": table,
        "columns": [column.name for column in conn[table].columns],
        "schema": conn[table].schema,
    }

    metadata_payload = json.dumps(metadata_value, indent=4).encode("utf-8")
    metadata_blob, metadata_digest = _store_payload(
        storage_root, metadata_payload
    )
    previous_entry = None
    if previous_manifest:
        previous_entry = next(
            (
                entry
                for entry in previous_manifest["tables"]
                if entry["name"] == table
            ),
            None,
        )
    if previous_entry:
        previous_blob = _blob_path(storage_root, previous_entry["data_sha256"])
        if previous_blob.is_file():
            unchanged = True
            with previous_blob.open("rb") as previous_fp:
                for row_number, row in enumerate(conn[table].rows, start=1):
                    payload = (
                        json.dumps(list(row.values()), default=repr) + "\n"
                    ).encode("utf-8")
                    if previous_fp.readline() != payload:
                        unchanged = False
                        break
                    if row_hook is not None:
                        row_hook(table, int(row_number))
                if unchanged and previous_fp.readline():
                    unchanged = False
            if unchanged:
                data_blob = previous_blob
                data_digest_value = previous_entry["data_sha256"]
                os.symlink(
                    os.path.relpath(metadata_blob, metadata_link.parent),
                    metadata_link,
                )
                os.symlink(
                    os.path.relpath(data_blob, data_link.parent), data_link
                )
                return {
                    "name": table,
                    "metadata": metadata_filename,
                    "data": data_filename,
                    "metadata_sha256": metadata_digest,
                    "data_sha256": data_digest_value,
                }

    temporary_data = version_path / ".{}.data.tmp".format(tablename)
    progress_path = version_path / ".{}.progress.json".format(tablename)
    progress = {"rows": 0, "bytes": 0}
    if progress_path.is_file() and temporary_data.is_file():
        saved_progress = json.loads(progress_path.read_text(encoding="utf-8"))
        completed_rows = saved_progress["rows"]
        valid_progress = True
        with temporary_data.open("rb") as temporary_fp:
            for row_number, row in enumerate(conn[table].rows, start=1):
                if row_number > completed_rows:
                    break
                payload = (
                    json.dumps(list(row.values()), default=repr) + "\n"
                ).encode("utf-8")
                if temporary_fp.readline() != payload:
                    valid_progress = False
                    break
            else:
                valid_progress = completed_rows == 0
            if valid_progress:
                valid_progress = (
                    temporary_fp.tell() == temporary_data.stat().st_size
                    and temporary_data.stat().st_size == saved_progress["bytes"]
                )
        if valid_progress:
            progress = saved_progress
        else:
            temporary_data.unlink()
    data_digest = hashlib.sha256()
    if temporary_data.is_file():
        data_digest.update(temporary_data.read_bytes())
    completed_rows = progress["rows"]
    with temporary_data.open("ab") as data_fp:
        for row_number, row in enumerate(conn[table].rows, start=1):
            if row_number <= completed_rows:
                continue
            payload = (
                json.dumps(list(row.values()), default=repr) + "\n"
            ).encode("utf-8")
            data_fp.write(payload)
            data_fp.flush()
            os.fsync(data_fp.fileno())
            data_digest.update(payload)
            progress["rows"] = row_number
            progress["bytes"] = data_fp.tell()
            _json_write(progress_path, progress)
            if row_hook is not None:
                row_hook(table, int(row_number))
    data_digest_value = data_digest.hexdigest()
    os.symlink(
        os.path.relpath(metadata_blob, metadata_link.parent), metadata_link
    )
    data_blob = _blob_path(storage_root, data_digest_value)
    data_blob.parent.mkdir(parents=True, exist_ok=True)
    if data_blob.exists():
        temporary_data.unlink()
    else:
        os.link(temporary_data, data_blob)
        temporary_data.unlink()
    _sync_directory(data_blob.parent)
    os.symlink(os.path.relpath(data_blob, data_link.parent), data_link)
    progress_path.unlink()
    return {
        "name": table,
        "metadata": metadata_filename,
        "data": data_filename,
        "metadata_sha256": metadata_digest,
        "data_sha256": data_digest_value,
    }


def _dump_database(
    dbpath,
    output,
    tables,
    all_tables,
    exclude,
    row_hook=None,
    fail_after_rows=0,
    fail_table=None,
):
    if not tables and not all_tables:
        raise click.ClickException("You must pass --all or specify some tables")
    output = pathlib.Path(output)
    conn = sqlite_utils.Database(dbpath)
    if all_tables:
        tables = set(conn.table_names()) - set(exclude)
    else:
        tables = set(tables) - set(exclude)
    output, storage_root, versions_path, migrated = _initialize_output(output)
    (storage_root / BLOB_DIRNAME).mkdir(exist_ok=True)
    if migrated:
        return output
    _cleanup_temporary_blobs(storage_root)
    version_path, previous_manifest, recovered = _recover_or_prepare(
        output, versions_path
    )
    if recovered:
        return version_path

    def interrupting_hook(table_name, row_number):
        if row_hook is not None:
            row_hook(table_name, row_number)
        if (
            fail_after_rows
            and (fail_table is None or fail_table == table_name)
            and row_number >= fail_after_rows
        ):
            raise RuntimeError("Simulated storage connection failure")

    previous_isolation = conn.conn.isolation_level
    conn.conn.isolation_level = None
    try:
        conn.conn.execute("BEGIN DEFERRED")
        try:
            manifest_tables = [
                _dump_table(
                    conn,
                    table,
                    version_path,
                    storage_root,
                    previous_manifest,
                    interrupting_hook,
                )
                for table in sorted(tables)
            ]
        finally:
            if conn.conn.in_transaction:
                conn.conn.execute("ROLLBACK")
    finally:
        conn.conn.isolation_level = previous_isolation
    manifest = {
        "version": _version_id(version_path),
        "tables": manifest_tables,
    }
    _json_write(version_path / MANIFEST_FILENAME, manifest)
    _sync_directory(version_path)
    _json_write(version_path / STATE_FILENAME, {"state": "staged"})
    _sync_directory(version_path)
    _publish_version(output, version_path)
    return version_path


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
    _dump_database(dbpath, output, tables, all, exclude)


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
    directory = _resolve_directory(directory)
    manifest_path = directory / MANIFEST_FILENAME
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        metadatas = [
            directory / table["metadata"] for table in manifest["tables"]
        ]
    else:
        metadatas = sorted(directory.glob("*.metadata.json"))
    for metadata in metadatas:
        info = json.loads(metadata.read_text())
        columns = info["columns"]
        schema = info["schema"]
        if db[info["name"]].exists and replace:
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
    if path.is_symlink():
        path = path.resolve()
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
