"""Streaming, atomic recovery for sqlite-diffable snapshot directories.

The recovery boundary is the final SQLite transaction that swaps every staged
table into its published name. Input files are scanned line by line so a
truncated final JSON record fails before any published table is changed.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Iterator, Optional, Sequence, Union


STAGE_PREFIX = "__sqlite_diffable_stage_"
OLD_PREFIX = "__sqlite_diffable_old_"
STATE_DIR_SUFFIX = ".sqlite-diffable"
LOCK_NAME = "restore.lock"
LATEST_RECEIPT_NAME = "latest.json"
DEFAULT_BATCH_SIZE = 256
DEFAULT_BUSY_TIMEOUT_MS = 30_000
LOCK_RETRY_ATTEMPTS = 16
LOCK_RETRY_BASE_DELAY_SECONDS = 0.005
LOCK_RETRY_MAX_DELAY_SECONDS = 0.2

PathLike = Union[str, os.PathLike]


class RecoveryError(Exception):
    """Base class for recoverable snapshot restore failures."""


class SnapshotFormatError(RecoveryError):
    """The snapshot metadata or row layout does not match the format."""


class SnapshotCorruptError(RecoveryError):
    """A snapshot record, often the truncated final line, cannot be verified."""

    def __init__(
        self,
        table: str,
        path: pathlib.Path,
        line_number: int,
        detail: str,
    ) -> None:
        self.table = table
        self.path = path
        self.line_number = line_number
        super().__init__(
            f"Cannot verify table {table!r} record at {path} line "
            f"{line_number}: {detail}"
        )


class TableAlreadyExistsError(RecoveryError):
    """A published table exists and replacement was not requested."""

    def __init__(self, table: str) -> None:
        self.table = table
        super().__init__(
            f"table {table} already exists\n\n"
            "Use the --replace option to over-write existing tables"
        )


class RecoveryLockError(RecoveryError):
    """Another recovery operation holds the recovery lock."""


@dataclasses.dataclass(frozen=True)
class TableSource:
    name: str
    columns: tuple[str, ...]
    schema: str
    metadata_path: pathlib.Path
    data_path: pathlib.Path


@dataclasses.dataclass(frozen=True)
class TableReceipt:
    name: str
    rows: int
    sha256: str
    data_bytes: int


@dataclasses.dataclass(frozen=True)
class SnapshotVerification:
    status: str
    directory: str
    tables: tuple[TableReceipt, ...]


@dataclasses.dataclass(frozen=True)
class RestoreReceipt:
    status: str
    generation: str
    committed_at: str
    database: str
    directory: str
    receipt_file: str
    journal_mode: str
    batch_size: int
    tables: tuple[TableReceipt, ...]


_CREATE_TABLE_RE = re.compile(
    r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?P<name>"
    r'"(?:[^"]|"")+"'
    r"|\[[^\]]+\]"
    r"|[A-Za-z_][A-Za-z0-9_]*"
    r")\s*\(",
    re.IGNORECASE | re.DOTALL,
)


def quote_identifier(identifier: str) -> str:
    """Return a safely quoted SQLite identifier."""
    return '"' + identifier.replace('"', '""') + '"'


def _is_lock_error(exc: sqlite3.Error) -> bool:
    return isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc).lower()


def _retry_locked(operation, attempts: int = LOCK_RETRY_ATTEMPTS):
    """Retry a short SQLite operation after transient writer contention."""
    for attempt in range(attempts):
        try:
            return operation()
        except sqlite3.OperationalError as exc:
            if not _is_lock_error(exc) or attempt == attempts - 1:
                raise
            delay = min(
                LOCK_RETRY_MAX_DELAY_SECONDS,
                LOCK_RETRY_BASE_DELAY_SECONDS * (2**attempt),
            )
            time.sleep(delay)
    raise RuntimeError("unreachable lock retry state")


def rewrite_create_table(schema: str, new_name: str) -> str:
    """Rewrite the table name in a CREATE TABLE statement.

    The metadata schema is produced by sqlite-utils and uses SQLite quoting.
    Replacing only the first table identifier lets the staged table retain all
    column types, constraints, and table options from the source metadata.
    """
    match = _CREATE_TABLE_RE.match(schema)
    if match is None:
        raise SnapshotFormatError(
            "Metadata schema is not a supported CREATE TABLE statement"
        )
    return (
        schema[: match.start("name")]
        + quote_identifier(new_name)
        + schema[match.end("name") :]
    )


def discover_snapshot_sources(directory: PathLike) -> list[TableSource]:
    """Discover and validate the table pairs in a snapshot directory."""
    snapshot_dir = pathlib.Path(os.fspath(directory))
    if not snapshot_dir.is_dir():
        raise SnapshotFormatError(
            f"Snapshot directory does not exist or is not a directory: {snapshot_dir}"
        )

    metadata_paths = sorted(
        snapshot_dir.glob("*.metadata.json"), key=lambda path: path.name
    )
    if not metadata_paths:
        raise SnapshotFormatError(
            f"No *.metadata.json files found in snapshot directory: {snapshot_dir}"
        )

    sources: list[TableSource] = []
    seen_names: set[str] = set()
    for metadata_path in metadata_paths:
        try:
            info = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SnapshotFormatError(
                f"Cannot read metadata file {metadata_path}: {exc}"
            ) from exc

        if not isinstance(info, dict):
            raise SnapshotFormatError(
                f"Metadata in {metadata_path} is not a JSON object"
            )

        name = info.get("name")
        columns = info.get("columns")
        schema = info.get("schema")
        if not isinstance(name, str) or not name:
            raise SnapshotFormatError(f"Metadata in {metadata_path} lacks a valid name")
        if name in seen_names:
            raise SnapshotFormatError(f"Duplicate table metadata for {name!r}")
        if not isinstance(columns, list) or not all(
            isinstance(column, str) and column for column in columns
        ):
            raise SnapshotFormatError(
                f"Metadata for {name!r} lacks a valid columns array"
            )
        if not isinstance(schema, str) or not schema.strip():
            raise SnapshotFormatError(f"Metadata for {name!r} lacks a schema")

        data_filename = metadata_path.name[: -len(".metadata.json")] + ".ndjson"
        data_path = metadata_path.parent / data_filename
        if not data_path.is_file():
            raise SnapshotFormatError(
                f"Missing NDJSON data file for table {name!r}: {data_path}"
            )

        rewrite_create_table(schema, f"{STAGE_PREFIX}validation")

        seen_names.add(name)
        sources.append(
            TableSource(
                name=name,
                columns=tuple(columns),
                schema=schema,
                metadata_path=metadata_path,
                data_path=data_path,
            )
        )

    return sources


def _iter_ndjson_rows(
    source: TableSource,
) -> Iterator[tuple[list[Any], bytes]]:
    """Yield decoded rows and raw lines without loading the whole file."""
    line_number = 0
    with source.data_path.open("rb") as data_file:
        for raw_line in data_file:
            line_number += 1
            if not raw_line.strip():
                continue
            try:
                row = json.loads(raw_line)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise SnapshotCorruptError(
                    source.name,
                    source.data_path,
                    line_number,
                    str(exc),
                ) from exc

            if not isinstance(row, list):
                raise SnapshotFormatError(
                    f"Record at {source.data_path} line {line_number} "
                    "is not a JSON array"
                )
            if len(row) != len(source.columns):
                raise SnapshotFormatError(
                    f"Record at {source.data_path} line {line_number} has "
                    f"{len(row)} values but metadata defines "
                    f"{len(source.columns)} columns"
                )
            yield row, raw_line


def _normalize_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool, bytes)):
        return value
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    raise SnapshotFormatError(
        f"Unsupported JSON value type {type(value).__name__} in snapshot row"
    )


def scan_snapshot(directory: PathLike) -> SnapshotVerification:
    """Validate every snapshot record and calculate streaming receipts."""
    sources = discover_snapshot_sources(directory)
    receipts: list[TableReceipt] = []
    for source in sources:
        row_count = 0
        byte_count = 0
        digest = hashlib.sha256()
        for _row, raw_line in _iter_ndjson_rows(source):
            row_count += 1
            byte_count += len(raw_line)
            digest.update(raw_line)
        receipts.append(
            TableReceipt(
                name=source.name,
                rows=row_count,
                sha256=digest.hexdigest(),
                data_bytes=byte_count,
            )
        )
    return SnapshotVerification(
        status="verified",
        directory=str(pathlib.Path(os.fspath(directory))),
        tables=tuple(receipts),
    )


def _state_directory(db_path: pathlib.Path) -> pathlib.Path:
    return db_path.parent / f"{db_path.name}{STATE_DIR_SUFFIX}"


@contextlib.contextmanager
def _recovery_lock(state_dir: pathlib.Path) -> Iterator[None]:
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / LOCK_NAME
    lock_file = lock_path.open("a+", encoding="utf-8")
    try:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RecoveryLockError(
                f"Another snapshot restore is active for state directory {state_dir}"
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    finally:
        lock_file.close()


def _atomic_write_json(path: pathlib.Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    data = (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    fd = os.open(temporary_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as temporary_file:
            temporary_file.write(data)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # The rename is atomic even if directory fsync is unavailable.
            pass
    except BaseException:
        with contextlib.suppress(OSError):
            temporary_path.unlink()
        raise


def _drop_table_if_exists(conn: sqlite3.Connection, table_name: str) -> None:
    _retry_locked(
        lambda: conn.execute(f"DROP TABLE IF EXISTS {quote_identifier(table_name)}")
    )


def _drop_stale_stage_tables(conn: sqlite3.Connection) -> None:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    for (table_name,) in rows:
        if isinstance(table_name, str) and table_name.startswith(STAGE_PREFIX):
            _drop_table_if_exists(conn, table_name)


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table_name,),
        ).fetchone()
        is not None
    )


def _load_table_into_stage(
    conn: sqlite3.Connection,
    source: TableSource,
    stage_name: str,
    batch_size: int,
) -> TableReceipt:
    _retry_locked(lambda: conn.execute(rewrite_create_table(source.schema, stage_name)))

    column_sql = ", ".join(quote_identifier(column) for column in source.columns)
    placeholder_sql = ", ".join("?" for _ in source.columns)
    insert_sql = (
        f"INSERT INTO {quote_identifier(stage_name)} "
        f"({column_sql}) VALUES ({placeholder_sql})"
    )

    row_count = 0
    byte_count = 0
    digest = hashlib.sha256()
    batch: list[tuple[Any, ...]] = []

    def flush_batch() -> None:
        nonlocal row_count
        if not batch:
            return
        for attempt in range(LOCK_RETRY_ATTEMPTS):
            try:
                conn.execute("BEGIN")
                conn.executemany(insert_sql, batch)
                conn.execute("COMMIT")
                break
            except sqlite3.OperationalError as exc:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                if not _is_lock_error(exc) or attempt == LOCK_RETRY_ATTEMPTS - 1:
                    raise
                delay = min(
                    LOCK_RETRY_MAX_DELAY_SECONDS,
                    LOCK_RETRY_BASE_DELAY_SECONDS * (2**attempt),
                )
                time.sleep(delay)
        row_count += len(batch)
        batch.clear()

    try:
        for row, raw_line in _iter_ndjson_rows(source):
            digest.update(raw_line)
            byte_count += len(raw_line)
            batch.append(tuple(_normalize_value(value) for value in row))
            if len(batch) >= batch_size:
                flush_batch()
        flush_batch()
    except BaseException:
        _drop_table_if_exists(conn, stage_name)
        raise

    actual_count = conn.execute(
        f"SELECT COUNT(*) FROM {quote_identifier(stage_name)}"
    ).fetchone()[0]
    if actual_count != row_count:
        raise RecoveryError(
            f"Staged row count for {source.name!r} is {actual_count}, "
            f"expected {row_count}"
        )

    return TableReceipt(
        name=source.name,
        rows=row_count,
        sha256=digest.hexdigest(),
        data_bytes=byte_count,
    )


def _publish_table_swap(
    conn: sqlite3.Connection,
    generation: str,
    prepared: Sequence[tuple[TableSource, str, TableReceipt]],
) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        for index, (source, stage_name, _receipt) in enumerate(prepared):
            canonical_name = quote_identifier(source.name)
            previous_name = f"{OLD_PREFIX}{generation}_{index}"
            if _table_exists(conn, source.name):
                conn.execute(
                    f"ALTER TABLE {canonical_name} RENAME TO "
                    f"{quote_identifier(previous_name)}"
                )
            conn.execute(
                f"ALTER TABLE {quote_identifier(stage_name)} RENAME TO {canonical_name}"
            )
        conn.execute("COMMIT")
    except BaseException:
        with contextlib.suppress(sqlite3.Error):
            conn.execute("ROLLBACK")
        raise


def restore_snapshot(
    dbpath: PathLike,
    directory: PathLike,
    *,
    replace: bool = False,
    batch_size: int = DEFAULT_BATCH_SIZE,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    receipt_path: Optional[PathLike] = None,
) -> RestoreReceipt:
    """Load all snapshot tables and publish them as one atomic generation.

    A corrupt or incomplete input raises before the final swap transaction.
    Existing published tables remain available to old read transactions through
    their previous-generation shadow names.
    """
    if batch_size < 1:
        raise RecoveryError("batch_size must be at least 1")
    if busy_timeout_ms < 0:
        raise RecoveryError("busy_timeout_ms must be non-negative")

    sources = discover_snapshot_sources(directory)
    db_path = pathlib.Path(os.fspath(dbpath))
    state_dir = _state_directory(db_path)

    with _recovery_lock(state_dir):
        # A short per-call busy wait lets the bounded application retry loop
        # yield and avoid starvation by an uninterrupted writer workload.
        lock_wait_ms = min(int(busy_timeout_ms), 1_000)
        conn = sqlite3.connect(
            str(db_path),
            timeout=max(1, lock_wait_ms) / 1000.0,
            isolation_level=None,
        )
        try:
            conn.execute(f"PRAGMA busy_timeout = {lock_wait_ms}")

            # WAL lets the final schema swap commit while an older read
            # transaction is still scanning the previous generation. The mode
            # switch is best effort on a legacy database already locked.
            journal_mode = "delete"
            try:
                conn.execute("PRAGMA busy_timeout = 0")
                mode_row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
                if mode_row and str(mode_row[0]).lower() == "wal":
                    journal_mode = "wal"
            except sqlite3.OperationalError:
                journal_mode = "delete"
            finally:
                conn.execute(f"PRAGMA busy_timeout = {lock_wait_ms}")

            with contextlib.suppress(sqlite3.Error):
                conn.execute("PRAGMA synchronous = NORMAL")

            _drop_stale_stage_tables(conn)

            if not replace:
                for source in sources:
                    if _table_exists(conn, source.name):
                        raise TableAlreadyExistsError(source.name)

            generation = uuid.uuid4().hex
            prepared: list[tuple[TableSource, str, TableReceipt]] = []
            try:
                for index, source in enumerate(sources):
                    stage_name = f"{STAGE_PREFIX}{generation}_{index}"
                    receipt = _load_table_into_stage(
                        conn, source, stage_name, batch_size
                    )
                    prepared.append((source, stage_name, receipt))

                for publish_attempt in range(LOCK_RETRY_ATTEMPTS):
                    try:
                        _publish_table_swap(conn, generation, prepared)
                        break
                    except sqlite3.OperationalError as exc:
                        if (
                            not _is_lock_error(exc)
                            or publish_attempt == LOCK_RETRY_ATTEMPTS - 1
                        ):
                            raise
                        delay = min(
                            LOCK_RETRY_MAX_DELAY_SECONDS,
                            LOCK_RETRY_BASE_DELAY_SECONDS * (2**publish_attempt),
                        )
                        time.sleep(delay)
            except BaseException:
                for _source, stage_name, _receipt in prepared:
                    _drop_table_if_exists(conn, stage_name)
                raise

            committed_at = datetime.now(timezone.utc).isoformat()
            latest_receipt_path = state_dir / LATEST_RECEIPT_NAME
            primary_receipt_path = (
                pathlib.Path(os.fspath(receipt_path))
                if receipt_path is not None
                else latest_receipt_path
            )
            receipt = RestoreReceipt(
                status="complete",
                generation=generation,
                committed_at=committed_at,
                database=str(db_path),
                directory=str(pathlib.Path(os.fspath(directory))),
                receipt_file=str(primary_receipt_path),
                journal_mode=journal_mode,
                batch_size=batch_size,
                tables=tuple(receipt for _source, _stage, receipt in prepared),
            )

            receipt_payload = dataclasses.asdict(receipt)
            _atomic_write_json(latest_receipt_path, receipt_payload)
            history_path = state_dir / "receipts" / f"{generation}.json"
            _atomic_write_json(history_path, receipt_payload)
            if primary_receipt_path != latest_receipt_path:
                _atomic_write_json(primary_receipt_path, receipt_payload)

            return receipt
        finally:
            conn.close()
