"""Explicit grouped backup snapshots for aiosqlite.

A grouped backup captures several SQLite schemas that form one archiving
unit -- typically main (for example an exhibition outline) together with
one or more ATTACHed databases (for example assets holding image
metadata) -- as a single versioned snapshot bundle handed to audit.

The functional entry point is backup_group; verify_snapshot and
receive_snapshot check and open the replica bundle on the receiving
side. Every run persists an explicit group state. A run that fails
midway leaves a recognizable failed state (with the phase and schema
that failed); the next successful run publishes a complete group and
replaces that state.

Consistency across schemas is established with a short boundary
transaction on the source connection: the transaction pins a read
snapshot and holds shared locks on every schema while the per-schema
SQLite online backups run, so a concurrent cross-database write can
commit either fully before the boundary or fully after it, never across
the two replica copies. Callers may also inject a write transaction at
the export boundary through the boundary hook; the hook runs before the
boundary lock is taken, so its committed group writes are included in
the snapshot.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import os
import re
import shutil
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Union

from .core import Connection, connect

LOG = logging.getLogger("aiosqlite.group_backup")

FORMAT_NAME = "aiosqlite.group-snapshot"
FORMAT_VERSION = 1

STATE_FILENAME = "group-state.json"
MANIFEST_FILENAME = "manifest.json"

STATUS_IN_PROGRESS = "in_progress"
STATUS_COMPLETE = "complete"
STATUS_FAILED = "failed"

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

BoundaryHook = Callable[["BoundaryContext"], Any]


class GroupBackupError(Exception):
    """Base class for errors while creating or verifying a backup group."""


class GroupBackupFailed(GroupBackupError):
    """The grouped backup did not complete; a failed group state was recorded."""

    def __init__(self, message: str, *, state: Optional[GroupState] = None) -> None:
        super().__init__(message)
        self.state = state


class CrossReferenceError(GroupBackupError):
    """Declared cross-database references do not hold on the replica."""

    def __init__(self, message: str, report: VerificationReport) -> None:
        super().__init__(message)
        self.report = report


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _quote_identifier(identifier: str) -> str:
    """Quote and validate a SQLite identifier (schema, table, or column)."""
    if not isinstance(identifier, str) or not _IDENTIFIER_RE.match(identifier):
        raise GroupBackupError(f"invalid SQL identifier: {identifier!r}")
    return '"' + identifier.replace('"', '""') + '"'


def _column_list(columns: Union[str, Sequence[str]]) -> list[str]:
    if isinstance(columns, str):
        result = [columns]
    else:
        result = list(columns)
    if not result or not all(isinstance(column, str) and column for column in result):
        raise GroupBackupError(
            "cross-reference columns must be a non-empty string or sequence of strings"
        )
    return result


def _write_json_atomic(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex[:8]}")
    try:
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


async def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    await asyncio.to_thread(_write_json_atomic, path, payload)


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise GroupBackupError(f"invalid JSON document in {path}")
    return data


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class SchemaSpec:
    """One SQLite schema included in a backup group.

    name is the schema name as exposed by the source connection ("main" or
    the alias used in ATTACH DATABASE ... AS). filename is the replica file
    name inside the snapshot bundle and defaults to "<name>.db".
    """

    name: str
    filename: Optional[str] = None

    def __post_init__(self) -> None:
        _quote_identifier(self.name)
        if self.filename is not None:
            file_name = Path(self.filename)
            if (
                not self.filename
                or file_name.is_absolute()
                or file_name.name != self.filename
                or self.filename in (".", "..")
            ):
                raise GroupBackupError(
                    f"replica filename must be a plain file name, got {self.filename!r}"
                )

    @property
    def replica_filename(self) -> str:
        return self.filename or f"{self.name}.db"

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "filename": self.replica_filename}


@dataclass(frozen=True)
class CrossReference:
    """A caller-declared reference from one schema table to another.

    Column arguments may be a single column name or a sequence of names
    for composite keys. Verification runs the corresponding outer join
    against the received replica and reports any orphaned source rows.
    """

    name: str
    source_schema: str
    source_table: str
    source_columns: Union[str, Sequence[str]]
    target_schema: str
    target_table: str
    target_columns: Union[str, Sequence[str]]

    def __post_init__(self) -> None:
        for identifier in (
            self.source_schema,
            self.source_table,
            self.target_schema,
            self.target_table,
        ):
            _quote_identifier(identifier)
        if len(self.source_column_list) != len(self.target_column_list):
            raise GroupBackupError(
                f"cross-reference {self.name!r} has mismatched column counts"
            )

    @property
    def source_column_list(self) -> list[str]:
        return _column_list(self.source_columns)

    @property
    def target_column_list(self) -> list[str]:
        return _column_list(self.target_columns)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source_schema": self.source_schema,
            "source_table": self.source_table,
            "source_columns": self.source_column_list,
            "target_schema": self.target_schema,
            "target_table": self.target_table,
            "target_columns": self.target_column_list,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CrossReference:
        return cls(
            name=str(data["name"]),
            source_schema=str(data["source_schema"]),
            source_table=str(data["source_table"]),
            source_columns=list(data["source_columns"]),
            target_schema=str(data["target_schema"]),
            target_table=str(data["target_table"]),
            target_columns=list(data["target_columns"]),
        )


@dataclass
class SchemaRecord:
    """Export metadata recorded for one schema in the snapshot manifest."""

    name: str
    filename: str
    user_version: int
    schema_version: int
    tables: list[str] = field(default_factory=list)
    row_counts: dict[str, int] = field(default_factory=dict)
    sha256: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "filename": self.filename,
            "user_version": self.user_version,
            "schema_version": self.schema_version,
            "tables": list(self.tables),
            "row_counts": dict(self.row_counts),
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SchemaRecord:
        return cls(
            name=str(data["name"]),
            filename=str(data["filename"]),
            user_version=int(data.get("user_version", 0)),
            schema_version=int(data.get("schema_version", 0)),
            tables=list(data.get("tables", [])),
            row_counts=dict(data.get("row_counts", {})),
            sha256=data.get("sha256"),
        )


@dataclass
class ReferenceViolation:
    """A single declared cross-reference with unresolved replica rows."""

    reference: str
    orphan_count: int
    samples: list[list[Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference": self.reference,
            "orphan_count": self.orphan_count,
            "samples": [list(sample) for sample in self.samples],
        }


@dataclass
class VerificationReport:
    """Result of checking declared references and recorded versions."""

    ok: bool
    checked_references: int = 0
    violations: list[ReferenceViolation] = field(default_factory=list)
    version_mismatches: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_references": self.checked_references,
            "violations": [violation.to_dict() for violation in self.violations],
            "version_mismatches": list(self.version_mismatches),
        }


@dataclass
class SnapshotManifest:
    """The versioned manifest describing one complete snapshot group."""

    group_id: str
    created_at: str
    schemas: list[SchemaRecord] = field(default_factory=list)
    references: list[CrossReference] = field(default_factory=list)
    verification: Optional[dict[str, Any]] = None
    format: str = FORMAT_NAME
    format_version: int = FORMAT_VERSION
    completed_at: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "format_version": self.format_version,
            "group_id": self.group_id,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "schemas": [schema.to_dict() for schema in self.schemas],
            "references": [reference.to_dict() for reference in self.references],
            "verification": self.verification,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SnapshotManifest:
        return cls(
            group_id=str(data["group_id"]),
            created_at=str(data["created_at"]),
            completed_at=data.get("completed_at"),
            format=str(data.get("format", FORMAT_NAME)),
            format_version=int(data.get("format_version", FORMAT_VERSION)),
            schemas=[SchemaRecord.from_dict(item) for item in data.get("schemas", [])],
            references=[
                CrossReference.from_dict(item) for item in data.get("references", [])
            ],
            verification=data.get("verification"),
        )


@dataclass
class GroupState:
    """Persistent, recognizable state of a backup group directory."""

    status: str
    group_id: str
    attempt: int
    updated_at: str
    phase: Optional[str] = None
    started_at: Optional[str] = None
    completed_schemas: list[str] = field(default_factory=list)
    failed_schema: Optional[str] = None
    error_type: Optional[str] = None
    error: Optional[str] = None
    staging: Optional[str] = None
    manifest: Optional[str] = None

    @property
    def is_failed(self) -> bool:
        return self.status == STATUS_FAILED

    @property
    def is_complete(self) -> bool:
        return self.status == STATUS_COMPLETE

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "state": self.status,
            "group_id": self.group_id,
            "attempt": self.attempt,
            "phase": self.phase,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "completed_schemas": list(self.completed_schemas),
            "failed_schema": self.failed_schema,
            "error_type": self.error_type,
            "error": self.error,
            "staging": self.staging,
            "manifest": self.manifest,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GroupState:
        status = str(data.get("status") or data.get("state") or STATUS_IN_PROGRESS)
        return cls(
            status=status,
            group_id=str(data.get("group_id", "")),
            attempt=int(data.get("attempt", 1)),
            updated_at=str(data.get("updated_at", "")),
            phase=data.get("phase"),
            started_at=data.get("started_at"),
            completed_schemas=list(data.get("completed_schemas", [])),
            failed_schema=data.get("failed_schema"),
            error_type=data.get("error_type"),
            error=data.get("error"),
            staging=data.get("staging"),
            manifest=data.get("manifest"),
        )


def load_group_state(directory: Union[str, Path]) -> Optional[GroupState]:
    """Load the persisted group state for directory, or None."""
    state_path = Path(directory) / STATE_FILENAME
    if not state_path.is_file():
        return None
    return GroupState.from_dict(_read_json(state_path))


@dataclass
class BoundaryContext:
    """Context passed to the export-boundary hook."""

    group_id: str
    attempt: int
    source: Connection
    output: Path
    schemas: tuple[SchemaSpec, ...]


@dataclass
class SnapshotBundle:
    """A received snapshot bundle: replica files plus its manifest."""

    directory: Path
    manifest: SnapshotManifest

    @classmethod
    def load(cls, directory: Union[str, Path]) -> SnapshotBundle:
        return receive_snapshot(directory)

    @property
    def group_id(self) -> str:
        return self.manifest.group_id

    def schema_path(self, name: str) -> Path:
        for record in self.manifest.schemas:
            if record.name == name:
                return self.directory / record.filename
        raise GroupBackupError(
            f"schema {name!r} is not part of snapshot {self.group_id}"
        )

    async def verify(
        self, references: Optional[Sequence[CrossReference]] = None
    ) -> VerificationReport:
        return await verify_snapshot(self.directory, references=references)

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[Connection]:
        """Open the replica group with main as primary and others attached."""
        replicas = {
            record.name: self.directory / record.filename
            for record in self.manifest.schemas
        }
        replica = await _open_replica_connection(replicas)
        try:
            yield replica
        finally:
            await replica.close()


@dataclass
class GroupBackupResult:
    """Outcome of a successful grouped backup."""

    directory: Path
    manifest: SnapshotManifest
    state: GroupState
    verification: Optional[VerificationReport] = None

    @property
    def group_id(self) -> str:
        return self.manifest.group_id

    @property
    def manifest_path(self) -> Path:
        return self.directory / MANIFEST_FILENAME

    @property
    def state_path(self) -> Path:
        return self.directory / STATE_FILENAME

    def bundle(self) -> SnapshotBundle:
        return SnapshotBundle(self.directory, self.manifest)

    async def verify(
        self, references: Optional[Sequence[CrossReference]] = None
    ) -> VerificationReport:
        return await verify_snapshot(self.directory, references=references)


class GroupBackup:
    """Configured explicit grouped-backup entry point.

    The functional backup_group is the primary API; this class bundles the
    same configuration for callers that prefer a reusable entry object::

        backup = GroupBackup(source, snapshot_dir, ["main", "assets"],
                             references=[reference])
        result = await backup.run()
    """

    def __init__(
        self,
        source: Connection,
        output: Union[str, Path],
        schemas: Sequence[Union[SchemaSpec, str]],
        *,
        references: Sequence[CrossReference] = (),
        group_id: Optional[str] = None,
        boundary: Optional[BoundaryHook] = None,
        on_boundary: Optional[BoundaryHook] = None,
        on_export: Optional[BoundaryHook] = None,
        before_export: Optional[BoundaryHook] = None,
        verify: bool = True,
        record_row_counts: bool = True,
    ) -> None:
        self.source = source
        self.output = Path(output)
        self.schemas = schemas
        self.references = references
        self.group_id = group_id
        self.boundary = boundary or on_boundary or on_export or before_export
        self.verify = verify
        self.record_row_counts = record_row_counts

    async def run(self) -> GroupBackupResult:
        return await backup_group(
            self.source,
            self.output,
            self.schemas,
            references=self.references,
            group_id=self.group_id,
            boundary=self.boundary,
            verify=self.verify,
            record_row_counts=self.record_row_counts,
        )

    def __await__(self):
        return self.run().__await__()


def _normalize_specs(
    schemas: Union[SchemaSpec, str, Sequence[Union[SchemaSpec, str]]],
) -> list[SchemaSpec]:
    if isinstance(schemas, (SchemaSpec, str)):
        raw_specs: Sequence[Union[SchemaSpec, str]] = [schemas]
    else:
        raw_specs = list(schemas)
    if not raw_specs:
        raise GroupBackupError("a backup group requires at least one schema")

    specs: list[SchemaSpec] = []
    seen_names: set[str] = set()
    seen_files: set[str] = set()
    for item in raw_specs:
        spec = item if isinstance(item, SchemaSpec) else SchemaSpec(name=item)
        if spec.name in seen_names:
            raise GroupBackupError(f"duplicate schema in backup group: {spec.name}")
        if spec.replica_filename in seen_files:
            raise GroupBackupError(
                f"duplicate replica filename in backup group: {spec.replica_filename}"
            )
        seen_names.add(spec.name)
        seen_files.add(spec.replica_filename)
        specs.append(spec)
    return specs


async def _schema_metadata(
    source: Connection, spec: SchemaSpec, record_row_counts: bool
) -> SchemaRecord:
    schema = _quote_identifier(spec.name)
    async with source.execute(f"PRAGMA {schema}.user_version") as cursor:
        user_version = int((await cursor.fetchone())[0])
    async with source.execute(f"PRAGMA {schema}.schema_version") as cursor:
        schema_version = int((await cursor.fetchone())[0])
    async with source.execute(
        "SELECT name FROM "
        f"{schema}.sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ) as cursor:
        tables = [str(row[0]) for row in await cursor.fetchall()]

    row_counts: dict[str, int] = {}
    if record_row_counts:
        for table in tables:
            table_ident = _quote_identifier(table)
            async with source.execute(
                f"SELECT COUNT(*) FROM {schema}.{table_ident}"
            ) as cursor:
                row_counts[table] = int((await cursor.fetchone())[0])

    return SchemaRecord(
        name=spec.name,
        filename=spec.replica_filename,
        user_version=user_version,
        schema_version=schema_version,
        tables=tables,
        row_counts=row_counts,
    )


async def verify_replicas(
    replicas: Mapping[str, Union[str, Path]],
    references: Sequence[CrossReference],
    *,
    expected_versions: Optional[Mapping[str, int]] = None,
    sample_limit: int = 5,
) -> VerificationReport:
    """Verify declared cross-database references against replica files.

    The main replica is opened as the verification connection's primary
    database and the remaining replicas are ATTACHed under their declared
    schema names, so joins span the received group exactly as the caller
    declared them.
    """
    report = VerificationReport(ok=True, checked_references=len(references))
    verifier = await _open_replica_connection(replicas)
    try:
        for reference in references:
            source_schema = _quote_identifier(reference.source_schema)
            source_table = _quote_identifier(reference.source_table)
            target_schema = _quote_identifier(reference.target_schema)
            target_table = _quote_identifier(reference.target_table)
            source_columns = reference.source_column_list
            target_columns = reference.target_column_list

            join_terms = [
                "_src."
                + _quote_identifier(source_column)
                + " = _tgt."
                + _quote_identifier(target_column)
                for source_column, target_column in zip(source_columns, target_columns)
            ]
            non_null_terms = [
                "_src." + _quote_identifier(column) + " IS NOT NULL"
                for column in source_columns
            ]
            orphan_sql = (
                f"SELECT COUNT(*) FROM {source_schema}.{source_table} AS _src "
                f"LEFT JOIN {target_schema}.{target_table} AS _tgt "
                f"ON {' AND '.join(join_terms)} "
                f"WHERE {' AND '.join(non_null_terms)} "
                f"AND _tgt.{_quote_identifier(target_columns[0])} IS NULL"
            )
            async with verifier.execute(orphan_sql) as cursor:
                orphan_count = int((await cursor.fetchone())[0])

            samples: list[list[Any]] = []
            if orphan_count:
                select_columns = ", ".join(
                    "_src." + _quote_identifier(column) for column in source_columns
                )
                sample_sql = (
                    f"SELECT {select_columns} FROM {source_schema}.{source_table} "
                    "AS _src "
                    f"LEFT JOIN {target_schema}.{target_table} AS _tgt "
                    f"ON {' AND '.join(join_terms)} "
                    f"WHERE {' AND '.join(non_null_terms)} "
                    f"AND _tgt.{_quote_identifier(target_columns[0])} IS NULL "
                    "LIMIT ?"
                )
                async with verifier.execute(sample_sql, [sample_limit]) as cursor:
                    samples = [list(row) for row in await cursor.fetchall()]

            if orphan_count:
                report.violations.append(
                    ReferenceViolation(
                        reference=reference.name,
                        orphan_count=orphan_count,
                        samples=samples,
                    )
                )

        if expected_versions:
            for schema_name, expected_version in expected_versions.items():
                schema_ident = _quote_identifier(schema_name)
                async with verifier.execute(
                    f"PRAGMA {schema_ident}.user_version"
                ) as cursor:
                    actual_version = int((await cursor.fetchone())[0])
                if actual_version != int(expected_version):
                    report.version_mismatches.append(
                        {
                            "schema": schema_name,
                            "source_user_version": int(expected_version),
                            "replica_user_version": actual_version,
                        }
                    )
    finally:
        await verifier.close()

    report.ok = not report.violations and not report.version_mismatches
    return report


async def _open_replica_connection(
    replicas: Mapping[str, Union[str, Path]],
) -> Connection:
    """Open a replica connection matching the source group topology.

    The schema named main is the primary database of every SQLite
    connection, so its replica file is opened directly as the primary
    database; every other replica is ATTACHed under its declared alias.
    When no main replica is declared (a group of attached schemas only),
    an in-memory primary connection is used.
    """
    if "main" in replicas:
        connection = await connect(str(Path(replicas["main"])))
        for schema_name, replica_path in replicas.items():
            if schema_name == "main":
                continue
            await connection.execute(
                f"ATTACH DATABASE ? AS {_quote_identifier(schema_name)}",
                (str(Path(replica_path)),),
            )
        return connection

    connection = await connect(":memory:")
    for schema_name, replica_path in replicas.items():
        await connection.execute(
            f"ATTACH DATABASE ? AS {_quote_identifier(schema_name)}",
            (str(Path(replica_path)),),
        )
    return connection


async def verify_snapshot(
    directory: Union[str, Path],
    *,
    references: Optional[Sequence[CrossReference]] = None,
) -> VerificationReport:
    """Verify a received snapshot bundle using its manifest and references."""
    bundle_dir = Path(directory)
    manifest = SnapshotManifest.from_dict(_read_json(bundle_dir / MANIFEST_FILENAME))
    declared = list(references) if references is not None else manifest.references
    replicas = {
        record.name: bundle_dir / record.filename for record in manifest.schemas
    }
    expected_versions = {
        record.name: record.user_version for record in manifest.schemas
    }
    return await verify_replicas(
        replicas, declared, expected_versions=expected_versions
    )


def receive_snapshot(directory: Union[str, Path]) -> SnapshotBundle:
    """Load a snapshot bundle received by the archive/audit side."""
    bundle_dir = Path(directory)
    manifest = SnapshotManifest.from_dict(_read_json(bundle_dir / MANIFEST_FILENAME))
    return SnapshotBundle(bundle_dir, manifest)


async def backup_group(
    source: Connection,
    output: Union[str, Path],
    schemas: Sequence[Union[SchemaSpec, str]],
    *,
    references: Sequence[CrossReference] = (),
    group_id: Optional[str] = None,
    boundary: Optional[BoundaryHook] = None,
    on_boundary: Optional[BoundaryHook] = None,
    on_export: Optional[BoundaryHook] = None,
    before_export: Optional[BoundaryHook] = None,
    verify: bool = True,
    record_row_counts: bool = True,
) -> GroupBackupResult:
    """Back up a declared group of schemas into one versioned snapshot bundle.

    source is an active aiosqlite Connection with all group schemas
    available (main plus any ATTACHed databases). output is the directory
    that will contain manifest.json, group-state.json and the per-schema
    replica files. schemas is an ordered list of schema names or
    SchemaSpec instances. references are caller-declared cross-database
    references used to verify the replica group. boundary is an optional
    callback invoked at the export boundary, before the consistency lock
    is taken; it receives a BoundaryContext and may perform a write
    transaction (for example through another connection) that is included
    in the snapshot. on_boundary, on_export and before_export are accepted
    as alternative hook names. Returns a GroupBackupResult with the
    manifest, final state and verification report. Raises
    GroupBackupFailed if an export step fails (a failed group-state.json
    is left in output) or CrossReferenceError if replica verification
    finds orphans or version mismatches.
    """
    specs = _normalize_specs(schemas)
    declared_references = list(references)
    output_dir = Path(output)
    output_dir.mkdir(parents=True, exist_ok=True)

    started_at = _utc_now()
    previous_state = load_group_state(output_dir)
    attempt = previous_state.attempt + 1 if previous_state is not None else 1
    group_id_value = group_id or (
        "group-"
        + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        + "-"
        + uuid.uuid4().hex[:8]
    )
    staging_dir = (
        output_dir / "staging" / f"attempt-{attempt:03d}-{uuid.uuid4().hex[:8]}"
    )
    staging_dir.mkdir(parents=True, exist_ok=True)
    state_path = output_dir / STATE_FILENAME

    progress: dict[str, Any] = {
        "phase": "prepare",
        "failed_schema": None,
        "completed": [],
        "boundary_tx_started": False,
    }

    async def persist_state(status: str, **overrides: Any) -> GroupState:
        state = GroupState(
            status=status,
            group_id=group_id_value,
            attempt=attempt,
            updated_at=_utc_now(),
            phase=overrides.get("phase", progress["phase"]),
            started_at=started_at,
            completed_schemas=list(progress["completed"]),
            failed_schema=overrides.get("failed_schema", progress["failed_schema"]),
            error_type=overrides.get("error_type"),
            error=overrides.get("error"),
            staging=str(staging_dir),
            manifest=MANIFEST_FILENAME if status == STATUS_COMPLETE else None,
        )
        await _write_json(state_path, state.to_dict())
        return state

    await persist_state(STATUS_IN_PROGRESS, phase="prepare")

    try:
        hook = boundary or on_boundary or on_export or before_export
        if hook is not None:
            progress["phase"] = "boundary"
            await persist_state(STATUS_IN_PROGRESS, phase="boundary")
            context = BoundaryContext(
                group_id=group_id_value,
                attempt=attempt,
                source=source,
                output=output_dir,
                schemas=tuple(specs),
            )
            hook_result = hook(context)
            if inspect.isawaitable(hook_result):
                await hook_result

        progress["phase"] = "export"
        records: list[SchemaRecord] = []

        if not bool(source.in_transaction):
            async with source.execute("BEGIN"):
                pass
            progress["boundary_tx_started"] = True

        try:
            for spec in specs:
                progress["failed_schema"] = spec.name
                record = await _schema_metadata(source, spec, record_row_counts)
                replica_path = staging_dir / spec.replica_filename
                replica = await connect(str(replica_path))
                try:
                    await source.backup(replica, name=spec.name)
                finally:
                    await replica.close()
                record.sha256 = await asyncio.to_thread(_sha256_file, replica_path)
                records.append(record)
                progress["completed"].append(spec.name)
                progress["failed_schema"] = None
                await persist_state(STATUS_IN_PROGRESS, phase="export")

            if progress["boundary_tx_started"]:
                await source.commit()
                progress["boundary_tx_started"] = False
        except Exception:
            if progress["boundary_tx_started"]:
                try:
                    await source.rollback()
                except Exception:  # noqa: BLE001
                    LOG.debug(
                        "failed to roll back group boundary transaction",
                        exc_info=True,
                    )
                progress["boundary_tx_started"] = False
            raise

        report: Optional[VerificationReport] = None
        if verify:
            progress["phase"] = "verify"
            await persist_state(STATUS_IN_PROGRESS, phase="verify")
            replicas = {
                record.name: staging_dir / record.filename for record in records
            }
            expected_versions = {record.name: record.user_version for record in records}
            report = await verify_replicas(
                replicas,
                declared_references,
                expected_versions=expected_versions,
            )
            if not report.ok:
                details = [
                    f"{violation.reference}: {violation.orphan_count} orphan row(s)"
                    for violation in report.violations
                ]
                if report.version_mismatches:
                    details.append("schema version mismatch")
                raise CrossReferenceError(
                    "cross-database reference verification failed for group "
                    f"{group_id_value}: " + "; ".join(details),
                    report,
                )

        progress["phase"] = "publish"
        await persist_state(STATUS_IN_PROGRESS, phase="publish")
        for record in records:
            staged_path = staging_dir / record.filename
            published_path = output_dir / record.filename
            await asyncio.to_thread(os.replace, staged_path, published_path)

        manifest = SnapshotManifest(
            group_id=group_id_value,
            created_at=started_at,
            completed_at=_utc_now(),
            schemas=records,
            references=declared_references,
            verification=report.to_dict() if report is not None else None,
        )
        progress["phase"] = "finalize"
        await _write_json(output_dir / MANIFEST_FILENAME, manifest.to_dict())
        state = await persist_state(STATUS_COMPLETE, phase="complete")

        await asyncio.to_thread(shutil.rmtree, staging_dir, True)
        try:
            staging_dir.parent.rmdir()
        except OSError:
            pass
        LOG.debug(
            "backup group %s completed with %d schema(s) in %s",
            group_id_value,
            len(records),
            output_dir,
        )
        return GroupBackupResult(
            directory=output_dir,
            manifest=manifest,
            state=state,
            verification=report,
        )

    except Exception as exc:
        failed_state: Optional[GroupState] = None
        try:
            failed_state = await persist_state(
                STATUS_FAILED,
                phase=progress["phase"],
                failed_schema=progress["failed_schema"],
                error_type=type(exc).__name__,
                error=str(exc),
            )
        except Exception:  # noqa: BLE001
            LOG.exception("unable to persist failed group state in %s", state_path)

        if isinstance(exc, GroupBackupError):
            if isinstance(exc, GroupBackupFailed) and failed_state is not None:
                exc.state = failed_state
            raise

        raise GroupBackupFailed(
            f"backup group {group_id_value} failed during "
            f"{progress['phase']}: {exc}",
            state=failed_state,
        ) from exc


# Convenience aliases for the primary entry point and common concepts.
group_backup = backup_group
backup_snapshot = backup_group
export_group = backup_group
verify_group = verify_snapshot
GroupSnapshot = SnapshotBundle
BackupGroupState = GroupState
BackupGroupError = GroupBackupError
