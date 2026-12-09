"""Verifiable additive schema migration for SQLite offline copies.

The migration uses SQLite's metadata-only ALTER TABLE ADD COLUMN path.
It never rewrites unrelated tables and keeps a durable plan/receipt inside the
database so an interrupted cutover can be resumed after reopening.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import math
import os
import pathlib
import re
import sqlite3
import struct
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

STATE_TABLE = "diffable_migration_state"
ROWID_ALIAS = "__sqlite_diffable_rowid__"
BACKTICK = chr(96)
MISSING = object()

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")
COLUMN_TYPE_RE = re.compile(
    r"^[A-Za-z]+(?:\s*\(\s*\d+(?:\s*,\s*\d+)?\s*\))?$",
    re.IGNORECASE,
)
CREATE_TABLE_HEAD_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:\"(?:[^\"]|\"\")+\"|"
    + BACKTICK
    + r"(?:[^"
    + BACKTICK
    + r"]|"
    + BACKTICK
    + BACKTICK
    + r")+"
    + BACKTICK
    + r"|"
    r"\[[^\]]+\]|"
    r"[A-Za-z_][A-Za-z0-9_$]*)\s*\(",
    re.IGNORECASE | re.DOTALL,
)
DEFAULT_SQL_RE = re.compile(
    r"\bDEFAULT\s+(.+?)\s*"
    r"(?:\bNOT\s+NULL\b|\bNULL\b|\bPRIMARY\s+KEY\b|\bUNIQUE\b|"
    r"\bCHECK\b|\bCOLLATE\b|\bREFERENCES\b|$)",
    re.IGNORECASE | re.DOTALL,
)

MappingLike = Dict[str, Any]


class MigrationError(Exception):
    """Base class for migration failures."""


class MigrationStateError(MigrationError):
    """The persisted migration state is inconsistent or unsupported."""


class MigrationVerificationError(MigrationError):
    """The migrated database does not match the verified baseline."""


@dataclasses.dataclass(frozen=True)
class ColumnInfo:
    cid: int
    name: str
    type: str
    not_null: bool
    default: Optional[str]
    primary_key: int


@dataclasses.dataclass(frozen=True)
class TableReceipt:
    table: str
    columns: Tuple[str, ...]
    schema_sha256: str
    row_count: int
    rows_sha256: str
    row_checksums: Tuple[Tuple[str, str], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "table": self.table,
            "columns": list(self.columns),
            "schema_sha256": self.schema_sha256,
            "row_count": self.row_count,
            "rows_sha256": self.rows_sha256,
            "row_checksums": [list(pair) for pair in self.row_checksums],
        }

    @classmethod
    def from_dict(cls, data: MappingLike) -> "TableReceipt":
        return cls(
            table=data["table"],
            columns=tuple(data["columns"]),
            schema_sha256=data["schema_sha256"],
            row_count=int(data["row_count"]),
            rows_sha256=data["rows_sha256"],
            row_checksums=tuple(
                (str(key), str(digest)) for key, digest in data.get("row_checksums", ())
            ),
        )


@dataclasses.dataclass(frozen=True)
class TableVerification:
    table: str
    ok: bool
    expected_count: int
    actual_count: int
    columns_match: bool
    schema_match: bool
    rows_digest_match: bool
    mismatches: Tuple[Dict[str, str], ...] = ()
    missing_keys: Tuple[str, ...] = ()
    extra_keys: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class VerificationReport:
    ok: bool
    tables: Tuple[TableVerification, ...]
    added_column: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "tables": [item.to_dict() for item in self.tables],
            "added_column": self.added_column,
        }


@dataclasses.dataclass(frozen=True)
class MigrationPlan:
    plan_id: str
    db_path: str
    target_table: str
    column_name: str
    column_type: str
    column_definition: str
    preserve_tables: Tuple[str, ...]
    baseline: Tuple[TableReceipt, ...]
    created_at: str
    default: Any = MISSING
    not_null: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "db_path": self.db_path,
            "target_table": self.target_table,
            "column_name": self.column_name,
            "column_type": self.column_type,
            "column_definition": self.column_definition,
            "preserve_tables": list(self.preserve_tables),
            "baseline": [receipt.to_dict() for receipt in self.baseline],
            "created_at": self.created_at,
            "default": None if self.default is MISSING else self.default,
            "has_default": self.default is not MISSING,
            "not_null": self.not_null,
        }

    def to_state_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data["baseline"] = [
            {key: value for key, value in receipt.items() if key != "row_checksums"}
            for receipt in data["baseline"]
        ]
        return data

    @classmethod
    def from_dict(cls, data: MappingLike) -> "MigrationPlan":
        return cls(
            plan_id=data["plan_id"],
            db_path=data["db_path"],
            target_table=data["target_table"],
            column_name=data["column_name"],
            column_type=data.get("column_type", "TEXT"),
            column_definition=data["column_definition"],
            preserve_tables=tuple(data.get("preserve_tables", ())),
            baseline=tuple(
                TableReceipt.from_dict(item) for item in data.get("baseline", ())
            ),
            created_at=data.get("created_at", ""),
            default=data["default"] if data.get("has_default") else MISSING,
            not_null=bool(data.get("not_null", False)),
        )

    def spec_matches(self, other: "MigrationPlan") -> bool:
        return (
            self.target_table == other.target_table
            and self.column_name == other.column_name
            and self.column_definition == other.column_definition
            and self.preserve_tables == other.preserve_tables
        )


@dataclasses.dataclass(frozen=True)
class WalStats:
    path: str
    exists: bool
    size_bytes: int
    page_size: int
    frame_count: int

    @property
    def estimated_wal_bytes(self) -> int:
        if not self.exists:
            return 0
        return 32 + self.frame_count * (24 + self.page_size)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "exists": self.exists,
            "size_bytes": self.size_bytes,
            "page_size": self.page_size,
            "frame_count": self.frame_count,
            "estimated_wal_bytes": self.estimated_wal_bytes,
        }

    @classmethod
    def read(cls, db_path: Union[str, pathlib.Path]) -> "WalStats":
        wal_file = pathlib.Path(str(db_path) + "-wal")
        if not wal_file.exists():
            return cls(str(wal_file), False, 0, 4096, 0)
        size = wal_file.stat().st_size
        page_size = 4096
        frame_count = 0
        with wal_file.open("rb") as handle:
            header = handle.read(32)
            if len(header) >= 12:
                page_size = struct.unpack(">I", header[8:12])[0] or 4096
            while True:
                frame_header = handle.read(24)
                if len(frame_header) < 24:
                    break
                handle.seek(page_size, os.SEEK_CUR)
                frame_count += 1
        return cls(str(wal_file), True, size, page_size, frame_count)


@dataclasses.dataclass(frozen=True)
class WalMeasurement:
    before: WalStats
    after: WalStats

    @property
    def peak_bytes(self) -> int:
        return max(self.before.size_bytes, self.after.size_bytes)

    @property
    def appended_bytes(self) -> int:
        return max(0, self.after.size_bytes - self.before.size_bytes)

    @property
    def frames_added(self) -> int:
        return max(0, self.after.frame_count - self.before.frame_count)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "peak_wal_bytes": self.peak_bytes,
            "appended_wal_bytes": self.appended_bytes,
            "frames_added": self.frames_added,
        }


@dataclasses.dataclass(frozen=True)
class MigrationResult:
    status: str
    plan_id: str
    target_table: str
    column_name: str
    verification: Dict[str, Any]
    wal: Optional[Dict[str, Any]] = None
    receipt_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def quote_identifier(name: str) -> str:
    if not isinstance(name, str) or not name:
        raise MigrationError("SQL identifier must be a non-empty string")
    return '"' + name.replace('"', '""') + '"'


def validate_simple_identifier(name: str, label: str) -> str:
    if not IDENTIFIER_RE.fullmatch(name):
        raise MigrationError(f"Unsafe {label}: {name!r}")
    return name


def render_sql_literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise MigrationError("Default floating-point value must be finite")
        return repr(value)
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "X'" + bytes(value).hex() + "'"
    raise MigrationError(f"Unsupported SQL default value: {type(value).__name__}")


def render_column_definition(
    column_name: str,
    column_type: str = "TEXT",
    default: Any = MISSING,
    not_null: bool = False,
    default_sql: Optional[str] = None,
) -> str:
    validate_simple_identifier(column_name, "column name")
    if not COLUMN_TYPE_RE.fullmatch(column_type or ""):
        raise MigrationError(f"Unsupported SQL column type: {column_type!r}")
    if default_sql is not None and default is not MISSING:
        raise MigrationError("Use either default or default_sql, not both")
    parts = [quote_identifier(column_name), column_type.upper()]
    if not_null:
        parts.append("NOT NULL")
    if default_sql is not None:
        parts.append(f"DEFAULT {default_sql}")
    elif default is not MISSING:
        parts.append("DEFAULT " + render_sql_literal(default))
    if not_null and default is MISSING and default_sql is None:
        raise MigrationError("A NOT NULL added column needs a non-NULL default")
    return " ".join(parts)


def connect_database(
    db_path: Union[str, pathlib.Path],
    *,
    timeout: float = 30.0,
    read_only: bool = False,
) -> sqlite3.Connection:
    path = pathlib.Path(db_path)
    if read_only:
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=timeout, isolation_level=None)
    else:
        conn = sqlite3.connect(str(path), timeout=timeout, isolation_level=None)
    conn.execute(f"PRAGMA busy_timeout = {int(timeout * 1000)}")
    return conn


def ensure_wal(conn: sqlite3.Connection) -> str:
    row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
    return str(row[0]).lower() if row else "unknown"


def checkpoint_wal(
    db_path: Union[str, pathlib.Path], mode: str = "TRUNCATE"
) -> Tuple[int, int, int]:
    conn = connect_database(db_path, timeout=30)
    try:
        row = conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()
        return int(row[0]), int(row[1]), int(row[2])
    finally:
        conn.close()


def table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    return row is not None


def column_infos(conn: sqlite3.Connection, table: str) -> Tuple[ColumnInfo, ...]:
    rows = conn.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()
    return tuple(
        ColumnInfo(
            cid=int(row[0]),
            name=str(row[1]),
            type=str(row[2] or ""),
            not_null=bool(row[3]),
            default=row[4],
            primary_key=int(row[5] or 0),
        )
        for row in rows
    )


def get_column(
    conn: sqlite3.Connection, table: str, column: str
) -> Optional[ColumnInfo]:
    for info in column_infos(conn, table):
        if info.name == column:
            return info
    return None


def table_schema(conn: sqlite3.Connection, table: str) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    if row is None or not row[0]:
        raise MigrationError(f"Table {table!r} does not exist")
    return str(row[0])


def canonical_value(value: Any) -> List[Any]:
    if value is None:
        return ["n"]
    if isinstance(value, bool):
        return ["b", int(value)]
    if isinstance(value, int):
        return ["i", str(value)]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise MigrationError("Cannot digest non-finite floating point value")
        return ["f", repr(value)]
    if isinstance(value, str):
        return ["s", value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ["x", base64.b64encode(bytes(value)).decode("ascii")]
    raise MigrationError(
        f"Cannot canonicalize SQLite value of type {type(value).__name__}"
    )


def digest_row(values: Sequence[Any]) -> Tuple[str, bytes]:
    canonical = [canonical_value(value) for value in values]
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), payload


def capture_table_receipt(
    conn: sqlite3.Connection,
    table: str,
    columns: Optional[Sequence[str]] = None,
) -> TableReceipt:
    infos = column_infos(conn, table)
    available = {info.name: info for info in infos}
    if columns is None:
        selected = [info.name for info in infos]
    else:
        selected = list(columns)
        missing = [name for name in selected if name not in available]
        if missing:
            raise MigrationError(f"Table {table!r} has no columns {missing!r}")
    if not selected:
        raise MigrationError(f"Table {table!r} has no columns to verify")

    primary = sorted(
        (info for info in infos if info.primary_key and info.name in selected),
        key=lambda info: info.primary_key,
    )
    has_rowid = not any(info.primary_key for info in infos)
    select_parts: List[str] = []
    if has_rowid:
        select_parts.append(f"rowid AS {quote_identifier(ROWID_ALIAS)}")
    select_parts.extend(quote_identifier(name) for name in selected)
    sql = f"SELECT {', '.join(select_parts)} FROM {quote_identifier(table)}"
    if primary:
        sql += " ORDER BY " + ", ".join(quote_identifier(info.name) for info in primary)
    elif has_rowid:
        sql += f" ORDER BY {quote_identifier(ROWID_ALIAS)}"

    schema = table_schema(conn, table)
    aggregate = hashlib.sha256()
    checksums: List[Tuple[str, str]] = []
    count = 0
    cursor = conn.execute(sql)
    while True:
        row = cursor.fetchone()
        if row is None:
            break
        count += 1
        if has_rowid:
            key_values = [row[0]]
            values = row[1:]
        elif primary:
            indexes = [selected.index(info.name) for info in primary]
            key_values = [row[index] for index in indexes]
            values = row
        else:
            key_values = [row[0]]
            values = row
        key_digest, _ = digest_row(key_values)
        row_digest_hex, _ = digest_row(values)
        checksums.append((key_digest, row_digest_hex))
        aggregate.update(row_digest_hex.encode("ascii"))
        aggregate.update(b"\n")

    return TableReceipt(
        table=table,
        columns=tuple(selected),
        schema_sha256=hashlib.sha256(schema.encode("utf-8")).hexdigest(),
        row_count=count,
        rows_sha256=aggregate.hexdigest(),
        row_checksums=tuple(checksums),
    )


def compare_receipts(expected: TableReceipt, actual: TableReceipt) -> TableVerification:
    expected_map = {key: digest for key, digest in expected.row_checksums}
    actual_map = {key: digest for key, digest in actual.row_checksums}
    mismatches: List[Dict[str, str]] = []
    missing: List[str] = []
    if expected.row_checksums:
        for key, expected_digest in expected.row_checksums:
            actual_digest = actual_map.get(key)
            if actual_digest is None:
                missing.append(key)
            elif actual_digest != expected_digest:
                mismatches.append(
                    {"key": key, "expected": expected_digest, "actual": actual_digest}
                )
        extra = tuple(key for key in actual_map if key not in expected_map)
        row_fingerprint_match = (
            expected.row_count == actual.row_count
            and expected.rows_sha256 == actual.rows_sha256
            and not mismatches
            and not missing
            and not extra
        )
    else:
        extra = ()
        row_fingerprint_match = (
            expected.row_count == actual.row_count
            and expected.rows_sha256 == actual.rows_sha256
        )
    columns_match = tuple(expected.columns) == tuple(actual.columns)
    schema_match = expected.schema_sha256 == actual.schema_sha256
    rows_match = row_fingerprint_match
    return TableVerification(
        table=expected.table,
        ok=columns_match and rows_match,
        expected_count=expected.row_count,
        actual_count=actual.row_count,
        columns_match=columns_match,
        schema_match=schema_match,
        rows_digest_match=rows_match,
        mismatches=tuple(mismatches[:100]),
        missing_keys=tuple(missing[:100]),
        extra_keys=extra[:100],
    )


def verify_receipts(
    conn: sqlite3.Connection,
    expected_receipts: Sequence[TableReceipt],
) -> VerificationReport:
    tables: List[TableVerification] = []
    for expected in expected_receipts:
        actual = capture_table_receipt(conn, expected.table, expected.columns)
        tables.append(compare_receipts(expected, actual))
    return VerificationReport(ok=all(item.ok for item in tables), tables=tuple(tables))


def extract_create_table_body(schema: str) -> str:
    match = CREATE_TABLE_HEAD_RE.search(schema)
    if match is None:
        raise MigrationError("Metadata schema is not a CREATE TABLE statement")
    start = match.end() - 1
    depth = 0
    quote_char: Optional[str] = None
    index = start
    while index < len(schema):
        char = schema[index]
        if quote_char is not None:
            if char == quote_char:
                if index + 1 < len(schema) and schema[index + 1] == quote_char:
                    index += 2
                    continue
                quote_char = None
        elif char in ('"', "'") or char == BACKTICK:
            quote_char = char
        elif char == "[":
            quote_char = "]"
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return schema[start + 1 : index]
        index += 1
    raise MigrationError("CREATE TABLE statement has unbalanced parentheses")


def split_top_level_commas(body: str) -> List[str]:
    parts: List[str] = []
    start = 0
    depth = 0
    quote_char: Optional[str] = None
    index = 0
    while index < len(body):
        char = body[index]
        if quote_char is not None:
            if char == quote_char:
                if index + 1 < len(body) and body[index + 1] == quote_char:
                    index += 2
                    continue
                quote_char = None
        elif char in ('"', "'") or char == BACKTICK:
            quote_char = char
        elif char == "[":
            quote_char = "]"
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(body[start:index])
            start = index + 1
        index += 1
    parts.append(body[start:])
    return parts


def column_definition_from_schema(schema: str, column: str) -> str:
    body = extract_create_table_body(schema)
    target = column.lower()
    for part in split_top_level_commas(body):
        stripped = part.strip()
        if not stripped:
            continue
        first = stripped.split(None, 1)[0]
        if first.startswith('"'):
            match = re.match(r'^"((?:[^"]|"")+)"', first)
            name = match.group(1).replace('""', '"') if match else first
        elif first.startswith(BACKTICK):
            pattern = (
                r"^"
                + BACKTICK
                + r"((?:[^"
                + BACKTICK
                + r"]|"
                + BACKTICK
                + BACKTICK
                + r")+)"
                + BACKTICK
            )
            match = re.match(pattern, first)
            name = match.group(1).replace(BACKTICK * 2, BACKTICK) if match else first
        elif first.startswith("["):
            match = re.match(r"^\[([^\]]+)\]", first)
            name = match.group(1) if match else first
        else:
            match = IDENTIFIER_RE.match(first)
            name = match.group(0) if match else first
        if name.lower() == target:
            return stripped
    raise MigrationError(f"Column {column!r} not found in target schema")


def extract_default_sql(column_definition: str) -> Optional[str]:
    match = DEFAULT_SQL_RE.search(column_definition)
    if match is None:
        return None
    return match.group(1).strip()


def verify_added_column(
    conn: sqlite3.Connection, plan: MigrationPlan
) -> Dict[str, Any]:
    info = get_column(conn, plan.target_table, plan.column_name)
    if info is None:
        raise MigrationVerificationError(
            f"Added column {plan.column_name!r} is missing from {plan.target_table!r}"
        )
    expected_default_sql = extract_default_sql(plan.column_definition)
    default_sql_ok = (
        expected_default_sql is None
        or (info.default or "").strip() == expected_default_sql.strip()
    )
    type_ok = info.type.upper() == plan.column_type.upper()
    non_default_count: Optional[int] = None
    if plan.default is not MISSING:
        where = f"{quote_identifier(plan.column_name)} IS NOT ?"
        non_default_count = int(
            conn.execute(
                f"SELECT COUNT(*) FROM {quote_identifier(plan.target_table)} "
                f"WHERE {where}",
                (plan.default,),
            ).fetchone()[0]
        )
    ok = bool(type_ok and default_sql_ok and (non_default_count or 0) == 0)
    return {
        "ok": ok,
        "column": info.name,
        "cid": info.cid,
        "actual_type": info.type,
        "expected_type": plan.column_type,
        "type_ok": type_ok,
        "actual_default_sql": info.default,
        "expected_default_sql": expected_default_sql,
        "default_sql_ok": default_sql_ok,
        "not_null": info.not_null,
        "expected_not_null": plan.not_null,
        "non_default_row_count": non_default_count,
    }


def _state_table_exists(conn: sqlite3.Connection) -> bool:
    return table_exists(conn, STATE_TABLE)


def _create_state_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {quote_identifier(STATE_TABLE)} (
            plan_id TEXT PRIMARY KEY,
            target_table TEXT NOT NULL,
            column_name TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT,
            spec_json TEXT NOT NULL,
            result_json TEXT,
            error TEXT
        )
        """
    )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def plan_identifier(
    db_path: Union[str, pathlib.Path],
    target_table: str,
    column_name: str,
    column_definition: str,
    preserve_tables: Sequence[str],
) -> str:
    material = json.dumps(
        {
            "db": str(pathlib.Path(db_path).resolve()),
            "target": target_table,
            "column": column_name,
            "definition": column_definition,
            "preserve": list(preserve_tables),
        },
        ensure_ascii=False,
        sort_keys=True,
    ).encode("utf-8")
    return "migration-" + hashlib.sha256(material).hexdigest()[:32]


def prepare_migration(
    db_path: Union[str, pathlib.Path],
    target_table: str,
    column_name: str,
    *,
    column_type: str = "TEXT",
    default: Any = MISSING,
    not_null: bool = False,
    default_sql: Optional[str] = None,
    column_definition: Optional[str] = None,
    preserve_tables: Sequence[str] = ("manifest",),
    plan_id: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> MigrationPlan:
    db_path = pathlib.Path(db_path)
    if not db_path.is_file():
        raise MigrationError(f"Database does not exist: {db_path}")
    own_conn = conn is None
    active_conn = conn or connect_database(db_path)
    try:
        ensure_wal(active_conn)
        if not table_exists(active_conn, target_table):
            raise MigrationError(f"Target table {target_table!r} does not exist")
        for preserved in preserve_tables:
            if not table_exists(active_conn, preserved):
                raise MigrationError(f"Preserved table {preserved!r} does not exist")
        if get_column(active_conn, target_table, column_name) is not None:
            raise MigrationStateError(
                f"Column {column_name!r} already exists in {target_table!r}; "
                "use migrate_database for idempotent verification"
            )

        definition = column_definition or render_column_definition(
            column_name,
            column_type,
            default=default,
            not_null=not_null,
            default_sql=default_sql,
        )
        baseline_tables = [target_table, *preserve_tables]
        baseline = tuple(
            capture_table_receipt(active_conn, table) for table in baseline_tables
        )
        created_at = _now()
        resolved_plan_id = plan_id or plan_identifier(
            db_path, target_table, column_name, definition, preserve_tables
        )
        plan = MigrationPlan(
            plan_id=resolved_plan_id,
            db_path=str(db_path.resolve()),
            target_table=target_table,
            column_name=column_name,
            column_type=column_type,
            column_definition=definition,
            preserve_tables=tuple(preserve_tables),
            baseline=baseline,
            created_at=created_at,
            default=default,
            not_null=not_null,
        )

        active_conn.execute("BEGIN IMMEDIATE")
        try:
            _create_state_table(active_conn)
            active_conn.execute(
                f"""
                INSERT INTO {quote_identifier(STATE_TABLE)} (
                    plan_id, target_table, column_name, status,
                    created_at, updated_at, completed_at, spec_json,
                    result_json, error
                ) VALUES (?, ?, ?, 'planned', ?, ?, NULL, ?, NULL, NULL)
                """,
                (
                    plan.plan_id,
                    plan.target_table,
                    plan.column_name,
                    created_at,
                    created_at,
                    json.dumps(
                        plan.to_state_dict(), ensure_ascii=False, sort_keys=True
                    ),
                ),
            )
            active_conn.execute("COMMIT")
        except Exception:
            if active_conn.in_transaction:
                active_conn.execute("ROLLBACK")
            raise
        return plan
    finally:
        if own_conn:
            active_conn.close()


def get_latest_state(
    conn: sqlite3.Connection,
    target_table: Optional[str] = None,
    column_name: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not _state_table_exists(conn):
        return None
    sql = (
        f"SELECT plan_id, target_table, column_name, status, created_at, "
        f"updated_at, completed_at, spec_json, result_json, error, rowid "
        f"FROM {quote_identifier(STATE_TABLE)}"
    )
    clauses: List[str] = []
    parameters: List[Any] = []
    if target_table is not None:
        clauses.append("target_table = ?")
        parameters.append(target_table)
    if column_name is not None:
        clauses.append("column_name = ?")
        parameters.append(column_name)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY rowid DESC LIMIT 1"
    row = conn.execute(sql, parameters).fetchone()
    if row is None:
        return None
    return {
        "plan_id": row[0],
        "target_table": row[1],
        "column_name": row[2],
        "status": row[3],
        "created_at": row[4],
        "updated_at": row[5],
        "completed_at": row[6],
        "spec_json": row[7],
        "result_json": row[8],
        "error": row[9],
    }


def _store_result(
    conn: sqlite3.Connection, plan: MigrationPlan, result: Dict[str, Any]
) -> None:
    _create_state_table(conn)
    conn.execute(
        f"UPDATE {quote_identifier(STATE_TABLE)} "
        "SET status='completed', updated_at=?, completed_at=?, result_json=?, error=NULL "
        "WHERE plan_id=?",
        (
            _now(),
            _now(),
            json.dumps(result, ensure_ascii=False, sort_keys=True),
            plan.plan_id,
        ),
    )


def apply_migration(
    plan: MigrationPlan,
    conn: Optional[sqlite3.Connection] = None,
) -> MigrationResult:
    own_conn = conn is None
    active_conn = conn or connect_database(plan.db_path)
    try:
        _create_state_table(active_conn)
        active_conn.execute("BEGIN IMMEDIATE")
        try:
            state = active_conn.execute(
                f"SELECT status, spec_json FROM {quote_identifier(STATE_TABLE)} "
                "WHERE plan_id=?",
                (plan.plan_id,),
            ).fetchone()
            if state is None:
                raise MigrationStateError(f"Unknown migration plan {plan.plan_id}")
            existing = get_column(active_conn, plan.target_table, plan.column_name)
            if existing is None:
                active_conn.execute(
                    f"ALTER TABLE {quote_identifier(plan.target_table)} "
                    f"ADD COLUMN {plan.column_definition}"
                )
                status = "completed"
            else:
                expected_default_sql = extract_default_sql(plan.column_definition)
                if (
                    existing.name != plan.column_name
                    or existing.type.upper() != plan.column_type.upper()
                ):
                    raise MigrationStateError(
                        "Existing column definition does not match migration plan"
                    )
                if (
                    expected_default_sql is not None
                    and (existing.default or "").strip() != expected_default_sql.strip()
                ):
                    raise MigrationStateError(
                        "Existing column default does not match migration plan"
                    )
                status = "already_completed"
            active_conn.execute(
                f"UPDATE {quote_identifier(STATE_TABLE)} "
                "SET status='completed', updated_at=?, completed_at=COALESCE(completed_at, ?) "
                "WHERE plan_id=?",
                (_now(), _now(), plan.plan_id),
            )
            active_conn.execute("COMMIT")
        except Exception:
            if active_conn.in_transaction:
                active_conn.execute("ROLLBACK")
            raise

        verification = verify_plan(active_conn, plan)
        result_dict = verification.to_dict()
        _store_result(active_conn, plan, result_dict)
        return MigrationResult(
            status=status,
            plan_id=plan.plan_id,
            target_table=plan.target_table,
            column_name=plan.column_name,
            verification=result_dict,
        )
    finally:
        if own_conn:
            active_conn.close()


def verify_plan(conn: sqlite3.Connection, plan: MigrationPlan) -> VerificationReport:
    receipt_report = (
        verify_receipts(conn, plan.baseline)
        if plan.baseline
        else VerificationReport(True, ())
    )
    added = verify_added_column(conn, plan)
    ok = receipt_report.ok and bool(added["ok"])
    return VerificationReport(ok=ok, tables=receipt_report.tables, added_column=added)


def migrate_database(
    db_path: Union[str, pathlib.Path],
    target_table: str,
    column_name: str,
    *,
    column_type: str = "TEXT",
    default: Any = MISSING,
    not_null: bool = False,
    default_sql: Optional[str] = None,
    column_definition: Optional[str] = None,
    preserve_tables: Sequence[str] = ("manifest",),
    plan_id: Optional[str] = None,
    receipt_path: Optional[Union[str, pathlib.Path]] = None,
    measure_wal: bool = False,
) -> MigrationResult:
    db_path = pathlib.Path(db_path)
    if not db_path.is_file():
        raise MigrationError(f"Database does not exist: {db_path}")
    active_conn = connect_database(db_path)
    wal_before = WalStats.read(db_path) if measure_wal else None
    try:
        ensure_wal(active_conn)
        existing = get_column(active_conn, target_table, column_name)
        state = get_latest_state(active_conn, target_table, column_name)

        if existing is not None:
            if state and state.get("spec_json"):
                plan = MigrationPlan.from_dict(json.loads(state["spec_json"]))
                requested = MigrationPlan(
                    plan_id=plan.plan_id,
                    db_path=str(db_path.resolve()),
                    target_table=target_table,
                    column_name=column_name,
                    column_type=column_type,
                    column_definition=column_definition
                    or render_column_definition(
                        column_name,
                        column_type,
                        default=default,
                        not_null=not_null,
                        default_sql=default_sql,
                    ),
                    preserve_tables=tuple(preserve_tables),
                    baseline=plan.baseline,
                    created_at=state.get("created_at", _now()),
                    default=default,
                    not_null=not_null,
                )
                if not plan.spec_matches(requested):
                    raise MigrationStateError(
                        "A different completed migration is recorded for this column"
                    )
                verification = verify_plan(active_conn, plan)
                if not verification.ok:
                    raise MigrationVerificationError(
                        "Existing migrated database failed consistency verification"
                    )
                result = MigrationResult(
                    status="already_completed",
                    plan_id=plan.plan_id,
                    target_table=target_table,
                    column_name=column_name,
                    verification=verification.to_dict(),
                )
            else:
                definition = column_definition or render_column_definition(
                    column_name,
                    column_type,
                    default=default,
                    not_null=not_null,
                    default_sql=default_sql,
                )
                plan = MigrationPlan(
                    plan_id=plan_id
                    or plan_identifier(
                        db_path, target_table, column_name, definition, preserve_tables
                    ),
                    db_path=str(db_path.resolve()),
                    target_table=target_table,
                    column_name=column_name,
                    column_type=column_type,
                    column_definition=definition,
                    preserve_tables=tuple(preserve_tables),
                    baseline=(),
                    created_at=_now(),
                    default=default,
                    not_null=not_null,
                )
                _create_state_table(active_conn)
                verification = verify_plan(active_conn, plan)
                active_conn.execute(
                    f"""
                    INSERT OR REPLACE INTO {quote_identifier(STATE_TABLE)} (
                        plan_id, target_table, column_name, status,
                        created_at, updated_at, completed_at, spec_json,
                        result_json, error
                    ) VALUES (?, ?, ?, 'completed', ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        plan.plan_id,
                        target_table,
                        column_name,
                        plan.created_at,
                        _now(),
                        _now(),
                        json.dumps(plan.to_dict(), ensure_ascii=False, sort_keys=True),
                        json.dumps(verification.to_dict(), ensure_ascii=False),
                    ),
                )
                result = MigrationResult(
                    status="already_completed",
                    plan_id=plan.plan_id,
                    target_table=target_table,
                    column_name=column_name,
                    verification=verification.to_dict(),
                )
        else:
            if state and state.get("status") == "planned" and state.get("spec_json"):
                plan = MigrationPlan.from_dict(json.loads(state["spec_json"]))
            else:
                plan = prepare_migration(
                    db_path,
                    target_table,
                    column_name,
                    column_type=column_type,
                    default=default,
                    not_null=not_null,
                    default_sql=default_sql,
                    column_definition=column_definition,
                    preserve_tables=preserve_tables,
                    plan_id=plan_id,
                    conn=active_conn,
                )
            result = apply_migration(plan, conn=active_conn)

        wal_after = WalStats.read(db_path) if measure_wal else None
        wal_dict = (
            WalMeasurement(wal_before, wal_after).to_dict()
            if wal_before and wal_after
            else None
        )
        result_dict = result.to_dict()
        result_dict["wal"] = wal_dict
        if receipt_path is not None:
            write_json_atomic(receipt_path, result_dict)
            result_dict["receipt_path"] = str(pathlib.Path(receipt_path).resolve())
        return MigrationResult(**result_dict)
    finally:
        active_conn.close()


def recover_migration(
    db_path: Union[str, pathlib.Path],
    target_table: Optional[str] = None,
    column_name: Optional[str] = None,
) -> MigrationResult:
    db_path = pathlib.Path(db_path)
    if not db_path.is_file():
        raise MigrationError(f"Database does not exist: {db_path}")
    conn = connect_database(db_path)
    try:
        state = get_latest_state(conn, target_table, column_name)
        if state is None:
            raise MigrationStateError("No migration state found; nothing to recover")
        plan = MigrationPlan.from_dict(json.loads(state["spec_json"]))
        return apply_migration(plan, conn=conn)
    finally:
        conn.close()


def migration_status(
    db_path: Union[str, pathlib.Path],
    target_table: Optional[str] = None,
    column_name: Optional[str] = None,
) -> Dict[str, Any]:
    db_path = pathlib.Path(db_path)
    if not db_path.is_file():
        raise MigrationError(f"Database does not exist: {db_path}")
    conn = connect_database(db_path, read_only=True)
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        tables = [
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
        ]
        target_columns = None
        if target_table and table_exists(conn, target_table):
            target_columns = [
                dataclasses.asdict(item) for item in column_infos(conn, target_table)
            ]
        states: List[Dict[str, Any]] = []
        if _state_table_exists(conn):
            rows = conn.execute(
                f"SELECT plan_id, target_table, column_name, status, created_at, "
                f"updated_at, completed_at, error FROM {quote_identifier(STATE_TABLE)} "
                "ORDER BY rowid"
            ).fetchall()
            states = [
                {
                    "plan_id": row[0],
                    "target_table": row[1],
                    "column_name": row[2],
                    "status": row[3],
                    "created_at": row[4],
                    "updated_at": row[5],
                    "completed_at": row[6],
                    "error": row[7],
                }
                for row in rows
            ]
        return {
            "database": str(db_path.resolve()),
            "journal_mode": journal_mode,
            "tables": tables,
            "target_columns": target_columns,
            "migration_states": states,
        }
    finally:
        conn.close()


def write_json_atomic(path: Union[str, pathlib.Path], payload: Any) -> pathlib.Path:
    destination = pathlib.Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(
        f".{destination.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    try:
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination


def save_table_receipts(
    path: Union[str, pathlib.Path], receipts: Sequence[TableReceipt]
) -> pathlib.Path:
    return write_json_atomic(path, [receipt.to_dict() for receipt in receipts])


def load_table_receipts(path: Union[str, pathlib.Path]) -> Tuple[TableReceipt, ...]:
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    return tuple(TableReceipt.from_dict(item) for item in data)


def read_ndjson_receipt(
    ndjson_path: Union[str, pathlib.Path],
    table: str,
    columns: Sequence[str],
    schema: str = "",
) -> TableReceipt:
    path = pathlib.Path(ndjson_path)
    aggregate = hashlib.sha256()
    checksums: List[Tuple[str, str]] = []
    count = 0
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, list):
                raise MigrationError(f"{path} line {line_number} is not a JSON array")
            if len(row) != len(columns):
                raise MigrationError(
                    f"{path} line {line_number} has {len(row)} values for "
                    f"{len(columns)} columns"
                )
            key_values = row[:1] if columns else row
            key_digest, _ = digest_row(key_values)
            row_digest_hex, _ = digest_row(row)
            checksums.append((key_digest, row_digest_hex))
            aggregate.update(row_digest_hex.encode("ascii"))
            aggregate.update(b"\n")
            count += 1
    return TableReceipt(
        table=table,
        columns=tuple(columns),
        schema_sha256=hashlib.sha256(schema.encode("utf-8")).hexdigest(),
        row_count=count,
        rows_sha256=aggregate.hexdigest(),
        row_checksums=tuple(checksums),
    )


def verify_snapshot_directory(
    db_path: Union[str, pathlib.Path],
    directory: Union[str, pathlib.Path],
) -> VerificationReport:
    directory = pathlib.Path(directory)
    conn = connect_database(db_path, read_only=True)
    try:
        receipts: List[TableReceipt] = []
        for metadata_path in sorted(directory.glob("*.metadata.json")):
            info = json.loads(metadata_path.read_text(encoding="utf-8"))
            table = str(info["name"])
            columns = tuple(info["columns"])
            schema = str(info.get("schema", ""))
            ndjson_path = metadata_path.parent / (
                metadata_path.stem.replace(".metadata", "") + ".ndjson"
            )
            expected = read_ndjson_receipt(ndjson_path, table, columns, schema)
            receipts.append(expected)
        return verify_receipts(conn, receipts)
    finally:
        conn.close()


def migrate_snapshot_directory(
    db_path: Union[str, pathlib.Path],
    directory: Union[str, pathlib.Path],
    *,
    preserve_tables: Optional[Sequence[str]] = None,
    receipt_path: Optional[Union[str, pathlib.Path]] = None,
) -> Dict[str, Any]:
    directory = pathlib.Path(directory)
    conn = connect_database(db_path)
    actions: List[Dict[str, Any]] = []
    try:
        ensure_wal(conn)
        metadata_paths = sorted(directory.glob("*.metadata.json"))
        metadata_names = {
            pathlib.Path(path).stem.replace(".metadata", "") for path in metadata_paths
        }
        for metadata_path in metadata_paths:
            info = json.loads(metadata_path.read_text(encoding="utf-8"))
            table = str(info["name"])
            desired_columns = list(info["columns"])
            schema = str(info["schema"])
            if not table_exists(conn, table):
                raise MigrationError(
                    f"Table {table!r} is missing; use sqlite-diffable load for initial restore"
                )
            live_columns = [info.name for info in column_infos(conn, table)]
            if live_columns == desired_columns:
                actions.append({"table": table, "action": "unchanged_verified"})
                continue
            added = [name for name in desired_columns if name not in live_columns]
            removed = [name for name in live_columns if name not in desired_columns]
            prefix_ok = desired_columns[: len(live_columns)] == live_columns
            if len(added) != 1 or removed or not prefix_ok:
                raise MigrationError(
                    f"Snapshot change for {table!r} is not a single additive column; "
                    "this migration path does not rewrite unrelated or changed tables"
                )
            column = added[0]
            definition = column_definition_from_schema(schema, column)
            if preserve_tables is None:
                preserved = tuple(name for name in metadata_names if name != table)
            else:
                preserved = tuple(preserve_tables)
            plan = prepare_migration(
                db_path,
                table,
                column,
                column_definition=definition,
                preserve_tables=preserved,
                conn=conn,
            )
            apply_migration(plan, conn=conn)
            actions.append(
                {
                    "table": table,
                    "action": "added_column",
                    "column": column,
                    "definition": definition,
                    "plan_id": plan.plan_id,
                }
            )
        report = verify_snapshot_directory(db_path, directory)
        if not report.ok:
            raise MigrationVerificationError(
                "Snapshot content verification failed after additive migration"
            )
        payload = {
            "status": "complete",
            "actions": actions,
            "verification": report.to_dict(),
        }
        if receipt_path is not None:
            write_json_atomic(receipt_path, payload)
            payload["receipt_path"] = str(pathlib.Path(receipt_path).resolve())
        return payload
    finally:
        conn.close()


def parse_cli_default(token: str) -> Any:
    if token.lower() == "null":
        return None
    if token.lower() == "true":
        return True
    if token.lower() == "false":
        return False
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        pass
    return token


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sqlite_diffable.migration",
        description="Apply and verify a minimal additive SQLite schema migration.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    migrate = subparsers.add_parser(
        "migrate", help="Add one column without rewriting other tables"
    )
    migrate.add_argument("dbpath")
    migrate.add_argument("--table", required=True)
    migrate.add_argument("--column", required=True)
    migrate.add_argument("--type", default="TEXT")
    migrate.add_argument("--default", type=parse_cli_default, default=MISSING)
    migrate.add_argument("--not-null", action="store_true")
    migrate.add_argument("--preserve", action="append", default=None)
    migrate.add_argument("--receipt")
    migrate.add_argument("--measure-wal", action="store_true")

    status = subparsers.add_parser("status", help="Show persisted migration state")
    status.add_argument("dbpath")
    status.add_argument("--table")
    status.add_argument("--column")

    recover = subparsers.add_parser(
        "recover", help="Resume a planned migration after reopening"
    )
    recover.add_argument("dbpath")
    recover.add_argument("--table")
    recover.add_argument("--column")

    verify_snapshot_parser = subparsers.add_parser(
        "verify-snapshot",
        help="Compare a diffable metadata/NDJSON directory with the database",
    )
    verify_snapshot_parser.add_argument("dbpath")
    verify_snapshot_parser.add_argument("directory")

    snapshot_migrate = subparsers.add_parser(
        "migrate-snapshot",
        help="Apply only the additive column change described by a snapshot",
    )
    snapshot_migrate.add_argument("dbpath")
    snapshot_migrate.add_argument("directory")
    snapshot_migrate.add_argument("--receipt")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "migrate":
            result = migrate_database(
                args.dbpath,
                args.table,
                args.column,
                column_type=args.type,
                default=args.default,
                not_null=args.not_null,
                preserve_tables=args.preserve or ("manifest",),
                receipt_path=args.receipt,
                measure_wal=args.measure_wal,
            )
            payload = result.to_dict()
        elif args.command == "status":
            payload = migration_status(args.dbpath, args.table, args.column)
        elif args.command == "recover":
            payload = recover_migration(args.dbpath, args.table, args.column).to_dict()
        elif args.command == "verify-snapshot":
            payload = verify_snapshot_directory(args.dbpath, args.directory).to_dict()
            if not payload["ok"]:
                raise MigrationVerificationError("Snapshot verification failed")
        elif args.command == "migrate-snapshot":
            payload = migrate_snapshot_directory(
                args.dbpath, args.directory, receipt_path=args.receipt
            )
        else:  # pragma: no cover
            parser.error(f"Unknown command {args.command}")
            return 2
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    except (MigrationError, sqlite3.Error, OSError, json.JSONDecodeError) as exc:
        print(
            json.dumps(
                {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
