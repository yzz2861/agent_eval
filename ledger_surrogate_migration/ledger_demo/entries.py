"""SQLite entry adapters for the natural-key and surrogate-key processes."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REVISION_BASELINE = "0001_natural_ledger"
REVISION_COMPAT = "0002_compatible_surrogate"
REVISION_FINAL = "0003_finalize_surrogate"

STATE_LABELS = {
    REVISION_BASELINE: "state_0_natural_baseline",
    REVISION_COMPAT: "state_1_compatible_dual_write",
    REVISION_FINAL: "state_2_surrogate_final",
}

BUSINESS_COLUMNS = (
    "ledger_no",
    "title",
    "amount_cents",
    "status",
    "updated_at",
)

VALID_STATUSES = ("OPEN", "POSTED", "CLOSED")


class LedgerEntryError(Exception):
    code = "ledger_entry_error"
    exit_code = 1


class RecordNotFound(LedgerEntryError):
    code = "record_not_found"
    exit_code = 2


class InvalidLedgerWrite(LedgerEntryError):
    code = "invalid_ledger_write"
    exit_code = 2


class SurrogateSchemaUnavailable(LedgerEntryError):
    code = "surrogate_schema_absent"
    exit_code = 3


class LegacyContractRetired(LedgerEntryError):
    code = "legacy_primary_key_contract_retired"
    exit_code = 4


def now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def connect_database(db_path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(db_path))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def current_revision(connection: sqlite3.Connection) -> str | None:
    try:
        row = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
    except sqlite3.Error:
        return None
    return row["version_num"] if row is not None else None


def table_names(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    ).fetchall()
    return {row["name"] for row in rows}


def table_columns(
    connection: sqlite3.Connection, table_name: str
) -> list[dict[str, Any]]:
    rows = connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    return [
        {
            "name": row["name"],
            "type": row["type"],
            "not_null": bool(row["notnull"]),
            "default": row["dflt_value"],
            "primary_key_position": row["pk"],
        }
        for row in rows
    ]


def trigger_names(connection: sqlite3.Connection) -> list[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'trigger' AND name LIKE 'trg_ledger_%' "
        "ORDER BY name"
    ).fetchall()
    return [row["name"] for row in rows]


def migration_records(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    try:
        rows = connection.execute(
            "SELECT revision, stage, compatible_writes, rollback_allowed, "
            "summary, recorded_at FROM ledger_migration_records ORDER BY rowid"
        ).fetchall()
    except sqlite3.Error:
        return []
    return [
        {
            "revision": row["revision"],
            "stage": row["stage"],
            "compatible_writes": bool(row["compatible_writes"]),
            "rollback_allowed": bool(row["rollback_allowed"]),
            "summary": row["summary"],
            "recorded_at": row["recorded_at"],
        }
        for row in rows
    ]


def schema_snapshot(connection: sqlite3.Connection) -> dict[str, Any]:
    revision = current_revision(connection)
    tables = table_names(connection)
    return {
        "alembic_revision": revision,
        "state": STATE_LABELS.get(revision or "", "unmigrated"),
        "tables": sorted(tables),
        "natural_table_columns": (
            table_columns(connection, "ledger_entries")
            if "ledger_entries" in tables
            else []
        ),
        "surrogate_table_columns": (
            table_columns(connection, "ledger_surrogate_entries")
            if "ledger_surrogate_entries" in tables
            else []
        ),
        "synchronization_triggers": trigger_names(connection),
        "migration_records": migration_records(connection),
    }


def natural_primary_key_contract(connection: sqlite3.Connection) -> bool:
    if "ledger_entries" not in table_names(connection):
        return False
    return any(
        column["name"] == "ledger_no"
        and column["primary_key_position"] == 1
        for column in table_columns(connection, "ledger_entries")
    )


def _business_values(
    *,
    ledger_no: str,
    title: str | None,
    amount_cents: int | None,
    status: str | None,
    updated_at: str | None,
    existing: sqlite3.Row | None = None,
) -> dict[str, Any]:
    if not ledger_no or not ledger_no.strip():
        raise InvalidLedgerWrite("ledger_no is required")
    resolved_status = status or (existing["status"] if existing else "OPEN")
    if resolved_status not in VALID_STATUSES:
        raise InvalidLedgerWrite(
            f"status must be one of: {', '.join(VALID_STATUSES)}"
        )
    resolved_title = title if title is not None else (
        existing["title"] if existing else None
    )
    resolved_amount = (
        amount_cents
        if amount_cents is not None
        else (existing["amount_cents"] if existing else None)
    )
    if resolved_title is None or not str(resolved_title).strip():
        raise InvalidLedgerWrite("title is required")
    if resolved_amount is None or int(resolved_amount) < 0:
        raise InvalidLedgerWrite("amount_cents must be a non-negative integer")
    resolved_updated_at = updated_at or (
        existing["updated_at"] if existing else now_iso()
    )
    return {
        "ledger_no": ledger_no.strip(),
        "title": str(resolved_title),
        "amount_cents": int(resolved_amount),
        "status": resolved_status,
        "updated_at": resolved_updated_at,
    }


@dataclass
class NaturalEntry:
    """The legacy process entry: it addresses rows by ledger_no."""

    db_path: str | Path
    connection: sqlite3.Connection | None = None

    def __post_init__(self) -> None:
        if self.connection is None:
            self.connection = connect_database(self.db_path)

    def close(self) -> None:
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def __enter__(self) -> NaturalEntry:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    @property
    def conn(self) -> sqlite3.Connection:
        if self.connection is None:
            raise RuntimeError("NaturalEntry is closed")
        return self.connection

    def read(self, ledger_no: str) -> dict[str, Any]:
        revision = current_revision(self.conn)
        row = self.conn.execute(
            "SELECT ledger_no, title, amount_cents, status, updated_at "
            "FROM ledger_entries WHERE ledger_no = ?",
            (ledger_no,),
        ).fetchone()
        if row is None:
            raise RecordNotFound(f"natural ledger record not found: {ledger_no}")

        payload: dict[str, Any] = {
            "entry": "natural_key_process",
            "state": STATE_LABELS.get(revision or "", "unknown"),
            "requested_key": {"ledger_no": ledger_no},
            "physical_table": "ledger_entries",
            "native_view": {column: row[column] for column in BUSINESS_COLUMNS},
        }

        if revision == REVISION_COMPAT:
            surrogate = self.conn.execute(
                "SELECT id FROM ledger_surrogate_entries WHERE ledger_no = ?",
                (ledger_no,),
            ).fetchone()
            payload["linked_surrogate_id"] = (
                surrogate["id"] if surrogate is not None else None
            )
        elif revision == REVISION_FINAL:
            canonical = self.conn.execute(
                "SELECT id FROM ledger_entries WHERE ledger_no = ?",
                (ledger_no,),
            ).fetchone()
            payload["canonical_surrogate_id"] = (
                canonical["id"] if canonical is not None else None
            )
        else:
            payload["linked_surrogate_id"] = None
        return payload

    def write(
        self,
        ledger_no: str,
        *,
        title: str | None = None,
        amount_cents: int | None = None,
        status: str | None = None,
        updated_at: str | None = None,
        enforce_legacy_contract: bool = True,
    ) -> dict[str, Any]:
        if enforce_legacy_contract and not natural_primary_key_contract(
            self.conn
        ):
            columns = table_columns(self.conn, "ledger_entries")
            raise LegacyContractRetired(
                "Old natural-key process requires ledger_no to be the primary "
                f"key; current ledger_entries key columns: {columns}"
            )

        existing = self.conn.execute(
            "SELECT ledger_no, title, amount_cents, status, updated_at "
            "FROM ledger_entries WHERE ledger_no = ?",
            (ledger_no,),
        ).fetchone()
        values = _business_values(
            ledger_no=ledger_no,
            title=title,
            amount_cents=amount_cents,
            status=status,
            updated_at=updated_at,
            existing=existing,
        )

        try:
            if existing is None:
                self.conn.execute(
                    "INSERT INTO ledger_entries "
                    "(ledger_no, title, amount_cents, status, updated_at) "
                    "VALUES (:ledger_no, :title, :amount_cents, :status, "
                    ":updated_at)",
                    values,
                )
            else:
                self.conn.execute(
                    "UPDATE ledger_entries SET title = :title, "
                    "amount_cents = :amount_cents, status = :status, "
                    "updated_at = :updated_at WHERE ledger_no = :ledger_no",
                    values,
                )
            self.conn.commit()
        except sqlite3.Error as exc:
            self.conn.rollback()
            raise LedgerEntryError(f"natural-key write failed: {exc}") from exc

        return self.read(values["ledger_no"])


@dataclass
class SurrogateEntry:
    """The new entry process: it addresses rows by the generated id."""

    db_path: str | Path
    connection: sqlite3.Connection | None = None

    def __post_init__(self) -> None:
        if self.connection is None:
            self.connection = connect_database(self.db_path)

    def close(self) -> None:
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def __enter__(self) -> SurrogateEntry:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    @property
    def conn(self) -> sqlite3.Connection:
        if self.connection is None:
            raise RuntimeError("SurrogateEntry is closed")
        return self.connection

    def _table_name(self) -> str:
        revision = current_revision(self.conn)
        if revision == REVISION_FINAL:
            return "ledger_entries"
        if revision == REVISION_COMPAT and (
            "ledger_surrogate_entries" in table_names(self.conn)
        ):
            return "ledger_surrogate_entries"
        raise SurrogateSchemaUnavailable(
            "Surrogate table is not present before 0002_compatible_surrogate"
        )

    def read(
        self,
        surrogate_id: int | None = None,
        ledger_no: str | None = None,
    ) -> dict[str, Any]:
        table_name = self._table_name()
        if surrogate_id is not None:
            row = self.conn.execute(
                "SELECT id, ledger_no, title, amount_cents, status, "
                "updated_at FROM " + table_name + " WHERE id = ?",
                (surrogate_id,),
            ).fetchone()
            requested_key = {"id": surrogate_id}
        elif ledger_no is not None:
            row = self.conn.execute(
                "SELECT id, ledger_no, title, amount_cents, status, "
                "updated_at FROM " + table_name + " WHERE ledger_no = ?",
                (ledger_no,),
            ).fetchone()
            requested_key = {"ledger_no": ledger_no}
        else:
            raise InvalidLedgerWrite("either id or ledger_no is required")

        if row is None:
            raise RecordNotFound(
                f"surrogate ledger record not found: {requested_key}"
            )

        revision = current_revision(self.conn)
        return {
            "entry": "surrogate_key_process",
            "state": STATE_LABELS.get(revision or "", "unknown"),
            "requested_key": requested_key,
            "physical_table": table_name,
            "native_view": {
                "id": row["id"],
                "ledger_no": row["ledger_no"],
                "title": row["title"],
                "amount_cents": row["amount_cents"],
                "status": row["status"],
                "updated_at": row["updated_at"],
            },
        }

    def create(
        self,
        *,
        ledger_no: str,
        title: str,
        amount_cents: int,
        status: str = "OPEN",
        updated_at: str | None = None,
    ) -> dict[str, Any]:
        table_name = self._table_name()
        values = _business_values(
            ledger_no=ledger_no,
            title=title,
            amount_cents=amount_cents,
            status=status,
            updated_at=updated_at,
        )
        try:
            cursor = self.conn.execute(
                f"INSERT INTO {table_name} "
                "(ledger_no, title, amount_cents, status, updated_at) "
                "VALUES (:ledger_no, :title, :amount_cents, :status, "
                ":updated_at)",
                values,
            )
            self.conn.commit()
        except sqlite3.Error as exc:
            self.conn.rollback()
            raise LedgerEntryError(f"surrogate-key create failed: {exc}") from exc
        return self.read(surrogate_id=cursor.lastrowid)

    def write(
        self,
        surrogate_id: int,
        *,
        title: str | None = None,
        amount_cents: int | None = None,
        status: str | None = None,
        updated_at: str | None = None,
    ) -> dict[str, Any]:
        table_name = self._table_name()
        existing = self.conn.execute(
            "SELECT id, ledger_no, title, amount_cents, status, updated_at "
            f"FROM {table_name} WHERE id = ?",
            (surrogate_id,),
        ).fetchone()
        if existing is None:
            raise RecordNotFound(f"surrogate ledger record not found: id={surrogate_id}")

        values = _business_values(
            ledger_no=existing["ledger_no"],
            title=title,
            amount_cents=amount_cents,
            status=status,
            updated_at=updated_at,
            existing=existing,
        )
        try:
            self.conn.execute(
                f"UPDATE {table_name} SET title = :title, "
                "amount_cents = :amount_cents, status = :status, "
                "updated_at = :updated_at WHERE id = :id",
                {**values, "id": surrogate_id},
            )
            self.conn.commit()
        except sqlite3.Error as exc:
            self.conn.rollback()
            raise LedgerEntryError(f"surrogate-key write failed: {exc}") from exc
        return self.read(surrogate_id=surrogate_id)
