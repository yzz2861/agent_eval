# Copyright Amethyst Reese
# Licensed under the MIT license

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Mapping, Optional, Sequence, Union


_DDL_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_CREATE_INDEX,
        sqlite3.SQLITE_CREATE_TABLE,
        sqlite3.SQLITE_CREATE_TEMP_INDEX,
        sqlite3.SQLITE_CREATE_TEMP_TABLE,
        sqlite3.SQLITE_CREATE_TEMP_TRIGGER,
        sqlite3.SQLITE_CREATE_TEMP_VIEW,
        sqlite3.SQLITE_CREATE_TRIGGER,
        sqlite3.SQLITE_CREATE_VIEW,
        sqlite3.SQLITE_DROP_INDEX,
        sqlite3.SQLITE_DROP_TABLE,
        sqlite3.SQLITE_DROP_TEMP_INDEX,
        sqlite3.SQLITE_DROP_TEMP_TABLE,
        sqlite3.SQLITE_DROP_TEMP_TRIGGER,
        sqlite3.SQLITE_DROP_TEMP_VIEW,
        sqlite3.SQLITE_DROP_TRIGGER,
        sqlite3.SQLITE_DROP_VIEW,
        sqlite3.SQLITE_ALTER_TABLE,
        29,
        30,
        sqlite3.SQLITE_ATTACH,
        sqlite3.SQLITE_DETACH,
        sqlite3.SQLITE_ANALYZE,
        sqlite3.SQLITE_REINDEX,
    }
)
_WRITE_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_DELETE,
        sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE,
    }
)


def quote_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _table_spec(
    connection: sqlite3.Connection, table: str
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    quoted_table = quote_identifier(table)
    columns = connection.execute(
        "PRAGMA table_info(" + quoted_table + ")"
    ).fetchall()
    if not columns:
        raise sqlite3.OperationalError("unknown table: " + table)

    primary_key = tuple(column[1] for column in columns if column[5] > 0)
    if not primary_key:
        raise sqlite3.OperationalError("table without a primary key: " + table)

    return tuple(column[1] for column in columns), primary_key


def _snapshot(
    connection: sqlite3.Connection,
    specs: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]],
) -> dict[str, dict[tuple[Any, ...], dict[str, Any]]]:
    result: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = {}
    for table, (columns, primary_key) in specs.items():
        column_names = ", ".join(quote_identifier(column) for column in columns)
        rows = connection.execute(
            "SELECT " + column_names + " FROM " + quote_identifier(table)
        ).fetchall()
        primary_key_positions = [columns.index(column) for column in primary_key]
        result[table] = {
            tuple(row[index] for index in primary_key_positions): dict(
                zip(columns, row)
            )
            for row in rows
        }
    return result


def _authorizer(allowed_tables: frozenset[str]):
    def authorizer(
        action: int,
        _arg1: Optional[str],
        _arg2: Optional[str],
        _arg3: Optional[str],
        _arg4: Optional[str],
    ) -> int:
        if action in _DDL_ACTIONS:
            return sqlite3.SQLITE_DENY
        if action in _WRITE_ACTIONS and _arg1 not in allowed_tables:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    return authorizer


@dataclass(frozen=True)
class RowChange:
    """One existing row that the trial update would change."""

    table: str
    primary_key_columns: tuple[str, ...]
    primary_key: tuple[Any, ...]
    old_values: dict[str, Any]
    new_values: dict[str, Any]
    statement: str
    parameters: tuple[Any, ...]


@dataclass(frozen=True)
class DataProposal:
    """Serializable row-level changes captured from an isolated trial run."""

    tables: tuple[str, ...]
    changes: tuple[RowChange, ...]


@dataclass(frozen=True)
class RowConflict:
    """A proposal row whose current values no longer match the recorded row."""

    table: str
    primary_key_columns: tuple[str, ...]
    primary_key: tuple[Any, ...]


class ProposalConflictError(sqlite3.DatabaseError):
    """Raised when one or more proposal rows have conflicting current values."""

    def __init__(self, conflicts: Sequence[RowConflict]) -> None:
        self.conflicts = tuple(conflicts)
        descriptions = ", ".join(
            conflict.table
            + "("
            + repr(
                dict(
                    zip(
                        conflict.primary_key_columns,
                        conflict.primary_key,
                    )
                )
            )
            + ")"
            for conflict in self.conflicts
        )
        super().__init__("proposal conflicts with current rows: " + descriptions)


def create_update_proposal(
    source: sqlite3.Connection,
    tables: Union[str, Sequence[str]],
    sql: str,
    parameters: Sequence[Any] = (),
) -> DataProposal:
    """Back up the source, run one update in the copy, and diff limited tables."""
    if source.in_transaction:
        raise sqlite3.OperationalError(
            "cannot create a proposal while the source connection has a transaction"
        )

    if isinstance(tables, str):
        normalized_tables = (tables,)
    else:
        normalized_tables = tuple(dict.fromkeys(tables))
    if not normalized_tables:
        raise ValueError("at least one table must be specified")

    allowed_tables = frozenset(normalized_tables)
    with TemporaryDirectory(prefix="aiosqlite-proposal-") as directory:
        copy_path = Path(directory) / "proposal.db"
        copy = sqlite3.connect(copy_path)
        try:
            source.backup(copy)
            copy.row_factory = None
            copy.set_authorizer(_authorizer(allowed_tables))

            specs = {table: _table_spec(copy, table) for table in normalized_tables}
            before = _snapshot(copy, specs)
            copy.execute("BEGIN")
            copy.execute(sql, parameters)
            after = _snapshot(copy, specs)
            copy.rollback()
        finally:
            copy.close()

    changes: list[RowChange] = []
    for table in normalized_tables:
        columns, primary_key = specs[table]
        old_rows = before[table]
        new_rows = after[table]
        if old_rows.keys() != new_rows.keys():
            raise sqlite3.DatabaseError(
                "proposal trial may only update existing rows in " + table
            )

        for key in old_rows:
            old_values = old_rows[key]
            new_values = new_rows[key]
            changed_columns = tuple(
                column
                for column in columns
                if not _same_value(old_values[column], new_values[column])
            )
            if not changed_columns:
                continue

            assignments = ", ".join(
                quote_identifier(column) + " = ?" for column in changed_columns
            )
            conditions = " AND ".join(
                quote_identifier(column) + " IS ?" for column in columns
            )
            statement = (
                "UPDATE "
                + quote_identifier(table)
                + " SET "
                + assignments
                + " WHERE "
                + conditions
            )
            statement_parameters = tuple(
                [new_values[column] for column in changed_columns]
                + [old_values[column] for column in columns]
            )
            changes.append(
                RowChange(
                    table=table,
                    primary_key_columns=primary_key,
                    primary_key=key,
                    old_values=old_values,
                    new_values=new_values,
                    statement=statement,
                    parameters=statement_parameters,
                )
            )

    return DataProposal(tables=normalized_tables, changes=tuple(changes))


def apply_update_proposal(
    connection: sqlite3.Connection, proposal: DataProposal
) -> None:
    """Validate every recorded old row, then apply all changes atomically."""
    managed_transaction = not connection.in_transaction
    if managed_transaction:
        connection.execute("BEGIN IMMEDIATE")
    else:
        _acquire_write_lock(connection, proposal)

    try:
        specs = {table: _table_spec(connection, table) for table in proposal.tables}
        conflicts: list[RowConflict] = []
        for change in proposal.changes:
            columns, _ = specs[change.table]
            conditions = " AND ".join(
                quote_identifier(column) + " IS ?"
                for column in change.primary_key_columns
            )
            row = connection.execute(
                "SELECT "
                + ", ".join(quote_identifier(column) for column in columns)
                + " FROM "
                + quote_identifier(change.table)
                + " WHERE "
                + conditions,
                change.primary_key,
            ).fetchone()
            current = dict(zip(columns, row)) if row is not None else None
            if current is None or any(
                not _same_value(current[column], change.old_values[column])
                for column in columns
            ):
                conflicts.append(
                    RowConflict(
                        table=change.table,
                        primary_key_columns=change.primary_key_columns,
                        primary_key=change.primary_key,
                    )
                )

        if conflicts:
            raise ProposalConflictError(conflicts)

        for change in proposal.changes:
            connection.execute(change.statement, change.parameters)

        if managed_transaction:
            connection.commit()
    except BaseException:
        if managed_transaction:
            connection.rollback()
        raise


def _same_value(left: Any, right: Any) -> bool:
    return left is right or left == right


def _acquire_write_lock(
    connection: sqlite3.Connection, proposal: DataProposal
) -> None:
    table = proposal.tables[0]
    columns, _ = _table_spec(connection, table)
    column = quote_identifier(columns[0])
    connection.execute(
        "UPDATE "
        + quote_identifier(table)
        + " SET "
        + column
        + " = "
        + column
        + " WHERE 0"
    )
