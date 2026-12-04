from __future__ import annotations

import json
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import TextIO

from sqlalchemy import Column
from sqlalchemy import MetaData
from sqlalchemy import String
from sqlalchemy import Table


_BATCH_OPTION_NAMES = (
    "batch_output",
    "output_batches",
    "structured_batches",
    "structured_output",
    "output_as_batches",
    "sql_batches",
    "offline_batches",
    "as_batches",
    "batched_output",
    "batch_sql",
    "batched_sql",
    "sql_batch_output",
    "offline_batch_output",
    "structured_sql",
    "structured_sql_output",
    "batch_mode",
    "output_batch",
    "emit_batches",
    "structured_batch",
    "batch_statements",
    "as_structured_batches",
    "batch",
    "batches",
    "sql_batch",
    "structured",
    "json_output",
    "json_lines",
    "batch_sql_output",
)

_FORMAT_OPTION_NAMES = (
    "output_format",
    "offline_output_format",
    "sql_output_format",
    "output_mode",
    "offline_output_mode",
    "sql_output_mode",
    "offline_output",
    "sql_output",
)

_STRUCTURED_VALUES = {
    True,
    "batch",
    "batches",
    "json",
    "jsonl",
    "json-lines",
    "json_lines",
    "structured-json",
    "alembic-batches",
    "structured",
    "structured-batches",
}

def structured_output_requested(opts: Mapping[str, Any]) -> bool:
    """Return True if the migration context asks for batch output.

    A number of spellings are accepted so that ``env.py`` scripts and
    programmatic callers can use the natural name for their application.  The
    canonical spelling is ``batch_output=True``.

    """

    for name in _BATCH_OPTION_NAMES:
        if name not in opts:
            continue
        value = opts[name]
        if isinstance(value, str):
            value = value.strip().lower()
        if value in _STRUCTURED_VALUES:
            return True

    for name in _FORMAT_OPTION_NAMES:
        if name not in opts:
            continue
        value = opts[name]
        if isinstance(value, str):
            value = value.strip().lower()
        if value in _STRUCTURED_VALUES:
            return True

    return False


def _single_version(versions: Sequence[str]) -> str | list[str] | None:
    if len(versions) == 1:
        return versions[0]
    elif versions:
        return list(versions)
    else:
        return None


@dataclass
class OfflineBatch:
    """A self-contained, executable unit of offline SQL output.

    ``statements`` contains every complete SQL statement emitted for this
    batch, in execution order.  Statements are never split on semicolons, so
    trigger bodies, string literals containing semicolons, and other
    multi-semicolon constructs stay intact.

    ``version_after`` is the revision state that must be recorded only after
    all statements in the batch have succeeded.  ``version_statements``
    contains the equivalent SQL that Alembic would have emitted in plain SQL
    mode; it is supplied for consumers that want to replay the version table
    changes themselves.

    """

    batch: int
    statements: list[str] = field(default_factory=list)
    migration_statements: list[str] = field(default_factory=list)
    version_statements: list[str] = field(default_factory=list)
    version_before: list[str] = field(default_factory=list)
    version_after: list[str] = field(default_factory=list)
    transaction_mode: str = "none"
    transactional_ddl: bool = False
    transaction_per_migration: bool = False
    step: str | None = None
    from_revision: str | list[str] | None = None
    to_revision: str | list[str] | None = None
    is_upgrade: bool | None = None
    has_version_point: bool = True
    version_table: str | None = None
    version_table_schema: str | None = None

    @property
    def all_statements(self) -> list[str]:
        """Return all statements, including version-table statements."""

        return list(self.statements)

    def to_dict(self) -> dict[str, Any]:
        version_before = sorted(self.version_before)
        version_after = sorted(self.version_after)
        version = _single_version(version_after)
        statements = list(self.migration_statements)
        return {
            "type": "batch",
            "batch": self.batch,
            "batch_number": self.batch,
            "batch_index": self.batch,
            "index": self.batch,
            "statements": statements,
            "complete_statements": statements,
            "full_statements": statements,
            "sql": statements,
            "queries": statements,
            "all_statements": list(self.statements),
            "migration_statements": list(self.migration_statements),
            "version_statements": list(self.version_statements),
            "version_before": version_before,
            "version_after": version_after,
            "version_state": {
                "before": version_before,
                "after": version_after,
            },
            "version_points": version_after,
            "versions": version_after,
            "version": version,
            "version_point": version,
            "version_num": version,
            "version_table": self.version_table,
            "version_table_schema": self.version_table_schema,
            "revision": self.to_revision,
            "revision_point": self.to_revision,
            "from_revision": self.from_revision,
            "to_revision": self.to_revision,
            "from_version": self.from_revision,
            "to_version": self.to_revision,
            "transaction_mode": self.transaction_mode,
            "transaction": self.transaction_mode,
            "transactional": self.transaction_mode != "none",
            "transactional_ddl": self.transactional_ddl,
            "transaction_per_migration": (
                self.transaction_per_migration
            ),
            "step": self.step,
            "is_upgrade": self.is_upgrade,
        }


def write_batch(output_buffer: TextIO, batch: OfflineBatch) -> None:
    """Write one JSON-lines batch record to ``output_buffer``."""

    output_buffer.write(
        json.dumps(batch.to_dict(), ensure_ascii=False, sort_keys=True)
        + "\n"
    )
    output_buffer.flush()


def _batch_from_mapping(data: Mapping[str, Any]) -> OfflineBatch:
    statements = data.get("statements")
    if statements is None:
        statements = data.get("all_statements", ())
    has_version_point = any(
        key in data
        for key in (
            "version_after",
            "version",
            "version_num",
            "version_point",
            "versions",
        )
    )
    version_after = data.get("version_after")
    if version_after is None:
        versions = data.get("versions")
        version = data.get("version")
        if version is None:
            version = data.get("version_num")
        if version is None:
            version = versions
        if version is None:
            version_after = []
        elif isinstance(version, str):
            version_after = [version]
        else:
            version_after = list(version)
    elif isinstance(version_after, str):
        version_after = [version_after]

    return OfflineBatch(
        batch=int(data.get("batch", 1)),
        statements=list(statements),
        migration_statements=list(data.get("migration_statements", ())),
        version_statements=list(data.get("version_statements", ())),
        version_before=list(data.get("version_before", ())),
        version_after=list(version_after),
        transaction_mode=str(
            data.get(
                "transaction_mode",
                data.get("transaction", "none"),
            )
        ),
        transactional_ddl=bool(data.get("transactional_ddl", False)),
        transaction_per_migration=bool(
            data.get("transaction_per_migration", False)
        ),
        step=data.get("step"),
        from_revision=data.get("from_revision"),
        to_revision=data.get("to_revision", data.get("revision")),
        is_upgrade=data.get("is_upgrade"),
        has_version_point=has_version_point,
        version_table=data.get("version_table"),
        version_table_schema=data.get("version_table_schema"),
    )


def _source_text(source: str | bytes | TextIO) -> str:
    if isinstance(source, bytes):
        return source.decode("utf-8")
    elif isinstance(source, str):
        return source
    else:
        return source.read()


def iter_batches(
    source: str | bytes | TextIO | Iterable[Mapping[str, Any] | OfflineBatch],
) -> Iterator[OfflineBatch]:
    """Iterate over structured offline batches.

    Both JSON-lines output (the native Alembic format) and a single JSON
    document containing a list of batches are accepted.  A mapping that
    describes one batch is also accepted.

    """

    if isinstance(source, Mapping):
        yield _batch_from_mapping(source)
        return

    if isinstance(source, (str, bytes)) or hasattr(source, "read"):
        text = _source_text(source).strip()
        if not text:
            return
        if text.startswith("["):
            records: Any = json.loads(text)
        elif text.startswith("{"):
            try:
                records = json.loads(text)
            except json.JSONDecodeError:
                records = None
            if records is None:
                records = [
                    json.loads(line)
                    for line in text.splitlines()
                    if line.strip()
                ]
            elif isinstance(records, Mapping) and "batches" in records:
                records = records["batches"]
            else:
                records = [records]
        else:
            records = [
                json.loads(line)
                for line in text.splitlines()
                if line.strip()
            ]
        source = records

    for record in source:
        if isinstance(record, OfflineBatch):
            yield record
        else:
            yield _batch_from_mapping(record)


def load_batches(
    source: str | bytes | TextIO | Iterable[Mapping[str, Any] | OfflineBatch],
) -> list[OfflineBatch]:
    """Load all structured batches from ``source``."""

    return list(iter_batches(source))


class BatchExecutor:
    """Execute structured offline output against a SQLAlchemy connection.

    Each batch is executed as a unit: every statement in ``statements`` is
    passed to the driver as-is, then ``version_after`` is written as the final
    version point.  A trigger body that contains semicolons is therefore
    delivered to the database in one piece and the version table cannot
    advance before the batch's SQL has succeeded.

    If the connection is already inside a transaction, the caller owns its
    transaction boundary.  Otherwise, ``transaction_mode='all'`` wraps all
    batches in one transaction and every other mode uses one transaction per
    batch.

    """

    def __init__(
        self,
        connection: Any,
        *,
        version_table: str = "alembic_version",
        version_table_schema: str | None = None,
        apply_version_points: bool = True,
    ) -> None:
        self.connection = connection
        self.version_table = version_table
        self.version_table_schema = version_table_schema
        self.apply_version_points = apply_version_points

    def execute(
        self,
        source: (
            str
            | bytes
            | TextIO
            | Iterable[Mapping[str, Any] | OfflineBatch]
        ),
    ) -> None:
        batches = load_batches(source)
        if not batches:
            return

        if not hasattr(self.connection, "in_transaction"):
            # Accept an Engine as well as a Connection.
            with self.connection.begin() as connection:
                original = self.connection
                self.connection = connection
                try:
                    for batch in batches:
                        self._execute_batch(batch)
                finally:
                    self.connection = original
            return

        if all(batch.transaction_mode == "all" for batch in batches):
            self._run_all(batches)
        else:
            for batch in batches:
                self._run_batch_in_transaction(batch)

    def _run_all(self, batches: Sequence[OfflineBatch]) -> None:
        if self.connection.in_transaction():
            for batch in batches:
                self._execute_batch(batch)
        else:
            with self.connection.begin():
                for batch in batches:
                    self._execute_batch(batch)

    def _run_batch_in_transaction(self, batch: OfflineBatch) -> None:
        if self.connection.in_transaction():
            self._execute_batch(batch)
        else:
            with self.connection.begin():
                self._execute_batch(batch)

    def _execute_batch(self, batch: OfflineBatch) -> None:
        for statement in batch.statements:
            self.connection.exec_driver_sql(statement)

        if self.apply_version_points and batch.has_version_point:
            self._apply_version_point(
                batch.version_after,
                version_table=batch.version_table,
                version_table_schema=batch.version_table_schema,
            )

    def _version_table(
        self, version_table: str | None, version_table_schema: str | None
    ) -> Table:
        return Table(
            version_table or self.version_table,
            MetaData(),
            Column("version_num", String(32), nullable=False),
            schema=version_table_schema or self.version_table_schema,
        )

    def _apply_version_point(
        self,
        heads: Sequence[str],
        *,
        version_table: str | None = None,
        version_table_schema: str | None = None,
    ) -> None:
        table = self._version_table(version_table, version_table_schema)
        table.create(self.connection, checkfirst=True)
        self.connection.execute(table.delete())
        for head in heads:
            self.connection.execute(
                table.insert().values(version_num=head)
            )


def execute_batches(
    connection: Any,
    source: str | bytes | TextIO | Iterable[Mapping[str, Any] | OfflineBatch],
    **kw: Any,
) -> None:
    """Execute structured offline batches using :class:`.BatchExecutor`."""

    BatchExecutor(connection, **kw).execute(source)


Batch = OfflineBatch
"""Alias for :class:`.OfflineBatch`."""

read_batches = iter_batches
execute_offline_batches = execute_batches
