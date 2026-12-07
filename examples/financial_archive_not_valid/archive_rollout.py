"""Shared staged CHECK-constraint rollout helpers for the demo.

The production feature is the Alembic operation pair in
``alembic.operations.ops``.  This module only encodes the financial archive
workflow used by the executable SQLite demonstration and the acceptance
runner.
"""

from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from alembic.operations import Operations

TABLE_NAME = "financial_archive"
CONSTRAINT_NAME = "ck_financial_archive_amount_nonnegative"
CONDITION = "amount_cents >= 0"
STATUS_TABLE = "archive_constraint_rollout"
ATTEMPT_TABLE = "archive_constraint_validation_attempt"

INSERT_TRIGGER = "trg_financial_archive_amount_insert"
UPDATE_TRIGGER = "trg_financial_archive_amount_update"

GUARD_REVISION = "0002_unverified_amount_check"
VALIDATE_REVISION = "0003_validate_amount_check"


class ConstraintValidationError(RuntimeError):
    """Raised when historical rows violate the deferred CHECK."""

    def __init__(self, report: dict[str, Any], capability: DialectCapability):
        self.report = report
        self.capability = capability
        ids = (
            ", ".join(str(row["id"]) for row in report["failed_rows"])
            or "none"
        )
        super().__init__(
            f"{report['failed_row_count']} historical row(s) violate "
            f"{CONSTRAINT_NAME} "
            f"on {TABLE_NAME} (ids: {ids}); clean the rows and rerun "
            f"upgrade to {VALIDATE_REVISION}"
        )


@dataclass(frozen=True)
class DialectCapability:
    name: str
    version: str
    unverified_mode: str
    native_validate: bool
    trigger_fallback: bool


def describe_dialect(connection: Connection) -> DialectCapability:
    dialect = connection.dialect
    name = dialect.name
    if name == "sqlite":
        version = sqlite3.sqlite_version
    else:
        version = ".".join(
            str(part) for part in (dialect.server_version_info or ())
        )
        if not version:
            version = "unknown"

    capabilities = {
        "postgresql": (
            "postgresql_not_valid",
            True,
            False,
        ),
        "oracle": (
            "oracle_enable_novalidate",
            True,
            False,
        ),
        "mssql": (
            "mssql_with_nocheck",
            True,
            False,
        ),
        "sqlite": (
            "sqlite_trigger_guard",
            False,
            True,
        ),
        "mysql": (
            "mysql_trigger_guard",
            False,
            True,
        ),
        "mariadb": (
            "mariadb_trigger_guard",
            False,
            True,
        ),
    }
    mode, native_validate, trigger_fallback = capabilities.get(
        name, ("unsupported", False, False)
    )
    return DialectCapability(
        name=name,
        version=version,
        unverified_mode=mode,
        native_validate=native_validate,
        trigger_fallback=trigger_fallback,
    )


def count_violations(connection: Connection) -> dict[str, Any]:
    rows = connection.execute(text(f"""
            SELECT id, archive_code, amount_cents
            FROM {TABLE_NAME}
            WHERE amount_cents < 0
            ORDER BY id
            """)).mappings().all()
    return {
        "constraint_name": CONSTRAINT_NAME,
        "table_name": TABLE_NAME,
        "failed_row_count": len(rows),
        "failed_rows": [dict(row) for row in rows],
    }


def record_rollout_state(
    connection: Connection,
    *,
    phase: str,
    enforcement_mode: str,
    failed_row_count: int,
    revision: str,
    detail: str = "",
) -> None:
    capability = describe_dialect(connection)
    connection.execute(
        text(f"DELETE FROM {STATUS_TABLE} WHERE constraint_name = :name"),
        {"name": CONSTRAINT_NAME},
    )
    connection.execute(
        text(f"""
            INSERT INTO {STATUS_TABLE} (
                constraint_name, table_name, phase, enforcement_mode,
                dialect_name, dialect_version, failed_row_count,
                alembic_revision, detail, updated_at
            ) VALUES (
                :constraint_name, :table_name, :phase, :enforcement_mode,
                :dialect_name, :dialect_version, :failed_row_count,
                :alembic_revision, :detail, CURRENT_TIMESTAMP
            )
            """),
        {
            "constraint_name": CONSTRAINT_NAME,
            "table_name": TABLE_NAME,
            "phase": phase,
            "enforcement_mode": enforcement_mode,
            "dialect_name": capability.name,
            "dialect_version": capability.version,
            "failed_row_count": failed_row_count,
            "alembic_revision": revision,
            "detail": detail,
        },
    )


def create_sqlite_trigger_guard(operations: Operations) -> None:
    operations.execute(text(f"""
            CREATE TRIGGER {INSERT_TRIGGER}
            BEFORE INSERT ON {TABLE_NAME}
            FOR EACH ROW
            WHEN NEW.amount_cents < 0
            BEGIN
                SELECT RAISE(
                    ABORT,
                    '{CONSTRAINT_NAME}: amount_cents must be >= 0'
                );
            END
            """))
    operations.execute(text(f"""
            CREATE TRIGGER {UPDATE_TRIGGER}
            BEFORE UPDATE ON {TABLE_NAME}
            FOR EACH ROW
            WHEN NEW.amount_cents < 0
            BEGIN
                SELECT RAISE(
                    ABORT,
                    '{CONSTRAINT_NAME}: amount_cents must be >= 0'
                );
            END
            """))


def drop_sqlite_trigger_guard(operations: Operations) -> None:
    operations.execute(text(f"DROP TRIGGER IF EXISTS {INSERT_TRIGGER}"))
    operations.execute(text(f"DROP TRIGGER IF EXISTS {UPDATE_TRIGGER}"))


def create_mysql_trigger_guard(operations: Operations) -> None:
    operations.execute(text(f"""
            CREATE TRIGGER {INSERT_TRIGGER}
            BEFORE INSERT ON {TABLE_NAME}
            FOR EACH ROW
            BEGIN
                IF NEW.amount_cents < 0 THEN
                    SIGNAL SQLSTATE '45000'
                    SET MESSAGE_TEXT = '{CONSTRAINT_NAME}: amount_cents must be >= 0';
                END IF;
            END
            """))
    operations.execute(text(f"""
            CREATE TRIGGER {UPDATE_TRIGGER}
            BEFORE UPDATE ON {TABLE_NAME}
            FOR EACH ROW
            BEGIN
                IF NEW.amount_cents < 0 THEN
                    SIGNAL SQLSTATE '45000'
                    SET MESSAGE_TEXT = '{CONSTRAINT_NAME}: amount_cents must be >= 0';
                END IF;
            END
            """))


def add_unverified_guard(operations: Operations) -> DialectCapability:
    connection = operations.get_bind()
    assert connection is not None
    capability = describe_dialect(connection)
    report = count_violations(connection)

    if capability.name == "postgresql":
        operations.create_check_constraint(
            CONSTRAINT_NAME,
            TABLE_NAME,
            CONDITION,
            postgresql_not_valid=True,
        )
    elif capability.name == "oracle":
        preparer = connection.dialect.identifier_preparer
        table = preparer.quote(TABLE_NAME)
        constraint = preparer.quote(CONSTRAINT_NAME)
        operations.execute(
            text(
                f"ALTER TABLE {table} ADD CONSTRAINT {constraint} "
                f"CHECK ({CONDITION}) ENABLE NOVALIDATE"
            )
        )
    elif capability.name == "mssql":
        preparer = connection.dialect.identifier_preparer
        table = preparer.quote(TABLE_NAME)
        constraint = preparer.quote(CONSTRAINT_NAME)
        operations.execute(
            text(
                f"ALTER TABLE {table} WITH NOCHECK ADD CONSTRAINT "
                f"{constraint} CHECK ({CONDITION})"
            )
        )
    elif capability.name == "sqlite":
        create_sqlite_trigger_guard(operations)
    elif capability.name in ("mysql", "mariadb"):
        create_mysql_trigger_guard(operations)
    else:
        raise NotImplementedError(
            f"No staged unverified CHECK workflow is configured for dialect "
            f"{capability.name!r} {capability.version}; clean history first "
            f"or add a dialect-specific migration strategy"
        )

    record_rollout_state(
        connection,
        phase="new_rows_guarded",
        enforcement_mode=capability.unverified_mode,
        failed_row_count=report["failed_row_count"],
        revision=GUARD_REVISION,
        detail=(
            "New INSERT/UPDATE writes are enforced; historical rows are "
            "deferred until validation"
        ),
    )
    return capability


def promote_sqlite_to_native_check(operations: Operations) -> None:
    with operations.batch_alter_table(
        TABLE_NAME, recreate="always"
    ) as batch_op:
        batch_op.create_check_constraint(CONSTRAINT_NAME, CONDITION)
    drop_sqlite_trigger_guard(operations)


def validate_or_promote(operations: Operations) -> DialectCapability:
    connection = operations.get_bind()
    assert connection is not None
    capability = describe_dialect(connection)
    report = count_violations(connection)

    if report["failed_row_count"]:
        raise ConstraintValidationError(report, capability)

    if capability.name == "sqlite":
        promote_sqlite_to_native_check(operations)
        enforcement_mode = "sqlite_batch_check_constraint"
    elif capability.name in ("mysql", "mariadb"):
        operations.create_check_constraint(
            CONSTRAINT_NAME, TABLE_NAME, CONDITION
        )
        operations.execute(text(f"DROP TRIGGER IF EXISTS {INSERT_TRIGGER}"))
        operations.execute(text(f"DROP TRIGGER IF EXISTS {UPDATE_TRIGGER}"))
        enforcement_mode = "native_check_constraint"
    elif capability.native_validate:
        operations.validate_check_constraint(CONSTRAINT_NAME, TABLE_NAME)
        enforcement_mode = "native_validated_constraint"
    else:
        raise NotImplementedError(
            f"No CHECK validation/promotion workflow is configured for "
            f"dialect {capability.name!r} {capability.version}"
        )

    record_rollout_state(
        connection,
        phase="validated",
        enforcement_mode=enforcement_mode,
        failed_row_count=0,
        revision=VALIDATE_REVISION,
        detail="All historical rows satisfy the CHECK; final schema is active",
    )
    return capability
