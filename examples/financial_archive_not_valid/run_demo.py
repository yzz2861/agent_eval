#!/usr/bin/env python3
"""End-to-end acceptance script for the staged financial archive CHECK.

The script drives the real Alembic migration directory against a SQLite
file database and verifies the requested sequence:

1. upgrade through the unverified guard revision;
2. one valid and one invalid new write transaction;
3. the validation revision fails with the historical bad-row count;
4. cleaning the historical row leaves Alembic at the guard revision;
5. rerunning upgrade installs the final native CHECK and completes.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from sqlalchemy import create_engine, inspect, text  # noqa: E402
from sqlalchemy.exc import SQLAlchemyError  # noqa: E402

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
import archive_rollout as rollout  # noqa: E402

logging.basicConfig(level=logging.WARNING)


def find_exception(
    exc: BaseException, expected_type: type[BaseException]
) -> Any:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, expected_type):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def emit(stage: str, **payload: Any) -> None:
    print(
        f"DEMO_STAGE {stage} {json.dumps(payload, ensure_ascii=False, sort_keys=True)}"
    )


def alembic_version(engine: Any) -> str | None:
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one_or_none()


def rollout_state(engine: Any) -> dict[str, Any] | None:
    with engine.connect() as connection:
        row = (
            connection.execute(
                text(f"""
                SELECT phase, enforcement_mode, dialect_name,
                       dialect_version, failed_row_count, alembic_revision
                FROM {rollout.STATUS_TABLE}
                WHERE constraint_name = :constraint_name
                """),
                {"constraint_name": rollout.CONSTRAINT_NAME},
            )
            .mappings()
            .first()
        )
    return dict(row) if row is not None else None


def trigger_names(engine: Any) -> list[str]:
    with engine.connect() as connection:
        rows = (
            connection.execute(
                text(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'trigger' AND tbl_name = :table_name "
                    "ORDER BY name"
                ),
                {"table_name": rollout.TABLE_NAME},
            )
            .scalars()
            .all()
        )
    return list(rows)


def table_ddl(engine: Any) -> str:
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT sql FROM sqlite_master "
                "WHERE type = 'table' AND name = :table_name"
            ),
            {"table_name": rollout.TABLE_NAME},
        ).scalar_one()


def insert_archive_row(
    engine: Any, *, row_id: int, code: str, amount_cents: int
) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(f"""
                INSERT INTO {rollout.TABLE_NAME}
                    (id, archive_code, amount_cents, currency)
                VALUES
                    (:id, :archive_code, :amount_cents, 'CNY')
                """),
            {
                "id": row_id,
                "archive_code": code,
                "amount_cents": amount_cents,
            },
        )


def record_validation_attempt(engine: Any, report: dict[str, Any]) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(f"""
                INSERT INTO {rollout.ATTEMPT_TABLE}
                    (constraint_name, attempted_revision, failed_row_count,
                     failed_ids)
                VALUES (:constraint_name, :attempted_revision, :failed_count,
                        :failed_ids)
                """),
            {
                "constraint_name": rollout.CONSTRAINT_NAME,
                "attempted_revision": rollout.VALIDATE_REVISION,
                "failed_count": report["failed_row_count"],
                "failed_ids": json.dumps(
                    [row["id"] for row in report["failed_rows"]]
                ),
            },
        )


def make_config(database_path: Path) -> Config:
    config = Config(str(HERE / "alembic.ini"))
    config.set_main_option("script_location", str(HERE / "migrations"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path}")
    return config


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--db-path",
        type=Path,
        default=Path(tempfile.gettempdir())
        / "alembic_financial_archive_not_valid_demo.sqlite3",
    )
    parser.add_argument("--keep-db", action="store_true")
    args = parser.parse_args()

    database_path = args.db_path.expanduser().resolve()
    if not args.keep_db:
        for suffix in ("", "-wal", "-shm"):
            try:
                (database_path.with_name(database_path.name + suffix)).unlink()
            except FileNotFoundError:
                pass

    database_url = f"sqlite:///{database_path}"
    config = make_config(database_path)
    engine = create_engine(database_url)
    summary: dict[str, Any] = {"database_path": str(database_path)}

    try:
        command.upgrade(config, rollout.GUARD_REVISION)
        version_after_guard = alembic_version(engine)
        state_after_guard = rollout_state(engine)
        triggers_after_guard = trigger_names(engine)
        summary["after_guard"] = {
            "alembic_version": version_after_guard,
            "rollout_state": state_after_guard,
            "triggers": triggers_after_guard,
        }
        emit(
            "guard_upgrade",
            alembic_version=version_after_guard,
            state=state_after_guard,
            triggers=triggers_after_guard,
        )
        assert version_after_guard == rollout.GUARD_REVISION
        assert state_after_guard is not None
        assert state_after_guard["phase"] == "new_rows_guarded"
        assert state_after_guard["enforcement_mode"] == "sqlite_trigger_guard"
        assert state_after_guard["failed_row_count"] == 1
        assert set(triggers_after_guard) == {
            rollout.INSERT_TRIGGER,
            rollout.UPDATE_TRIGGER,
        }

        insert_archive_row(
            engine,
            row_id=2,
            code="FA-2026-NEW-VALID",
            amount_cents=2500,
        )
        emit("valid_new_write", transaction="committed", row_id=2)

        bad_write_error: Exception | None = None
        try:
            insert_archive_row(
                engine,
                row_id=3,
                code="FA-2026-NEW-BAD",
                amount_cents=-1,
            )
        except SQLAlchemyError as exc:
            bad_write_error = exc
        assert bad_write_error is not None, "bad new write was not blocked"
        with engine.connect() as connection:
            bad_new_count = connection.execute(
                text(
                    f"SELECT COUNT(*) FROM {rollout.TABLE_NAME} "
                    "WHERE id = 3"
                )
            ).scalar_one()
        emit(
            "bad_new_write_blocked",
            error_type=type(bad_write_error).__name__,
            message=str(bad_write_error).splitlines()[0],
            persisted_bad_new_rows=bad_new_count,
        )
        assert bad_new_count == 0

        validation_error: BaseException | None = None
        try:
            command.upgrade(config, "head")
        except BaseException as exc:  # noqa: BLE001 - acceptance reports it
            validation_error = exc
        assert (
            validation_error is not None
        ), "validation unexpectedly succeeded"
        validation_failure = find_exception(
            validation_error, rollout.ConstraintValidationError
        )
        assert (
            validation_failure is not None
        ), f"unexpected validation failure: {validation_error!r}"
        report = validation_failure.report
        record_validation_attempt(engine, report)
        version_after_failed_validation = alembic_version(engine)
        state_after_failed_validation = rollout_state(engine)
        triggers_after_failed_validation = trigger_names(engine)
        summary["failed_validation"] = {
            "error_type": type(validation_error).__name__,
            "report": report,
            "alembic_version": version_after_failed_validation,
            "rollout_state": state_after_failed_validation,
            "triggers": triggers_after_failed_validation,
        }
        emit(
            "validation_failed",
            error_type=type(validation_error).__name__,
            report=report,
            alembic_version=version_after_failed_validation,
            state=state_after_failed_validation,
        )
        assert report["failed_row_count"] == 1
        assert report["failed_rows"][0]["id"] == 1
        assert version_after_failed_validation == rollout.GUARD_REVISION
        assert state_after_failed_validation is not None
        assert state_after_failed_validation["phase"] == "new_rows_guarded"
        assert set(triggers_after_failed_validation) == {
            rollout.INSERT_TRIGGER,
            rollout.UPDATE_TRIGGER,
        }

        with engine.begin() as connection:
            cleaned = connection.execute(
                text(
                    f"UPDATE {rollout.TABLE_NAME} "
                    "SET amount_cents = :amount_cents "
                    "WHERE id = 1 AND amount_cents < 0"
                ),
                {"amount_cents": 4200},
            )
        assert cleaned.rowcount == 1
        emit("historical_row_cleaned", row_id=1, new_amount_cents=4200)

        command.upgrade(config, "head")
        version_final = alembic_version(engine)
        state_final = rollout_state(engine)
        triggers_final = trigger_names(engine)
        ddl_final = table_ddl(engine)
        check_constraints = inspect(engine).get_check_constraints(
            rollout.TABLE_NAME
        )
        summary["final"] = {
            "alembic_version": version_final,
            "rollout_state": state_final,
            "triggers": triggers_final,
            "table_ddl": ddl_final,
            "check_constraints": check_constraints,
        }
        emit(
            "final_upgrade",
            alembic_version=version_final,
            state=state_final,
            triggers=triggers_final,
            check_constraints=[
                {"name": item.get("name"), "sqltext": item.get("sqltext")}
                for item in check_constraints
            ],
        )
        assert version_final == rollout.VALIDATE_REVISION
        assert state_final is not None
        assert state_final["phase"] == "validated"
        assert (
            state_final["enforcement_mode"] == "sqlite_batch_check_constraint"
        )
        assert state_final["failed_row_count"] == 0
        assert triggers_final == []
        assert rollout.CONSTRAINT_NAME in ddl_final
        assert rollout.CONDITION in ddl_final
        assert any(
            item.get("name") == rollout.CONSTRAINT_NAME
            and rollout.CONDITION.replace(" ", "")
            in str(item.get("sqltext", "")).replace(" ", "")
            for item in check_constraints
        )

        final_bad_error: Exception | None = None
        try:
            insert_archive_row(
                engine,
                row_id=4,
                code="FA-2026-FINAL-BAD",
                amount_cents=-7,
            )
        except SQLAlchemyError as exc:
            final_bad_error = exc
        assert final_bad_error is not None, "final CHECK did not block bad row"
        emit(
            "final_native_check_blocks_bad_write",
            error_type=type(final_bad_error).__name__,
        )

        print(
            "DEMO_ACCEPTANCE_OK "
            + json.dumps(
                summary, ensure_ascii=False, sort_keys=True, default=str
            )
        )
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
