"""SQLite synchronization DDL shared by staged ledger migrations."""

from __future__ import annotations

from collections.abc import Callable

Execute = Callable[[str], object]

SYNC_TRIGGER_NAMES = (
    "trg_ledger_natural_to_surrogate_insert",
    "trg_ledger_natural_to_surrogate_update",
    "trg_ledger_natural_to_surrogate_delete",
    "trg_ledger_surrogate_to_natural_insert",
    "trg_ledger_surrogate_to_natural_update",
    "trg_ledger_surrogate_to_natural_delete",
)

SYNC_TRIGGER_STATEMENTS = (
    """
    CREATE TRIGGER trg_ledger_natural_to_surrogate_insert
    AFTER INSERT ON ledger_entries
    FOR EACH ROW
    BEGIN
        INSERT OR IGNORE INTO ledger_surrogate_entries (
            ledger_no, title, amount_cents, status, updated_at
        ) VALUES (
            NEW.ledger_no, NEW.title, NEW.amount_cents,
            NEW.status, NEW.updated_at
        );
    END
    """,
    """
    CREATE TRIGGER trg_ledger_natural_to_surrogate_update
    AFTER UPDATE ON ledger_entries
    FOR EACH ROW
    WHEN NEW.ledger_no IS NOT OLD.ledger_no
      OR NEW.title IS NOT OLD.title
      OR NEW.amount_cents IS NOT OLD.amount_cents
      OR NEW.status IS NOT OLD.status
      OR NEW.updated_at IS NOT OLD.updated_at
    BEGIN
        UPDATE ledger_surrogate_entries
        SET ledger_no = NEW.ledger_no,
            title = NEW.title,
            amount_cents = NEW.amount_cents,
            status = NEW.status,
            updated_at = NEW.updated_at
        WHERE ledger_no = OLD.ledger_no
          AND (
              ledger_no IS NOT NEW.ledger_no
              OR title IS NOT NEW.title
              OR amount_cents IS NOT NEW.amount_cents
              OR status IS NOT NEW.status
              OR updated_at IS NOT NEW.updated_at
          );
    END
    """,
    """
    CREATE TRIGGER trg_ledger_natural_to_surrogate_delete
    AFTER DELETE ON ledger_entries
    FOR EACH ROW
    BEGIN
        DELETE FROM ledger_surrogate_entries
        WHERE ledger_no = OLD.ledger_no;
    END
    """,
    """
    CREATE TRIGGER trg_ledger_surrogate_to_natural_insert
    AFTER INSERT ON ledger_surrogate_entries
    FOR EACH ROW
    BEGIN
        INSERT OR IGNORE INTO ledger_entries (
            ledger_no, title, amount_cents, status, updated_at
        ) VALUES (
            NEW.ledger_no, NEW.title, NEW.amount_cents,
            NEW.status, NEW.updated_at
        );
    END
    """,
    """
    CREATE TRIGGER trg_ledger_surrogate_to_natural_update
    AFTER UPDATE ON ledger_surrogate_entries
    FOR EACH ROW
    WHEN NEW.ledger_no IS NOT OLD.ledger_no
      OR NEW.title IS NOT OLD.title
      OR NEW.amount_cents IS NOT OLD.amount_cents
      OR NEW.status IS NOT OLD.status
      OR NEW.updated_at IS NOT OLD.updated_at
    BEGIN
        UPDATE ledger_entries
        SET ledger_no = NEW.ledger_no,
            title = NEW.title,
            amount_cents = NEW.amount_cents,
            status = NEW.status,
            updated_at = NEW.updated_at
        WHERE ledger_no = OLD.ledger_no
          AND (
              ledger_no IS NOT NEW.ledger_no
              OR title IS NOT NEW.title
              OR amount_cents IS NOT NEW.amount_cents
              OR status IS NOT NEW.status
              OR updated_at IS NOT NEW.updated_at
          );
    END
    """,
    """
    CREATE TRIGGER trg_ledger_surrogate_to_natural_delete
    AFTER DELETE ON ledger_surrogate_entries
    FOR EACH ROW
    BEGIN
        DELETE FROM ledger_entries
        WHERE ledger_no = OLD.ledger_no;
    END
    """,
)


def create_sync_triggers(execute: Execute) -> None:
    for statement in SYNC_TRIGGER_STATEMENTS:
        execute(statement)


def drop_sync_triggers(execute: Execute) -> None:
    for trigger_name in SYNC_TRIGGER_NAMES:
        execute(f"DROP TRIGGER IF EXISTS {trigger_name}")
