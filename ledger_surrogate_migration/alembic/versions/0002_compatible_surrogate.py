"""Add a surrogate key while keeping the natural-key entry writable.

Revision ID: 0002_compatible_surrogate
Revises: 0001_natural_ledger
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_compatible_surrogate"
down_revision = "0001_natural_ledger"
branch_labels = None
depends_on = None

SYNC_TRIGGERS = (
    "trg_ledger_natural_to_surrogate_insert",
    "trg_ledger_natural_to_surrogate_update",
    "trg_ledger_natural_to_surrogate_delete",
    "trg_ledger_surrogate_to_natural_insert",
    "trg_ledger_surrogate_to_natural_update",
    "trg_ledger_surrogate_to_natural_delete",
)


def _create_sync_triggers() -> None:
    op.execute(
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
        """
    )
    op.execute(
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
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_ledger_natural_to_surrogate_delete
        AFTER DELETE ON ledger_entries
        FOR EACH ROW
        BEGIN
            DELETE FROM ledger_surrogate_entries
            WHERE ledger_no = OLD.ledger_no;
        END
        """
    )
    op.execute(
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
        """
    )
    op.execute(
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
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_ledger_surrogate_to_natural_delete
        AFTER DELETE ON ledger_surrogate_entries
        FOR EACH ROW
        BEGIN
            DELETE FROM ledger_entries
            WHERE ledger_no = OLD.ledger_no;
        END
        """
    )


def _drop_sync_triggers() -> None:
    for trigger_name in SYNC_TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {trigger_name}")


def upgrade() -> None:
    op.create_table(
        "ledger_surrogate_entries",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ledger_no", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Text(),
            nullable=False,
            server_default="OPEN",
        ),
        sa.Column(
            "updated_at",
            sa.Text(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.UniqueConstraint(
            "ledger_no", name="uq_ledger_surrogate_ledger_no"
        ),
        sa.CheckConstraint(
            "amount_cents >= 0",
            name="ck_ledger_surrogate_amount_nonnegative",
        ),
        sa.CheckConstraint(
            "status IN ('OPEN', 'POSTED', 'CLOSED')",
            name="ck_ledger_surrogate_status",
        ),
    )

    op.execute(
        """
        INSERT INTO ledger_surrogate_entries (
            ledger_no, title, amount_cents, status, updated_at
        )
        SELECT ledger_no, title, amount_cents, status, updated_at
        FROM ledger_entries
        """
    )

    _create_sync_triggers()

    op.execute(
        """
        INSERT INTO ledger_migration_records (
            revision, stage, compatible_writes, rollback_allowed, summary
        ) VALUES (
            '0002_compatible_surrogate',
            'expand-dual-write',
            1,
            1,
            'Add surrogate id and bidirectional SQLite triggers; the natural-key entry remains writable.'
        )
        """
    )


def downgrade() -> None:
    _drop_sync_triggers()
    op.execute(
        "DELETE FROM ledger_migration_records "
        "WHERE revision = '0002_compatible_surrogate'"
    )
    op.drop_table("ledger_surrogate_entries")
