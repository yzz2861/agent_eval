"""Finalize the surrogate primary key after old entry processes stop.

Revision ID: 0003_finalize_surrogate
Revises: 0002_compatible_surrogate
Create Date: 2026-12-07

This revision contains the contract-breaking table replacement. Apply it
explicitly with scripts/finalize.py --confirm after natural-key processes
have stopped.
"""

from __future__ import annotations

import sys
from pathlib import Path

import sqlalchemy as sa
from alembic import op

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from ledger_demo.migration_sql import (  # noqa: E402
    create_sync_triggers,
    drop_sync_triggers,
)

revision = "0003_finalize_surrogate"
down_revision = "0002_compatible_surrogate"
branch_labels = None
depends_on = None


def upgrade() -> None:
    drop_sync_triggers(op.execute)

    op.create_table(
        "ledger_entries_final",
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
            "ledger_no", name="uq_ledger_entries_final_ledger_no"
        ),
        sa.CheckConstraint(
            "amount_cents >= 0",
            name="ck_ledger_entries_final_amount_nonnegative",
        ),
        sa.CheckConstraint(
            "status IN ('OPEN', 'POSTED', 'CLOSED')",
            name="ck_ledger_entries_final_status",
        ),
    )

    op.execute(
        """
        INSERT INTO ledger_entries_final (
            id, ledger_no, title, amount_cents, status, updated_at
        )
        SELECT id, ledger_no, title, amount_cents, status, updated_at
        FROM ledger_surrogate_entries
        """
    )

    op.execute(
        """
        INSERT INTO ledger_migration_records (
            revision, stage, compatible_writes, rollback_allowed, summary
        ) VALUES (
            '0003_finalize_surrogate',
            'contract-finalization',
            0,
            1,
            'Replace the natural-primary table with the surrogate-primary canonical table and remove dual-write triggers.'
        )
        """
    )

    op.drop_table("ledger_entries")
    op.drop_table("ledger_surrogate_entries")
    op.rename_table("ledger_entries_final", "ledger_entries")


def downgrade() -> None:
    op.execute(
        "DELETE FROM ledger_migration_records "
        "WHERE revision = '0003_finalize_surrogate'"
    )

    op.rename_table("ledger_entries", "ledger_surrogate_entries")

    op.create_table(
        "ledger_entries",
        sa.Column("ledger_no", sa.Text(), primary_key=True),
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
        sa.CheckConstraint(
            "amount_cents >= 0",
            name="ck_ledger_entries_amount_nonnegative",
        ),
        sa.CheckConstraint(
            "status IN ('OPEN', 'POSTED', 'CLOSED')",
            name="ck_ledger_entries_status",
        ),
    )

    op.execute(
        """
        INSERT INTO ledger_entries (
            ledger_no, title, amount_cents, status, updated_at
        )
        SELECT ledger_no, title, amount_cents, status, updated_at
        FROM ledger_surrogate_entries
        """
    )

    create_sync_triggers(op.execute)

    op.execute(
        """
        INSERT OR REPLACE INTO ledger_migration_records (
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
