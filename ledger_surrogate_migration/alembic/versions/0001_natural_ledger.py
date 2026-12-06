"""Create the legacy natural-key ledger.

Revision ID: 0001_natural_ledger
Revises:
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_natural_ledger"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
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

    op.create_table(
        "ledger_migration_records",
        sa.Column("revision", sa.Text(), primary_key=True),
        sa.Column("stage", sa.Text(), nullable=False),
        sa.Column("compatible_writes", sa.Boolean(), nullable=False),
        sa.Column("rollback_allowed", sa.Boolean(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "recorded_at",
            sa.Text(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )

    op.execute(
        """
        INSERT INTO ledger_migration_records (
            revision, stage, compatible_writes, rollback_allowed, summary
        ) VALUES (
            '0001_natural_ledger',
            'baseline-natural-key',
            0,
            1,
            'Legacy entry owns ledger_no as the SQLite primary key.'
        )
        """
    )


def downgrade() -> None:
    op.drop_table("ledger_migration_records")
    op.drop_table("ledger_entries")
