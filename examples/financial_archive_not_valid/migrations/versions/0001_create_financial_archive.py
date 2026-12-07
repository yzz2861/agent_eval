"""Create financial archive baseline with one historical bad row.

Revision ID: 0001_create_financial_archive
Revises:
Create Date: 2026-12-08

"""

from __future__ import annotations

import sys
from pathlib import Path

import sqlalchemy as sa

from alembic import op

DEMO_ROOT = Path(__file__).resolve().parents[2]
if str(DEMO_ROOT) not in sys.path:
    sys.path.insert(0, str(DEMO_ROOT))

import archive_rollout as rollout  # noqa: E402

revision = "0001_create_financial_archive"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        rollout.TABLE_NAME,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "archive_code", sa.String(length=64), nullable=False, unique=True
        ),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column(
            "currency",
            sa.String(length=3),
            nullable=False,
            server_default="CNY",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )

    op.create_table(
        rollout.STATUS_TABLE,
        sa.Column("constraint_name", sa.String(length=128), primary_key=True),
        sa.Column("table_name", sa.String(length=128), nullable=False),
        sa.Column("phase", sa.String(length=64), nullable=False),
        sa.Column("enforcement_mode", sa.String(length=128), nullable=False),
        sa.Column("dialect_name", sa.String(length=32), nullable=False),
        sa.Column("dialect_version", sa.String(length=64), nullable=False),
        sa.Column("failed_row_count", sa.Integer(), nullable=False),
        sa.Column("alembic_revision", sa.String(length=128), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "updated_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )

    op.create_table(
        rollout.ATTEMPT_TABLE,
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("constraint_name", sa.String(length=128), nullable=False),
        sa.Column("attempted_revision", sa.String(length=128), nullable=False),
        sa.Column("failed_row_count", sa.Integer(), nullable=False),
        sa.Column("failed_ids", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )

    # This is the historical dirty row that the upgrade-night guard must
    # not try to repair or validate yet.
    op.execute(sa.text("""
            INSERT INTO financial_archive
                (id, archive_code, amount_cents, currency)
            VALUES
                (1, 'FA-2026-HIST-001', -4200, 'CNY')
            """))


def downgrade() -> None:
    op.drop_table(rollout.ATTEMPT_TABLE)
    op.drop_table(rollout.STATUS_TABLE)
    op.drop_table(rollout.TABLE_NAME)
