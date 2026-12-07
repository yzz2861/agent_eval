"""Add the amount CHECK without validating historical rows.

Revision ID: 0002_unverified_amount_check
Revises: 0001_create_financial_archive
Create Date: 2026-12-08

"""

from __future__ import annotations

import sys
from pathlib import Path

from alembic import op

DEMO_ROOT = Path(__file__).resolve().parents[2]
if str(DEMO_ROOT) not in sys.path:
    sys.path.insert(0, str(DEMO_ROOT))

import archive_rollout as rollout  # noqa: E402

revision = rollout.GUARD_REVISION
down_revision = "0001_create_financial_archive"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # PostgreSQL emits ADD CONSTRAINT ... CHECK (...) NOT VALID.  SQLite
    # cannot ALTER TABLE ADD CONSTRAINT, so the demo installs equivalent
    # BEFORE INSERT/UPDATE triggers and records that degradation.
    rollout.add_unverified_guard(op)


def downgrade() -> None:
    bind = op.get_bind()
    assert bind is not None
    capability = rollout.describe_dialect(bind)

    if capability.name == "sqlite":
        rollout.drop_sqlite_trigger_guard(op)
    elif capability.name in ("mysql", "mariadb"):
        op.execute(f"DROP TRIGGER IF EXISTS {rollout.INSERT_TRIGGER}")
        op.execute(f"DROP TRIGGER IF EXISTS {rollout.UPDATE_TRIGGER}")
    else:
        op.drop_constraint(
            rollout.CONSTRAINT_NAME,
            rollout.TABLE_NAME,
            type_="check",
        )

    op.execute(
        f"DELETE FROM {rollout.STATUS_TABLE} "
        f"WHERE constraint_name = '{rollout.CONSTRAINT_NAME}'"
    )
