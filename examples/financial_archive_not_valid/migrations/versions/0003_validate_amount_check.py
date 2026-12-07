"""Validate the deferred amount CHECK after historical cleaning.

Revision ID: 0003_validate_amount_check
Revises: 0002_unverified_amount_check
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

revision = rollout.VALIDATE_REVISION
down_revision = rollout.GUARD_REVISION
branch_labels = None
depends_on = None


def upgrade() -> None:
    # On PostgreSQL this calls the new
    # op.validate_check_constraint() operation.  On SQLite the helper first
    # counts violations; with a clean table it uses batch recreation to turn
    # the trigger guard into a real named CHECK constraint.
    rollout.validate_or_promote(op)


def downgrade() -> None:
    raise NotImplementedError(
        "Validation is intentionally a one-way cutover in this demo; "
        "restore a pre-clean backup or explicitly recreate the trigger "
        "guard and drop the final CHECK."
    )
