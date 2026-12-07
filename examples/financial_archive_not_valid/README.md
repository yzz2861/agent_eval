# Financial Archive Deferred CHECK Demo

This example reproduces the upgrade-night rollout for a financial archive table where historical rows may violate the new CHECK.

The condition is `amount_cents >= 0`. The baseline migration inserts one historical bad row (`id = 1`, `amount_cents = -4200`). The guard migration enforces the rule for new writes without validating history. The validation migration reports remaining violations, fails safely, and promotes the guard to a real CHECK only after cleaning.

## Run acceptance

From the repository root:

```bash
./.venv/bin/python examples/financial_archive_not_valid/run_demo.py \
  --db-path "$TMPDIR/financial-archive-demo.sqlite3"
```

Success ends with `DEMO_ACCEPTANCE_OK {...}`. Use `--db-path` for another database location and `--keep-db` to retain it.

## Verified version sequence

- Revision `0001_create_financial_archive` creates `financial_archive`, rollout status tables, and the dirty historical row.
- Revision `0002_unverified_amount_check` installs SQLite insert/update triggers. Status is `new_rows_guarded` / `sqlite_trigger_guard`, with `failed_row_count = 1` and `alembic_revision = 0002_unverified_amount_check`.
- Transaction 1 inserts valid row `id = 2` and commits.
- Transaction 2 inserts `amount_cents = -1`; it fails with `IntegrityError` and `id = 3` is not persisted.
- Revision `0003_validate_amount_check` finds one violation (`id = 1`) and raises `ConstraintValidationError`. `alembic_version` stays at `0002_unverified_amount_check`, triggers remain, and the attempt is recorded in `archive_constraint_validation_attempt`.
- A cleaning transaction updates row 1 to `amount_cents = 4200`.
- Rerunning upgrade applies revision `0003`. SQLite batch recreation installs the named CHECK and drops triggers. Status becomes `validated` / `sqlite_batch_check_constraint` / `failed_row_count = 0` / `alembic_revision = 0003_validate_amount_check`.
- A final bad write is rejected by the native CHECK.

## Dialect capabilities

The second half is `op.validate_check_constraint(name, table, schema=None)`, represented by `alembic.operations.ops.ValidateCheckConstraintOp`.

- PostgreSQL: add with `postgresql_not_valid=True` to render `ADD CONSTRAINT ... CHECK (...) NOT VALID`; validation renders `ALTER TABLE ... VALIDATE CONSTRAINT ...`.
- Oracle: demo uses `ENABLE NOVALIDATE`; the operation compiler renders `ALTER TABLE ... MODIFY CONSTRAINT ... VALIDATE`.
- SQL Server: demo uses `WITH NOCHECK ADD CONSTRAINT`; validation renders `ALTER TABLE ... WITH CHECK CHECK CONSTRAINT ...`.
- SQLite: native `ALTER TABLE ADD CONSTRAINT` and `VALIDATE CONSTRAINT` are unavailable; triggers guard new writes and batch recreation installs the final CHECK after cleaning.
- MySQL/MariaDB: the validation operation raises a clear capability error because `VALIDATE CONSTRAINT` is not supported; clean first and add the native CHECK through the normal constraint operation. The demo helper includes trigger fallback for staged write protection.

The opt-in `alembic.ext.checkconstraint_byname` plugin emits `ValidateCheckConstraintOp` when PostgreSQL reflection reports `NOT VALID` and metadata declares the same named CHECK without `postgresql_not_valid=True`. Enable `alembic.ext.checkconstraint_byname` in `autogenerate_plugins`.

## Manual CLI flow

```bash
cd examples/financial_archive_not_valid
export FINANCIAL_ARCHIVE_DATABASE_URL="sqlite:///$(pwd)/financial_archive_demo.db"
alembic upgrade 0002_unverified_amount_check
alembic upgrade head   # expected to fail while row id=1 is dirty
# Clean row id=1, then rerun:
alembic upgrade head
alembic current
```

The Python runner is the canonical reproducible acceptance check because it creates the dirty row and both write transactions and asserts the version, statistics, status, triggers, and final schema.
