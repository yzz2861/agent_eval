.. _alembic.preflight.toplevel:

============================
Preflight Checks (Dry Run)
=============================

A common deployment pattern is to copy a production SQLite file into a
read-only staging location and validate the pending migrations against it
before touching the writable production target. Some validations, however,
need to create temporary tables or other temporary objects, which cannot run
on a read-only file. The **preflight** framework lets a revision script
declare its validation checks separately from the migration DDL so that the
same revision file can be:

* validated against a read-only target,
* validated against a normal writable target,
* rendered in offline ``--sql`` mode,

before the real migration is ever executed.

When preflight mode is enabled, Alembic runs only the declared checks. No
migration function is invoked, no DDL is emitted, and the
``alembic_version`` table is neither created nor modified. If a check cannot
continue, execution stops at that first check *before* any migration work
has begun, and the error points back to the check's declaration site.

Enabling Preflight Mode
=======================

Preflight mode is enabled through
:meth:`.EnvironmentContext.configure`::

    def run_migrations_online():
        connectable = create_engine(url)
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                preflight=preflight_mode,
            )
            with context.begin_transaction():
                context.run_migrations()

A typical ``env.py`` derives the flag from the open-ended ``-x`` argument::

    x_args = context.get_x_argument(as_dictionary=True)
    preflight_mode = x_args.get("preflight") == "true"

The current mode can be queried from the revision or ``env.py`` scope with
:meth:`.EnvironmentContext.is_preflight_mode`.

Declaring Checks
================

Checks are declared in a revision module with
:func:`~alembic.preflight.preflight_check`. Each check receives the active
:class:`.MigrationContext` as its only argument::

    import sqlalchemy as sa
    from alembic.preflight import preflight_check
    from alembic.preflight import requires_write_access


    @preflight_check
    def target_is_queryable(migration_context):
        migration_context.bind.execute(sa.text("SELECT 1"))


    @preflight_check
    @requires_write_access
    def temp_table_probe(migration_context):
        migration_context.bind.execute(
            sa.text("CREATE TABLE _preflight_probe (id INTEGER)")
        )
        migration_context.bind.execute(
            sa.text("DROP TABLE _preflight_probe")
        )


    def upgrade():
        # only reached during a real migration, never during preflight
        ...

Checks run in declaration order. A check marked with
:func:`~alembic.preflight.requires_write_access` (or declared with
``preflight_check(requires_write=True)``) needs a writable target. On a
read-only connection, or in offline ``--sql`` mode, such a check is
**skipped** instead of being executed; read-only checks still run normally.
The decorators may be stacked in either order.

Result Statuses
===============

Every check produces a :class:`~alembic.preflight.PreflightResult` held in a
:class:`~alembic.preflight.PreflightReport` available from
:meth:`.EnvironmentContext.get_preflight_report`:

* ``"ran"`` - the check was actually executed against the target;
* ``"skipped"`` - the target could not provide the capability the check
  declared, with a human-readable reason;
* ``"failed"`` - the first check that could not continue. No later checks
  run and no migration DDL is emitted.

A failed check raises :class:`~alembic.preflight.PreflightError`, whose
message includes the check name and its ``file:line`` declaration location
so the originating revision can be opened directly.

Offline Output
==============

In offline ``--sql`` mode, preflight annotations are rendered as SQL
comments rather than DDL. Each annotation carries the check status, name
and declaration location, making the difference between targets traceable
in the generated script itself::

    -- Preflight d01 upgrade

    --   preflight ran: target_is_queryable [/path/to/versions/d01.py:12]

    SELECT 1;

    --   preflight skipped: temp_table_probe [/path/to/versions/d01.py:17] (offline --sql mode has no live target)

Read-Only SQLite Targets
========================

A read-only SQLite database is opened with a ``mode=ro`` URI::

    sqlite:///file:/abs/path/app.db?mode=ro&uri=true

Alembic detects the read-only open mode from the engine URL and skips
write-requiring checks automatically, while still running read-only checks
against the copied file.

.. automodule:: alembic.preflight
    :members: preflight_check, requires_write_access, PreflightCheck,
        PreflightResult, PreflightReport, PreflightRunner, PreflightError
