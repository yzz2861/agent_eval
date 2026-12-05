.. _impact_scope:

==============================
Impact Scope Declaration
==============================

.. versionadded:: 1.20.2

When a device backend or release gate approves only a fixed set of business
tables for a migration, the migration author can leave an explicit,
machine-checkable commitment before the upgrade runs.  The
alembic.ext.impact_scope module is an opt-in extension built on Alembic's
public operation extension API (see the Operation Plugins section in the
API documentation).  It adds two operations and an offline auditor:

* op.declare_impact_scope(tables, reason=..., release=..., sql_notes=...)
  records the approved real business tables for the release.  The operation
  is metadata only and its database implementation is a no-op, so a real
  alembic upgrade changes no schema because of the declaration itself.
* op.execute_declared(sql, tables=..., reason=...) runs raw SQL exactly like
  op.execute while requiring the submitter to state the real tables affected
  and a non-empty reason.

The auditor replays the migration upgrade() through a recording Operations
stack.  No database connection is opened and no DDL is executed; every
operation is captured and traced back to the real business table:

* New indexes and dropped indexes are attributed to the index owning table.
* A batch_alter_table rebuild is attributed to the table named on the batch
  block.  The staging table _alembic_tmp_<table> created by Alembic's batch
  implementation (including the 50-character name truncation) is mapped back
  to that real table and is never treated as a new business table requiring
  separate approval.
* rename_table joins the old and new names through a rename lineage, so
  declaring either side of the rename covers the same business table.
* Plain op.execute text SQL cannot be attributed safely.  It is reported as
  unexplained unless it is covered by an explicit sql_notes entry on the
  declaration (matching the normalized statement text) or by
  op.execute_declared.  The submitter must provide the affected tables and a
  reason.

Enabling the extension
----------------------

Import the module from the migration (or from env.py) before using the new
operations; the import registers the operations on the alembic.op proxy
exactly like a third-party operation plugin:

.. code-block:: python

    from alembic import op
    import alembic.ext.impact_scope  # noqa: F401
    import sqlalchemy as sa


    def upgrade():
        op.declare_impact_scope(
            tables=[
                "weather_readings",
                "weather_stations",
                "weather_telemetry",
            ],
            reason="2026-12 weather readings release approved tables",
            release="weather-readings-2026-12",
            sql_notes=[
                {
                    "sql": "UPDATE weather_readings SET quality_flag = 'unknown'",
                    "tables": ["weather_readings"],
                    "reason": "backfill historical quality flags",
                }
            ],
        )

        with op.batch_alter_table(
            "weather_readings", recreate="always"
        ) as batch_op:
            batch_op.add_column(sa.Column("ingested_at", sa.DateTime()))

        op.create_index(
            "ix_weather_readings_station_time",
            "weather_readings",
            ["station_id", "observed_at"],
        )
        op.rename_table("weather_station", "weather_stations")

        op.execute_declared(
            "UPDATE weather_readings SET quality_flag = 'unknown' "
            "WHERE quality_flag IS NULL",
            tables=["weather_readings"],
            reason="backfill missing quality flags",
        )

Auditing a migration
--------------------

The command line audits one migration script and prints a Chinese,
acceptance-ready report:

.. code-block:: bash

    python -m alembic.ext.impact_scope migrations/versions/0002_weather.py

Useful options:

* --json prints the structured JSON manifest (commitment plus traced
  evidence and violations).
* --output manifest.json writes the JSON acceptance material to a file.
* --declare-table weather_extra adds an externally approved table (may be
  repeated); --declaration-file scope.json loads
  {"tables": [...], "sql_notes": [...]}.
* --direction downgrade replays downgrade() instead of upgrade().

Exit codes: 0 when every traced real table is declared and every raw SQL
statement is explained; 2 when the scope is incomplete or an SQL explanation
is missing (the report names the omitted tables with operation evidence and
source locations); 1 when the script cannot be loaded or replayed.

Library entry points:

.. code-block:: python

    from alembic.ext.impact_scope import verify_migration

    result = verify_migration("migrations/versions/0002_weather.py")
    if not result.ok:
        print(result.missing_tables)
        raise SystemExit(2)
    manifest = result.to_manifest()

The lower-level collect_impact function returns an ImpactReport with ordered
events, rename lineage and internal-table mappings; verify_report compares a
report against caller-supplied scope.

Acceptance scenario
-------------------

The repository ships a self-contained acceptance script at
acceptance/weather_impact_scope_acceptance.py (run with the workspace
virtualenv interpreter).  It reproduces the release-gate narrative with
weather-reading tables:

1. The first declaration deliberately omits weather_telemetry; both the
   library API and the CLI reject the run and name the omitted table with
   evidence.
2. The declaration is completed and the script is rerun; the audit passes and
   the batch staging table _alembic_tmp_weather_readings is mapped to
   weather_readings without requiring separate approval.
3. An unexplained op.execute trigger statement is blocked until an explicit
   sql_notes entry is supplied; execute_declared rejects a blank reason at
   authoring time.
4. A real Alembic/SQLite project is upgraded online and generated with
   --sql; the offline SQL contains the genuine batch staging table and the
   upgraded database shows the renamed table, new column and indexes.

The same behavior is covered by tests/test_impact_scope.py, which runs both
under pytest and directly with .venv/bin/python tests/test_impact_scope.py.

API reference
-------------

.. automodule:: alembic.ext.impact_scope
    :members:
    :noindex:
