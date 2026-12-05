.. change::
    :tags: feature, operations

    Added an opt-in impact-scope declaration extension in
    alembic.ext.impact_scope.  The new op.declare_impact_scope operation
    records the real business tables a release is approved to modify, and
    op.execute_declared carries an explicit table/reason explanation for raw
    text SQL.  A recording auditor replays a migration offline and traces
    newly created indexes, batch rebuilds (mapping the _alembic_tmp_<table>
    staging table back to the real table) and renames through rename lineage
    to the actual business tables; unexplained op.execute statements and
    undeclared tables are reported with evidence and a non-zero CLI exit
    code.  A self-contained acceptance script and unit tests exercise the
    omit-one-table then complete-and-rerun workflow, including a real
    SQLite batch rebuild verified through an online upgrade and --sql
    output.
