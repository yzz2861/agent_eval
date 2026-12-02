
API Reference
=============

.. module:: aiosqlite

Connection
----------

.. autofunction:: connect

.. autoclass:: Connection
    :special-members: __aenter__, __aexit__, __await__

Cursors
-------

.. autoclass:: aiosqlite.cursor.Cursor
    :special-members: __aiter__, __anext__, __aenter__, __aexit__

Grouped backups
---------------

The grouped backup helpers snapshot several SQLite schemas that belong to
one archive unit -- for example the main database holding an exhibition
outline and an ATTACHed assets database holding image metadata -- as one
versioned bundle handed to audit.

.. code-block:: python

    import aiosqlite
    from aiosqlite import CrossReference, SchemaSpec, backup_group

    reference = CrossReference(
        name="outline_asset",
        source_schema="main",
        source_table="exhibition_outline",
        source_columns="asset_id",
        target_schema="assets",
        target_table="image_metadata",
        target_columns="id",
    )

    async with aiosqlite.connect("exhibition.db") as source:
        await source.execute("ATTACH DATABASE 'assets.db' AS assets")
        result = await backup_group(
            source,
            "snapshots/exhibition-001",
            [SchemaSpec("main"), SchemaSpec("assets")],
            references=[reference],
            group_id="exhibition-001",
        )

Each bundle contains the per-schema replica files, a manifest.json with
the recorded user_version and schema_version of every schema, the caller
declared cross-database references and the verification report, plus a
group-state.json status file. A run that fails midway leaves a status of
failed with the phase and schema that failed; the next successful run
publishes the complete group and replaces that state. The optional
boundary hook runs at the export boundary before the consistency lock is
taken, allowing callers to insert a write transaction that is included in
the snapshot. On the receiving side, verify_snapshot re-checks the
references and recorded versions and receive_snapshot opens the bundle
with every replica schema attached.

.. automodule:: aiosqlite.group_backup
    :members:
    :undoc-members:

Errors
------

.. autoexception:: Warning
    :members:

.. autoexception:: Error
    :members:

.. autoexception:: DatabaseError
    :members:

.. autoexception:: IntegrityError
    :members:

.. autoexception:: ProgrammingError
    :members:

.. autoexception:: OperationalError
    :members:

.. autoexception:: NotSupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter
