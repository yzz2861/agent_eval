.. _alembic.runtime.environment.toplevel:

=======================
Runtime Objects
=======================

The "runtime" of Alembic involves the :class:`.EnvironmentContext`
and :class:`.MigrationContext` objects.   These are the objects that are
in play once the ``env.py`` script is loaded up by a command and
a migration operation proceeds.

The Environment Context
=======================

The :class:`.EnvironmentContext` class provides most of the
API used within an ``env.py`` script.  Within ``env.py``,
the instantiated :class:`.EnvironmentContext` is made available
via a special *proxy module* called ``alembic.context``.   That is,
you can import ``alembic.context`` like a regular Python module,
and each name you call upon it is ultimately routed towards the
current :class:`.EnvironmentContext` in use.

In particular, the key method used within ``env.py`` is :meth:`.EnvironmentContext.configure`,
which establishes all the details about how the database will be accessed.

.. automodule:: alembic.runtime.environment
    :members: EnvironmentContext, OnVersionApplyFn

.. _alembic.runtime.migration.toplevel:

The Migration Context
=====================

The :class:`.MigrationContext` handles the actual work to be performed
against a database backend as migration operations proceed.  It is generally
not exposed to the end-user, except when the
:paramref:`~.EnvironmentContext.configure.on_version_apply` callback hook is used.

.. automodule:: alembic.runtime.migration
    :members: MigrationContext

Staging Table Plans
===================

A :class:`.StagingTablePlan` records explicitly declared staging tables
across an entire upgrade or downgrade. The same plan object is populated
in online and offline execution, allowing both modes to produce the same
cleanup conclusion.

Mark a ``create_table()`` operation as a staging table using
:func:`.declare_staging_table`::

    from alembic import op
    from alembic.runtime.staging import declare_staging_table

    op.create_table(
        "tmp_accounts",
        Column("id", Integer),
        **declare_staging_table("tmp_accounts"),
    )

Enable the check from ``env.py``::

    context.configure(
        connection=connection,
        check_staging_tables=True,
    )

Unknown SQL and ambiguous same-name reuse produce an explicit
"cannot prove" range instead of being treated as safe cleanup.

.. automodule:: alembic.runtime.staging
    :members: StagingTablePlan, StagingTableError, declare_staging_table
