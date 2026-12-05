.. change::
    :tags: feature, runtime

    Added a declarative preflight check framework for revision
    scripts. Checks declared with
    :func:`~alembic.preflight.preflight_check` run before any
    migration DDL when ``context.configure(preflight=True)`` is set;
    checks marked with
    :func:`~alembic.preflight.requires_write_access` are skipped on
    read-only targets and in offline ``--sql`` mode. Results are
    exposed via :meth:`.EnvironmentContext.get_preflight_report`,
    failures raise :class:`~alembic.preflight.PreflightError` before
    any DDL is emitted, and offline output includes traceable
    annotation lines referencing each check declaration site.
