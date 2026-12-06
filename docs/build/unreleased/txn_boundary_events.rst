.. change::
    :tags: feature, runtime

    Added new transaction boundary event hooks
    :paramref:`.EnvironmentContext.configure.on_transaction_begin`,
    :paramref:`.EnvironmentContext.configure.on_transaction_commit` and
    :paramref:`.EnvironmentContext.configure.on_transaction_rollback`,
    called when a real transaction begins, commits, or rolls back during a
    migration run, across transactional and non-transactional DDL backends
    as well as offline (``--sql``) mode.  The commit and rollback hooks
    receive the tuple of :class:`.MigrationInfo` steps that the transaction
    encompassed, so that observers such as deployment logs can attribute
    executed DDL, including batch table rebuilds, to the transaction
    boundary that actually committed or discarded it, instead of assuming
    that an executed statement implies a committed revision.

    Additionally, when a migration run fails, an ERROR log message now
    states which revisions were committed by previously completed
    transactions and therefore remain in effect, and which revisions were
    applied within the failed transaction and are not recorded in the
    version table.  On backends without transactional DDL, the message
    also warns that statements from the failed revision may partially
    remain in the database.

