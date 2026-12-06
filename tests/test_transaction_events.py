from __future__ import annotations

from contextlib import contextmanager
import logging
import textwrap

import sqlalchemy as sa
from sqlalchemy import pool

import alembic
from alembic import command
from alembic import util
from alembic.runtime import migration
from alembic.script import ScriptDirectory
from alembic.testing import eq_
from alembic.testing import expect_raises_message
from alembic.testing.env import _no_sql_testing_config
from alembic.testing.env import _sqlite_file_db
from alembic.testing.env import _sqlite_testing_config
from alembic.testing.env import clear_staging_env
from alembic.testing.env import env_file_fixture
from alembic.testing.env import staging_env
from alembic.testing.env import write_script
from alembic.testing.fixtures import capture_context_buffer
from alembic.testing.fixtures import TestBase

ENV_PY = """
import alembic
from sqlalchemy import engine_from_config
from sqlalchemy import pool


def _record(kind):
    def _record_event(**kw):
        entry = [kind, kw["per_migration"]]
        if "steps" in kw:
            entry.append(
                tuple(info.up_revision_ids for info in kw["steps"])
            )
        alembic._txn_event_log.append(tuple(entry))

    return _record_event


def run_migrations_offline():
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        literal_binds=True,
        on_transaction_begin=_record("begin"),
        on_transaction_commit=_record("commit"),
        on_transaction_rollback=_record("rollback"),
        **alembic._txn_extra_opts,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connectable = engine_from_config(
        config.get_section(config.config_ini_section),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            on_transaction_begin=_record("begin"),
            on_transaction_commit=_record("commit"),
            on_transaction_rollback=_record("rollback"),
            **alembic._txn_extra_opts,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
"""

REV_A = """
revision = '%s'
down_revision = None

from alembic import op
import sqlalchemy as sa


def upgrade():
    op.create_table(
        "foo",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(32)),
    )


def downgrade():
    op.drop_table("foo")
"""

REV_B = """
revision = '%s'
down_revision = '%s'

from alembic import op
import sqlalchemy as sa


def upgrade():
    with op.batch_alter_table("foo", recreate="always") as batch_op:
        batch_op.add_column(sa.Column("data", sa.String()))
    raise RuntimeError("boom after batch table rebuild")


def downgrade():
    with op.batch_alter_table("foo", recreate="always") as batch_op:
        batch_op.drop_column("data")
"""


REV_B_OFFLINE = """
revision = '%s'
down_revision = '%s'

from alembic import op
import sqlalchemy as sa


def upgrade():
    op.add_column("foo", sa.Column("data", sa.String()))
    raise RuntimeError("boom after batch table rebuild")


def downgrade():
    op.drop_column("foo", "data")
"""


@contextmanager
def _capture_log_records(logger):
    records = []

    class _Handler(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Handler()
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


class _TransactionEventLogBase(TestBase):
    extra_opts: dict = {}
    rev_b = REV_B

    def setUp(self):
        self.events = []
        alembic._txn_event_log = self.events
        alembic._txn_extra_opts = dict(self.extra_opts)

    def tearDown(self):
        clear_staging_env()
        del alembic._txn_event_log
        del alembic._txn_extra_opts

    def _make_revisions(self):
        self.a = a = util.rev_id()
        self.b = b = util.rev_id()

        script = ScriptDirectory.from_config(self.cfg)
        script.generate_revision(a, None, refresh=True)
        write_script(script, a, REV_A % a)

        script.generate_revision(b, None, refresh=True)
        write_script(script, b, self.rev_b % (b, a))

    def _run_failing_upgrade(self):
        with _capture_log_records(migration.log) as records:
            with expect_raises_message(
                RuntimeError, "boom after batch table rebuild"
            ):
                command.upgrade(self.cfg, "head")
        return "\n".join(record.getMessage() for record in records)

    def _committed_revisions(self):
        return [
            step[0]
            for event in self.events
            if event[0] == "commit"
            for step in event[2]
        ]

    def _rolled_back_revisions(self):
        return [
            step[0]
            for event in self.events
            if event[0] == "rollback"
            for step in event[2]
        ]


class _OnlineTransactionEventsTest(_TransactionEventLogBase):
    __only_on__ = "sqlite"

    def setUp(self):
        super().setUp()
        self.bind = _sqlite_file_db(poolclass=pool.NullPool)
        self.env = staging_env()
        self.cfg = _sqlite_testing_config()
        env_file_fixture(textwrap.dedent(ENV_PY))
        self._make_revisions()

    def _database_state(self):
        with self.bind.connect() as conn:
            insp = sa.inspect(conn)
            table_names = insp.get_table_names()
            if "alembic_version" in table_names:
                versions = (
                    conn.execute(
                        sa.text("select version_num from alembic_version")
                    )
                    .scalars()
                    .all()
                )
            else:
                versions = None
            if "foo" in table_names:
                foo_columns = [col["name"] for col in insp.get_columns("foo")]
            else:
                foo_columns = None
        return versions, foo_columns, table_names


class SQLiteBatchRebuildFailureTest(_OnlineTransactionEventsTest):
    """SQLite-style backend: non-transactional DDL, so each migration is
    committed in its own per-migration transaction."""

    extra_opts = {}

    def test_event_log_reconciles_with_database_state(self):
        log_output = self._run_failing_upgrade()

        eq_(
            self.events,
            [
                ("begin", True),
                ("commit", True, ((self.a,),)),
                ("begin", True),
                ("rollback", True, ((self.b,),)),
            ],
        )

        # the revision whose batch table rebuild was observed as
        # "executed" is exactly the one reported as rolled back
        eq_(self._committed_revisions(), [self.a])
        eq_(self._rolled_back_revisions(), [self.b])

        # the event log reconciles line by line with the actual
        # version table and table structure
        versions, foo_columns, table_names = self._database_state()
        eq_(versions, self._committed_revisions())
        eq_(foo_columns, ["id", "name"])

        # the rebuilt table from the rolled-back revision did not take
        # effect; what remains is the empty work table of the batch
        # "move and copy" procedure, which pysqlite commits outside of
        # the migration transaction (this is exactly why the SQLite
        # dialect reports transactional_ddl=False).  The rollback event
        # above is what identifies this table as debris of the failed
        # revision rather than an applied one.
        assert "_alembic_tmp_foo" in table_names

        # the failure log states which observations still hold, and
        # warns that DDL of the failed revision may partially remain
        assert "remain in effect: %s" % self.a in log_output
        assert "not recorded in the version table: %s" % self.b in log_output
        assert "may partially remain" in log_output


class TransactionalDDLSingleTransactionFailureTest(
    _OnlineTransactionEventsTest
):
    """Transactional-DDL backend with one outer transaction: a failure
    rolls back every revision of the run."""

    extra_opts = {
        "transactional_ddl": True,
        "transaction_per_migration": False,
    }

    def test_event_log_reconciles_with_database_state(self):
        log_output = self._run_failing_upgrade()

        eq_(
            self.events,
            [
                ("begin", False),
                ("rollback", False, ((self.a,), (self.b,))),
            ],
        )

        eq_(self._committed_revisions(), [])
        eq_(self._rolled_back_revisions(), [self.a, self.b])

        versions, foo_columns, table_names = self._database_state()
        # no revision is recorded in the version table; on a backend
        # with genuine transactional DDL the tables themselves would be
        # gone as well (pysqlite commits DDL outside the transaction,
        # so table debris may remain on SQLite specifically)
        eq_(versions, [])
        assert "remain in effect: (none)" in log_output
        assert "do not take effect: %s, %s" % (self.a, self.b) in log_output


class TransactionalDDLPerMigrationFailureTest(_OnlineTransactionEventsTest):
    """Transactional-DDL backend with per-migration transactions: the
    first revision is committed, the second is rolled back."""

    extra_opts = {
        "transactional_ddl": True,
        "transaction_per_migration": True,
    }

    def test_event_log_reconciles_with_database_state(self):
        log_output = self._run_failing_upgrade()

        eq_(
            self.events,
            [
                ("begin", True),
                ("commit", True, ((self.a,),)),
                ("begin", True),
                ("rollback", True, ((self.b,),)),
            ],
        )

        eq_(self._committed_revisions(), [self.a])
        eq_(self._rolled_back_revisions(), [self.b])

        versions, foo_columns, table_names = self._database_state()
        eq_(versions, [self.a])
        eq_(foo_columns, ["id", "name"])
        assert "remain in effect: %s" % self.a in log_output
        assert "do not take effect: %s" % self.b in log_output


class OfflineTransactionEventsTest(_TransactionEventLogBase):
    """Offline ("--sql") mode: the hooks mirror the BEGIN/COMMIT
    statements emitted to the output stream."""

    rev_b = REV_B_OFFLINE

    def setUp(self):
        super().setUp()
        self.env = staging_env()
        self.cfg = _no_sql_testing_config()
        env_file_fixture(textwrap.dedent(ENV_PY))
        self._make_revisions()

    def _run_failing_offline_upgrade(self, **buffer_opts):
        with capture_context_buffer(**buffer_opts) as buf:
            with expect_raises_message(
                RuntimeError, "boom after batch table rebuild"
            ):
                command.upgrade(self.cfg, "head", sql=True)
        return buf.getvalue()

    def test_single_transaction(self):
        output = self._run_failing_offline_upgrade(transactional_ddl=True)

        eq_(
            self.events,
            [
                ("begin", False),
                ("rollback", False, ((self.a,), (self.b,))),
            ],
        )
        eq_(output.count("BEGIN;"), 1)
        assert "COMMIT;" not in output

    def test_per_migration(self):
        output = self._run_failing_offline_upgrade(
            transactional_ddl=True, transaction_per_migration=True
        )

        eq_(
            self.events,
            [
                ("begin", True),
                ("commit", True, ((self.a,),)),
                ("begin", True),
                ("rollback", True, ((self.b,),)),
            ],
        )
        eq_(output.count("BEGIN;"), 2)
        eq_(output.count("COMMIT;"), 1)

    def test_non_transactional_ddl_emits_no_events(self):
        output = self._run_failing_offline_upgrade(transactional_ddl=False)

        eq_(self.events, [])
        assert "BEGIN;" not in output
        assert "COMMIT;" not in output
