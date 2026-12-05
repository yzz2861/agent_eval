"""Tests for the declarative preflight check framework.

The same revision script is exercised against three different targets:

* a read-only SQLite connection (check requiring writes is skipped),
* a normal writable SQLite connection (every check actually runs),
* offline ``--sql`` mode (write checks are skipped, output rendered).

The recorded results always carry the declaration ``file:line`` so that
output differences can be traced back to the revision source.

"""

from __future__ import annotations

import io
import os
from types import SimpleNamespace
from unittest import mock

from sqlalchemy import create_engine
from sqlalchemy import inspect
from sqlalchemy import text

from alembic import command
from alembic import preflight as pf
from alembic.runtime.environment import EnvironmentContext
from alembic.testing import assert_raises
from alembic.testing import eq_
from alembic.testing.env import _testing_config
from alembic.testing.env import clear_staging_env
from alembic.testing.env import env_file_fixture
from alembic.testing.env import staging_env
from alembic.testing.env import write_script

_ENV_PY = """
from sqlalchemy import create_engine, engine_from_config, pool

from alembic import context

config = context.config

x_args = context.get_x_argument(as_dictionary=True)
preflight_mode = x_args.get("preflight") == "true"
url_override = x_args.get("dburl")


def run_migrations_offline():
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        preflight=preflight_mode,
        output_buffer=config.output_buffer,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    if url_override:
        connectable = create_engine(url_override)
    else:
        connectable = engine_from_config(
            config.get_section(config.config_ini_section, {}),
            prefix="sqlalchemy.",
            poolclass=pool.NullPool,
        )
    with connectable.connect() as connection:
        context.configure(connection=connection, preflight=preflight_mode)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
"""

_REVISION_TEMPLATE = '''
"""Revision with declarative preflight checks."""
revision = "{rev}"
down_revision = None

import sqlalchemy as sa

from alembic import op
from alembic.preflight import preflight_check
from alembic.preflight import requires_write_access


@preflight_check
def target_is_queryable(migration_context):
    # read-only capability probe: must succeed on any readable target,
    # including a freshly copied database that has no user tables yet.
    # Uses only execute() so that it also works against the mock
    # connection used in offline --sql mode.
    migration_context.bind.execute(sa.text("SELECT 1"))


@preflight_check
@requires_write_access
def temp_table_probe(migration_context):
    migration_context.bind.execute(
        sa.text("CREATE TABLE _preflight_probe (id INTEGER)")
    )
    migration_context.bind.execute(sa.text("DROP TABLE _preflight_probe"))


def upgrade():
    op.create_table(
        "account",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(50), nullable=False),
    )


def downgrade():
    op.drop_table("account")
'''

_FAILING_REVISION_TEMPLATE = '''
"""Revision whose first check always fails."""
revision = "{rev}"
down_revision = None

import sqlalchemy as sa

from alembic import op
from alembic.preflight import preflight_check
from alembic.preflight import requires_write_access


@preflight_check
def blocking_check(migration_context):
    raise RuntimeError("hard stop before any DDL")


@preflight_check
@requires_write_access
def later_write_check(migration_context):
    migration_context.bind.execute(
        sa.text("CREATE TABLE _should_never_exist (id INTEGER)")
    )


def upgrade():
    op.create_table("created_after_checks", sa.Column("id", sa.Integer))


def downgrade():
    op.drop_table("created_after_checks")
'''


class TestPreflight:
    def setup_method(self):
        self.cfg = _testing_config()
        self.script = staging_env()
        env_file_fixture(_ENV_PY)
        self.rev = "pf001"
        self.script.generate_revision(
            self.rev, "preflight revision", refresh=True, head="base"
        )
        write_script(
            self.script,
            self.rev,
            _REVISION_TEMPLATE.format(rev=self.rev),
        )
        self.script_dir = self.cfg.get_main_option("script_location")
        self.db_path = os.path.join(self.script_dir, "preflight.db")
        self.url = "sqlite:///%s" % self.db_path
        self.cfg.set_main_option("sqlalchemy.url", self.url)

    def teardown_method(self):
        clear_staging_env()

    def _set_x(self, *args):
        self.cfg.cmd_opts = SimpleNamespace(x=list(args))

    def _ro_url(self):
        return (
            "sqlite:///file:%s?mode=ro&uri=true"
            % self.db_path.replace(os.sep, "/")
        )

    def _table_names(self, url):
        engine = create_engine(url)
        try:
            with engine.connect() as conn:
                return inspect(conn).get_table_names()
        finally:
            engine.dispose()

    def _collect_statuses(self):
        captured = {}
        original_run = EnvironmentContext.run_migrations

        def capturing_run(self, **kw):
            original_run(self, **kw)
            report = self.get_preflight_report()
            captured["statuses"] = [r.status for r in report]
            captured["report"] = report

        with mock.patch.object(
            EnvironmentContext, "run_migrations", capturing_run
        ):
            command.upgrade(self.cfg, "heads")
        self._last_report = captured["report"]
        return captured["statuses"]

    def test_normal_connection_runs_every_check(self):
        self._set_x("preflight=true")
        eq_(self._collect_statuses(), ["ran", "ran"])
        # preflight must not create the version table or any user table
        eq_(self._table_names(self.url), [])

    def test_read_only_connection_skips_write_check(self):
        engine = create_engine(self.url)
        with engine.begin() as conn:
            conn.execute(
                text("CREATE TABLE account (id INTEGER PRIMARY KEY)")
            )
        engine.dispose()
        os.chmod(self.db_path, 0o444)
        try:
            self._set_x("preflight=true", "dburl=%s" % self._ro_url())
            statuses = self._collect_statuses()
        finally:
            os.chmod(self.db_path, 0o644)

        eq_(statuses, ["ran", "skipped"])
        report = self._last_report
        skipped = report.results[1]
        eq_(skipped.name, "temp_table_probe")
        eq_(skipped.check.capability, "write")
        eq_(skipped.detail, "target connection is read-only")
        eq_(self._table_names(self.url), ["account"])

    def test_offline_mode_skips_write_check_and_renders_output(self):
        buf = io.StringIO()
        self.cfg.output_buffer = buf
        self._set_x("preflight=true")

        captured = {}
        original_run = EnvironmentContext.run_migrations

        def capturing_run(self, **kw):
            original_run(self, **kw)
            report = self.get_preflight_report()
            captured["statuses"] = [r.status for r in report]
            captured["report"] = report

        with mock.patch.object(
            EnvironmentContext, "run_migrations", capturing_run
        ):
            command.upgrade(self.cfg, "heads", sql=True)

        eq_(captured["statuses"], ["ran", "skipped"])
        output = buf.getvalue()
        # offline preflight renders annotation lines, never DDL
        assert "-- Preflight pf001 upgrade" in output
        assert "CREATE TABLE" not in output
        # every rendered result carries the declaration file:line and status
        assert "preflight ran: target_is_queryable" in output
        assert "preflight skipped: temp_table_probe" in output
        rev_path = self.script.revision_map.get_revision(self.rev).path
        assert rev_path in output
        eq_(
            captured["report"].results[1].detail,
            "offline --sql mode has no live target",
        )

    def test_failure_stops_before_first_ddl(self):
        write_script(
            self.script,
            self.rev,
            _FAILING_REVISION_TEMPLATE.format(rev=self.rev),
        )
        self._set_x("preflight=true")

        assert_raises(pf.PreflightError, command.upgrade, self.cfg, "heads")
        eq_(self._table_names(self.url), [])

    def test_failure_message_points_to_declaration_site(self):
        write_script(
            self.script,
            self.rev,
            _FAILING_REVISION_TEMPLATE.format(rev=self.rev),
        )
        self._set_x("preflight=true")
        rev_path = self.script.revision_map.get_revision(self.rev).path

        err = assert_raises(
            pf.PreflightError, command.upgrade, self.cfg, "heads"
        )
        assert rev_path in str(err)
        assert "blocking_check" in str(err)
        assert err.check.line_number is not None
        eq_(err.check.source_file, rev_path)

    def test_second_check_not_run_after_failure(self):
        write_script(
            self.script,
            self.rev,
            _FAILING_REVISION_TEMPLATE.format(rev=self.rev),
        )
        self._set_x("preflight=true")

        captured = {}
        original_run = EnvironmentContext.run_migrations

        def capturing_run(self, **kw):
            try:
                original_run(self, **kw)
            except pf.PreflightError:
                captured["report"] = self.get_preflight_report()
                raise

        with mock.patch.object(
            EnvironmentContext, "run_migrations", capturing_run
        ):
            assert_raises(
                pf.PreflightError, command.upgrade, self.cfg, "heads"
            )
        names = [r.name for r in captured["report"]]
        eq_(names, ["blocking_check"])
        eq_(captured["report"].failure.status, "failed")

    def test_offline_failure_emits_failed_annotation_before_error(self):
        write_script(
            self.script,
            self.rev,
            _FAILING_REVISION_TEMPLATE.format(rev=self.rev),
        )
        buf = io.StringIO()
        self.cfg.output_buffer = buf
        self._set_x("preflight=true")

        assert_raises(
            pf.PreflightError,
            command.upgrade,
            self.cfg,
            "heads",
            sql=True,
        )
        output = buf.getvalue()
        rev_path = self.script.revision_map.get_revision(self.rev).path
        assert "preflight failed: blocking_check" in output
        assert rev_path in output
        # the later write check must never appear, and no DDL is rendered
        assert "later_write_check" not in output
        assert "CREATE TABLE" not in output

    def test_ordinary_upgrade_still_runs_without_preflight(self):
        # no -x preflight flag: existing migration functions must still work
        command.upgrade(self.cfg, "heads")
        table_names = self._table_names(self.url)
        assert "account" in table_names
        assert "alembic_version" in table_names

        engine = create_engine(self.url)
        try:
            with engine.connect() as conn:
                version = conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar()
        finally:
            engine.dispose()
        eq_(version, self.rev)

    def test_declaration_locations_are_traceable(self):
        self._set_x("preflight=true")
        self._collect_statuses()
        rev_path = self.script.revision_map.get_revision(self.rev).path
        for result in self._last_report:
            assert result.declaration_location.startswith(rev_path + ":")
            line = int(result.declaration_location.rsplit(":", 1)[1])
            with open(rev_path) as fp:
                source_lines = fp.readlines()
            assert "preflight_check" in source_lines[line - 1]
