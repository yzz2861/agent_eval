from __future__ import annotations

from io import StringIO
from pathlib import Path
import shutil
import tempfile
import textwrap

from sqlalchemy import CheckConstraint
from sqlalchemy import Column
from sqlalchemy import create_engine
from sqlalchemy import Enum
from sqlalchemy import Index
from sqlalchemy import inspect
from sqlalchemy import Integer
from sqlalchemy import MetaData
from sqlalchemy import Table

from alembic import command
from alembic import util
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import EnumDowngradePolicy
from alembic.operations import EnumNarrowingContract
from alembic.operations import Operations
from alembic.testing import assert_raises_message
from alembic.testing import eq_
from alembic.testing.fixtures import TestBase

OLD_VALUES = ("open", "acknowledged", "archived", "retired")
NEW_VALUES = ("active", "closed")


def contract(
    policy: EnumDowngradePolicy = EnumDowngradePolicy.SET_NULL,
) -> EnumNarrowingContract:
    return EnumNarrowingContract(
        table_name="alerts",
        column_name="status",
        value_mapping={
            "open": "active",
            "acknowledged": "active",
            "archived": "closed",
            "retired": "closed",
        },
        new_values=NEW_VALUES,
        legacy_values=("retired",),
        reverse_mapping={"closed": "archived"},
        downgrade_policy=policy,
        constraint_name="ck_alert_status",
    )


CONTRACT_SOURCE = textwrap.dedent(
    """
    EnumNarrowingContract(
        table_name="alerts",
        column_name="status",
        value_mapping={
            "open": "active",
            "acknowledged": "active",
            "archived": "closed",
            "retired": "closed",
        },
        new_values=("active", "closed"),
        legacy_values=("retired",),
        reverse_mapping={"closed": "archived"},
        downgrade_policy=EnumDowngradePolicy.SET_NULL,
        constraint_name="ck_alert_status",
    )
    """
).strip()


class EnumNarrowingTest(TestBase):
    def setUp(self) -> None:
        self.temp_directory = tempfile.mkdtemp(prefix="alembic-enum-")
        self.directory = Path(self.temp_directory)
        self.database_path = self.directory / "alerts.db"
        self.script_path = self.directory / "migrations"
        self.versions_path = self.script_path / "versions"
        self.versions_path.mkdir(parents=True)
        self.engine = None
        self._write_project_files()
        self.config = Config(str(self.directory / "alembic.ini"))
        self.config.attributes["engine"] = None

    def tearDown(self) -> None:
        if self.engine is not None:
            self.engine.dispose()
        shutil.rmtree(self.temp_directory)

    def _write_project_files(self) -> None:
        (self.script_path / "env.py").write_text(
            textwrap.dedent(
                """
                from alembic import context

                config = context.config
                if context.is_offline_mode():
                    context.configure(
                        url=config.get_main_option("sqlalchemy.url"),
                        literal_binds=True,
                        output_buffer=config.output_buffer,
                    )
                else:
                    engine = config.attributes["engine"]
                    with engine.connect() as connection:
                        context.configure(connection=connection)
                        with context.begin_transaction():
                            context.run_migrations()
                if context.is_offline_mode():
                    context.run_migrations()
                """
            ).lstrip()
        )
        (self.script_path / "script.py.mako").write_text(
            '"""${message}"""\n'
        )
        (self.directory / "alembic.ini").write_text(
            "[alembic]\n"
            f"script_location = {self.script_path}\n"
            f"sqlalchemy.url = sqlite:///{self.database_path}\n"
        )
        (self.versions_path / "01_base.py").write_text(
            textwrap.dedent(
                """
                revision = "01_base"
                down_revision = None

                from alembic import op

                def upgrade() -> None:
                    op.execute(
                        '''
                        CREATE TABLE alerts (
                            id INTEGER NOT NULL,
                            status VARCHAR(12),
                            PRIMARY KEY (id),
                            CONSTRAINT ck_alert_status CHECK (
                                status IN (
                                    'open', 'acknowledged',
                                    'archived', 'retired'
                                )
                            )
                        )
                        '''
                    )
                    op.execute(
                        "CREATE INDEX ix_alerts_status ON alerts (status)"
                    )

                def downgrade() -> None:
                    op.execute("DROP TABLE alerts")
                """
            ).lstrip()
        )
        (self.versions_path / "02_narrow_enum.py").write_text(
            textwrap.dedent(
                f"""
                revision = "02_narrow"
                down_revision = "01_base"

                from alembic import context
                from alembic import op
                from sqlalchemy import CheckConstraint
                from sqlalchemy import Column
                from sqlalchemy import Enum
                from sqlalchemy import Index
                from sqlalchemy import Integer
                from sqlalchemy import MetaData
                from sqlalchemy import Table

                from alembic.operations import EnumDowngradePolicy
                from alembic.operations import EnumNarrowingContract

                contract = {textwrap.indent(
                    CONTRACT_SOURCE, "                "
                ).strip()}

                upgrade_table = Table(
                    "alerts",
                    MetaData(),
                    Column("id", Integer, primary_key=True),
                    Column(
                        "status",
                        Enum(*{OLD_VALUES!r}, native_enum=False),
                    ),
                    CheckConstraint(
                        "status IN ('open', 'acknowledged', "
                        "'archived', 'retired')",
                        name="ck_alert_status",
                    ),
                    Index("ix_alerts_status", "status"),
                )

                downgrade_table = Table(
                    "alerts",
                    MetaData(),
                    Column("id", Integer, primary_key=True),
                    Column(
                        "status",
                        Enum(*{NEW_VALUES!r}, native_enum=False),
                    ),
                    CheckConstraint(
                        "status IN ('active', 'closed')",
                        name="ck_alert_status",
                    ),
                    Index("ix_alerts_status", "status"),
                )

                def upgrade() -> None:
                    op.narrow_enum(
                        contract,
                        table=upgrade_table,
                        legacy_acknowledged=(
                            context.get_tag_argument() == "confirm-legacy"
                        ),
                    )

                def downgrade() -> None:
                    op.widen_enum(contract, table=downgrade_table)
                """
            ).lstrip()
        )

    def _create_old_database(
        self,
        rows: list[tuple[int, str]],
        *,
        include_check: bool = True,
    ):
        self.engine = create_engine(f"sqlite:///{self.database_path}")
        self.config.attributes["engine"] = self.engine
        with self.engine.begin() as connection:
            if include_check:
                connection.exec_driver_sql(
                    """
                CREATE TABLE alerts (
                    id INTEGER NOT NULL,
                    status VARCHAR(12),
                    PRIMARY KEY (id),
                    CONSTRAINT ck_alert_status CHECK (
                        status IN (
                            'open', 'acknowledged',
                            'archived', 'retired'
                        )
                    )
                )
                    """
                )
            else:
                connection.exec_driver_sql(
                    """
                CREATE TABLE alerts (
                    id INTEGER NOT NULL,
                    status VARCHAR(12),
                    PRIMARY KEY (id)
                )
                    """
                )
            connection.exec_driver_sql(
                "CREATE INDEX ix_alerts_status ON alerts (status)"
            )
            connection.exec_driver_sql(
                "INSERT INTO alerts (id, status) VALUES (?, ?)",
                rows,
            )
        command.stamp(self.config, "01_base")

    def _rows(self) -> list[tuple[int, str | None]]:
        with self.engine.begin() as connection:
            return connection.exec_driver_sql(
                "SELECT id, status FROM alerts ORDER BY id"
            ).all()

    def test_unknown_value_fails_before_table_is_replaced(self) -> None:
        self._create_old_database(
            [(1, "open"), (2, "mystery"), (3, "archived")],
            include_check=False,
        )
        assert_raises_message(
            util.CommandError,
            "Unknown enum values cannot be migrated: mystery",
            command.upgrade,
            self.config,
            "02_narrow",
        )

        inspector = inspect(self.engine)
        eq_(
            [
                table_name
                for table_name in inspector.get_table_names()
                if table_name != "alembic_version"
            ],
            ["alerts"],
        )
        eq_(
            [
                table_name
                for table_name in inspector.get_table_names()
                if table_name.startswith("_alembic_tmp_")
            ],
            [],
        )
        eq_(inspector.get_check_constraints("alerts"), [])
        eq_(
            self._rows(),
            [(1, "open"), (2, "mystery"), (3, "archived")],
        )

    def test_legacy_value_requires_confirmation(self) -> None:
        self._create_old_database(
            [(1, "open"), (2, "retired"), (3, "archived")]
        )
        assert_raises_message(
            util.CommandError,
            "Legacy values require manual confirmation before upgrade: "
            "retired",
            command.upgrade,
            self.config,
            "02_narrow",
        )
        eq_(
            self._rows(),
            [(1, "open"), (2, "retired"), (3, "archived")],
        )

        command.upgrade(
            self.config, "02_narrow", tag="confirm-legacy"
        )
        eq_(
            self._rows(),
            [(1, "active"), (2, "closed"), (3, "closed")],
        )

    def test_upgrade_and_downgrade_use_declared_pairings(self) -> None:
        self._create_old_database(
            [(1, "open"), (2, "acknowledged"), (3, "archived")]
        )
        command.upgrade(self.config, "02_narrow")

        eq_(
            self._rows(),
            [(1, "active"), (2, "active"), (3, "closed")],
        )
        inspector = inspect(self.engine)
        eq_(
            inspector.get_check_constraints("alerts")[0]["sqltext"],
            "status IN ('active', 'closed')",
        )
        eq_(
            inspector.get_indexes("alerts")[0]["name"],
            "ix_alerts_status",
        )

        command.downgrade(self.config, "01_base")
        eq_(
            self._rows(),
            [(1, None), (2, None), (3, "archived")],
        )
        eq_(
            inspect(self.engine)
            .get_check_constraints("alerts")[0]["sqltext"],
            "status IN ('open', 'acknowledged', 'archived', 'retired')",
        )

    def test_error_policy_blocks_unreversible_downgrade(self) -> None:
        self._create_old_database(
            [(1, "open"), (2, "acknowledged"), (3, "archived")]
        )
        error_contract = contract(EnumDowngradePolicy.ERROR)
        with self.engine.begin() as connection:
            context = MigrationContext.configure(connection)
            with Operations.context(context) as operations:
                operations.narrow_enum(error_contract)
                assert_raises_message(
                    util.CommandError,
                    "Values cannot be reversed without a declared pairing "
                    "rule: active",
                    operations.widen_enum,
                    error_contract,
                )

    def test_set_value_policy_uses_declared_fallback(self) -> None:
        self._create_old_database(
            [(1, "open"), (2, "acknowledged"), (3, "archived")]
        )
        fallback_contract = EnumNarrowingContract(
            table_name="alerts",
            column_name="status",
            value_mapping={
                "open": "active",
                "acknowledged": "active",
                "archived": "closed",
                "retired": "closed",
            },
            new_values=NEW_VALUES,
            legacy_values=("retired",),
            reverse_mapping={"closed": "archived"},
            downgrade_policy=EnumDowngradePolicy.SET_VALUE,
            downgrade_value="open",
            constraint_name="ck_alert_status",
        )
        with self.engine.begin() as connection:
            context = MigrationContext.configure(connection)
            with Operations.context(context) as operations:
                operations.narrow_enum(fallback_contract)
                operations.widen_enum(fallback_contract)

        eq_(
            self._rows(),
            [(1, "open"), (2, "open"), (3, "archived")],
        )

    def test_offline_script_marks_data_checks_online_only(self) -> None:
        upgrade_buffer = StringIO()
        self.config.output_buffer = upgrade_buffer
        command.upgrade(self.config, "01_base:02_narrow", sql=True)
        output = upgrade_buffer.getvalue()
        assert "ONLINE ONLY" in output
        assert "legacy values" in output
        assert "CASE WHEN (alerts.status = 'open')" in output
        assert "status IN ('active', 'closed')" in output

        downgrade_buffer = StringIO()
        self.config.output_buffer = downgrade_buffer
        command.downgrade(
            self.config, "02_narrow:01_base", sql=True
        )
        output = downgrade_buffer.getvalue()
        assert "ONLINE ONLY" in output
        assert "CASE WHEN (alerts.status = 'closed')" in output
        assert (
            "status IN ('open', 'acknowledged', 'archived', 'retired')"
            in output
        )
