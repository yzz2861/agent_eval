from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import io
from pathlib import Path
import textwrap

from sqlalchemy import Column
from sqlalchemy import create_engine
from sqlalchemy import column
from sqlalchemy import inspect
from sqlalchemy import insert
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import table
from sqlalchemy import text

from alembic import command
from alembic.config import Config
from alembic.operations.ops import BulkInsertOp
from alembic.operations.ops import CreateTableOp
from alembic.operations.ops import DropTableOp
from alembic.operations.ops import ExecuteSQLOp
from alembic.operations.ops import RenameTableOp
from alembic.runtime.staging import StagingTableError
from alembic.runtime.staging import StagingTablePlan
from alembic.runtime.staging import TableIdentity
from alembic.runtime.staging import declare_staging_table

import pytest


def staging_table(name: str) -> CreateTableOp:
    return CreateTableOp(
        name,
        [Column("id", Integer)],
        **declare_staging_table(name),
    )


class TestStagingTablePlan:
    def test_closed_lifecycle_is_valid(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", DropTableOp("tmp_accounts"))

        plan.validate()

        assert [(event.table.name, event.kind) for event in plan.events] == [
            ("tmp_accounts", "create"),
            ("tmp_accounts", "remove"),
        ]

    def test_rename_tracks_new_name_and_removal(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation(
                "b", RenameTableOp("tmp_accounts", "accounts")
            )
        with plan.record_revision("c", "upgrade", ("b",)):
            plan.record_operation("c", DropTableOp("accounts"))

        plan.validate()
        assert [event.kind for event in plan.events] == [
            "create",
            "rename",
            "remove",
        ]

    def test_rename_without_remove_is_still_leaked(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation(
                "b", RenameTableOp("tmp_accounts", "accounts")
            )

        with pytest.raises(StagingTableError, match="created in revision a"):
            plan.validate()

    def test_branch_leak_points_to_creating_revision(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("base", "upgrade"):
            pass
        with plan.record_revision("left", "upgrade", ("base",)):
            plan.record_operation("left", staging_table("tmp_left"))
            plan.record_operation("left", DropTableOp("tmp_left"))
        with plan.record_revision("right", "upgrade", ("base",)):
            plan.record_operation("right", staging_table("tmp_right"))
        with plan.record_revision("merge", "upgrade", ("left", "right")):
            pass

        with pytest.raises(
            StagingTableError, match="created in revision right"
        ):
            plan.validate()

    def test_same_name_can_be_used_by_parallel_branches(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("base", "upgrade"):
            pass
        with plan.record_revision("left", "upgrade", ("base",)):
            plan.record_operation("left", staging_table("tmp_shared"))
            plan.record_operation("left", DropTableOp("tmp_shared"))
        with plan.record_revision("right", "upgrade", ("base",)):
            plan.record_operation("right", staging_table("tmp_shared"))
            plan.record_operation("right", DropTableOp("tmp_shared"))
        with plan.record_revision("merge", "upgrade", ("left", "right")):
            pass

        plan.validate()

    def test_same_name_can_be_reused_after_close(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_shared"))
            plan.record_operation("a", DropTableOp("tmp_shared"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", staging_table("tmp_shared"))
            plan.record_operation("b", DropTableOp("tmp_shared"))

        plan.validate()

    def test_same_name_active_reuse_is_unprovable(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_shared"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", staging_table("tmp_shared"))

        with pytest.raises(StagingTableError, match="name was reused"):
            plan.validate()
        assert plan.unprovable[0].table == TableIdentity("tmp_shared")
        assert [event.kind for event in plan.events] == [
            "create",
            "create",
        ]

    def test_same_name_reuse_cannot_be_closed_by_later_drop(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_shared"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", staging_table("tmp_shared"))
            plan.record_operation("b", DropTableOp("tmp_shared"))

        with pytest.raises(StagingTableError, match="name was reused"):
            plan.validate()

    def test_unknown_sql_marks_active_table_unprovable(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation(
                "b", ExecuteSQLOp(text("DROP TABLE tmp_accounts"))
            )

        with pytest.raises(StagingTableError, match="unknown SQL"):
            plan.validate()
        assert plan.unprovable[0].start_revision == "b"
        assert plan.unprovable[0].end_revision == "b"

    def test_unknown_sql_before_create_marks_later_lifecycle_unprovable(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation(
                "a", ExecuteSQLOp(text("CREATE TABLE tmp_accounts(id int)"))
            )
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", staging_table("tmp_accounts"))
            plan.record_operation("b", DropTableOp("tmp_accounts"))

        with pytest.raises(StagingTableError, match="unknown SQL"):
            plan.validate()
        assert plan.unprovable[0].start_revision == "b"
        assert plan.unprovable[0].end_revision == "b"

    def test_unknown_sql_after_close_does_not_reopen_lifecycle(self):
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
            plan.record_operation("a", DropTableOp("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation(
                "b", ExecuteSQLOp(text("DROP TABLE tmp_accounts"))
            )

        plan.validate()
        assert plan.unprovable == []

    def test_known_core_sql_counts_as_use(self):
        staging = table("tmp_accounts", column("name", String))
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation(
                "b", ExecuteSQLOp(insert(staging).values(name="x"))
            )
            plan.record_operation("b", DropTableOp("tmp_accounts"))

        plan.validate()
        assert [event.kind for event in plan.events] == [
            "create",
            "use",
            "remove",
        ]

    def test_bulk_insert_counts_as_use(self):
        staging = table("tmp_accounts", column("name", String))
        plan = StagingTablePlan(direction="upgrade")
        with plan.record_revision("a", "upgrade"):
            plan.record_operation("a", staging_table("tmp_accounts"))
        with plan.record_revision("b", "upgrade", ("a",)):
            plan.record_operation("b", BulkInsertOp(staging, [{"name": "x"}]))
            plan.record_operation("b", DropTableOp("tmp_accounts"))

        plan.validate()
        assert [event.kind for event in plan.events] == [
            "create",
            "use",
            "remove",
        ]

    def test_downgrade_direction_is_tracked(self):
        plan = StagingTablePlan(direction="downgrade")
        with plan.record_revision("b", "downgrade"):
            plan.record_operation("b", staging_table("tmp_accounts"))
        with plan.record_revision("a", "downgrade", ("b",)):
            plan.record_operation("a", DropTableOp("tmp_accounts"))

        plan.validate()
        assert [event.direction for event in plan.events] == [
            "downgrade",
            "downgrade",
        ]


class TestSQLiteVersionChain:
    def test_branch_leak_and_repair_have_matching_modes(self, tmp_path):
        revisions = self._write_chain(tmp_path, drop_right=False)
        engine = create_engine("sqlite:///:memory:")
        cfg = self._config(tmp_path, engine)
        online_plan = StagingTablePlan(direction="upgrade")
        offline_plan = StagingTablePlan(direction="upgrade")

        cfg.attributes["staging_table_plan"] = online_plan
        with pytest.raises(StagingTableError) as online_error:
            command.upgrade(cfg, "head")

        cfg.attributes["staging_table_plan"] = offline_plan
        cfg.output_buffer = io.StringIO()
        with pytest.raises(StagingTableError) as offline_error:
            command.upgrade(cfg, "head", sql=True)

        assert revisions["right"] in str(online_error.value)
        assert revisions["right"] in str(offline_error.value)
        assert self._events(online_plan) == self._events(offline_plan)

        repaired_path = tmp_path / "repaired"
        repaired_revisions = self._write_chain(
            repaired_path,
            drop_right=True,
            prefix="10",
        )
        repaired_engine = create_engine("sqlite:///:memory:")
        cfg = self._config(repaired_path, repaired_engine)
        online_plan = StagingTablePlan(direction="upgrade")
        offline_plan = StagingTablePlan(direction="upgrade")

        cfg.attributes["staging_table_plan"] = online_plan
        command.upgrade(cfg, "head")
        cfg.attributes["staging_table_plan"] = offline_plan
        cfg.output_buffer = io.StringIO()
        command.upgrade(cfg, "head", sql=True)

        online_plan.validate()
        offline_plan.validate()
        assert self._events(online_plan) == self._events(offline_plan)

        inspector = inspect(repaired_engine)
        assert "tmp_left" not in inspector.get_table_names()
        assert "tmp_right" not in inspector.get_table_names()

    def _write_chain(
        self, base_path: Path, *, drop_right: bool, prefix: str = "00"
    ) -> dict[str, str]:
        versions = base_path / "versions"
        versions.mkdir(parents=True, exist_ok=True)
        (base_path / "env.py").write_text(self._env_py())
        revisions = {
            "base": f"{prefix}01_base",
            "left": f"{prefix}02_left",
            "right": f"{prefix}03_right",
            "merge": f"{prefix}04_merge",
        }
        self._write_revision(
            versions,
            revisions["base"],
            None,
            "op.create_table('account', Column('id', Integer))",
            "op.drop_table('account')",
        )
        self._write_revision(
            versions,
            revisions["left"],
            revisions["base"],
            self._staging_upgrade("tmp_left", True),
            "op.drop_table('tmp_left')",
        )
        self._write_revision(
            versions,
            revisions["right"],
            revisions["base"],
            self._staging_upgrade("tmp_right", drop_right),
            "op.drop_table('tmp_right')",
        )
        self._write_revision(
            versions,
            revisions["merge"],
            (revisions["left"], revisions["right"]),
            "pass",
            "pass",
        )
        return revisions

    def _write_revision(
        self,
        versions: Path,
        revision: str,
        down_revision: str | tuple[str, str] | None,
        upgrade: str,
        downgrade: str,
    ) -> None:
        (versions / f"{revision}.py").write_text(textwrap.dedent(f"""
                revision = {revision!r}
                down_revision = {down_revision!r}

                from sqlalchemy import Column, Integer

                from alembic import op
                from alembic.runtime.staging import declare_staging_table


                def upgrade() -> None:
                    {upgrade}


                def downgrade() -> None:
                    {downgrade}
                """).strip())

    def _config(self, base_path: Path, engine: object) -> Config:
        cfg = Config()
        cfg.set_main_option("script_location", str(base_path))
        cfg.attributes["connection"] = engine.connect()
        cfg.attributes["staging_table_plan"] = StagingTablePlan(
            direction="upgrade"
        )
        return cfg

    def _env_py(self) -> str:
        return textwrap.dedent("""
            from alembic import context


            def run() -> None:
                plan = context.config.attributes.get('staging_table_plan')
                check = context.config.attributes.get(
                    'check_staging_tables', False
                )
                if context.is_offline_mode():
                    context.configure(
                        url='sqlite://',
                        output_buffer=context.config.output_buffer,
                        staging_table_plan=plan,
                        check_staging_tables=check,
                        literal_binds=True,
                    )
                else:
                    context.configure(
                        connection=context.config.attributes['connection'],
                        staging_table_plan=plan,
                        check_staging_tables=check,
                    )
                with context.begin_transaction():
                    context.run_migrations()


            run()
            """).strip()

    def test_check_staging_tables_creates_validating_plan(self, tmp_path):
        self._write_chain(tmp_path, drop_right=True)
        engine = create_engine("sqlite:///:memory:")
        cfg = self._config(tmp_path, engine)
        cfg.attributes.pop("staging_table_plan")
        cfg.attributes["check_staging_tables"] = True

        command.upgrade(cfg, "head")

        inspector = inspect(engine)
        assert "tmp_left" not in inspector.get_table_names()
        assert "tmp_right" not in inspector.get_table_names()

    def _staging_upgrade(self, name: str, drop_table: bool) -> str:
        upgrade = (
            f"op.create_table('{name}', Column('id', Integer), "
            f"**declare_staging_table('{name}'))"
        )
        if drop_table:
            upgrade += f"\n                    op.drop_table('{name}')"
        return upgrade

    def _events(self, plan: StagingTablePlan) -> list[tuple[str, str, str]]:
        return [
            (event.table.name, event.kind, event.revision)
            for event in plan.events
        ]
