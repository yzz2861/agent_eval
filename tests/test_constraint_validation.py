from __future__ import annotations

import pytest
from sqlalchemy import CheckConstraint
from sqlalchemy import Column
from sqlalchemy import Integer
from sqlalchemy import MetaData
from sqlalchemy import Table
from sqlalchemy import exc as sa_exc

from alembic import autogenerate
from alembic import op
from alembic.autogenerate import api
from alembic.ext import checkconstraint_byname
from alembic.migration import MigrationContext
from alembic.operations import ops
from alembic.testing.fixtures import TestBase
from alembic.testing.fixtures import op_fixture


def _autogen_context(dialect_name: str = "postgresql") -> api.AutogenContext:
    context = MigrationContext.configure(
        dialect_name=dialect_name,
        opts={
            "sqlalchemy_module_prefix": "sa.",
            "alembic_module_prefix": "op.",
            "target_metadata": MetaData(),
        },
    )
    return api.AutogenContext(context)


class TestValidateCheckConstraintRender(TestBase):
    def test_render_validate_check_constraint(self) -> None:
        autogen_context = _autogen_context()
        operation = ops.ValidateCheckConstraintOp(
            "ck_financial_archive_amount",
            "financial_archive",
        )

        rendered = autogenerate.render_op_text(autogen_context, operation)

        assert rendered == (
            "op.validate_check_constraint("
            "'ck_financial_archive_amount', 'financial_archive')"
        )

    def test_render_validate_check_constraint_with_schema(self) -> None:
        autogen_context = _autogen_context()
        operation = ops.ValidateCheckConstraintOp(
            "ck_amount", "archive", schema="finance"
        )

        rendered = autogenerate.render_op_text(autogen_context, operation)

        assert rendered == (
            "op.validate_check_constraint('ck_amount', 'archive', "
            "schema='finance')"
        )

    def test_from_check_constraint(self) -> None:
        metadata = MetaData()
        table = Table("financial_archive", metadata, Column("amount", Integer))
        constraint = CheckConstraint(
            table.c.amount >= 0,
            name="ck_financial_archive_amount",
        )

        operation = ops.ValidateCheckConstraintOp.from_constraint(constraint)

        assert operation.constraint_name == "ck_financial_archive_amount"
        assert operation.table_name == "financial_archive"
        assert operation.schema is None

    def test_requires_named_constraint(self) -> None:
        with pytest.raises(ValueError, match="named CHECK constraint"):
            ops.ValidateCheckConstraintOp(None, "financial_archive")

    def test_reverse_renders_drop_and_unvalidated_recreate(self) -> None:
        autogen_context = _autogen_context()
        operation = ops.ValidateCheckConstraintOp(
            "ck_amount",
            "archive",
            condition="amount_cents >= 0",
        )

        reverse = operation.reverse()

        assert isinstance(reverse, ops.ModifyTableOps)
        assert [type(child) for child in reverse.ops] == [
            ops.DropConstraintOp,
            ops.CreateCheckConstraintOp,
        ]
        rendered = autogenerate.render_op_text(autogen_context, reverse)
        assert rendered == (
            "op.drop_constraint('ck_amount', 'archive', type_='check')\n"
            "op.create_check_constraint("
            "'ck_amount', 'archive', 'amount_cents >= 0', "
            "postgresql_not_valid=True)"
        )

    def test_pair_renders_with_postgresql_not_valid(self) -> None:
        autogen_context = _autogen_context()
        metadata = MetaData()
        table = Table("financial_archive", metadata, Column("amount", Integer))
        unverified = CheckConstraint(
            table.c.amount >= 0,
            name="ck_financial_archive_amount",
            postgresql_not_valid=True,
        )

        add_operation = ops.CreateCheckConstraintOp.from_constraint(unverified)
        validate_operation = ops.ValidateCheckConstraintOp.from_constraint(
            unverified
        )

        assert autogenerate.render_op_text(autogen_context, add_operation) == (
            "op.create_check_constraint("
            "'ck_financial_archive_amount', 'financial_archive', "
            "'amount >= 0', postgresql_not_valid=True)"
        )
        assert autogenerate.render_op_text(
            autogen_context, validate_operation
        ) == (
            "op.validate_check_constraint("
            "'ck_financial_archive_amount', 'financial_archive')"
        )


class TestValidateCheckConstraintSql(TestBase):
    def test_postgresql_validate_sql(self) -> None:
        context = op_fixture("postgresql")
        op.validate_check_constraint(
            "ck_financial_archive_amount", "financial_archive"
        )
        context.assert_(
            "ALTER TABLE financial_archive "
            "VALIDATE CONSTRAINT ck_financial_archive_amount"
        )

    def test_postgresql_validate_sql_with_schema(self) -> None:
        context = op_fixture("postgresql")
        op.validate_check_constraint("ck_amount", "archive", schema="finance")
        context.assert_(
            "ALTER TABLE finance.archive VALIDATE CONSTRAINT ck_amount"
        )

    def test_oracle_validate_sql(self) -> None:
        context = op_fixture("oracle")
        op.validate_check_constraint("ck_amount", "archive")
        context.assert_(
            "ALTER TABLE archive MODIFY CONSTRAINT ck_amount VALIDATE"
        )

    def test_mssql_validate_sql(self) -> None:
        context = op_fixture("mssql")
        op.validate_check_constraint("ck_amount", "archive")
        context.assert_(
            "ALTER TABLE archive WITH CHECK CHECK CONSTRAINT ck_amount"
        )

    def test_sqlite_validate_raises_batch_guidance(self) -> None:
        op_fixture("sqlite")
        with pytest.raises(
            sa_exc.CompileError,
            match="SQLite does not support ALTER TABLE .* VALIDATE CONSTRAINT",
        ):
            op.validate_check_constraint("ck_amount", "archive")

    def test_mysql_validate_raises_capability_guidance(self) -> None:
        op_fixture("mysql")
        with pytest.raises(
            sa_exc.CompileError,
            match="MySQL and MariaDB do not support ALTER TABLE",
        ):
            op.validate_check_constraint("ck_amount", "archive")


class TestCheckConstraintValidationAutogen(TestBase):
    def test_plugin_generates_validate_after_pg_not_valid_reflection(
        self,
    ) -> None:
        metadata = MetaData()
        metadata_table = Table(
            "financial_archive",
            metadata,
            Column("amount_cents", Integer),
            CheckConstraint(
                "amount_cents >= 0",
                name="ck_financial_archive_amount",
            ),
        )
        reflected_table = Table(
            "financial_archive", MetaData(), Column("amount_cents", Integer)
        )

        class FakeInspector:
            info_cache: dict[str, object] = {}

            def get_check_constraints(self, table_name, schema=None):
                return [
                    {
                        "name": "ck_financial_archive_amount",
                        "sqltext": "amount_cents >= 0",
                        "dialect_options": {"not_valid": True},
                    }
                ]

        class FakeAutogenContext:
            def __init__(self):
                self.migration_context = MigrationContext.configure(
                    dialect_name="postgresql"
                )
                self.dialect = self.migration_context.dialect
                self.inspector = FakeInspector()

            def run_name_filters(self, *args, **kwargs):
                return True

            def run_object_filters(self, *args, **kwargs):
                return True

        modify_ops = ops.ModifyTableOps("financial_archive", [])
        result = checkconstraint_byname._compare_check_constraints(
            FakeAutogenContext(),
            modify_ops,
            None,
            "financial_archive",
            reflected_table,
            metadata_table,
        )

        assert result is not None
        assert len(modify_ops.ops) == 1
        assert isinstance(modify_ops.ops[0], ops.ValidateCheckConstraintOp)
        assert modify_ops.ops[0].constraint_name == (
            "ck_financial_archive_amount"
        )
