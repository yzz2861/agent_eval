from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
import re
from typing import Any
from typing import TYPE_CHECKING

from sqlalchemy import case
from sqlalchemy import CheckConstraint
from sqlalchemy import Index
from sqlalchemy import MetaData
from sqlalchemy import null
from sqlalchemy import select
from sqlalchemy import String
from sqlalchemy import Table
from sqlalchemy.sql.schema import SchemaItem

from .base import Operations
from .ops import MigrateOperation
from .. import util
from ..util.sqla_compat import _columns_for_constraint
from ..util.sqla_compat import _copy
from ..util.sqla_compat import _copy_expression
from ..util.sqla_compat import _idx_table_bound_expressions

if TYPE_CHECKING:
    from sqlalchemy.sql.schema import Column


class EnumDowngradePolicy(Enum):
    """Policy used when a current value has no reverse pairing."""

    ERROR = "error"
    SET_NULL = "set_null"
    SET_VALUE = "set_value"


@dataclass(frozen=True)
class EnumNarrowingContract:
    """Declarative contract for narrowing a SQLite string enum."""

    table_name: str
    column_name: str
    value_mapping: Mapping[str, str]
    new_values: Sequence[str]
    legacy_values: Sequence[str] = field(default_factory=tuple)
    reverse_mapping: Mapping[str, str] = field(default_factory=dict)
    downgrade_policy: EnumDowngradePolicy = EnumDowngradePolicy.ERROR
    downgrade_value: str | None = None
    schema: str | None = None
    constraint_name: str | None = None

    def __post_init__(self) -> None:
        mapping = dict(self.value_mapping)
        new_values = tuple(self.new_values)
        legacy_values = tuple(self.legacy_values)
        reverse_mapping = dict(self.reverse_mapping)

        if not self.table_name or not self.column_name:
            raise ValueError("Table and column names are required")
        if not mapping or not new_values:
            raise ValueError("Enum values and mappings are required")
        if set(mapping.values()) - set(new_values):
            raise ValueError("All mapping targets must be new enum values")
        if set(legacy_values) - set(mapping):
            raise ValueError("Legacy values must have a declared mapping")
        if set(reverse_mapping) - set(new_values):
            raise ValueError("Reverse mapping keys must be new enum values")
        if set(reverse_mapping.values()) - set(mapping):
            raise ValueError("Reverse mapping targets must be old values")
        if self.downgrade_policy is EnumDowngradePolicy.SET_VALUE:
            if self.downgrade_value is None:
                raise ValueError(
                    "downgrade_value is required when using SET_VALUE"
                )
            if self.downgrade_value not in mapping:
                raise ValueError("downgrade_value must be an old enum value")

        object.__setattr__(self, "value_mapping", mapping)
        object.__setattr__(self, "new_values", new_values)
        object.__setattr__(self, "legacy_values", legacy_values)
        object.__setattr__(self, "reverse_mapping", reverse_mapping)


class EnumNarrowingOp(MigrateOperation):
    """Rewrite values and replace the SQLite enum CHECK constraint."""

    def __init__(
        self,
        contract: EnumNarrowingContract,
        *,
        table: Table | None = None,
        legacy_acknowledged: bool = False,
    ) -> None:
        self.contract = contract
        self.table = table
        self.legacy_acknowledged = legacy_acknowledged

    @classmethod
    def narrow_enum(
        cls,
        operations: Operations,
        contract: EnumNarrowingContract,
        *,
        table: Table | None = None,
        legacy_acknowledged: bool = False,
    ) -> None:
        operations.invoke(
            cls(
                contract,
                table=table,
                legacy_acknowledged=legacy_acknowledged,
            )
        )

    def reverse(self) -> EnumWideningOp:
        return EnumWideningOp(
            self.contract,
            table=self.table,
            legacy_acknowledged=self.legacy_acknowledged,
        )

    def to_diff_tuple(self) -> tuple[str, EnumNarrowingContract]:
        return ("narrow_enum", self.contract)


class EnumWideningOp(MigrateOperation):
    """Reverse an enum narrowing according to declared pairings."""

    def __init__(
        self,
        contract: EnumNarrowingContract,
        *,
        table: Table | None = None,
        legacy_acknowledged: bool = False,
    ) -> None:
        self.contract = contract
        self.table = table
        self.legacy_acknowledged = legacy_acknowledged

    @classmethod
    def widen_enum(
        cls,
        operations: Operations,
        contract: EnumNarrowingContract,
        *,
        table: Table | None = None,
        legacy_acknowledged: bool = False,
    ) -> None:
        operations.invoke(
            cls(
                contract,
                table=table,
                legacy_acknowledged=legacy_acknowledged,
            )
        )

    def reverse(self) -> EnumNarrowingOp:
        return EnumNarrowingOp(
            self.contract,
            table=self.table,
            legacy_acknowledged=self.legacy_acknowledged,
        )

    def to_diff_tuple(self) -> tuple[str, EnumNarrowingContract]:
        return ("widen_enum", self.contract)


Operations.register_operation("narrow_enum")(EnumNarrowingOp)
Operations.register_operation("widen_enum")(EnumWideningOp)


def _require_sqlite(operations: Operations) -> None:
    if operations.migration_context.dialect.name != "sqlite":
        raise util.CommandError("Enum narrowing currently supports SQLite")


def _table_clause(
    operations: Operations,
    contract: EnumNarrowingContract,
    table: Table | None,
) -> Table:
    if table is not None:
        return table
    if operations.migration_context.as_sql:
        raise util.CommandError(
            "A complete Table object is required for offline enum "
            "narrowing because SQLite cannot reflect in --sql mode"
        )
    return Table(
        contract.table_name,
        MetaData(),
        autoload_with=operations.get_bind(),
        schema=contract.schema,
    )


def _is_enum_check(constraint: SchemaItem, column_name: str) -> bool:
    if not isinstance(constraint, CheckConstraint):
        return False
    referenced_columns = {
        column.name for column in _columns_for_constraint(constraint)
    }
    if referenced_columns == {column_name}:
        return True
    if referenced_columns:
        return False
    pattern = rf"(?<!\w){re.escape(column_name)}(?!\w)"
    return re.search(pattern, str(constraint.sqltext)) is not None


def _temporary_name(table_name: str) -> str:
    return ("_alembic_tmp_%s" % table_name)[0:50]


def _replacement_table(
    source_table: Table,
    contract: EnumNarrowingContract,
    values: Sequence[str],
    temporary_name: str,
) -> Table:
    replacement = Table(
        temporary_name,
        MetaData(),
        schema=source_table.schema,
        **source_table.kwargs,
    )

    for source_column in source_table.c:
        column = _copy(source_column)
        if source_column.name == contract.column_name:
            column.type = String(
                length=getattr(source_column.type, "length", None)
            )
        replacement.append_column(column)

    for constraint in source_table.constraints:
        if _is_enum_check(constraint, contract.column_name):
            continue
        replacement.append_constraint(
            _copy(constraint, target_table=replacement)
        )

    replacement.append_constraint(
        CheckConstraint(
            replacement.c[contract.column_name].in_(list(values)),
            name=contract.constraint_name,
        )
    )
    return replacement


def _offline_notice(
    operations: Operations, contract: EnumNarrowingContract
) -> None:
    if not operations.migration_context.as_sql:
        return
    operations.impl.static_output(
        "-- ONLINE ONLY: inspect "
        f"{contract.table_name}.{contract.column_name} for unknown and "
        "legacy values before executing this script. Offline SQL cannot "
        "read those values or perform the required human confirmation."
    )


def _distinct_values(
    operations: Operations,
    table: Table,
    column_name: str,
) -> set[str | None]:
    result = operations.get_bind().execute(
        select(table.c[column_name].cast(String))
        .select_from(table)
        .distinct()
    )
    return {
        row[0].decode() if isinstance(row[0], bytes) else row[0]
        for row in result
    }


def _validate_narrowing(
    operations: Operations,
    contract: EnumNarrowingContract,
    table: Table,
    legacy_acknowledged: bool,
) -> None:
    if operations.migration_context.as_sql:
        return

    values = _distinct_values(operations, table, contract.column_name)
    allowed = set(contract.value_mapping) | set(contract.legacy_values)
    unknown = sorted(value for value in values - allowed if value is not None)
    if unknown:
        raise util.CommandError(
            "Unknown enum values cannot be migrated: "
            f"{', '.join(unknown)}"
        )

    legacy = sorted(
        value
        for value in values.intersection(contract.legacy_values)
        if value is not None
    )
    if legacy and not legacy_acknowledged:
        raise util.CommandError(
            "Legacy values require manual confirmation before upgrade: "
            f"{', '.join(legacy)}"
        )


def _validate_widening(
    operations: Operations,
    contract: EnumNarrowingContract,
    table: Table,
) -> set[str | None]:
    if operations.migration_context.as_sql:
        return set()

    values = _distinct_values(operations, table, contract.column_name)
    unmappable = set(values) - set(contract.reverse_mapping)
    if unmappable and contract.downgrade_policy is EnumDowngradePolicy.ERROR:
        raise util.CommandError(
            "Values cannot be reversed without a declared pairing rule: "
            f"{', '.join(str(value) for value in sorted(unmappable))}"
        )
    return unmappable


def _mapped_expression(
    operations: Operations,
    source_table: Table,
    column_name: str,
    mapping: Mapping[str, str],
    fallback: Any,
) -> Any:
    whens = [
        (
            source_table.c[column_name]
            == operations.inline_literal(old_value),
            operations.inline_literal(new_value),
        )
        for old_value, new_value in mapping.items()
    ]
    return case(
        *whens,
        else_=fallback,
    )


def _recreate_table(
    operations: Operations,
    source_table: Table,
    contract: EnumNarrowingContract,
    values: Sequence[str],
    mapped_expression: Any,
) -> None:
    temporary_name = _temporary_name(source_table.name)
    replacement = _replacement_table(
        source_table, contract, values, temporary_name
    )
    operations.impl.create_table(replacement)
    try:
        expressions = [
            mapped_expression
            if column.name == contract.column_name
            else source_table.c[column.name]
            for column in replacement.c
        ]
        operations.impl.execute(
            replacement.insert()
            .inline()
            .from_select(
                [column.name for column in replacement.c],
                select(*expressions).select_from(source_table),
            )
        )
        operations.impl.drop_table(source_table)
    except Exception:
        operations.impl.drop_table(replacement)
        raise

    operations.impl.rename_table(
        temporary_name, source_table.name, schema=source_table.schema
    )
    replacement.name = source_table.name

    for source_index in source_table.indexes:
        if source_index._column_flag:
            continue
        index = Index(
            source_index.name,
            *[
                _copy_expression(expr, replacement)
                for expr in _idx_table_bound_expressions(source_index)
            ],
            unique=source_index.unique,
            **source_index.kwargs,
        )
        operations.impl.create_index(index)


@Operations.implementation_for(EnumNarrowingOp)
def narrow_enum(
    operations: Operations, operation: EnumNarrowingOp
) -> None:
    _require_sqlite(operations)
    contract = operation.contract
    table = _table_clause(operations, contract, operation.table)
    _offline_notice(operations, contract)
    _validate_narrowing(
        operations, contract, table, operation.legacy_acknowledged
    )
    mapped_expression = _mapped_expression(
        operations,
        table,
        contract.column_name,
        contract.value_mapping,
        fallback=table.c[contract.column_name],
    )
    _recreate_table(
        operations,
        table,
        contract,
        contract.new_values,
        mapped_expression,
    )


@Operations.implementation_for(EnumWideningOp)
def widen_enum(
    operations: Operations, operation: EnumWideningOp
) -> None:
    _require_sqlite(operations)
    contract = operation.contract
    table = _table_clause(operations, contract, operation.table)
    _offline_notice(operations, contract)
    _validate_widening(operations, contract, table)

    source_column: Column[Any] = table.c[contract.column_name]
    old_values = tuple(
        dict.fromkeys(
            [*contract.value_mapping.keys(), *contract.legacy_values]
        )
    )
    if contract.downgrade_policy is EnumDowngradePolicy.SET_NULL:
        if not source_column.nullable:
            raise util.CommandError(
                "SET_NULL downgrade policy requires a nullable column"
            )
        fallback: Any = null()
    elif contract.downgrade_policy is EnumDowngradePolicy.SET_VALUE:
        fallback = operations.inline_literal(contract.downgrade_value)
    else:
        fallback = table.c[contract.column_name]

    mapped_expression = _mapped_expression(
        operations,
        table,
        contract.column_name,
        contract.reverse_mapping,
        fallback,
    )
    _recreate_table(
        operations, table, contract, old_values, mapped_expression
    )
