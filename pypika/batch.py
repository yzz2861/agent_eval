from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from copy import copy
from typing import Any

from pypika.enums import Dialects
from pypika.terms import DefaultValue

__author__ = "Timothy Heys"
__email__ = "theys@kayak.com"


class _MissingType:
    """Sentinel used for a column which was not supplied by a row."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        return False


MISSING = _MissingType()
DEFAULT = DefaultValue()


def _column_name(column: Any) -> str:
    if isinstance(column, str):
        return column
    if isinstance(column, tuple) and column:
        return _column_name(column[0])
    name = getattr(column, "name", None)
    if isinstance(name, str):
        return name
    get_name_sql = getattr(column, "get_name_sql", None)
    if callable(get_name_sql):
        return str(column)
    raise TypeError("Expected a column name or column term, got {!r}".format(column))


def _as_column_list(columns: Any) -> list[str] | None:
    if columns is None:
        return None
    if isinstance(columns, (str, bytes)):
        return [_column_name(columns)]
    if isinstance(columns, Mapping):
        columns = columns.keys()
    elif not isinstance(columns, Iterable):
        columns = [columns]
    return [_column_name(column) for column in columns]


def _row_pairs(row: Any, columns: Sequence[str] | None) -> list[tuple[str, Any]]:
    if isinstance(row, RowShape):
        return list(zip(row.columns, row.values))

    if isinstance(row, Mapping):
        return [(_column_name(key), value) for key, value in row.items()]

    as_dict = getattr(row, "_asdict", None)
    if callable(as_dict):
        return [(_column_name(key), value) for key, value in as_dict().items()]

    if isinstance(row, (list, tuple)):
        if columns is None:
            raise TypeError("Sequence rows require an explicit 'columns' list; use mappings for shape-aware inserts")
        if len(row) > len(columns):
            raise ValueError("Row has more values than the supplied columns")
        return list(zip(columns, row))

    raise TypeError("Rows must be mappings, RowShape instances, or sequences with explicit columns")


def _normalize_rows(
    rows: Iterable[Any] | Mapping[str, Any] | RowShape | None,
    columns: Any,
) -> tuple[list[RowShape], list[str]]:
    if rows is None:
        return [], _as_column_list(columns) or []
    if isinstance(rows, (Mapping, RowShape)):
        rows = [rows]
    elif isinstance(rows, (str, bytes)):
        raise TypeError("Rows must be an iterable of row mappings")

    explicit_columns = _as_column_list(columns)
    normalized = []
    discovered_order: list[str] = []

    for row in rows:
        pairs = _row_pairs(row, explicit_columns)
        values: dict[str, Any] = {}
        row_order = []
        for name, value in pairs:
            if value is MISSING or isinstance(value, DefaultValue):
                continue
            if name not in values:
                row_order.append(name)
            values[name] = value
        normalized.append((values, row_order))
        for name in row_order:
            if name not in discovered_order:
                discovered_order.append(name)

    if explicit_columns:
        column_order = list(explicit_columns)
        for name in discovered_order:
            if name not in column_order:
                column_order.append(name)
    else:
        column_order = discovered_order

    shapes = []
    for values, _ in normalized:
        shape_columns = [name for name in column_order if name in values]
        shapes.append(RowShape(shape_columns, [values[name] for name in shape_columns]))

    return shapes, column_order


class RowShape:
    """A row and the exact, ordered set of columns it supplies.

    Columns omitted from the shape take their database default. A column which is
    present with a value of ``None`` is an explicit SQL ``NULL``.
    """

    __slots__ = ("columns", "values")

    def __init__(self, columns: Any, values: Any = MISSING) -> None:
        if values is MISSING:
            if not isinstance(columns, Mapping):
                raise TypeError("RowShape requires columns and values, or a mapping")
            columns, values = list(columns.keys()), list(columns.values())

        self.columns = tuple(_column_name(column) for column in columns)
        self.values = tuple(values)
        if len(self.columns) != len(self.values):
            raise ValueError("RowShape columns and values must have the same length")

    @property
    def shape(self) -> tuple[str, ...]:
        return self.columns

    @property
    def is_empty(self) -> bool:
        return not self.columns

    def as_dict(self) -> dict[str, Any]:
        return dict(zip(self.columns, self.values))

    def get(self, name: str, default: Any = MISSING) -> Any:
        try:
            return self.values[self.columns.index(name)]
        except ValueError:
            return default

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self.values[key]
        return self.get(key)

    def __len__(self) -> int:
        return len(self.columns)

    def __iter__(self):
        return iter(zip(self.columns, self.values))

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, RowShape):
            return NotImplemented
        return self.columns == other.columns and self.values == other.values

    def __hash__(self) -> int:
        return hash(self.columns)

    def __repr__(self) -> str:
        return "RowShape({!r}, {!r})".format(self.columns, self.values)


class InsertBatch:
    """One INSERT statement produced by :class:`InsertBatchPlan`."""

    __slots__ = ("columns", "rows", "query", "mode")

    def __init__(self, columns: Sequence[str], rows: Sequence[RowShape], query: Any, mode: str) -> None:
        self.columns = tuple(columns)
        self.rows = tuple(rows)
        self.query = query
        self.mode = mode

    @property
    def shape(self) -> tuple[str, ...]:
        return self.columns

    @property
    def sql(self) -> str:
        return str(self.query)

    def get_sql(self, **kwargs: Any) -> str:
        return self.query.get_sql(**kwargs)

    def __str__(self) -> str:
        return self.sql

    def __len__(self) -> int:
        return len(self.rows)

    def __iter__(self):
        return iter(self.rows)

    def __repr__(self) -> str:
        return "InsertBatch(columns={!r}, rows={!r})".format(self.columns, len(self.rows))


_DEFAULT_KEYWORD_DIALECTS = {
    Dialects.MYSQL,
    Dialects.POSTGRESQL,
    Dialects.MSSQL,
    Dialects.ORACLE,
    Dialects.SNOWFLAKE,
}


def _coerce_dialect(value: Any) -> Dialects | None:
    if value is None:
        return None
    if isinstance(value, Dialects):
        return value
    if isinstance(value, str):
        normalized = value.lower().replace("sqlite", "sqllite")
        return Dialects(normalized)
    if isinstance(value, type):
        builder_factory = getattr(value, "_builder", None)
        if callable(builder_factory):
            try:
                return _coerce_dialect(builder_factory())
            except TypeError:
                return None
    dialect = getattr(value, "dialect", None)
    if isinstance(dialect, Dialects):
        return dialect
    return _coerce_dialect(dialect)


def _query_cls_for_dialect(dialect: Dialects | None) -> type | None:
    if dialect is None:
        return None

    from pypika.dialects import (
        ClickHouseQuery,
        JiraQuery,
        MSSQLQuery,
        MySQLQuery,
        OracleQuery,
        PostgreSQLQuery,
        RedshiftQuery,
        SQLLiteQuery,
        SnowflakeQuery,
        VerticaQuery,
    )

    return {
        Dialects.CLICKHOUSE: ClickHouseQuery,
        Dialects.JIRA: JiraQuery,
        Dialects.MSSQL: MSSQLQuery,
        Dialects.MYSQL: MySQLQuery,
        Dialects.ORACLE: OracleQuery,
        Dialects.POSTGRESQL: PostgreSQLQuery,
        Dialects.REDSHIFT: RedshiftQuery,
        Dialects.SQLLITE: SQLLiteQuery,
        Dialects.SNOWFLAKE: SnowflakeQuery,
        Dialects.VERTICA: VerticaQuery,
    }.get(dialect)


def _make_hashable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return tuple(sorted((_make_hashable(key), _make_hashable(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple, set)):
        return tuple(_make_hashable(item) for item in value)
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


class InsertBatchPlan:
    """Plan a multi-row INSERT where each row may have a different column shape.

    Missing columns take their database default. ``None`` is an explicit NULL.
    When the dialect supports the ``DEFAULT`` keyword in a VALUES list, all rows
    are combined into the union of their columns. Otherwise rows are grouped by
    identical shape (in stable column order).

    Statements are never reordered across rows which share a primary key. If
    grouping a later row into an earlier shape batch would overtake an earlier
    row with the same key, the pending batches are flushed first. Pass
    ``primary_key`` (or ``key``/``pk``) to name the key columns; when every row
    supplies an ``id`` column it is used by default.
    """

    def __init__(
        self,
        *args: Any,
        table: Any = None,
        rows: Any = None,
        columns: Any = None,
        dialect: Any = None,
        query_cls: type | None = None,
        builder: Any = None,
        max_parameters: int | None = None,
        max_rows: int | None = None,
        primary_key: Any = None,
        supports_default_keyword: bool | None = None,
        **options: Any,
    ) -> None:
        table, rows = self._parse_positional(args, table, rows)

        from pypika.queries import QueryBuilder

        if builder is None and isinstance(table, QueryBuilder):
            builder = table
            table = builder._insert_table

        max_parameters = self._option(
            options,
            max_parameters,
            "max_params",
            "max_vars",
            "max_variables",
            "param_limit",
            "parameter_limit",
            "max_parameters_per_statement",
            "max_bind_parameters",
            "max_bind_params",
        )
        max_rows = self._option(options, max_rows, "batch_size", "batch_rows", "chunk_size", "max_rows_per_statement")
        primary_key = self._option(
            options,
            primary_key,
            "key",
            "pk",
            "primary_keys",
            "primary_key_columns",
            "key_columns",
            "conflict_columns",
        )
        supports_default_keyword = self._option(
            options,
            supports_default_keyword,
            "supports_default",
            "use_default_keyword",
            "default_keyword",
            "use_default",
            "allow_default",
        )
        columns = self._option(options, columns, "column_order")
        if options:
            raise TypeError("Unsupported insert batch option(s): {}".format(", ".join(sorted(options))))

        if builder is not None:
            table = table if table is not None else builder._insert_table

        if table is None:
            from pypika.utils import QueryException

            raise QueryException("An insert table or query builder is required")

        self.table = table
        self.builder = builder
        self.query_cls = self._resolve_query_cls(table, builder, query_cls, _coerce_dialect(dialect))
        self.dialect = self._resolve_dialect(dialect, builder, self.query_cls)
        self.supports_default_keyword = self._resolve_default_support(supports_default_keyword, builder, self.dialect)
        self.primary_key = primary_key
        self.max_parameters = self._validate_limit(max_parameters, "max_parameters")
        self.max_rows = self._validate_limit(max_rows, "max_rows")

        self.rows, self.column_order = _normalize_rows(rows, columns)
        if self.primary_key is False:
            self.primary_key = None
        elif self.primary_key is None and self.rows and all("id" in row.columns for row in self.rows):
            self.primary_key = "id"
        self.batches: list[InsertBatch] = []
        self._plan()

    @staticmethod
    def _parse_positional(args: tuple, table: Any, rows: Any) -> tuple[Any, Any]:
        from pypika.queries import QueryBuilder, Table

        def looks_like_table(value: Any) -> bool:
            return isinstance(value, (Table, str)) or isinstance(value, QueryBuilder)

        if len(args) > 2:
            raise TypeError("InsertBatchPlan accepts at most two positional arguments")
        if len(args) == 2:
            first, second = args
            if looks_like_table(first) and not looks_like_table(second):
                return first, second
            if looks_like_table(second) and not looks_like_table(first):
                return second, first
            return first, second
        if len(args) == 1:
            value = args[0]
            if table is None and rows is None:
                if looks_like_table(value):
                    return value, rows
                return table, value
            if table is None:
                return value, rows
            return table, value
        return table, rows

    @staticmethod
    def _option(options: dict, value: Any, *aliases: str) -> Any:
        for alias in aliases:
            if alias in options:
                alias_value = options.pop(alias)
                if value is None:
                    value = alias_value
        return value

    @staticmethod
    def _validate_limit(value: int | None, name: str) -> int | None:
        if value is None:
            return None
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError("{} must be an integer".format(name))
        if value < 0:
            raise ValueError("{} cannot be negative".format(name))
        return value

    @staticmethod
    def _resolve_dialect(dialect: Any, builder: Any, query_cls: type | None) -> Dialects | None:
        resolved = _coerce_dialect(dialect)
        if resolved is not None:
            return resolved
        if builder is not None:
            resolved = _coerce_dialect(builder)
        if resolved is not None:
            return resolved
        if query_cls is not None:
            try:
                resolved = _coerce_dialect(query_cls._builder())
            except (AttributeError, TypeError):
                resolved = None
        return resolved

    @staticmethod
    def _resolve_query_cls(table: Any, builder: Any, query_cls: type | None, dialect: Dialects | None) -> type:
        from pypika.queries import Query

        if query_cls is not None:
            return query_cls
        if builder is not None:
            return getattr(type(builder), "QUERY_CLS", Query)
        dialect_query_cls = _query_cls_for_dialect(dialect)
        if dialect_query_cls is not None:
            return dialect_query_cls
        table_query_cls = getattr(table, "_query_cls", None)
        if table_query_cls is not None:
            return table_query_cls
        return Query

    @staticmethod
    def _resolve_default_support(value: bool | None, builder: Any, dialect: Dialects | None) -> bool:
        if value is not None:
            return bool(value)
        builder_support = getattr(type(builder), "SUPPORTS_INSERT_DEFAULT", None) if builder is not None else None
        if builder_support is not None:
            return bool(builder_support)
        return dialect in _DEFAULT_KEYWORD_DIALECTS

    @staticmethod
    def _row_identity(row: RowShape, index: int, primary_key: Any) -> Any:
        if primary_key is None:
            return None
        if isinstance(primary_key, (list, tuple, set)) and not primary_key:
            return None
        if callable(primary_key):
            value = primary_key(row.as_dict())
            return None if value is None else _make_hashable(value)

        if isinstance(primary_key, (str, bytes)):
            key_columns = [primary_key]
        else:
            key_columns = list(primary_key)

        values = [row.get(_column_name(column)) for column in key_columns]
        if any(value is MISSING or value is DEFAULT for value in values):
            return None
        if any(value is None for value in values):
            return None
        return _make_hashable(tuple(values))

    def _plan(self) -> None:
        if not self.rows:
            return
        if self.supports_default_keyword:
            self._plan_with_default_keyword()
        else:
            self._plan_by_shape()

    def _chunk_size(self, width: int) -> int:
        sizes = []
        if self.max_rows:
            sizes.append(self.max_rows)
        if self.max_parameters:
            if width == 0:
                sizes.append(1)
            else:
                sizes.append(max(1, self.max_parameters // width))
        return min(sizes) if sizes else max(1, len(self.rows))

    @staticmethod
    def _chunks(rows: Sequence[RowShape], size: int):
        for start in range(0, len(rows), size):
            yield list(rows[start : start + size])

    def _plan_with_default_keyword(self) -> None:
        columns = self.column_order
        if not columns:
            self._append_default_rows(self.rows)
            return

        for chunk in self._chunks(self.rows, self._chunk_size(len(columns))):
            values = []
            for row in chunk:
                values.append([row.get(column) if row.get(column) is not MISSING else DEFAULT for column in columns])
            self._append_batch(columns, chunk, values, "default_keyword")

    def _plan_by_shape(self) -> None:
        batches = []
        shape_index: dict[tuple[str, ...], int] = {}
        last_batch_for_key: dict[Any, int] = {}

        for index, row in enumerate(self.rows):
            shape = row.columns
            target = shape_index.get(shape)
            key = self._row_identity(row, index, self.primary_key)

            if target is not None and key is not None:
                previous = last_batch_for_key.get(key)
                if previous is not None and target < previous:
                    self._flush_shape_batches(batches, shape_index, last_batch_for_key)
                    batches = []
                    shape_index = {}
                    last_batch_for_key = {}
                    target = None

            if target is None:
                batches.append((shape, [row]))
                target = len(batches) - 1
                shape_index[shape] = target
            else:
                batches[target][1].append(row)

            if key is not None:
                last_batch_for_key[key] = target

        self._flush_shape_batches(batches, shape_index, last_batch_for_key)

    def _flush_shape_batches(
        self,
        batches: list[tuple[tuple[str, ...], list[RowShape]]],
        shape_index: dict[tuple[str, ...], int],
        last_batch_for_key: dict[Any, int],
    ) -> None:
        for columns, rows in batches:
            if not columns:
                self._append_default_rows(rows)
                continue
            for chunk in self._chunks(rows, self._chunk_size(len(columns))):
                values = [[row.get(column) for column in columns] for row in chunk]
                self._append_batch(columns, chunk, values, "shape")
        shape_index.clear()
        last_batch_for_key.clear()

    def _append_default_rows(self, rows: Sequence[RowShape]) -> None:
        for row in rows:
            query = self._new_query()
            query = query.insert_default_values()
            self.batches.append(InsertBatch((), [row], query, "default_values"))

    def _append_batch(
        self,
        columns: Sequence[str],
        rows: Sequence[RowShape],
        values: Sequence[Sequence[Any]],
        mode: str,
    ) -> None:
        query = self._new_query().columns(*columns)
        query._apply_terms(*[list(row) for row in values])
        self.batches.append(InsertBatch(columns, rows, query, mode))

    def _new_query(self):
        if self.builder is not None:
            query = copy(self.builder)
            query._columns = []
            query._values = []
            query._selects = []
            query._insert_default_values = False
            return query
        return self.query_cls.into(self.table)

    @property
    def queries(self) -> list[Any]:
        return [batch.query for batch in self.batches]

    @property
    def query_builders(self) -> list[Any]:
        return self.queries

    @property
    def shapes(self) -> list[tuple[str, ...]]:
        return [batch.shape for batch in self.batches]

    @property
    def groups(self) -> list[InsertBatch]:
        return self.batches

    @property
    def statements(self) -> list[str]:
        return [batch.sql for batch in self.batches]

    @property
    def sql(self) -> str:
        return self.get_sql()

    def get_sql(self, **kwargs: Any) -> str:
        return ";\n".join(batch.get_sql(**kwargs) for batch in self.batches)

    def to_sql(self, **kwargs: Any) -> str:
        return self.get_sql(**kwargs)

    def execute(self, target: Any, *, commit: bool = True) -> list[Any]:
        results = [target.execute(statement) for statement in self.statements]
        if commit:
            connection = target if hasattr(target, "commit") else getattr(target, "connection", None)
            if connection is not None and hasattr(connection, "commit"):
                connection.commit()
        return results

    def __iter__(self):
        return iter(self.statements)

    def __len__(self) -> int:
        return len(self.batches)

    def __getitem__(self, item: int | slice) -> Any:
        statements = self.statements
        return statements[item]

    def __str__(self) -> str:
        return self.sql

    def __repr__(self) -> str:
        return "InsertBatchPlan(table={!r}, statements={!r})".format(self.table, len(self.batches))


def plan_insert_batch(rows: Any, table: Any = None, **kwargs: Any) -> InsertBatchPlan:
    """Shortcut for :class:`InsertBatchPlan`."""
    return InsertBatchPlan(table=table, rows=rows, **kwargs)


BatchInsertPlan = InsertBatchPlan
InsertPlan = InsertBatchPlan
plan_batch_insert = plan_insert_batch


__all__ = (
    "DEFAULT",
    "MISSING",
    "BatchInsertPlan",
    "InsertBatch",
    "InsertBatchPlan",
    "InsertPlan",
    "RowShape",
    "plan_batch_insert",
    "plan_insert_batch",
)
