from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Iterable

from pypika.enums import Dialects
from pypika.queries import Query, Selectable, Table
from pypika.terms import Field, Term
from pypika.utils import format_alias_sql, format_quotes

NATIVE_UNPIVOT_DIALECTS = frozenset({Dialects.ORACLE, Dialects.MSSQL, Dialects.SNOWFLAKE, Dialects.REDSHIFT})
NATIVE_INCLUDE_NULLS_DIALECTS = frozenset({Dialects.ORACLE, Dialects.SNOWFLAKE, Dialects.REDSHIFT})
NATIVE_METRIC_ALIAS_DIALECTS = frozenset({Dialects.ORACLE, Dialects.SNOWFLAKE, Dialects.REDSHIFT})
_SQLITE_DIALECT_ALIASES = {"sqlite", "sqlite3", "sqllite"}


@dataclass(frozen=True)
class UnpivotMetric:
    """One source column/expression and the metric name emitted for its rows."""

    name: str | Term
    expression: Any


ColumnToRowMetric = UnpivotMetric


def coerce_dialect(dialect: Dialects | str | None) -> Dialects | None:
    if dialect is None or isinstance(dialect, Dialects):
        return dialect
    if not isinstance(dialect, str):
        raise TypeError(f"Unsupported dialect type: {type(dialect).__name__}")

    normalized = dialect.strip().lower()
    if normalized in _SQLITE_DIALECT_ALIASES:
        return Dialects.SQLLITE
    try:
        return Dialects(normalized)
    except ValueError:
        return Dialects(normalized.replace("_", ""))


def _as_key(value: str | Field | Term, table: Selectable | None = None) -> Term:
    if isinstance(value, str):
        return Field(value, table=table)
    if isinstance(value, Term):
        return value
    raise TypeError("Key columns must be column names, Fields, or expressions")


class UnpivotRelation(Selectable):
    """Column-to-row relation usable in FROM and JOIN clauses."""

    def __init__(
        self,
        source: Selectable | str,
        metrics: Mapping[Any, Any] | Iterable[UnpivotMetric | Mapping[Any, Any] | Sequence[Any] | str | Field | Term],
        *,
        name_column: str = "metric_name",
        value_column: str = "metric_value",
        key_columns: Sequence[str | Field | Term] = (),
        alias: str | None = "unpivoted",
        keep_nulls: bool = False,
        dialect: Dialects | str | None = None,
        use_native: bool | None = None,
        native_dialects: Iterable[Dialects | str] = NATIVE_UNPIVOT_DIALECTS,
    ) -> None:
        super().__init__(alias or "unpivoted")
        self.source = Table(source) if isinstance(source, str) else source
        if isinstance(metrics, Mapping):
            metric_specs = [UnpivotMetric(str(name), expression) for name, expression in metrics.items()]
        else:
            metric_specs = list(metrics)
        self.metrics = [self._normalize_metric(metric) for metric in metric_specs]
        self.key_columns = [_as_key(key, self.source) for key in key_columns]
        self.name_column = name_column
        self.value_column = value_column
        self.keep_nulls = keep_nulls
        self.dialect = coerce_dialect(dialect)
        self.use_native = use_native
        self.native_dialects = {
            normalized for item in native_dialects if (normalized := coerce_dialect(item)) is not None
        }

        if not self.metrics:
            raise ValueError("At least one metric column is required")
        string_names = [metric.name for metric in self.metrics if isinstance(metric.name, str)]
        if len(set(string_names)) != len(string_names):
            raise ValueError("Metric names must be unique")

        self._equivalent = self._build_equivalent_relation()

    @staticmethod
    def _normalize_metric(
        metric: UnpivotMetric | Mapping[Any, Any] | Sequence[Any] | str | Field | Term,
    ) -> UnpivotMetric:
        if isinstance(metric, UnpivotMetric):
            return metric
        if isinstance(metric, Mapping):
            if len(metric) != 1:
                raise ValueError("A metric mapping must contain exactly one name/expression pair")
            name, expression = next(iter(metric.items()))
            return UnpivotMetric(str(name), expression)
        if isinstance(metric, (tuple, list)):
            if len(metric) == 2:
                name, expression = metric
                return UnpivotMetric(name if isinstance(name, Term) else str(name), expression)
            if len(metric) == 1:
                return UnpivotRelation._metric_from_term(metric[0])
            raise ValueError("Metric sequences must be (name, expression) pairs or one expression")
        return UnpivotRelation._metric_from_term(metric)

    @staticmethod
    def _metric_from_term(metric: str | Field | Term) -> UnpivotMetric:
        if isinstance(metric, str):
            return UnpivotMetric(metric, Field(metric))
        if isinstance(metric, Field):
            return UnpivotMetric(metric.alias or metric.name, metric)
        if isinstance(metric, Term):
            alias = getattr(metric, "alias", None)
            if alias:
                return UnpivotMetric(alias, metric)
            raise TypeError("A non-field metric expression requires an explicit UnpivotMetric name")
        raise TypeError(f"Unsupported metric specification: {type(metric).__name__}")

    @staticmethod
    def _term(value: Any) -> Term:
        return value if isinstance(value, Term) else Term.wrap_constant(value)

    def _metric_name_term(self, metric: UnpivotMetric) -> Term:
        return self._term(metric.name)

    def _metric_expression(self, metric: UnpivotMetric) -> Term:
        return self._term(metric.expression)

    def _build_equivalent_relation(self) -> Selectable:
        branches = []
        for index, metric in enumerate(self.metrics):
            select_terms: list[Term] = list(self.key_columns)
            name_term = self._metric_name_term(metric).as_(None)
            value_term = self._metric_expression(metric).as_(None)

            if index == 0:
                name_term = name_term.as_(self.name_column)
                value_term = value_term.as_(self.value_column)

            select_terms.extend([name_term, value_term])
            branch = Query.from_(self.source).select(*select_terms)
            branch.wrap_set_operation_queries = False

            if not self.keep_nulls:
                branch = branch.where(value_term.isnotnull())

            branches.append(branch)

        relation = branches[0]
        for branch in branches[1:]:
            relation = relation.union_all(branch)
        return relation

    def supports_native(self, dialect: Dialects | str | None = None) -> bool:
        normalized = coerce_dialect(dialect) if dialect is not None else self.dialect
        if self.use_native is not None:
            return bool(self.use_native) and normalized in self.native_dialects
        return normalized in self.native_dialects

    def _should_render_native(self, dialect: Dialects | str | None) -> bool:
        normalized = coerce_dialect(dialect) if dialect is not None else self.dialect
        if self.use_native is False:
            return False
        if normalized not in self.native_dialects:
            return False
        if self.use_native is True:
            return True
        if self.keep_nulls and normalized not in NATIVE_INCLUDE_NULLS_DIALECTS:
            return False
        if self._has_custom_metric_names() and normalized not in NATIVE_METRIC_ALIAS_DIALECTS:
            return False
        return True

    def _has_custom_metric_names(self) -> bool:
        return any(
            isinstance(metric.name, str) and metric.name != self._default_metric_name(metric) for metric in self.metrics
        )

    def equivalent_sql(self, **kwargs: Any) -> str:
        kwargs.setdefault("with_alias", False)
        kwargs.setdefault("subquery", True)
        return self._equivalent.get_sql(**kwargs)

    def native_sql(self, **kwargs: Any) -> str:
        quote_char = kwargs.get("quote_char")
        source_sql = self.source.get_sql(**kwargs)
        name_column_sql = format_quotes(self.name_column, quote_char)
        value_column_sql = format_quotes(self.value_column, quote_char)

        metric_sql = []
        for metric in self.metrics:
            expression = self._metric_expression(metric)
            expression_sql = expression.get_sql(with_alias=False, **kwargs)
            default_name = self._default_metric_name(metric)
            if isinstance(metric.name, str) and metric.name != default_name:
                literal_kwargs = {**kwargs, "secondary_quote_char": "'"}
                name_literal = self._metric_name_term(metric).get_sql(**literal_kwargs)
                expression_sql = f"{expression_sql} AS {name_literal}"
            metric_sql.append(expression_sql)

        dialect = coerce_dialect(kwargs.get("dialect", self.dialect))
        null_clause = ""
        if self.keep_nulls and dialect in NATIVE_INCLUDE_NULLS_DIALECTS:
            null_clause = " INCLUDE NULLS"
        return (
            f"{source_sql} UNPIVOT{null_clause} "
            f"({value_column_sql} FOR {name_column_sql} IN ({', '.join(metric_sql)}))"
        )

    @staticmethod
    def _default_metric_name(metric: UnpivotMetric) -> str | None:
        expression = metric.expression
        if isinstance(expression, Field):
            return expression.alias or expression.name
        if isinstance(expression, str):
            return expression
        return None

    def get_sql(self, with_alias: bool = False, subquery: bool = False, **kwargs: Any) -> str:
        dialect = kwargs.get("dialect", self.dialect)
        if self._should_render_native(dialect):
            sql = self.native_sql(**kwargs)
        else:
            sql = self.equivalent_sql(subquery=subquery, **kwargs)

        if with_alias:
            sql = format_alias_sql(sql, self.alias, **kwargs)
        return sql

    def __str__(self) -> str:
        return self.get_sql(
            with_alias=True,
            subquery=True,
            quote_char='"',
            secondary_quote_char="'",
        )

    def __repr__(self) -> str:
        return f"UnpivotRelation(source={self.source!r}, metrics={self.metrics!r}, alias={self.alias!r})"


def column_to_row(
    source: Selectable | str,
    metrics: Mapping[Any, Any] | Iterable[UnpivotMetric | Mapping[Any, Any] | Sequence[Any] | str | Field | Term],
    **kwargs: Any,
) -> UnpivotRelation:
    return UnpivotRelation(source, metrics, **kwargs)


Unpivot = UnpivotRelation
ColumnToRow = UnpivotRelation
ColumnToRows = UnpivotRelation
ColumnToRowRelation = UnpivotRelation
unpivot = column_to_row
