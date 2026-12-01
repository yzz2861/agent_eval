"""
Ordered-set (inverse distribution) aggregate functions.

This module provides ``PercentileCont`` and ``Median`` with a clearly defined
parameter domain (the fraction must be a real number in ``[0, 1]``) and
consistent result semantics:

- ``WHERE`` filters are applied before aggregating.
- ``GROUP BY`` keys define the groups the ordered-set is computed over.
- ``NULL`` values and duplicate (tied) values follow the SQL standard:
  nulls are ignored, ties all count towards the sorted positions.
- A group containing only ``NULL`` values (or no rows) yields ``NULL``.

Dialects with native ordered-set support (PostgreSQL, Oracle, Snowflake)
render ``WITHIN GROUP`` syntax. SQLite has no native ordered-set aggregates,
so :func:`sqlite_ordered_set_query` rewrites a restricted SELECT shape into a
real, executable window-function query with identical semantics.
"""

from __future__ import annotations

from pypika.analytics import Count, RowNumber
from pypika.enums import Dialects, SqlTypes
from pypika.functions import Cast, Min
from pypika.queries import Query, QueryBuilder, Table
from pypika.terms import AggregateFunction, AnalyticFunction, Case, Field, Star
from pypika.utils import FunctionException, QueryException

__author__ = "Timothy Heys"
__email__ = "theys@kayak.com"


class OrderedSetFunction(AggregateFunction):
    """
    Base class for ordered-set aggregates such as ``PERCENTILE_CONT``.

    Renders ``NAME(fraction) WITHIN GROUP (ORDER BY term)`` for dialects with
    native ordered-set support and raises a ``FunctionException`` for dialects
    without it. The sort term must not contain window functions (a window
    function nested inside a window/ordered-set function is not executable) or
    aggregate functions.
    """

    NATIVE_DIALECTS = frozenset(
        [
            Dialects.POSTGRESQL,
            Dialects.ORACLE,
            Dialects.SNOWFLAKE,
        ]
    )

    def __init__(self, name: str, fraction: float, term, alias: str | None = None) -> None:
        self.fraction = self._validate_fraction(fraction)
        super().__init__(name, self.fraction, alias=alias)
        self.term = self.wrap_constant(term)
        self._validate_term(self.term)

    @staticmethod
    def _validate_fraction(fraction) -> float:
        if isinstance(fraction, bool) or not isinstance(fraction, (int, float)):
            raise FunctionException(
                "Ordered-set fraction must be a real number in the domain [0, 1], got {fraction!r}".format(
                    fraction=fraction
                )
            )
        if not 0 <= fraction <= 1:
            raise FunctionException(
                "Ordered-set fraction must be in the domain [0, 1], got {fraction!r}".format(fraction=fraction)
            )
        return float(fraction)

    @staticmethod
    def _validate_term(term) -> None:
        for node in term.nodes_():
            if isinstance(node, AnalyticFunction):
                raise FunctionException(
                    "Ordered-set functions do not support window function arguments: "
                    "window functions cannot be nested inside a window/ordered-set function"
                )
            if isinstance(node, AggregateFunction):
                raise FunctionException(
                    "Ordered-set functions do not support aggregate function arguments: "
                    "aggregate functions cannot be nested inside an ordered-set function"
                )

    def get_function_sql(self, **kwargs) -> str:
        dialect = kwargs.get("dialect")
        if dialect is not None and dialect not in self.NATIVE_DIALECTS:
            if dialect == Dialects.SQLLITE:
                raise FunctionException(
                    "SQLite does not support ordered-set aggregates natively; use "
                    "pypika.ordered_set.sqlite_ordered_set_query() to rewrite the query "
                    "into an executable window-function query"
                )
            raise FunctionException(
                "Ordered-set aggregates are not supported for dialect '{dialect}'; "
                "native support is available for: postgresql, oracle, snowflake".format(dialect=dialect.value)
            )

        sql = "{name}({fraction}) WITHIN GROUP (ORDER BY {term})".format(
            name=self.name,
            fraction=self.args[0].get_sql(**kwargs),
            term=self.term.get_sql(**kwargs),
        )

        if self._include_filter:
            sql += " FILTER({filter_sql})".format(filter_sql=self.get_filter_sql(**kwargs))

        return sql


class PercentileCont(OrderedSetFunction):
    """
    Continuous percentile: interpolates between neighbouring sorted values.

    For a group of ``n`` non-null sorted values the result sits at position
    ``fraction * (n - 1)`` (0-based), interpolating between the surrounding
    values when the position is fractional.
    """

    def __init__(self, fraction: float, term, alias: str | None = None) -> None:
        super().__init__("PERCENTILE_CONT", fraction, term, alias=alias)


class Median(PercentileCont):
    """
    Continuous median, i.e. ``PERCENTILE_CONT(0.5)``.

    For groups with an even number of non-null values the result is the
    interpolation (average) of the two middle values, keeping the semantics
    identical across every supported dialect.
    """

    def __init__(self, term, alias: str | None = None) -> None:
        super().__init__(0.5, term, alias=alias)


def _raise_unsupported_shape(feature: str) -> None:
    raise QueryException(
        "sqlite_ordered_set_query() only supports a restricted SELECT shape "
        "(single base table, optional WHERE, plain GROUP BY fields, group keys and "
        "ordered-set functions in SELECT); {feature} is not supported".format(feature=feature)
    )


def _validate_query_shape(query: QueryBuilder) -> None:
    if not isinstance(query, QueryBuilder):
        raise QueryException("sqlite_ordered_set_query() expects a QueryBuilder instance")
    if query._insert_table is not None or query._update_table is not None or query._delete_from:
        _raise_unsupported_shape("non-SELECT queries")
    if len(query._from) != 1 or not isinstance(query._from[0], Table):
        _raise_unsupported_shape("a FROM clause with anything other than exactly one base table")
    if query._joins:
        _raise_unsupported_shape("JOIN")
    if query._unions:
        _raise_unsupported_shape("set operations (UNION/INTERSECT/EXCEPT)")
    if query._with:
        _raise_unsupported_shape("WITH clauses")
    if query._distinct:
        _raise_unsupported_shape("DISTINCT")
    if query._select_star or query._select_star_tables:
        _raise_unsupported_shape("SELECT *")
    if query._havings is not None:
        _raise_unsupported_shape("HAVING")
    if query._orderbys:
        _raise_unsupported_shape("ORDER BY")
    if query._limit is not None or query._offset is not None:
        _raise_unsupported_shape("LIMIT/OFFSET")
    if query._prewheres is not None or query._qualifys is not None:
        _raise_unsupported_shape("PREWHERE/QUALIFY")
    if query._mysql_rollup or query._with_totals:
        _raise_unsupported_shape("ROLLUP/WITH TOTALS")
    for groupby in query._groupbys:
        if not isinstance(groupby, Field):
            _raise_unsupported_shape("GROUP BY terms other than plain fields")

    if query._wheres is not None:
        for node in query._wheres.nodes_():
            if isinstance(node, AnalyticFunction):
                raise FunctionException(
                    "Window functions are not allowed in the WHERE clause of an ordered-set query: "
                    "window functions cannot be nested inside a window/ordered-set function"
                )


def sqlite_ordered_set_query(query: QueryBuilder) -> QueryBuilder:
    """
    Rewrites a restricted SELECT containing ordered-set functions into a real,
    executable SQLite window-function query.

    Supported shape: a single base table, an optional ``WHERE`` clause, plain
    ``GROUP BY`` fields, and a SELECT list containing only group-by fields and
    :class:`OrderedSetFunction` terms whose sort term is a plain column
    reference. Anything else raises a ``QueryException``.

    The rewrite computes, per group and value column, the 1-based position of
    each non-null value (``ROW_NUMBER`` compensated for leading ``NULL`` s)
    and the (possibly fractional) percentile position ``fraction * (n - 1)``,
    then interpolates between the surrounding values. Filtering, grouping,
    ties, NULL handling and empty (all-NULL) groups therefore behave exactly
    like the native ``WITHIN GROUP`` aggregates.
    """
    _validate_query_shape(query)

    group_fields = list(query._groupbys)
    group_names = {groupby.name for groupby in group_fields}

    percentiles = []
    for index, select in enumerate(query._selects):
        if isinstance(select, OrderedSetFunction):
            percentiles.append((index, select))
        elif not (isinstance(select, Field) and select.name in group_names):
            _raise_unsupported_shape(
                "SELECT terms other than group-by fields and ordered-set functions ({select})".format(select=select)
            )

    if not percentiles:
        raise QueryException("sqlite_ordered_set_query() requires at least one ordered-set function in SELECT")

    value_fields = []
    for _, percentile in percentiles:
        if not isinstance(percentile.term, Field):
            _raise_unsupported_shape("ordered-set sort terms other than plain column references")
        if all(value_field.name != percentile.term.name for value_field in value_fields):
            value_fields.append(percentile.term)

    def value_field_index(percentile) -> int:
        return next(i for i, value_field in enumerate(value_fields) if value_field.name == percentile.term.name)

    base_table = query._from[0]

    # Level 0: window positions over the filtered base rows.
    inner = Query.from_(base_table).select(*group_fields)
    for value_index, value_field in enumerate(value_fields):
        inner = inner.select(
            value_field.as_("os_value_{index}".format(index=value_index)),
            RowNumber().over(*group_fields).orderby(value_field).as_("os_rn_{index}".format(index=value_index)),
            Count(value_field).over(*group_fields).as_("os_nn_{index}".format(index=value_index)),
            Count(Star()).over(*group_fields).as_("os_na_{index}".format(index=value_index)),
        )
    if query._wheres is not None:
        inner = inner.where(query._wheres)

    # Level 1: per-row percentile positions. os_pos is the 1-based position
    # among non-null values (NULLs sort first in SQLite), os_lo/os_hi are the
    # 0-based floor/ceil of fraction * (n - 1) and os_frac the fractional part
    # used for interpolation.
    mid = Query.from_(inner).select(*[inner.field(groupby.name) for groupby in group_fields])
    for value_index in range(len(value_fields)):
        mid = mid.select(
            inner.field("os_value_{index}".format(index=value_index)),
            (
                inner.field("os_rn_{index}".format(index=value_index))
                - (
                    inner.field("os_na_{index}".format(index=value_index))
                    - inner.field("os_nn_{index}".format(index=value_index))
                )
            ).as_("os_pos_{index}".format(index=value_index)),
        )
    for percentile_index, (_, percentile) in enumerate(percentiles):
        non_null_count = inner.field("os_nn_{index}".format(index=value_field_index(percentile)))
        position = (non_null_count - 1) * percentile.fraction
        lower = Cast(position, SqlTypes.INTEGER)
        upper = lower + Case().when(position > lower, 1).else_(0)
        mid = mid.select(
            lower.as_("os_lo_{index}".format(index=percentile_index)),
            upper.as_("os_hi_{index}".format(index=percentile_index)),
            (position - lower).as_("os_frac_{index}".format(index=percentile_index)),
        )

    # Level 2: interpolate between the values at the floor/ceil positions.
    outer = Query.from_(mid)
    for index, select in enumerate(query._selects):
        if isinstance(select, Field):
            key = mid.field(select.name)
            outer = outer.select(key.as_(select.alias) if select.alias else key)
            continue

        percentile_index = next(i for i, (select_index, _) in enumerate(percentiles) if select_index == index)
        percentile = select
        value_index = value_field_index(percentile)
        value = mid.field("os_value_{index}".format(index=value_index))
        position = mid.field("os_pos_{index}".format(index=value_index))
        lower_value = Min(Case().when(position == mid.field("os_lo_{i}".format(i=percentile_index)) + 1, value))
        upper_value = Min(Case().when(position == mid.field("os_hi_{i}".format(i=percentile_index)) + 1, value))
        fraction = Min(mid.field("os_frac_{i}".format(i=percentile_index)))
        alias = percentile.alias or "os_percentile_{index}".format(index=index)
        outer = outer.select((lower_value + (upper_value - lower_value) * fraction).as_(alias))

    if group_fields:
        outer = outer.groupby(*[mid.field(groupby.name) for groupby in group_fields])

    return outer
