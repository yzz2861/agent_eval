"""
Reusable keyset (cursor) pagination for PyPika query builders.

The pagination helpers in this module treat the caller's SELECT as the source
result set: the original builder (with its ``WHERE``/``GROUP BY``/``HAVING``,
``DISTINCT`` and aliased aggregate projections) is embedded as a derived table,
and the cursor predicate plus the display ``ORDER BY``/``LIMIT`` are applied on
the outside using the **final output column names**.

This makes the feature work for queries whose ordered column is an alias of an
aggregate (for example ``MAX(sign_time) AS last_sign_time``) and for queries
using ``DISTINCT``.  The source builder is never mutated; every page is a new
builder and the original can keep being reused.

Ordering rules are declared with :class:`SortRule` objects.  The last rule is
the caller-declared unique terminal key that makes the total order stable.
Each rule independently declares its direction (``ASC``/``DESC``) and NULL
placement (``FIRST``/``LAST``).

Cursor values are always emitted as bound placeholders.  Values already bound
by the source query can be passed through ``source_parameters``; the returned
:class:`CursorPage.parameters` list is ordered exactly like the placeholders in
the final SQL (source placeholders first, then cursor placeholders in render
order).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Union

from pypika.enums import Dialects, Equality, Order
from pypika.queries import QueryBuilder
from pypika.terms import BasicCriterion, Field, Star, Term
from pypika.utils import QueryException, format_quotes

__author__ = "PyPika contributors"
__all__ = (
    "CursorDirection",
    "CursorPage",
    "CursorPaginationError",
    "CursorPaginator",
    "NullsPosition",
    "SortRule",
    "cursor_paginate",
    "paginate",
)


class CursorPaginationError(QueryException):
    """Raised when a cursor pagination request is invalid."""


class NullsPosition(Enum):
    """Position of NULL values in an ``ORDER BY`` clause."""

    first = "FIRST"
    last = "LAST"


class CursorDirection(Enum):
    """Direction in which a cursor page is scanned relative to the cursor."""

    NEXT = "next"
    FORWARD = "next"
    PREVIOUS = "previous"
    BACKWARD = "previous"


_NULLS_ALIASES = {
    "first": NullsPosition.first,
    "last": NullsPosition.last,
    "nulls first": NullsPosition.first,
    "nulls last": NullsPosition.last,
    "nulls_first": NullsPosition.first,
    "nulls_last": NullsPosition.last,
}

_DIRECTION_ALIASES = {
    "asc": Order.asc,
    "ascending": Order.asc,
    "up": Order.asc,
    "desc": Order.desc,
    "descending": Order.desc,
    "down": Order.desc,
}


@dataclass(frozen=True)
class SortRule:
    """One ordering rule named by a final output column.

    :param column: Name of the column in the final result set (the output alias
        or the selected column name).
    :param order: ``Order.asc`` or ``Order.desc``.
    :param nulls: Explicit NULL placement, or ``None`` to use the dialect
        default for the chosen direction.
    :param unique: Declares that this key is unique in the result set.  The
        final rule of a rule set must be marked ``unique=True`` and acts as the
        stable terminal tiebreaker.
    """

    column: str
    order: Order = Order.asc
    nulls: NullsPosition | None = None
    unique: bool = False


SortRuleLike = Union[SortRule, str, Sequence[Any], Mapping[str, Any]]
CursorValues = Union[Mapping[str, Any], Sequence[Any], None]


@dataclass
class CursorPage:
    """A rendered cursor page.

    ``sql`` is the final SQL (with placeholders) and ``parameters`` is the list
    of bind values in the same order as the placeholders appear in ``sql``.
    The object also unpacks as ``(sql, parameters)`` for convenience.
    """

    query: QueryBuilder
    sql: str
    parameters: list[Any]
    rules: tuple[SortRule, ...]
    cursor_values: tuple[Any, ...] | None
    direction: CursorDirection
    page_size: int

    @property
    def params(self) -> list[Any]:
        """Alias for :attr:`parameters`."""
        return self.parameters

    def __iter__(self):
        yield self.sql
        yield self.parameters

    def __getitem__(self, index: int) -> Any:
        if index == 0:
            return self.sql
        if index == 1:
            return self.parameters
        raise IndexError("CursorPage only unpacks as (sql, parameters)")

    def __repr__(self) -> str:
        return f"<CursorPage direction={self.direction.value} page_size={self.page_size} sql={self.sql!r}>"


class _CursorBind(Term):
    """A cursor value rendered as a positional placeholder.

    The value is recorded into ``sink`` while the SQL tree is rendered, so the
    collected values follow the exact placeholder emission order.
    """

    def __init__(self, value: Any, placeholder: str, sink: list[Any]) -> None:
        super().__init__()
        self._value = value
        self._placeholder = placeholder
        self._sink = sink

    def get_sql(self, **kwargs: Any) -> str:
        self._sink.append(self._value)
        return self._placeholder


class _OrderFragment(Term):
    """An ``ORDER BY`` item that may carry an explicit ``NULLS FIRST/LAST``."""

    def __init__(self, column: str, order: Order, nulls: NullsPosition | None) -> None:
        super().__init__()
        self._column = column
        self._order = order
        self._nulls = nulls

    def get_sql(self, quote_char: str | None = None, **kwargs: Any) -> str:
        sql = "{column} {direction}".format(
            column=format_quotes(self._column, quote_char),
            direction=self._order.value,
        )
        if self._nulls is not None:
            sql += f" NULLS {self._nulls.value}"
        return sql


class _RawSql(Term):
    """A raw SQL fragment used for a constant-false predicate."""

    def __init__(self, sql: str) -> None:
        super().__init__()
        self._sql = sql

    def get_sql(self, **kwargs: Any) -> str:
        return self._sql


def _coerce_order(value: Any) -> Order:
    if isinstance(value, Order):
        return value
    if isinstance(value, str):
        try:
            return _DIRECTION_ALIASES[value.strip().lower()]
        except KeyError:
            raise CursorPaginationError(f"Unsupported sort direction {value!r}; expected 'asc' or 'desc'.")
    raise CursorPaginationError(f"Unsupported sort direction {value!r}; expected Order.ASC or Order.DESC.")


def _coerce_nulls(value: Any) -> NullsPosition | None:
    if value is None:
        return None
    if isinstance(value, NullsPosition):
        return value
    if isinstance(value, str):
        try:
            return _NULLS_ALIASES[value.strip().lower()]
        except KeyError:
            raise CursorPaginationError(f"Unsupported NULL placement {value!r}; expected 'first' or 'last'.")
    raise CursorPaginationError(f"Unsupported NULL placement {value!r}; expected NullsPosition.first or .last.")


def coerce_sort_rule(rule: SortRuleLike) -> SortRule:
    """Normalize a :class:`SortRule`, tuple or mapping into a :class:`SortRule`."""
    if isinstance(rule, SortRule):
        return rule

    if isinstance(rule, str):
        return SortRule(column=rule)

    if isinstance(rule, Mapping):
        column = rule.get("column", rule.get("name"))
        if column is None:
            raise CursorPaginationError("Sort rule mapping must contain a 'column' or 'name' key.")
        return SortRule(
            column=str(column),
            order=_coerce_order(rule.get("order", rule.get("direction", Order.asc))),
            nulls=_coerce_nulls(rule.get("nulls", rule.get("nulls_position"))),
            unique=bool(rule.get("unique", False)),
        )

    if isinstance(rule, Sequence):
        parts = list(rule)
        if not parts or not isinstance(parts[0], str):
            raise CursorPaginationError(f"Invalid sort rule {rule!r}; expected a column name as its first item.")
        column = parts[0]
        order = _coerce_order(parts[1]) if len(parts) > 1 else Order.asc
        nulls = _coerce_nulls(parts[2]) if len(parts) > 2 else None
        unique = bool(parts[3]) if len(parts) > 3 else False
        return SortRule(column=str(column), order=order, nulls=nulls, unique=unique)

    raise CursorPaginationError(
        f"Unsupported sort rule {rule!r}; expected SortRule, a (column, ...) tuple or a mapping."
    )


def coerce_rules(rules: Sequence[SortRuleLike]) -> tuple[SortRule, ...]:
    """Normalize and validate the ordered rule set."""
    if isinstance(rules, (SortRule, str, Mapping)) or not isinstance(rules, Sequence):
        raise CursorPaginationError("rules must be a non-empty sequence of sort rules.")
    normalized = tuple(coerce_sort_rule(rule) for rule in rules)
    if not normalized:
        raise CursorPaginationError("At least one sort rule is required.")
    if not normalized[-1].unique:
        terminal = normalized[-1]
        raise CursorPaginationError(
            f"The final sort rule for column {terminal.column!r} must be declared as the unique terminal key "
            "(SortRule(..., unique=True)) so cursor pages have a stable, total ordering."
        )
    columns = [rule.column for rule in normalized]
    duplicates = {column for column, count in Counter(columns).items() if count > 1}
    if duplicates:
        raise CursorPaginationError(f"Sort rules must not repeat columns; duplicated rules: {sorted(duplicates)!r}.")
    return normalized


def _coerce_direction(direction: CursorDirection | str) -> CursorDirection:
    if isinstance(direction, CursorDirection):
        return direction
    if isinstance(direction, str):
        normalized = direction.strip().lower()
        if normalized in ("next", "forward"):
            return CursorDirection.NEXT
        if normalized in ("previous", "prev", "backward", "back"):
            return CursorDirection.PREVIOUS
    raise CursorPaginationError(
        f"Unsupported pagination direction {direction!r}; expected CursorDirection.NEXT or CursorDirection.PREVIOUS."
    )


def _coerce_placeholder(placeholder: str) -> str:
    if not isinstance(placeholder, str) or not placeholder:
        raise CursorPaginationError("placeholder must be a non-empty SQL placeholder string, e.g. '?' or '%s'.")
    return placeholder


def _validate_source(source: QueryBuilder, rules: Sequence[SortRule]) -> list[str | None]:
    if not isinstance(source, QueryBuilder):
        raise CursorPaginationError(
            "cursor_paginate expects a SELECT QueryBuilder (for example Query.from_(...) or "
            "PostgreSQLQuery.from_(...)); got {type(source).__name__!r}."
        )
    if source._limit is not None or source._offset is not None:
        raise CursorPaginationError(
            "The source query already defines LIMIT/OFFSET. Cursor pagination wraps the source result set and "
            "would silently paginate a pre-limited query; remove LIMIT/OFFSET from the source builder first."
        )

    output_names: list[str | None] = []
    for selected in source._selects:
        if isinstance(selected, Star):
            raise CursorPaginationError(
                "Wildcard projection ('*') cannot be used with cursor pagination because the sort rules are named "
                "by final output columns and wildcard columns cannot be resolved. Select the ordered columns "
                "explicitly."
            )
        alias = getattr(selected, "alias", None)
        if alias:
            output_names.append(str(alias))
        elif isinstance(selected, Field):
            output_names.append(selected.name)
        else:
            output_names.append(None)

    name_counts = Counter(name for name in output_names if name is not None)
    available = [name for name in output_names if name is not None]
    for rule in rules:
        count = name_counts.get(rule.column, 0)
        if count > 1:
            raise CursorPaginationError(
                f"Sort column {rule.column!r} is ambiguous in the source projection (it is produced {count} "
                "times). Qualify the projection with a unique output alias or choose a uniquely named column."
            )
        if count == 0:
            raise CursorPaginationError(
                f"Sort column {rule.column!r} is not a final output column of the source query. "
                f"Available output columns: {available!r}."
            )
    return output_names


def _normalize_cursor(cursor: CursorValues, rules: Sequence[SortRule]) -> tuple[Any, ...] | None:
    if cursor is None:
        return None
    rule_columns = [rule.column for rule in rules]
    if isinstance(cursor, Mapping):
        missing = [column for column in rule_columns if column not in cursor]
        if missing:
            raise CursorPaginationError(f"Cursor values are missing for sort column(s): {missing!r}.")
        unknown = sorted(set(cursor) - set(rule_columns))
        if unknown:
            raise CursorPaginationError(f"Cursor contains unknown sort column(s): {unknown!r}.")
        return tuple(cursor[column] for column in rule_columns)
    if isinstance(cursor, Sequence):
        values = tuple(cursor)
        if len(values) != len(rules):
            raise CursorPaginationError(
                f"Cursor has {len(values)} value(s) but {len(rules)} sort rule(s); pass values aligned with "
                "the rules or a mapping keyed by output column name."
            )
        return values
    raise CursorPaginationError(
        "cursor must be a mapping keyed by output column name or a sequence aligned with rules."
    )


def _effective_nulls(rule: SortRule, direction: Order, dialect: Dialects | None) -> NullsPosition:
    if rule.nulls is not None:
        return rule.nulls
    # SQLite sorts NULLs smaller than every non-NULL value; PostgreSQL and the
    # SQL standard treat NULLs as larger than non-NULL values.
    if dialect == Dialects.SQLLITE:
        return NullsPosition.first if direction == Order.asc else NullsPosition.last
    return NullsPosition.last if direction == Order.asc else NullsPosition.first


def _flip_nulls(nulls: NullsPosition) -> NullsPosition:
    return NullsPosition.last if nulls == NullsPosition.first else NullsPosition.first


def _null_safe_equality(column: Field, value: Any, placeholder: str, sink: list[Any]) -> Term:
    """Null-safe equality matching ``column = value`` where either side may be NULL."""
    equality_bind = _CursorBind(value, placeholder, sink)
    null_bind = _CursorBind(value, placeholder, sink)
    return (column == equality_bind) | (column.isnull() & null_bind.isnull())


def _strict_after(
    column: Field, value: Any, direction: Order, nulls: NullsPosition, placeholder: str, sink: list[Any]
) -> Term | None:
    """Criterion selecting rows whose key ranks strictly after ``value``.

    The ordering is the one defined by ``direction`` and ``nulls`` (the key's
    display order, or its reverse when scanning backwards).
    """
    if nulls == NullsPosition.last:
        if value is None:
            # The NULL group is the last group, so a NULL cursor has nothing after it.
            return None
        comparator = Equality.lt if direction == Order.desc else Equality.gt
        compare = BasicCriterion(comparator, column, _CursorBind(value, placeholder, sink))
        return compare | column.isnull()
    if value is None:
        # The NULL group is the first group; every non-NULL value ranks after it.
        return column.isnotnull()
    comparator = Equality.lt if direction == Order.desc else Equality.gt
    return BasicCriterion(comparator, column, _CursorBind(value, placeholder, sink))


def _build_position_predicate(
    rules: Sequence[SortRule],
    cursor_values: Sequence[Any],
    *,
    forward: bool,
    dialect: Dialects | None,
    placeholder: str,
) -> tuple[Term, list[Any]]:
    """Build the lexicographic keyset predicate for one cursor boundary.

    The predicate is the OR of one AND-chain per sort key.  Chain ``i`` matches
    rows whose first ``i`` keys equal the cursor (NULL-safely) and whose key
    ``i`` is strictly on the requested side of the cursor value.
    """
    sink: list[Any] = []
    columns = [Field(rule.column) for rule in rules]
    branches: list[Term] = []

    for index, rule in enumerate(rules):
        if forward:
            direction = rule.order
            nulls = _effective_nulls(rule, rule.order, dialect)
        else:
            direction = Order.desc if rule.order == Order.asc else Order.asc
            nulls = _flip_nulls(_effective_nulls(rule, rule.order, dialect))

        strict = _strict_after(
            columns[index],
            cursor_values[index],
            direction,
            nulls,
            placeholder,
            sink,
        )
        if strict is None:
            continue

        parts: list[Term] = []
        for prefix_index in range(index):
            parts.append(
                _null_safe_equality(
                    columns[prefix_index],
                    cursor_values[prefix_index],
                    placeholder,
                    sink,
                )
            )
        parts.append(strict)

        branch = parts[0]
        for part in parts[1:]:
            branch = branch & part
        branches.append(branch)

    if not branches:
        return _RawSql("1 = 0"), sink
    predicate = branches[0]
    for branch in branches[1:]:
        predicate = predicate | branch
    return predicate, sink


def _new_wrapper(source: QueryBuilder) -> QueryBuilder:
    wrapper_cls = type(source)
    return wrapper_cls()


def cursor_paginate(
    query: QueryBuilder,
    rules: Sequence[SortRuleLike],
    cursor: CursorValues = None,
    *,
    page_size: int = 20,
    direction: CursorDirection | str = CursorDirection.NEXT,
    source_parameters: Sequence[Any] | None = None,
    placeholder: str = "?",
    source_alias: str = "_pypika_cursor_source",
    window_alias: str = "_pypika_cursor_window",
) -> CursorPage:
    """Build one cursor page over ``query`` using keyset pagination.

    :param query: The caller's source SELECT builder.  It is wrapped as a
        derived table and is not modified.
    :param rules: Ordered sort rules named by final output columns.  The final
        rule must be declared unique.
    :param cursor: Cursor values aligned with ``rules`` as a sequence, or a
        mapping of column name to value.  ``None`` means the first page.
    :param page_size: Maximum number of rows returned.
    :param direction: :attr:`CursorDirection.NEXT` (rows after the cursor in
        display order) or :attr:`CursorDirection.PREVIOUS` (rows before the
        cursor; the SQL still returns rows in normal display order).
    :param source_parameters: Bind values for placeholders already present in
        the source query, in source-SQL placeholder order.  They are prepended
        to the returned parameter list.
    :param placeholder: Placeholder text used for cursor values (``'?'`` for
        SQLite/qmark, ``'%s'`` for psycopg-style drivers).
    :param source_alias: Alias of the wrapped source derived table.
    :param window_alias: Alias of the inner window used for previous pages.
    :return: A :class:`CursorPage` with the final SQL and ordered parameters.
    """
    if isinstance(page_size, bool) or not isinstance(page_size, int) or page_size <= 0:
        raise CursorPaginationError("page_size must be a positive integer.")

    normalized_rules = coerce_rules(rules)
    _validate_source(query, normalized_rules)
    page_direction = _coerce_direction(direction)
    cursor_values = _normalize_cursor(cursor, normalized_rules)
    placeholder_sql = _coerce_placeholder(placeholder)
    dialect = getattr(query, "dialect", None)
    if not isinstance(dialect, Dialects):
        dialect = None

    canonical_order = [_OrderFragment(rule.column, rule.order, rule.nulls) for rule in normalized_rules]

    cursor_sink: list[Any] = []
    predicate: Term | None = None
    if cursor_values is not None:
        predicate, cursor_sink = _build_position_predicate(
            normalized_rules,
            cursor_values,
            forward=page_direction == CursorDirection.NEXT,
            dialect=dialect,
            placeholder=placeholder_sql,
        )

    source_view = query.as_(source_alias)

    if page_direction == CursorDirection.PREVIOUS and cursor_values is not None:
        assert predicate is not None
        reverse_order = [
            _OrderFragment(
                rule.column,
                Order.desc if rule.order == Order.asc else Order.asc,
                _flip_nulls(_effective_nulls(rule, rule.order, dialect)),
            )
            for rule in normalized_rules
        ]
        inner = (
            _new_wrapper(query).from_(source_view).select("*").where(predicate).orderby(*reverse_order).limit(page_size)
        )
        page_query = _new_wrapper(query).from_(inner.as_(window_alias)).select("*").orderby(*canonical_order)
    else:
        page_query = _new_wrapper(query).from_(source_view).select("*")
        if predicate is not None:
            page_query = page_query.where(predicate)
        page_query = page_query.orderby(*canonical_order).limit(page_size)

    sql = page_query.get_sql()
    parameters = [*(source_parameters or []), *cursor_sink]

    return CursorPage(
        query=page_query,
        sql=sql,
        parameters=parameters,
        rules=normalized_rules,
        cursor_values=cursor_values,
        direction=page_direction,
        page_size=page_size,
    )


class CursorPaginator:
    """Reusable cursor pagination handle bound to one source query and rule set.

    Example
    -------

    .. code-block:: python

        paginator = CursorPaginator(delivery_query, rules, page_size=20)
        first = paginator.first_page()
        next_page = paginator.next_page(cursor_from_last_row(first))
        previous = paginator.previous_page(cursor_from_first_row(next_page))
    """

    def __init__(
        self,
        query: QueryBuilder,
        rules: Sequence[SortRuleLike],
        *,
        page_size: int = 20,
        source_parameters: Sequence[Any] | None = None,
        placeholder: str = "?",
    ) -> None:
        self.query = query
        self.rules = coerce_rules(rules)
        _validate_source(query, self.rules)
        self.page_size = page_size
        self.source_parameters = source_parameters
        self.placeholder = placeholder

    def page(self, cursor: CursorValues = None, direction: CursorDirection | str = CursorDirection.NEXT) -> CursorPage:
        return cursor_paginate(
            self.query,
            self.rules,
            cursor,
            page_size=self.page_size,
            direction=direction,
            source_parameters=self.source_parameters,
            placeholder=self.placeholder,
        )

    def first_page(self) -> CursorPage:
        return self.page(None, CursorDirection.NEXT)

    def next_page(self, cursor: CursorValues) -> CursorPage:
        return self.page(cursor, CursorDirection.NEXT)

    def previous_page(self, cursor: CursorValues) -> CursorPage:
        return self.page(cursor, CursorDirection.PREVIOUS)

    @staticmethod
    def cursor_from_row(row: Mapping[str, Any] | Sequence[Any], rules: Sequence[SortRule]) -> dict[str, Any]:
        """Build a cursor mapping from a result row using the rule columns."""
        columns = [rule.column for rule in rules]
        if isinstance(row, Mapping):
            return {column: row[column] for column in columns}
        return {column: row[index] for index, column in enumerate(columns)}


paginate = cursor_paginate
