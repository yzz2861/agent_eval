"""
Explicit optimistic-version preconditions for versioned merge writes.

A maintenance procedure (or any versioned aggregate) is uploaded and merged
with an *expected* version read earlier.  The write is only accepted when the
stored version still equals that expected version; the version column is then
incremented and the changed columns are returned.

The :class:`VersionPrecondition` is the explicit structure that bundles the three
pieces every versioned statement needs, all built from one canonical
:class:`~pypika.Field` so the column is escaped identically in references and
assignments:

1. old-version matching   -> ``"version" = <expected>`` in ``WHERE``
2. version auto increment -> ``"version" = "version" + 1`` in ``SET`` /
   ``ON CONFLICT DO UPDATE SET``
3. changed-column returning -> ``RETURNING <changed columns>, "version"``

The same precondition can be applied to ``UPDATE``, ``DELETE`` and to the
``ON CONFLICT ... DO UPDATE`` branch of an ``INSERT``.  SQLite and PostgreSQL
support the full shape (including ``RETURNING``); other dialects either render
their explicit DML syntax when returning is not requested or raise a clear
:class:`VersionCapabilityError`.

Examples
--------

.. code-block:: python

    from pypika import SQLLiteQuery, Table
    from pypika.versioning import VersionPrecondition

    procedures = Table("maintenance_procedures")
    guard = VersionPrecondition(procedures.version, expected=3, returning=True)
    query = (
        SQLLiteQuery.update(procedures)
        .set(procedures.title, "Revised procedure")
        .set(procedures.content, "...")
        .where(procedures.id == 7)
    )
    sql = str(guard.apply(query))
    # UPDATE "maintenance_procedures" SET "title"='Revised procedure',
    #   "content"='...',"version"="version"+1
    # WHERE "id"=7 AND "version"=3
    # RETURNING "title","content","version"

The generated statement is executed with a DB-API connection (for example
``sqlite3``).  A winning call returns the updated row from ``RETURNING`` (and
``cursor.rowcount`` is ``1``); a concurrent call holding the same expected
version matches no row, ``fetchone()`` returns ``None`` and ``rowcount`` is
``0``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, cast

from pypika.dialects import MySQLQuery, PostgreSQLQuery, SQLLiteQuery
from pypika.enums import Dialects
from pypika.queries import Query, QueryBuilder, Table
from pypika.terms import Field, Term
from pypika.utils import QueryException

__author__ = "PyPika contributors"

__all__ = (
    "VersioningError",
    "VersionCapabilityError",
    "VersionPrecondition",
    "VersionGuard",
    "OptimisticLock",
    "apply_version_precondition",
    "versioned_update",
    "versioned_delete",
    "versioned_merge",
    "VersionedUpdate",
    "VersionedDelete",
    "VersionedMerge",
    "returning_supported_dialects",
    "conflict_guard_supported_dialects",
    "supports_returning",
    "supports_conflict_guard",
)

#: Dialects whose DML builders render a native ``RETURNING`` clause.
RETURNING_DIALECTS = frozenset({Dialects.SQLLITE, Dialects.POSTGRESQL})

#: Dialects supporting ``INSERT ... ON CONFLICT ... DO UPDATE`` with a
#: conditional ``WHERE`` guard on the conflict branch.
CONFLICT_GUARD_DIALECTS = frozenset({Dialects.SQLLITE, Dialects.POSTGRESQL})


class VersioningError(QueryException):
    """Raised when a version precondition cannot be constructed or applied."""


class VersionCapabilityError(VersioningError):
    """
    Raised when the target dialect cannot render a required versioned clause
    (for example ``RETURNING`` on MySQL).  This is the explicit capability
    failure promised by the versioned-write contract.
    """


def returning_supported_dialects() -> frozenset[Dialects]:
    """Return the dialects that support the versioned ``RETURNING`` shape."""
    return RETURNING_DIALECTS


def conflict_guard_supported_dialects() -> frozenset[Dialects]:
    """Return the dialects supporting a guarded conflict-update branch."""
    return CONFLICT_GUARD_DIALECTS


def _coerce_dialect(dialect: Dialects | str | None) -> Dialects | None:
    if isinstance(dialect, Dialects):
        return dialect
    if isinstance(dialect, str):
        try:
            return Dialects(dialect)
        except ValueError:
            return None
    return None


def _query_dialect(query: QueryBuilder | None, dialect: Dialects | str | None) -> Dialects | None:
    coerced = _coerce_dialect(dialect)
    if coerced is not None:
        return coerced
    query_dialect = getattr(query, "dialect", None)
    return query_dialect if isinstance(query_dialect, Dialects) else _coerce_dialect(query_dialect)


def supports_returning(dialect: Dialects | str | None = None, query: QueryBuilder | None = None) -> bool:
    """Whether ``dialect`` (or the dialect of ``query``) can render ``RETURNING``."""
    return _query_dialect(query, dialect) in RETURNING_DIALECTS


def supports_conflict_guard(dialect: Dialects | str | None = None, query: QueryBuilder | None = None) -> bool:
    """Whether the dialect supports a version guard on a conflict-update branch."""
    return _query_dialect(query, dialect) in CONFLICT_GUARD_DIALECTS


def _as_field(column: str | Field | Term, table: Table | str | None = None) -> Field | Term:
    if isinstance(column, Field):
        return column
    if isinstance(column, Term):
        return column
    if not isinstance(column, str):
        raise VersioningError("Version columns must be given as a column name or Field")
    table_obj = table if isinstance(table, Table) else (Table(table) if table is not None else None)
    return Field(column, table=table_obj)


def _normalize_changes(
    changes: Mapping[str, Any] | Iterable[tuple[str | Field, Any]] | None,
) -> list[tuple[Field | Term, Any]]:
    if changes is None:
        return []
    if isinstance(changes, Mapping):
        return [(Field(str(name)), value) for name, value in changes.items()]
    normalized: list[tuple[Field | Term, Any]] = []
    for item in changes:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise VersioningError(
                "changes must be a mapping of column -> value or an iterable of (column, value) pairs"
            )
        column, value = item
        normalized.append((_as_field(column), value))
    return normalized


class VersionPrecondition:
    """
    Explicit optimistic-version precondition for a versioned write.

    The structure is dialect-aware only for capability checks; the SQL terms it
    produces use the quote character of the builder they are attached to, so the
    version field is escaped consistently in the matching predicate, the
    increment assignment and the returned column list.

    :param version:
        Version column name (``str``) or a :class:`~pypika.Field` (for example
        ``table.version``).  The same field is reused for matching and assignment.
    :param expected:
        The expected (current/old) version value.  The write only affects rows
        whose stored version equals this value.
    :param increment:
        Step added to the version on success (default ``1``) or a :class:`~pypika.Term`
        expression used as the new value on the right-hand side of the assignment.
    :param returning:
        Controls ``RETURNING``:

        * ``None`` (default): return the changed columns plus the version column;
        * ``True``: same as ``None``;
        * ``False``: do not add a ``RETURNING`` clause (use ``rowcount`` instead);
        * a column name, :class:`~pypika.Field` or iterable of them: explicit
          return list.
    :param table:
        Optional table name/:class:`~pypika.Table` used to bind a string version
        column.
    """

    def __init__(
        self,
        version: str | Field,
        expected: Any,
        *,
        increment: int | Term = 1,
        returning: Any = None,
        table: Table | str | None = None,
    ) -> None:
        self._field = _as_field(version, table=table)
        if not isinstance(self._field, Field):
            raise VersioningError("The version precondition requires a column Field")
        self.expected = expected
        self.increment = increment
        self.returning_spec = returning
        self.table = table if isinstance(table, Table) else (Table(table) if table is not None else None)

    @property
    def field(self) -> Field:
        """The canonical version field reused in every clause."""
        return self._field

    @property
    def version_field(self) -> Field:
        """Alias for :attr:`field`."""
        return self._field

    def match_criterion(self) -> Any:
        """The old-version matching predicate: ``version = expected``."""
        return self._field == self.expected

    @property
    def match(self) -> Any:
        """The old-version matching predicate (see :meth:`match_criterion`)."""
        return self.match_criterion()

    def increment_expression(self) -> Term:
        """The right-hand side of the version increment (``version + 1`` by default)."""
        if isinstance(self.increment, Term):
            return self.increment
        return self._field + self.increment

    def increment_assignment(self) -> tuple[Field, Term]:
        """The ``(target_field, new_value)`` pair for ``SET`` / conflict ``DO UPDATE``."""
        return self._field, self.increment_expression()

    def match_sql(self, quote_char: str | None = '"') -> str:
        """Render just the old-version match predicate (mainly for assertions)."""
        return self.match_criterion().get_sql(quote_char=quote_char)

    def increment_assignment_sql(self, quote_char: str | None = '"') -> str:
        """Render just the version increment assignment (mainly for assertions)."""
        target, value = self.increment_assignment()
        return "{target}={value}".format(
            target=target.get_sql(quote_char=quote_char),
            value=value.get_sql(quote_char=quote_char),
        )

    def returning_terms(self, changed_columns: Iterable[str | Field] | None = None) -> list[Term]:
        """Resolve the ``RETURNING`` terms for the given changed columns."""
        spec = self.returning_spec
        if spec is False:
            return []

        if spec is None or spec is True:
            terms: list[Term] = []
            seen: set[str] = set()
            for column in changed_columns or []:
                term = _as_field(column)
                name = getattr(term, "name", str(term))
                if name not in seen:
                    seen.add(name)
                    terms.append(term)
            version_name = self._field.name
            if version_name not in seen:
                # Return an unbound projection so the version column is escaped
                # exactly like the match predicate and increment assignment.
                terms.append(Field(version_name))
            return terms

        if isinstance(spec, (str, Field, Term)):
            spec = [spec]
        if isinstance(spec, Iterable):
            return [_as_field(column) for column in spec]
        raise VersioningError("returning must be None, True, False, a column or an iterable of columns")

    def _require_returning_capability(self, query: QueryBuilder, terms: list[Term]) -> None:
        if not terms:
            return
        if not supports_returning(query=query) or not hasattr(query, "returning"):
            dialect = getattr(query, "dialect", None)
            dialect_name = dialect.value if isinstance(dialect, Dialects) else (dialect or "default")
            raise VersionCapabilityError(
                f"The {dialect_name} dialect cannot render a versioned RETURNING clause; "
                "use the SQLite or PostgreSQL dialect for changed-column returning, or pass "
                "returning=False and distinguish the winner with cursor.rowcount."
            )

    def _attach_returning(self, query: QueryBuilder, terms: list[Term]) -> QueryBuilder:
        self._require_returning_capability(query, terms)
        if terms:
            query = cast(Any, query).returning(*terms)
        return query

    def apply(self, query: QueryBuilder) -> QueryBuilder:
        """
        Apply the precondition to an ``UPDATE``, ``DELETE`` or guarded
        ``INSERT ... ON CONFLICT DO UPDATE`` builder and return the new builder.

        The input builder is not mutated (PyPika builders are immutable); the
        returned builder carries the version match, the increment assignment
        and the resolved ``RETURNING`` clause.
        """
        if not isinstance(query, QueryBuilder):
            raise VersioningError("VersionPrecondition.apply expects a PyPika QueryBuilder")

        if query._update_table is not None:
            return self._apply_update(query)
        if query._delete_from:
            return self._apply_delete(query)
        if query._insert_table is not None:
            return self._apply_insert_conflict(query)
        raise VersioningError(
            "A version precondition can only be applied to UPDATE, DELETE or "
            "INSERT ... ON CONFLICT DO UPDATE queries"
        )

    def _apply_update(self, query: QueryBuilder) -> QueryBuilder:
        changed_columns = [field for field, _value in query._updates]
        target, increment = self.increment_assignment()
        updated = query.set(target, increment)
        updated = updated.where(self.match_criterion())
        terms = self.returning_terms(changed_columns)
        return self._attach_returning(updated, terms)

    def _apply_delete(self, query: QueryBuilder) -> QueryBuilder:
        guarded = query.where(self.match_criterion())
        terms = self.returning_terms(None)
        return self._attach_returning(guarded, terms)

    def _apply_insert_conflict(self, query: QueryBuilder) -> QueryBuilder:
        conflict_builder = cast(Any, query)
        if not conflict_builder._on_conflict or not conflict_builder._on_conflict_do_updates:
            raise VersioningError(
                "A version precondition on an INSERT requires an ON CONFLICT ... DO UPDATE "
                "branch; configure on_conflict(...).do_update(...) first or use versioned_merge()"
            )
        changed_columns = [field for field, _value in conflict_builder._on_conflict_do_updates]
        target, increment = self.increment_assignment()
        guarded = cast(QueryBuilder, conflict_builder.do_update(target, increment))
        guarded = guarded.where(self.match_criterion())
        terms = self.returning_terms(changed_columns)
        return self._attach_returning(guarded, terms)


#: Convenience alias naming the structure as an optimistic-lock guard.
VersionGuard = VersionPrecondition

#: Semantic alias for callers that think in terms of optimistic locking.
OptimisticLock = VersionPrecondition

#: Another common name for the same explicit version guard structure.
OptimisticVersion = VersionPrecondition


def apply_version_precondition(query: QueryBuilder, precondition: VersionPrecondition) -> QueryBuilder:
    """Pipe helper: ``query.pipe(apply_version_precondition, guard)``."""
    return precondition.apply(query)


def _resolve_query_cls(dialect: Dialects | str | None, query_cls: type[Query] | None) -> type[Query]:
    if query_cls is not None:
        if not (isinstance(query_cls, type) and issubclass(query_cls, Query)):
            raise VersioningError("query_cls must be a pypika Query subclass")
        return query_cls
    if isinstance(dialect, type) and issubclass(dialect, Query):
        return dialect
    resolved = _coerce_dialect(dialect)
    mapping = {
        Dialects.SQLLITE: SQLLiteQuery,
        Dialects.POSTGRESQL: PostgreSQLQuery,
        Dialects.MYSQL: MySQLQuery,
    }
    return mapping.get(resolved, Query)


def _build_precondition(
    version_column: str | Field,
    expected_version: Any,
    *,
    increment: int | Term,
    returning: Any,
    precondition: VersionPrecondition | None,
) -> VersionPrecondition:
    if precondition is not None:
        if not isinstance(precondition, VersionPrecondition):
            raise VersioningError("precondition must be a VersionPrecondition instance")
        return precondition
    return VersionPrecondition(
        version_column,
        expected_version,
        increment=increment,
        returning=returning,
    )


def versioned_update(
    table: Table | str,
    changes: Mapping[str, Any] | Iterable[tuple[str | Field, Any]] | None = None,
    *,
    expected_version: Any,
    version_column: str | Field = "version",
    increment: int | Term = 1,
    returning: Any = None,
    where: Any = None,
    dialect: Dialects | str | None = Dialects.SQLLITE,
    query_cls: type[Query] | None = None,
    precondition: VersionPrecondition | None = None,
) -> QueryBuilder:
    """
    Build a version-guarded ``UPDATE`` with automatic version increment and
    changed-column ``RETURNING``.

    :param table: Target table name or :class:`~pypika.Table`.
    :param changes: Column changes as a ``{column: value}`` mapping or an
        iterable of ``(column, value)`` pairs.
    :param expected_version: The expected old version (the optimistic lock).
    :param version_column: Version column name or ``Field`` (default ``version``).
    :param increment: Version increment step/expression (default ``1``).
    :param returning: See :class:`VersionPrecondition`; defaults to the changed
        columns plus the version column.
    :param where: Additional caller criteria combined with the version match.
    :param dialect: Dialect selecting the builder (default SQLite, the
        guaranteed executable target); ``postgresql`` renders native
        ``RETURNING``/conflict syntax as well.
    :param query_cls: Explicit :class:`~pypika.Query` subclass (overrides dialect).
    :param precondition: Reuse an existing :class:`VersionPrecondition`.
    :return: A PyPika :class:`~pypika.queries.QueryBuilder`; render with
        ``str(query)`` or ``query.get_sql()`` and execute via a DB-API cursor.
    """
    guard = _build_precondition(
        version_column,
        expected_version,
        increment=increment,
        returning=returning,
        precondition=precondition,
    )
    query_class = _resolve_query_cls(dialect, query_cls)
    query = query_class.update(table)
    for column, value in _normalize_changes(changes):
        query = query.set(column, value)
    if where is not None:
        query = query.where(where)
    return guard.apply(query)


def versioned_delete(
    table: Table | str,
    *,
    expected_version: Any,
    version_column: str | Field = "version",
    returning: Any = None,
    where: Any = None,
    dialect: Dialects | str | None = Dialects.SQLLITE,
    query_cls: type[Query] | None = None,
    precondition: VersionPrecondition | None = None,
) -> QueryBuilder:
    """Build a version-guarded ``DELETE`` (``DELETE ... WHERE ... AND version=?``)."""
    guard = _build_precondition(
        version_column,
        expected_version,
        increment=1,
        returning=returning,
        precondition=precondition,
    )
    query_class = _resolve_query_cls(dialect, query_cls)
    query = query_class.from_(table)
    if where is not None:
        query = query.where(where)
    query = query.delete()
    return guard.apply(query)


def versioned_merge(
    table: Table | str,
    *,
    expected_version: Any,
    insert_values: Mapping[str, Any] | Iterable[Any] | Any = None,
    columns: Iterable[str | Field] | None = None,
    conflict_columns: Iterable[str | Field] | None = None,
    update_changes: Mapping[str, Any] | Iterable[tuple[str | Field, Any]] | None = None,
    version_column: str | Field = "version",
    increment: int | Term = 1,
    returning: Any = None,
    where: Any = None,
    dialect: Dialects | str | None = Dialects.SQLLITE,
    query_cls: type[Query] | None = None,
    precondition: VersionPrecondition | None = None,
) -> QueryBuilder:
    """
    Build a version-guarded merge write: ``INSERT ... ON CONFLICT ... DO UPDATE``
    where the conflict branch carries the old-version match and the version
    increment, and ``RETURNING`` reports the changed columns.

    :param insert_values: Row values.  A mapping supplies columns+values; a
        sequence is inserted positionally (pair with ``columns``); a scalar is
        inserted as a single value.
    :param columns: Optional explicit insert column list.
    :param conflict_columns: Conflict target columns (required for a
        ``DO UPDATE`` branch).
    :param update_changes: Business columns updated on conflict; the version
        increment and match are added automatically.
    """
    guard = _build_precondition(
        version_column,
        expected_version,
        increment=increment,
        returning=returning,
        precondition=precondition,
    )
    query_class = _resolve_query_cls(dialect, query_cls)
    query = query_class.into(table)

    if isinstance(insert_values, Mapping):
        value_columns = [Field(str(name)) for name in insert_values]
        query = query.columns(*value_columns)
        query = query.insert(*[insert_values[name] for name in insert_values])
    else:
        if columns is not None:
            query = query.columns(*columns)
        if insert_values is not None:
            if isinstance(insert_values, (list, tuple)):
                query = query.insert(*insert_values)
            else:
                query = query.insert(insert_values)

    targets = list(conflict_columns or [])
    if not targets:
        raise VersioningError("versioned_merge requires conflict_columns for the ON CONFLICT DO UPDATE branch")
    query = query.on_conflict(*targets)
    for column, value in _normalize_changes(update_changes):
        query = query.do_update(column, value)

    if where is not None:
        query = query.where(where)
    return guard.apply(query)


#: Class-style aliases so callers can use either functional or constructor style.
VersionedUpdate = versioned_update
VersionedDelete = versioned_delete
VersionedMerge = versioned_merge
