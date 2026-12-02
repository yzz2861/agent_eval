"""Structured column lineage for :mod:`pypika` query trees.

The analyzer is intentionally read-only.  It never calls a builder method on
the query it inspects and it never copies-then-mutates query objects, so a
query can be reused safely after a lineage trace.

The public entry point is :func:`column_lineage` (also exposed as
``QueryBuilder.column_lineage`` and ``QueryBuilder.lineage``).  Results are
plain-dict-compatible records: ``result["sources"]`` works, but so does
``result.sources`` and ``result.to_dict()``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Iterable, Sequence

from pypika.terms import (
    AnalyticFunction,
    ArithmeticExpression,
    BasicCriterion,
    BitwiseAndCriterion,
    BitwiseOrCriterion,
    Case,
    ContainsCriterion,
    EmptyCriterion,
    Field,
    Function,
    Not,
    RangeCriterion,
    Star,
    Term,
    Tuple,
)

__all__ = (
    "ColumnLineage",
    "ColumnLineageAnalyzer",
    "ColumnLineageQuery",
    "ColumnLineageResult",
    "ColumnLineageSource",
    "Lineage",
    "LineageError",
    "LineageNode",
    "LineageResult",
    "LineageSource",
    "LineageTrace",
    "QueryLineage",
    "UnsupportedQueryError",
    "analyze_lineage",
    "analyze",
    "column_lineage",
    "extract_lineage",
    "get_column_lineage",
    "get_lineage",
    "lineage",
    "trace_column",
    "trace",
)


class LineageError(ValueError):
    """Base exception for lineage requests that cannot be answered."""


class UnsupportedQueryError(LineageError, TypeError):
    """Raised when a value is not a supported PyPika query node."""


class _Record(dict):
    """A dict that also supports attribute access and subset comparisons.

    Using a dict subclass keeps the result friendly to existing logging and
    JSON code while still giving callers a convenient ``node.name`` style API.
    """

    _ordered_fields: tuple[str, ...] = ()

    def __init__(self, **kwargs: Any) -> None:
        super().__init__((name, kwargs[name]) for name in self._ordered_fields if name in kwargs)
        for name, value in kwargs.items():
            if name not in self:
                self[name] = value

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            self[name] = value

    def __setitem__(self, key: str, value: Any) -> None:
        super().__setitem__(key, value)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            return all(key in self and self[key] == value for key, value in other.items())
        return NotImplemented

    def to_dict(self) -> dict:
        return {key: _plain(value) for key, value in self.items()}


def _plain(value: Any) -> Any:
    if isinstance(value, _Record):
        return value.to_dict()
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


class LineageSource(_Record):
    """A resolved leaf column and the roles it plays in the query."""

    _ordered_fields = (
        "table",
        "column",
        "table_name",
        "alias",
        "roles",
        "role",
        "kind",
        "expression",
        "unknown",
        "reason",
        "truncated",
        "via",
        "name",
    )

    def __init__(
        self,
        table: str | None,
        column: str,
        table_name: str | None = None,
        alias: str | None = None,
        roles: Iterable[str] = ("select",),
        expression: str | None = None,
        unknown: bool = False,
        reason: str | None = None,
        truncated: bool = False,
        via: Iterable[str] = (),
    ) -> None:
        role_list = _ordered_unique(roles)
        if any(role.startswith("window_") for role in role_list) and "window" not in role_list:
            role_list.append("window")
        via_list = list(via)
        name = f"{table}.{column}" if table else column
        super().__init__(
            table=table,
            column=column,
            table_name=table_name,
            alias=alias,
            roles=role_list,
            role=role_list[0] if role_list else None,
            kind="unknown" if unknown else (role_list[0] if role_list else None),
            expression=expression,
            unknown=unknown,
            reason=reason,
            truncated=truncated,
            via=via_list,
            name=name,
        )

    @property
    def qualified_name(self) -> str:
        return self["name"]

    @property
    def source(self) -> str:
        return self["name"]

    @property
    def column_name(self) -> str:
        return self["column"]

    @property
    def table_alias(self) -> str | None:
        return self["alias"]

    @property
    def physical_table(self) -> str | None:
        return self["table_name"]

    @property
    def qualifier(self) -> str | None:
        return self["table"]

    @property
    def is_unknown(self) -> bool:
        return bool(self["unknown"])

    @property
    def is_aggregate(self) -> bool:
        return "aggregate" in self["roles"]

    @property
    def is_order_by(self) -> bool:
        return "order_by" in self["roles"]

    def __hash__(self) -> int:
        return hash(
            (
                self.get("table"),
                self.get("column"),
                self.get("table_name"),
                self.get("alias"),
                self.get("unknown"),
                self.get("reason"),
                self.get("truncated"),
                tuple(self.get("via") or ()),
            )
        )

    def __eq__(self, other: object) -> bool:
        if isinstance(other, (tuple, list)):
            if len(other) == 2:
                return (self.get("table"), self.get("column")) == tuple(other)
            if len(other) == 3:
                return (self.get("table"), self.get("column"), self.get("table_name")) == tuple(other)
        return super().__eq__(other)


class LineageNode(_Record):
    """One node in the structured lineage tree."""

    _ordered_fields = (
        "name",
        "kind",
        "table",
        "column",
        "alias",
        "expression",
        "roles",
        "children",
        "sources",
        "unknown",
        "reason",
        "truncated",
        "ambiguous",
    )

    def __init__(
        self,
        name: str,
        kind: str,
        table: str | None = None,
        column: str | None = None,
        alias: str | None = None,
        expression: str | None = None,
        roles: Iterable[str] = (),
        children: Iterable[LineageNode] = (),
        sources: Iterable[LineageSource] = (),
        unknown: bool = False,
        reason: str | None = None,
        truncated: bool = False,
        ambiguous: bool = False,
    ) -> None:
        child_list = list(children)
        source_list = _merge_sources([source for child in child_list for source in child.get("sources", ())])
        own_sources = list(sources)
        if own_sources:
            source_list = _merge_sources(child_list and source_list or [], own_sources)
        super().__init__(
            name=name,
            kind=kind,
            table=table,
            column=column,
            alias=alias,
            expression=expression,
            roles=list(_ordered_unique(roles)),
            children=child_list,
            sources=source_list,
            unknown=unknown or any(source.get("unknown") for source in source_list),
            reason=reason,
            truncated=truncated or any(child.get("truncated") for child in child_list),
            ambiguous=ambiguous,
        )

    @property
    def aggregate_sources(self) -> list[LineageSource]:
        return [source for source in self["sources"] if "aggregate" in source.get("roles", ())]

    @property
    def order_by_sources(self) -> list[LineageSource]:
        return [source for source in self["sources"] if "order_by" in source.get("roles", ())]


class OutputCollection(list):
    """A list of output nodes that also supports lookup by output name."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            matches = [node for node in self if node.get("name") == key]
            if not matches:
                matches = [node for node in self if str(node.get("name", "")).lower() == key.lower()]
            if not matches:
                raise KeyError(key)
            if len(matches) == 1:
                return matches[0]
            return LineageNode(
                name=key,
                kind="ambiguous",
                children=matches,
                ambiguous=True,
                reason="multiple_outputs",
            )
        return super().__getitem__(key)

    def keys(self) -> list[str]:
        return list(_ordered_unique(node.get("name") for node in self))

    def values(self) -> list[LineageNode]:
        return list(self)

    def items(self) -> list[tuple[str, LineageNode]]:
        return [(node.get("name"), node) for node in self]

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, item: object) -> bool:
        if isinstance(item, str):
            return any(node.get("name") == item for node in self)
        return super().__contains__(item)

    @property
    def names(self) -> list[str]:
        return self.keys()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            if set(self.keys()) != set(other.keys()):
                return False
            return all(self[key] == value for key, value in other.items())
        return super().__eq__(other)


class _UnknownSources(list):
    """List of unknown sources that also compares naturally with a boolean."""

    def __eq__(self, other: object) -> bool:
        if isinstance(other, bool):
            return bool(self) is other
        return super().__eq__(other)


class LineageResult(_Record):
    """The result of a structured lineage trace."""

    _ordered_fields = (
        "target",
        "column",
        "outputs",
        "roots",
        "sources",
        "all_sources",
        "aggregate_sources",
        "order_by_sources",
        "order_only_sources",
        "unknown_sources",
        "group_by_sources",
        "filter_sources",
        "unknown",
        "aggregation_sources",
        "order_only",
        "truncated",
        "depth_limited",
        "ambiguous",
        "tree",
    )

    def __init__(
        self,
        target: str | None,
        outputs: OutputCollection,
        roots: Sequence[LineageNode],
        sources: Iterable[LineageSource],
        aggregate_sources: Iterable[LineageSource],
        order_by_sources: Iterable[LineageSource],
        order_only_sources: Iterable[LineageSource],
        unknown_sources: Iterable[LineageSource],
        group_by_sources: Iterable[LineageSource],
        filter_sources: Iterable[LineageSource],
        truncated: bool,
        depth_limited: bool,
        ambiguous: bool,
        query: Any = None,
    ) -> None:
        root_list = list(roots)
        source_list = list(sources)
        aggregate_list = list(aggregate_sources)
        order_by_list = list(order_by_sources)
        order_only_list = list(order_only_sources)
        unknown_list = list(unknown_sources)
        tree = root_list[0] if len(root_list) == 1 else root_list
        super().__init__(
            target=target,
            column=target,
            outputs=outputs,
            roots=root_list,
            sources=source_list,
            all_sources=_merge_sources(source_list, order_by_list),
            aggregate_sources=aggregate_list,
            order_by_sources=order_by_list,
            order_only_sources=order_only_list,
            unknown_sources=unknown_list,
            group_by_sources=list(group_by_sources),
            filter_sources=list(filter_sources),
            unknown=_UnknownSources(unknown_list),
            aggregation_sources=aggregate_list,
            order_only=order_only_list,
            truncated=truncated,
            depth_limited=depth_limited,
            ambiguous=ambiguous,
            tree=tree,
        )
        self._query = query

    @property
    def query(self) -> Any:
        return self._query

    @property
    def column(self) -> str | None:
        return self.get("target")

    @property
    def unknown(self) -> list[LineageSource]:
        return self["unknown"]

    @property
    def has_unknown(self) -> bool:
        return bool(self.get("unknown_sources"))

    @property
    def output_names(self) -> list[str]:
        return self["outputs"].keys()

    @property
    def by_name(self) -> dict[str, LineageNode]:
        return {name: self["outputs"][name] for name in self["outputs"].keys()}

    @property
    def output_lineage(self) -> OutputCollection:
        return self["outputs"]

    @property
    def aggregation_sources(self) -> list[LineageSource]:
        return self["aggregate_sources"]

    @property
    def orderby_sources(self) -> list[LineageSource]:
        return self["order_by_sources"]

    @property
    def order_only(self) -> list[LineageSource]:
        return self["order_only_sources"]

    @property
    def window_sources(self) -> list[LineageSource]:
        return [source for source in self["sources"] if "window" in source.get("roles", ())]

    @property
    def window_partition_sources(self) -> list[LineageSource]:
        return [source for source in self["sources"] if "window_partition" in source.get("roles", ())]

    @property
    def window_order_sources(self) -> list[LineageSource]:
        return [source for source in self["sources"] if "window_order" in source.get("roles", ())]

    @property
    def unresolved_sources(self) -> list[LineageSource]:
        return self["unknown_sources"]

    @property
    def is_truncated(self) -> bool:
        return bool(self["truncated"])

    def trace(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return column_lineage(self.query, column, **kwargs)

    def to_dict(self) -> dict:
        result = {key: _plain(value) for key, value in self.items()}
        if "outputs" in result:
            result["outputs"] = [node.to_dict() if isinstance(node, _Record) else node for node in self["outputs"]]
        return result


def _ordered_unique(values: Iterable[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[Any] = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _source_key(source: LineageSource) -> tuple:
    return (
        source.get("table"),
        source.get("column"),
        source.get("table_name"),
        source.get("unknown"),
        source.get("reason"),
        source.get("truncated"),
    )


def _merge_sources(*groups: Iterable[LineageSource]) -> list[LineageSource]:
    merged: dict[tuple, LineageSource] = {}
    for group in groups:
        for source in group:
            key = _source_key(source)
            existing = merged.get(key)
            if existing is None:
                merged[key] = source
            else:
                roles = _ordered_unique([*existing.get("roles", ()), *source.get("roles", ())])
                via = _ordered_unique([*existing.get("via", ()), *source.get("via", ())])
                merged[key] = LineageSource(
                    table=existing.get("table"),
                    column=existing.get("column"),
                    table_name=existing.get("table_name"),
                    alias=existing.get("alias"),
                    roles=roles,
                    expression=existing.get("expression") or source.get("expression"),
                    unknown=existing.get("unknown"),
                    reason=existing.get("reason"),
                    truncated=bool(existing.get("truncated") or source.get("truncated")),
                    via=via,
                )
    return list(merged.values())


def _is_aggregate(term: Any) -> bool:
    try:
        return getattr(term, "is_aggregate", False) is True
    except Exception:
        return False


def _safe_sql(term: Any) -> str | None:
    get_sql = getattr(term, "get_sql", None)
    if get_sql is None:
        return None
    try:
        return get_sql(quote_char=None, with_alias=False)
    except Exception:
        try:
            return get_sql(quote_char=None)
        except Exception:
            return None


def _term_name(term: Any, fallback: str = "expression") -> str:
    alias = getattr(term, "alias", None)
    if alias:
        return str(alias)
    if isinstance(term, Field):
        return str(term.name)
    name = getattr(term, "name", None)
    if isinstance(name, str) and name:
        return name
    return fallback


def _output_name(term: Any, index: int) -> str:
    alias = getattr(term, "alias", None)
    if alias:
        return str(alias)
    if isinstance(term, Field):
        return str(term.name)
    if isinstance(term, Star):
        return "*"
    name = getattr(term, "name", None)
    if isinstance(name, str) and name:
        return name
    return f"_col_{index}"


class _StarColumn:
    """Internal marker: a star selection may supply the requested column."""

    def __init__(self, star: Star) -> None:
        self.star = star


class _SetColumn:
    """Internal marker for a column selected by position from a set operation."""

    def __init__(self, index: int, column: str) -> None:
        self.index = index
        self.column = column


class _Relation:
    def __init__(self, item: Any) -> None:
        self.item = item

    @property
    def qualifier(self) -> str | None:
        item = self.item
        get_table_name = getattr(item, "get_table_name", None)
        if get_table_name is not None:
            try:
                return str(get_table_name())
            except Exception:
                pass
        return getattr(item, "alias", None)


class _Scope:
    def __init__(self, query: Any, ctes: dict[str, Any] | None = None) -> None:
        set_parts = _set_operation_parts(query)
        if set_parts is not None:
            # CTEs and relations for a set operation belong to its first query.
            query = set_parts[0]
        self.query = query
        self.ctes: dict[str, Any] = dict(ctes or {})
        for aliased_query in _qattr(query, "_with", ()) or ():
            name = getattr(aliased_query, "name", None) or getattr(aliased_query, "alias", None)
            inner = getattr(aliased_query, "query", None)
            if name and inner is not None:
                self.ctes[name] = aliased_query
                self.ctes[name.lower()] = aliased_query

        self.relations: list[_Relation] = []
        for item in _qattr(query, "_from", ()) or ():
            self.relations.append(_Relation(item))
        for join in _qattr(query, "_joins", ()) or ():
            self.relations.append(_Relation(getattr(join, "item", join)))

    def cte(self, name: str | None) -> Any | None:
        if not name:
            return None
        return self.ctes.get(name) or self.ctes.get(name.lower())

    def child(self, query: Any) -> _Scope:
        return _Scope(query, ctes=self.ctes)

    def relation(self, field_table: Any) -> _Relation | None:
        if field_table is None:
            if len(self.relations) == 1:
                return self.relations[0]
            return None
        qualifier = _qualifier(field_table)
        for relation in self.relations:
            if relation.item is field_table:
                return relation
            if qualifier and relation.qualifier and relation.qualifier.lower() == qualifier.lower():
                return relation
        return None


def _qualifier(table: Any) -> str | None:
    if table is None:
        return None
    for attr in ("get_table_name", "name", "alias", "_table_name"):
        value = getattr(table, attr, None)
        if value is None:
            continue
        if callable(value):
            try:
                value = value()
            except Exception:
                continue
        if isinstance(value, str) and value:
            return value
    return None


class _Analyzer:
    def __init__(
        self,
        max_depth: int = 5,
        max_term_depth: int = 100,
        case_sensitive: bool = False,
        strict: bool = False,
    ) -> None:
        self.max_depth = 1_000_000 if max_depth is None else max(0, int(max_depth))
        self.max_term_depth = max(1, int(max_term_depth))
        self.case_sensitive = bool(case_sensitive)
        self.strict = bool(strict)
        self._depth_limited = False

    def analyze(self, query: Any, target: Any = None) -> LineageResult:
        if not _is_query_node(query):
            raise UnsupportedQueryError(
                "column lineage supports QueryBuilder and set-operation nodes, got %s" % type(query).__name__
            )

        scope = _Scope(query)
        outputs = self._outputs(query, scope, depth=0, path=())

        if target is None:
            roots = list(outputs)
        else:
            roots = self._trace_target(query, scope, target, outputs, depth=0, path=())

        select_sources = _merge_sources(source for root in outputs for source in root.get("sources", ()))
        target_sources = _merge_sources(source for root in roots for source in root.get("sources", ()))

        order_nodes = self._clause_nodes(query, scope, "_orderbys", "order_by", depth=0, path=())
        group_nodes = self._clause_nodes(query, scope, "_groupbys", "group_by", depth=0, path=())
        filter_nodes = self._filter_nodes(query, scope, depth=0, path=())
        order_sources = _merge_sources(source for node in order_nodes for source in node.get("sources", ()))
        group_sources = _merge_sources(source for node in group_nodes for source in node.get("sources", ()))
        filter_sources = _merge_sources(source for node in filter_nodes for source in node.get("sources", ()))

        if target is None:
            sources = select_sources
        else:
            target_keys = {_source_key(source) for source in target_sources}
            sources = _merge_sources(
                target_sources,
                [source for source in order_sources if _source_key(source) in target_keys],
            )

        select_keys = {_source_key(source) for source in select_sources}
        order_only_sources = [source for source in order_sources if _source_key(source) not in select_keys]
        aggregate_sources = [source for source in sources if "aggregate" in source.get("roles", ())]
        order_by_sources = [source for source in order_sources if "order_by" in source.get("roles", ())]
        unknown_sources = [source for source in sources if source.get("unknown")]

        truncated = any(root.get("truncated") for root in roots) or any(
            node.get("truncated") for node in [*outputs, *order_nodes, *group_nodes, *filter_nodes]
        )
        ambiguous = any(root.get("ambiguous") for root in roots) or any(
            node.get("ambiguous") for node in [*outputs, *order_nodes]
        )

        return LineageResult(
            target=None if target is None else str(target),
            outputs=outputs,
            roots=roots,
            sources=sources,
            aggregate_sources=aggregate_sources,
            order_by_sources=order_by_sources,
            order_only_sources=order_only_sources,
            unknown_sources=unknown_sources,
            group_by_sources=group_sources,
            filter_sources=filter_sources,
            truncated=truncated,
            depth_limited=self._depth_limited,
            ambiguous=ambiguous,
            query=query,
        )

    def _outputs(self, query: Any, scope: _Scope, depth: int, path: tuple) -> OutputCollection:
        set_parts = _set_operation_parts(query)
        if set_parts is not None:
            return self._set_operation_outputs(set_parts, scope, depth, path)

        selects = list(_qattr(query, "_selects", ()) or ())
        outputs = OutputCollection()
        for index, term in enumerate(selects):
            if isinstance(term, Star):
                outputs.append(self._walk_star(term, scope, "select", depth, path, target_column=None))
            else:
                node = self._walk_term(
                    term,
                    scope,
                    "select",
                    depth,
                    path,
                    name=_output_name(term, index),
                )
                outputs.append(node)
        return outputs

    def _set_operation_outputs(self, parts: list[Any], scope: _Scope, depth: int, path: tuple) -> OutputCollection:
        base_outputs = self._outputs(parts[0], scope.child(parts[0]), depth, path)
        outputs = OutputCollection()
        for index, base_node in enumerate(base_outputs):
            children = [base_node]
            for part in parts[1:]:
                part_outputs = self._outputs(part, scope.child(part), depth, path)
                if index < len(part_outputs):
                    children.append(part_outputs[index])
            outputs.append(
                LineageNode(
                    name=base_node.get("name"),
                    kind="set_operation",
                    roles=("select",),
                    children=children,
                )
            )
        return outputs

    def _trace_target(
        self,
        query: Any,
        scope: _Scope,
        target: Any,
        outputs: OutputCollection,
        depth: int,
        path: tuple,
    ) -> list[LineageNode]:
        if isinstance(target, Term) and not isinstance(target, Star):
            return [self._walk_term(target, scope, "select", depth, path, name=_term_name(target))]

        if isinstance(target, Star):
            return [self._walk_star(target, scope, "select", depth, path, target_column=None)]

        name = str(target)
        matches = self._matching_outputs(query, name, outputs)
        if len(matches) == 1:
            return [matches[0]]
        if matches:
            return [
                LineageNode(
                    name=name,
                    kind="ambiguous",
                    children=matches,
                    ambiguous=True,
                    reason="multiple_outputs",
                )
            ]

        select_stars = [term for term in _qattr(query, "_selects", ()) if isinstance(term, Star)]
        if select_stars:
            return [self._walk_star(star, scope, "select", depth, path, target_column=name) for star in select_stars]

        if self.strict:
            raise LineageError("output column %r was not found" % name)

        unknown = LineageSource(
            table=None,
            column=name,
            unknown=True,
            reason="unresolved_column",
            roles=("select",),
        )
        return [
            LineageNode(
                name=name, kind="unknown", column=name, unknown=True, reason="unresolved_column", sources=[unknown]
            )
        ]

    def _matching_outputs(self, query: Any, name: str, outputs: OutputCollection) -> list[LineageNode]:
        exact = [node for node in outputs if node.get("name") == name]
        if exact:
            return exact
        if not self.case_sensitive:
            folded = [node for node in outputs if str(node.get("name", "")).lower() == name.lower()]
            if folded:
                return folded

        matches: list[LineageNode] = []
        scope = _Scope(query)
        for index, term in enumerate(_qattr(query, "_selects", ()) or ()):
            if isinstance(term, Star):
                continue
            if _output_name(term, index) == name:
                matches.append(self._walk_term(term, scope, "select", 0, (), name=name))
            elif self._term_matches_column(term, name):
                matches.append(self._walk_term(term, scope, "select", 0, (), name=name))
        return matches

    def _clause_nodes(
        self,
        query: Any,
        scope: _Scope,
        attribute: str,
        role: str,
        depth: int,
        path: tuple,
    ) -> list[LineageNode]:
        clauses = list(_qattr(query, attribute, ()) or ())
        nodes: list[LineageNode] = []
        for item in clauses:
            term = item[0] if isinstance(item, tuple) and len(item) == 2 else item
            nodes.append(
                self._walk_term(
                    term,
                    scope,
                    role,
                    depth,
                    path,
                    name=_term_name(term, role),
                )
            )
        return nodes

    def _filter_nodes(self, query: Any, scope: _Scope, depth: int, path: tuple) -> list[LineageNode]:
        nodes: list[LineageNode] = []
        for attribute in ("_wheres", "_prewheres", "_havings", "_qualifys"):
            term = _qattr(query, attribute, None)
            if term is not None:
                nodes.append(self._walk_term(term, scope, "filter", depth, path, name=attribute.lstrip("_")))
        return nodes

    def _walk_term(
        self,
        term: Any,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        name: str | None = None,
        term_depth: int = 0,
    ) -> LineageNode:
        node_name = name or _term_name(term)
        if term_depth >= self.max_term_depth:
            return self._unknown_node(node_name, None, reason="term_depth_limit", role=role)

        if isinstance(term, Star):
            return self._walk_star(term, scope, role, depth, path, target_column=None)

        if isinstance(term, Field):
            return self._resolve_field(term, scope, role, depth, path, name=node_name)

        if isinstance(term, AnalyticFunction):
            return self._walk_analytic(term, scope, depth, path, node_name, term_depth)

        if isinstance(term, Function):
            aggregate = _is_aggregate(term) or role == "aggregate"
            child_role = "aggregate" if aggregate else role
            children = [
                self._walk_term(arg, scope, child_role, depth, path, term_depth=term_depth + 1)
                for arg in getattr(term, "args", ())
            ]
            for criterion in getattr(term, "_filters", ()) or ():
                children.append(self._walk_term(criterion, scope, "filter", depth, path, term_depth=term_depth + 1))
            return LineageNode(
                name=node_name,
                kind="aggregate" if aggregate else "function",
                alias=getattr(term, "alias", None),
                expression=_safe_sql(term),
                roles=(child_role,),
                children=children,
            )

        if isinstance(term, ArithmeticExpression):
            aggregate = _is_aggregate(term) or role == "aggregate"
            child_role = "aggregate" if aggregate else role
            children = [
                self._walk_term(term.left, scope, child_role, depth, path, term_depth=term_depth + 1),
                self._walk_term(term.right, scope, child_role, depth, path, term_depth=term_depth + 1),
            ]
            return LineageNode(
                name=node_name,
                kind="expression",
                alias=getattr(term, "alias", None),
                expression=_safe_sql(term),
                roles=(child_role,),
                children=children,
            )

        if isinstance(term, Case):
            aggregate = _is_aggregate(term)
            child_role = "aggregate" if aggregate else role
            children: list[LineageNode] = []
            for criterion, value in getattr(term, "_cases", ()):
                children.append(self._walk_term(criterion, scope, "condition", depth, path, term_depth=term_depth + 1))
                children.append(self._walk_term(value, scope, child_role, depth, path, term_depth=term_depth + 1))
            if getattr(term, "_else", None) is not None:
                children.append(self._walk_term(term._else, scope, child_role, depth, path, term_depth=term_depth + 1))
            return LineageNode(
                name=node_name,
                kind="case",
                alias=getattr(term, "alias", None),
                expression=_safe_sql(term),
                roles=(child_role,),
                children=children,
            )

        if isinstance(term, (Tuple,)):
            values = getattr(term, "values", ())
            children = [self._walk_term(value, scope, role, depth, path, term_depth=term_depth + 1) for value in values]
            return LineageNode(
                name=node_name,
                kind=type(term).__name__.lower(),
                alias=getattr(term, "alias", None),
                expression=_safe_sql(term),
                roles=(role,),
                children=children,
            )

        if isinstance(term, BasicCriterion):
            aggregate = _is_aggregate(term) or role == "aggregate"
            child_role = "aggregate" if aggregate else role
            children = [
                (
                    self._walk_term(
                        getattr(term, "left", None), scope, child_role, depth, path, term_depth=term_depth + 1
                    )
                    if getattr(term, "left", None) is not None
                    else None
                ),
                (
                    self._walk_term(
                        getattr(term, "right", None), scope, child_role, depth, path, term_depth=term_depth + 1
                    )
                    if getattr(term, "right", None) is not None
                    else None
                ),
            ]
            return LineageNode(
                name=node_name,
                kind="criterion",
                expression=_safe_sql(term),
                roles=(child_role,),
                children=[child for child in children if child is not None],
            )

        if isinstance(term, ContainsCriterion):
            children = [
                self._walk_term(term.term, scope, role, depth, path, term_depth=term_depth + 1),
            ]
            container = getattr(term, "container", None)
            if _is_query_node(container):
                children.append(self._walk_query_term(container, scope, role, depth, path, term_depth + 1))
            elif isinstance(container, Term):
                children.append(self._walk_term(container, scope, role, depth, path, term_depth=term_depth + 1))
            return LineageNode(
                name=node_name,
                kind="contains",
                expression=_safe_sql(term),
                roles=(role,),
                children=children,
            )

        if isinstance(term, RangeCriterion):
            children = [
                self._walk_term(term.term, scope, role, depth, path, term_depth=term_depth + 1),
            ]
            for attr in ("start", "end"):
                value = getattr(term, attr, None)
                if isinstance(value, Term):
                    children.append(self._walk_term(value, scope, role, depth, path, term_depth=term_depth + 1))
            return LineageNode(
                name=node_name,
                kind="range",
                expression=_safe_sql(term),
                roles=(role,),
                children=children,
            )

        if isinstance(term, (BitwiseAndCriterion, BitwiseOrCriterion, Not)):
            children = [self._walk_term(term.term, scope, role, depth, path, term_depth=term_depth + 1)]
            value = getattr(term, "value", None)
            if isinstance(value, Term):
                children.append(self._walk_term(value, scope, role, depth, path, term_depth=term_depth + 1))
            return LineageNode(
                name=node_name,
                kind=type(term).__name__.lower(),
                expression=_safe_sql(term),
                roles=(role,),
                children=children,
            )

        if _is_query_node(term):
            return self._walk_query_term(term, scope, role, depth, path, term_depth + 1, name=node_name)

        if isinstance(term, EmptyCriterion):
            return LineageNode(name=node_name, kind="empty", expression=_safe_sql(term), roles=(role,))

        children = self._fallback_children(term, scope, role, depth, path, term_depth + 1)
        if children:
            return LineageNode(
                name=node_name,
                kind=type(term).__name__.lower(),
                alias=getattr(term, "alias", None),
                expression=_safe_sql(term),
                roles=(role,),
                children=children,
            )

        if isinstance(term, Term):
            return LineageNode(
                name=node_name,
                kind="literal",
                expression=_safe_sql(term),
                roles=(role,),
            )

        return self._unknown_node(node_name, None, reason="unsupported_term", role=role)

    def _walk_analytic(
        self,
        term: AnalyticFunction,
        scope: _Scope,
        depth: int,
        path: tuple,
        node_name: str,
        term_depth: int,
    ) -> LineageNode:
        children = [
            self._walk_term(arg, scope, "window", depth, path, term_depth=term_depth + 1)
            for arg in getattr(term, "args", ())
        ]
        for partition in getattr(term, "_partition", ()) or ():
            children.append(
                self._walk_term(partition, scope, "window_partition", depth, path, term_depth=term_depth + 1)
            )
        for orderby, _direction in getattr(term, "_orderbys", ()) or ():
            children.append(self._walk_term(orderby, scope, "window_order", depth, path, term_depth=term_depth + 1))
        for criterion in getattr(term, "_filters", ()) or ():
            children.append(self._walk_term(criterion, scope, "filter", depth, path, term_depth=term_depth + 1))
        return LineageNode(
            name=node_name,
            kind="window",
            alias=getattr(term, "alias", None),
            expression=_safe_sql(term),
            roles=("window",),
            children=children,
        )

    def _fallback_children(
        self,
        term: Any,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        term_depth: int,
    ) -> list[LineageNode]:
        fields = []
        try:
            fields = sorted(term.fields_(), key=lambda field: (_safe_sql(field) or "", field.name))
        except Exception:
            pass
        return [
            self._resolve_field(field, scope, role, depth, path, name=field.name, term_depth=term_depth)
            for field in fields
        ]

    def _walk_query_term(
        self,
        query: Any,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        term_depth: int,
        name: str | None = None,
    ) -> LineageNode:
        if depth >= self.max_depth:
            self._depth_limited = True
            return self._unknown_node(name or "subquery", None, reason="max_depth", role=role, truncated=True)
        child_scope = scope.child(query)
        children = list(self._outputs(query, child_scope, depth + 1, path + ((id(query), "*"),)))
        return LineageNode(
            name=name or _qattr(query, "alias", None) or "subquery",
            kind="subquery",
            alias=_qattr(query, "alias", None),
            expression=_safe_sql(query),
            roles=(role,),
            children=children,
        )

    def _resolve_field(
        self,
        field: Field,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        name: str | None = None,
        term_depth: int = 0,
    ) -> LineageNode:
        node_name = name or getattr(field, "alias", None) or field.name
        expression = _safe_sql(field)
        table = getattr(field, "table", None)

        if table is None:
            relation = scope.relation(None)
            if relation is None:
                return self._unknown_node(
                    node_name,
                    None,
                    column=field.name,
                    reason="ambiguous_source",
                    role=role,
                    expression=expression,
                )
            table = relation.item

        # A builder used as a table is an inline subquery.
        inline_query = None
        if _is_query_node(table):
            inline_query = table
        elif getattr(table, "query", None) is not None and not isinstance(table, type):
            candidate = table.query
            if _is_query_node(candidate):
                inline_query = candidate

        if inline_query is not None:
            return self._expand_reference(
                inline_query,
                _qualifier(table) or "subquery",
                field.name,
                scope,
                role,
                depth,
                path,
                kind="subquery",
                node_name=node_name,
                expression=expression,
            )

        cte = scope.cte(_qualifier(table))
        if cte is not None:
            cte_query = getattr(cte, "query", None)
            if cte_query is None:
                return self._unknown_node(
                    node_name,
                    _qualifier(table),
                    column=field.name,
                    reason="unresolved_cte",
                    role=role,
                    expression=expression,
                )
            return self._expand_reference(
                cte_query,
                getattr(cte, "name", None) or _qualifier(table) or "cte",
                field.name,
                scope,
                role,
                depth,
                path,
                kind="cte",
                node_name=node_name,
                expression=expression,
            )

        if isinstance(table, Field):
            # A field used as a relation is malformed, but keep the trace useful.
            return self._unknown_node(
                node_name,
                None,
                column=field.name,
                reason="unsupported_relation",
                role=role,
                expression=expression,
            )

        table_display = _qualifier(table)
        if table_display is None:
            return self._unknown_node(
                node_name,
                None,
                column=field.name,
                reason="unknown_table",
                role=role,
                expression=expression,
            )

        table_name = _physical_table_name(table)
        source = LineageSource(
            table=table_display,
            column=str(field.name),
            table_name=table_name,
            alias=getattr(table, "alias", None),
            roles=(role,),
            expression=expression,
            via=(),
        )
        return LineageNode(
            name=node_name,
            kind="column",
            table=table_display,
            column=str(field.name),
            alias=getattr(table, "alias", None),
            expression=expression,
            roles=(role,),
            sources=[source],
        )

    def _expand_reference(
        self,
        query: Any,
        reference_name: str,
        column: str,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        kind: str,
        node_name: str,
        expression: str | None,
    ) -> LineageNode:
        if depth >= self.max_depth:
            self._depth_limited = True
            return self._unknown_node(
                node_name,
                reference_name,
                column=column,
                reason="max_depth",
                role=role,
                expression=expression,
                truncated=True,
            )

        reference_key = (id(query), column)
        if reference_key in path:
            return self._unknown_node(
                node_name,
                reference_name,
                column=column,
                reason="recursive_cte",
                role=role,
                expression=expression,
                truncated=True,
            )

        child_scope = scope.child(query)
        matches = self._find_terms(query, column)
        children: list[LineageNode] = []
        for match in matches:
            if isinstance(match, _StarColumn):
                children.append(
                    self._walk_star(
                        match.star,
                        child_scope,
                        role,
                        depth + 1,
                        path + (reference_key,),
                        target_column=column,
                    )
                )
            elif isinstance(match, _SetColumn):
                for part in _set_operation_parts(query) or ():
                    part_scope = child_scope.child(part)
                    part_outputs = self._outputs(part, part_scope, depth + 1, path + (reference_key,))
                    if match.index < len(part_outputs):
                        children.append(part_outputs[match.index])
            else:
                children.append(
                    self._walk_term(
                        match,
                        child_scope,
                        role,
                        depth + 1,
                        path + (reference_key,),
                        name=column,
                    )
                )

        if not children:
            return self._unknown_node(
                node_name,
                reference_name,
                column=column,
                reason="unresolved_column",
                role=role,
                expression=expression,
            )

        for child in children:
            _prepend_via(child.get("sources", ()), reference_name)

        return LineageNode(
            name=node_name,
            kind=kind,
            table=reference_name,
            column=column,
            expression=expression,
            roles=(role,),
            children=children,
            ambiguous=len(children) > 1,
        )

    def _find_terms(self, query: Any, column: str) -> list[Any]:
        set_parts = _set_operation_parts(query)
        if set_parts is not None:
            base_outputs = self._outputs(set_parts[0], _Scope(set_parts[0]), 0, ())
            exact = [index for index, node in enumerate(base_outputs) if node.get("name") == column]
            if not exact and not self.case_sensitive:
                exact = [
                    index
                    for index, node in enumerate(base_outputs)
                    if str(node.get("name", "")).lower() == column.lower()
                ]
            return [_SetColumn(index, column) for index in exact]

        selects = list(_qattr(query, "_selects", ()) or ())
        exact: list[Any] = []
        folded: list[Any] = []
        for index, term in enumerate(selects):
            if isinstance(term, Star):
                continue
            output_name = _output_name(term, index)
            if output_name == column:
                exact.append(term)
            elif not self.case_sensitive and output_name.lower() == column.lower():
                folded.append(term)
        if exact:
            return exact
        if folded:
            return folded
        if column == "*":
            return selects
        return [_StarColumn(star) for star in selects if isinstance(star, Star)]

    def _term_matches_column(self, term: Any, name: str) -> bool:
        qualifier = None
        column = name
        if "." in name:
            qualifier, column = name.rsplit(".", 1)
        try:
            fields = term.fields_()
        except Exception:
            fields = ()
        for field in fields:
            field_name = str(getattr(field, "name", ""))
            names_match = field_name == column
            if not names_match and not self.case_sensitive:
                names_match = field_name.lower() == column.lower()
            if not names_match:
                continue
            if qualifier is None:
                return True
            field_table = _qualifier(getattr(field, "table", None))
            if field_table and (
                field_table == qualifier or (not self.case_sensitive and field_table.lower() == qualifier.lower())
            ):
                return True
        return False

    def _walk_star(
        self,
        star: Star,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
        target_column: str | None,
    ) -> LineageNode:
        star_table = getattr(star, "table", None)
        if star_table is not None:
            relations = [scope.relation(star_table)]
            relations = [relation for relation in relations if relation is not None]
            if not relations:
                relations = [_Relation(star_table)]
        else:
            relations = list(scope.relations)

        if target_column is None:
            node_name = "*" if star_table is None else f"{_qualifier(star_table)}.*"
            children = [self._expand_relation_all(relation, scope, role, depth, path) for relation in relations]
            return LineageNode(
                name=node_name,
                kind="star",
                table=_qualifier(star_table),
                column="*",
                expression=_safe_sql(star),
                roles=(role,),
                children=children,
                ambiguous=len(relations) > 1,
            )

        children = [
            self._expand_relation_column(relation, target_column, scope, role, depth, path) for relation in relations
        ]
        return LineageNode(
            name=target_column,
            kind="star",
            column=target_column,
            roles=(role,),
            children=children,
            ambiguous=len(children) > 1,
        )

    def _expand_relation_all(
        self, relation: _Relation, scope: _Scope, role: str, depth: int, path: tuple
    ) -> LineageNode:
        item = relation.item
        qualifier = relation.qualifier or "relation"
        cte = scope.cte(qualifier)
        query = getattr(cte, "query", None) if cte is not None else item if _is_query_node(item) else None
        if query is not None and depth < self.max_depth:
            return self._walk_query_term(query, scope, role, depth, path, 0, name=qualifier)
        return self._unknown_node(
            f"{qualifier}.*",
            qualifier,
            column="*",
            reason="star_expansion",
            role=role,
            truncated=depth >= self.max_depth,
        )

    def _expand_relation_column(
        self,
        relation: _Relation,
        column: str,
        scope: _Scope,
        role: str,
        depth: int,
        path: tuple,
    ) -> LineageNode:
        item = relation.item
        qualifier = relation.qualifier or "relation"
        inline_query = item if _is_query_node(item) else None
        if inline_query is None:
            cte = scope.cte(qualifier)
            inline_query = getattr(cte, "query", None) if cte is not None else None
        if inline_query is not None:
            return self._expand_reference(
                inline_query,
                qualifier,
                column,
                scope,
                role,
                depth,
                path,
                kind="cte" if cte is not None else "subquery",
                node_name=f"{qualifier}.{column}",
                expression=None,
            )

        source = LineageSource(
            table=qualifier,
            column=column,
            table_name=_physical_table_name(item),
            alias=getattr(item, "alias", None),
            roles=(role,),
        )
        return LineageNode(
            name=f"{qualifier}.{column}",
            kind="column",
            table=qualifier,
            column=column,
            alias=getattr(item, "alias", None),
            roles=(role,),
            sources=[source],
        )

    def _unknown_node(
        self,
        name: str,
        table: str | None,
        column: str | None = None,
        reason: str = "unknown_source",
        role: str = "select",
        expression: str | None = None,
        truncated: bool = False,
    ) -> LineageNode:
        source = LineageSource(
            table=table,
            column=column or name,
            roles=(role,),
            expression=expression,
            unknown=True,
            reason=reason,
            truncated=truncated,
        )
        return LineageNode(
            name=name,
            kind="unknown",
            table=table,
            column=column,
            expression=expression,
            roles=(role,),
            sources=[source],
            unknown=True,
            reason=reason,
            truncated=truncated,
        )


def _prepend_via(sources: Iterable[LineageSource], reference_name: str) -> None:
    for source in sources:
        via = list(source.get("via", ()))
        if not via or via[-1] != reference_name:
            source["via"] = [reference_name, *via]


def _physical_table_name(table: Any) -> str | None:
    name = getattr(table, "_table_name", None)
    if not isinstance(name, str):
        return _qualifier(table)
    schema = getattr(table, "_schema", None)
    if schema is not None:
        try:
            return f"{schema.get_sql(quote_char=None)}.{name}"
        except Exception:
            return f"{schema}.{name}"
    return name


def _is_query_node(value: Any) -> bool:
    # ``hasattr`` is not safe here: Selectable.__getattr__ fabricates a Field
    # for arbitrary attribute names (including ``_selects``).
    from pypika.queries import QueryBuilder, _SetOperation

    return isinstance(value, (QueryBuilder, _SetOperation))


def _qattr(query: Any, name: str, default: Any = None) -> Any:
    """Read a real query attribute without triggering Selectable.__getattr__."""
    return getattr(query, "__dict__", {}).get(name, default)


def _set_operation_parts(query: Any) -> list[Any] | None:
    from pypika.queries import _SetOperation

    if not isinstance(query, _SetOperation):
        return None
    parts = [query.base_query]
    parts.extend(part for _operation, part in query._set_operation)
    return parts


def column_lineage(
    query: Any,
    column: Any = None,
    *,
    max_depth: int | None = 5,
    depth: int | None = None,
    recursion_limit: int | None = None,
    max_cte_depth: int | None = None,
    max_term_depth: int = 100,
    case_sensitive: bool = False,
    strict: bool = False,
) -> LineageResult:
    """Trace the structured column lineage of ``query``.

    :param query: a ``QueryBuilder`` or a set-operation query node.
    :param column: an output alias/name, a ``Field``/``Term`` to trace, or
        ``None`` to analyze every output column.
    :param max_depth: maximum number of CTE/subquery expansions.  When the
        limit is reached the trace ends in an unknown source with
        ``reason='max_depth'`` and ``truncated=True``.
    :param max_term_depth: safety limit for deeply nested expressions.
    :param case_sensitive: keep identifier matching case-sensitive.
    :param strict: raise when a requested output column cannot be found
        instead of returning an unknown source.
    """
    if depth is not None:
        max_depth = depth
    if recursion_limit is not None:
        max_depth = recursion_limit
    if max_cte_depth is not None:
        max_depth = max_cte_depth
    if max_depth is None:
        max_depth = 1_000_000
    return _Analyzer(
        max_depth=max_depth,
        max_term_depth=max_term_depth,
        case_sensitive=case_sensitive,
        strict=strict,
    ).analyze(query, column)


def get_column_lineage(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def trace_column(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def analyze(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def trace(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def analyze_lineage(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def get_lineage(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def extract_lineage(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


def lineage(query: Any, column: Any = None, **kwargs: Any) -> LineageResult:
    """Alias for :func:`column_lineage`."""
    return column_lineage(query, column, **kwargs)


class ColumnLineage:
    """Reusable lineage analyzer for a query.

    ``trace()`` is read-only; constructing an analyzer does not alter the
    wrapped builder in any way.
    """

    def __init__(
        self,
        query: Any,
        *,
        max_depth: int = 5,
        max_term_depth: int = 100,
        case_sensitive: bool = False,
        strict: bool = False,
    ) -> None:
        if not _is_query_node(query):
            raise UnsupportedQueryError(
                "column lineage supports QueryBuilder and set-operation nodes, got %s" % type(query).__name__
            )
        self.query = query
        self.max_depth = max_depth
        self.max_term_depth = max_term_depth
        self.case_sensitive = case_sensitive
        self.strict = strict

    def trace(self, column: Any = None, **kwargs: Any) -> LineageResult:
        options = dict(
            max_depth=self.max_depth,
            max_term_depth=self.max_term_depth,
            case_sensitive=self.case_sensitive,
            strict=self.strict,
        )
        options.update(kwargs)
        return module_column_lineage(self.query, column, **options)

    def column(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    def for_column(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    def lineage(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    def get(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    def get_column_lineage(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    def __call__(self, column: Any = None, **kwargs: Any) -> LineageResult:
        return self.trace(column, **kwargs)

    @classmethod
    def from_query(cls, query: Any, **kwargs: Any) -> ColumnLineage:
        return cls(query, **kwargs)


# Avoid shadowing the module-level ``column_lineage`` function inside the
# class definition above.
module_column_lineage = column_lineage
ColumnLineageQuery = ColumnLineage
ColumnLineageAnalyzer = ColumnLineage
Lineage = ColumnLineage
QueryLineage = ColumnLineage
ColumnLineageResult = LineageResult
ColumnLineageSource = LineageSource
LineageTrace = LineageResult
