"""Conservative usage graph for named SQL identifiers.

This module is a structural, non-validating analysis layer. It uses the token
tree produced by sqlparse.parse and reports a classification only when the
syntactic role and scope chain are clear. Names that may be resolved
differently by a dialect or by unavailable schema metadata are reported as
unknown instead of being guessed.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import sqlparse
from sqlparse import sql
from sqlparse import tokens as T
from sqlparse.utils import remove_quotes

BACKTICK = chr(96)


class UsageKind(str, Enum):
    OUTPUT_DECLARATION = "output_declaration"
    INPUT_REFERENCE = "input_reference"
    OUTER_REFERENCE = "outer_reference"
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


_CLAUSE_KEYWORDS = {
    "SELECT": "select_list",
    "WITH": "cte",
    "FROM": "from",
    "WHERE": "where",
    "GROUP BY": "group_by",
    "HAVING": "having",
    "ORDER BY": "order_by",
    "LIMIT": "limit",
    "UNION": "set_operator",
    "UNION ALL": "set_operator",
    "EXCEPT": "set_operator",
    "INTERSECT": "set_operator",
    "RETURNING": "returning",
    "INTO": "into",
    "WINDOW": "window",
}

_CLAUSE_BOUNDARIES = {
    "FROM",
    "WHERE",
    "GROUP BY",
    "HAVING",
    "ORDER BY",
    "LIMIT",
    "UNION",
    "UNION ALL",
    "EXCEPT",
    "INTERSECT",
    "RETURNING",
    "INTO",
    "WINDOW",
}


@dataclass(frozen=True)
class SourcePosition:
    start: int
    end: int
    line: int
    column: int
    end_line: int
    end_column: int

    @property
    def lineno(self) -> int:
        return self.line

    @property
    def col_offset(self) -> int:
        return self.column - 1

    @property
    def end_lineno(self) -> int:
        return self.end_line

    @property
    def end_col_offset(self) -> int:
        return self.end_column

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line,
            "end_column": self.end_column,
            "lineno": self.lineno,
            "col_offset": self.col_offset,
            "end_lineno": self.end_lineno,
            "end_col_offset": self.end_col_offset,
        }


@dataclass(frozen=True)
class NamePart:
    name: str
    quoted: bool = False
    token: Any = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "quoted": self.quoted}


@dataclass
class RelationBinding:
    kind: str
    scope_id: str
    position: SourcePosition
    parts: list[NamePart] = field(default_factory=list)
    alias: NamePart | None = None
    query_scope_id: str | None = None

    @property
    def display_name(self) -> str | None:
        if self.alias is not None:
            return self.alias.name
        if self.parts:
            return self.parts[-1].name
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "scope_id": self.scope_id,
            "query_scope_id": self.query_scope_id,
            "name": self.display_name,
            "alias": self.alias.to_dict() if self.alias else None,
            "parts": [part.to_dict() for part in self.parts],
            "position": self.position.to_dict(),
        }


@dataclass
class OutputBinding:
    name: str
    quoted: bool
    scope_id: str
    item_index: int
    alias_style: str
    position: SourcePosition
    occurrence_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "quoted": self.quoted,
            "scope_id": self.scope_id,
            "item_index": self.item_index,
            "alias_style": self.alias_style,
            "occurrence_id": self.occurrence_id,
            "position": self.position.to_dict(),
        }


@dataclass
class UsageScope:
    id: str
    statement_index: int
    kind: str
    label: str
    path: str
    parent_id: str | None
    depth: int
    start: int
    end: int
    context: str | None = None
    correlation_allowed: bool | None = None
    relations: list[RelationBinding] = field(default_factory=list)
    ctes: list[RelationBinding] = field(default_factory=list)
    outputs: list[OutputBinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "statement_index": self.statement_index,
            "kind": self.kind,
            "label": self.label,
            "path": self.path,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "start": self.start,
            "end": self.end,
            "context": self.context,
            "correlation_allowed": self.correlation_allowed,
            "relations": [relation.to_dict() for relation in self.relations],
            "ctes": [cte.to_dict() for cte in self.ctes],
            "outputs": [output.to_dict() for output in self.outputs],
        }


@dataclass
class UsageOccurrence:
    id: str
    target: str
    name: str
    raw: str
    quoted: bool
    kind: UsageKind
    confidence: str
    position: SourcePosition
    scope_id: str
    visible_scope_ids: list[str]
    lexical_scope_ids: list[str]
    clause: str | None = None
    qualifier: str | None = None
    qualifier_quoted: bool | None = None
    identifier_position: SourcePosition | None = None
    resolved_scope_id: str | None = None
    resolved_relation: str | None = None
    resolution: str | None = None
    reason: str | None = None
    ambiguous: bool = False
    candidate_scope_ids: list[str] = field(default_factory=list)
    token: Any = field(default=None, compare=False, repr=False)

    @property
    def role(self) -> str:
        return self.kind.value

    @property
    def start_line(self) -> int:
        return self.position.line

    @property
    def start_column(self) -> int:
        return self.position.column

    @property
    def end_line(self) -> int:
        return self.position.end_line

    @property
    def end_column(self) -> int:
        return self.position.end_column

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "name": self.name,
            "raw": self.raw,
            "quoted": self.quoted,
            "kind": self.kind.value,
            "role": self.kind.value,
            "confidence": self.confidence,
            "position": self.position.to_dict(),
            "start": self.position.start,
            "end": self.position.end,
            "start_line": self.position.line,
            "start_column": self.position.column,
            "end_line": self.position.end_line,
            "end_column": self.position.end_column,
            "identifier_position": (
                self.identifier_position.to_dict()
                if self.identifier_position is not None
                else None
            ),
            "scope_id": self.scope_id,
            "visible_scope_ids": list(self.visible_scope_ids),
            "lexical_scope_ids": list(self.lexical_scope_ids),
            "clause": self.clause,
            "qualifier": self.qualifier,
            "qualifier_quoted": self.qualifier_quoted,
            "resolved_scope_id": self.resolved_scope_id,
            "resolved_relation": self.resolved_relation,
            "resolution": self.resolution,
            "reason": self.reason,
            "ambiguous": self.ambiguous,
            "candidate_scope_ids": list(self.candidate_scope_ids),
        }


@dataclass
class UsageGraph:
    sql: str
    target: str
    occurrences: list[UsageOccurrence]
    scopes: list[UsageScope]
    warnings: list[str] = field(default_factory=list)
    dialect: str | None = None

    @property
    def scope_map(self) -> dict[str, UsageScope]:
        return {scope.id: scope for scope in self.scopes}

    def by_kind(self, kind: UsageKind | str) -> list[UsageOccurrence]:
        wanted = kind.value if isinstance(kind, UsageKind) else kind
        return [item for item in self.occurrences if item.kind.value == wanted]

    def for_scope(self, scope_id: str) -> list[UsageOccurrence]:
        return [item for item in self.occurrences if item.scope_id == scope_id]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "dialect": self.dialect,
            "warnings": list(self.warnings),
            "scopes": [scope.to_dict() for scope in self.scopes],
            "occurrences": [item.to_dict() for item in self.occurrences],
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        import json

        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    newline = chr(10)
    for index, char in enumerate(text):
        if char == newline:
            starts.append(index + 1)
    return starts


def _unquote_identifier(value: str | None) -> str:
    if value is None:
        return ""
    if len(value) >= 2:
        if value[0] == '"' and value[-1] == '"':
            return value[1:-1].replace('""', '"')
        if value[0] == BACKTICK and value[-1] == BACKTICK:
            return value[1:-1].replace(BACKTICK * 2, BACKTICK)
        if value[0] == "[" and value[-1] == "]":
            return value[1:-1]
    return remove_quotes(value) or value


def _is_quoted_token(token: sql.Token) -> bool:
    if token.ttype == T.Literal.String.Symbol:
        return True
    value = token.value or ""
    return bool(value) and value[0] in ('"', BACKTICK, "[")


def _is_identifier_token(token: sql.Token) -> bool:
    if token.ttype in (T.Name, T.String.Symbol):
        return True
    return _is_quoted_token(token)


class _UsageGraphBuilder:
    def __init__(
        self,
        sql_text: str,
        target: str,
        case_sensitive: bool | None,
        dialect: str | None,
        ansi_quotes: bool | None,
    ) -> None:
        self.sql_text = sql_text
        self.target = _unquote_identifier(target)
        self.case_sensitive = case_sensitive
        self.dialect = dialect
        self.ansi_quotes = ansi_quotes
        self.line_starts = _line_starts(sql_text)
        self.positions: dict[sql.Token, tuple[int, int]] = {}
        self.scopes: list[UsageScope] = []
        self.occurrences: list[UsageOccurrence] = []
        self.warnings: list[str] = []
        self.scope_nodes: dict[str, sql.TokenList] = {}
        self.scope_id_by_node: dict[sql.TokenList, str] = {}
        self.scope_by_id: dict[str, UsageScope] = {}
        self.output_alias_by_token: dict[sql.Token, OutputBinding] = {}
        self.cte_name_by_token: dict[sql.Token, RelationBinding] = {}
        self.relation_token_by_token: dict[sql.Token, RelationBinding | None] = {}
        self._scope_sequence = 0
        self._occurrence_sequence = 0

    def build(self) -> UsageGraph:
        statements = tuple(sqlparse.parse(self.sql_text))
        base_offset = 0
        for statement_index, statement in enumerate(statements):
            statement_text = str(statement)
            self._index_statement(statement, base_offset)
            root_id = self._add_scope(
                node=statement,
                statement_index=statement_index,
                parent_id=None,
                depth=0,
                kind="statement",
                label=f"statement[{statement_index}]",
                start=base_offset,
                end=base_offset + len(statement_text),
                context="root",
                correlation_allowed=True,
            )

            statement_scopes = [self.scope_by_id[root_id]]
            subquery_index = 0
            for group in self._iter_groups(statement):
                if not (
                    isinstance(group, sql.Parenthesis)
                    and self._is_query_parenthesis(group)
                ):
                    continue
                parent_id = self._parent_scope_id(group, root_id)
                parent_scope = self.scope_by_id[parent_id]
                start, end = self._span(group)
                context = self._query_context(group, parent_scope, start)
                allowed = self._correlation_allowed(context, group, parent_scope, start)
                scope_id = self._add_scope(
                    node=group,
                    statement_index=statement_index,
                    parent_id=parent_id,
                    depth=parent_scope.depth + 1,
                    kind="subquery",
                    label=f"subquery[{statement_index}.{subquery_index}]",
                    start=start,
                    end=end,
                    context=context,
                    correlation_allowed=allowed,
                )
                subquery_index += 1
                statement_scopes.append(self.scope_by_id[scope_id])

            for scope in statement_scopes:
                self._collect_ctes(scope)
                self._collect_relations(scope)
                self._collect_outputs(scope)

            self._add_occurrences(statement)
            base_offset += len(statement_text)

        for scope in self.scopes:
            scope.path = self._build_path(scope)

        return UsageGraph(
            sql=self.sql_text,
            target=self.target,
            occurrences=self.occurrences,
            scopes=self.scopes,
            warnings=self.warnings,
            dialect=self.dialect,
        )

    def _index_statement(self, statement: sql.Statement, base: int) -> None:
        local_offset = 0
        for leaf in statement.flatten():
            start = base + local_offset
            self.positions[leaf] = (start, start + len(leaf.value))
            local_offset += len(leaf.value)

    def _add_scope(
        self,
        *,
        node: sql.TokenList,
        statement_index: int,
        parent_id: str | None,
        depth: int,
        kind: str,
        label: str,
        start: int,
        end: int,
        context: str | None,
        correlation_allowed: bool | None,
    ) -> str:
        scope_id = f"scope-{self._scope_sequence}"
        self._scope_sequence += 1
        scope = UsageScope(
            id=scope_id,
            statement_index=statement_index,
            kind=kind,
            label=label,
            path=label,
            parent_id=parent_id,
            depth=depth,
            start=start,
            end=end,
            context=context,
            correlation_allowed=correlation_allowed,
        )
        self.scopes.append(scope)
        self.scope_by_id[scope_id] = scope
        self.scope_nodes[scope_id] = node
        self.scope_id_by_node[node] = scope_id
        return scope_id

    @staticmethod
    def _iter_groups(node: sql.TokenList) -> Any:
        for child in node.tokens:
            if isinstance(child, sql.TokenList):
                yield child
                yield from _UsageGraphBuilder._iter_groups(child)

    def _position(self, token: sql.Token) -> SourcePosition:
        span = self.positions.get(token)
        if span is None:
            raise KeyError("token position was not indexed")
        return self._position_for_span(span[0], span[1])

    def _position_for_span(self, start: int, end: int) -> SourcePosition:
        line = bisect_right(self.line_starts, start)
        line_start = self.line_starts[line - 1]
        end_line = (
            bisect_right(self.line_starts, max(start, end - 1))
            if end > start
            else line
        )
        end_line_start = self.line_starts[end_line - 1]
        return SourcePosition(
            start=start,
            end=end,
            line=line,
            column=start - line_start + 1,
            end_line=end_line,
            end_column=end - end_line_start,
        )

    def _span(self, node: sql.TokenList) -> tuple[int, int]:
        leaves = list(node.flatten())
        first = self.positions[leaves[0]][0]
        last = self.positions[leaves[-1]][1]
        return first, last

    def _is_query_parenthesis(self, parenthesis: sql.Parenthesis) -> bool:
        for child in parenthesis.tokens:
            if child.is_whitespace or isinstance(child, sql.Comment):
                continue
            if not child.is_group and child.match(T.Punctuation, "("):
                continue
            if not child.is_group and child.match(T.Keyword.DML, "SELECT"):
                return True
            return bool(
                not child.is_group and child.match(T.Keyword.CTE, "WITH")
            )
        return False

    def _parent_scope_id(self, group: sql.TokenList, root_id: str) -> str:
        parent = group.parent
        while parent is not None:
            scope_id = self.scope_id_by_node.get(parent)
            if scope_id is not None:
                return scope_id
            parent = parent.parent
        return root_id

    def _query_context(
        self,
        group: sql.Parenthesis,
        parent_scope: UsageScope,
        group_start: int,
    ) -> str:
        ancestor = group.parent
        function_hint = False
        while ancestor is not None:
            if self.scope_id_by_node.get(ancestor) == parent_scope.id:
                break
            if isinstance(ancestor, sql.Where):
                return "where"
            if isinstance(ancestor, sql.Having):
                return "having"
            if isinstance(ancestor, sql.Case):
                return "case"
            if isinstance(ancestor, sql.Function):
                function_hint = True
            ancestor = ancestor.parent

        clause = self._clause_at_position(parent_scope, group_start)
        mapped = {
            "select_list": "select_expression" if function_hint else "select_list",
            "from": "from_clause",
            "where": "where",
            "group_by": "group_by",
            "having": "having",
            "order_by": "order_by",
            "limit": "limit",
            "cte": "cte_definition",
            "set_operator": "set_operator",
            "returning": "returning",
            "into": "into",
            "window": "window",
        }.get(clause, "unknown")
        return mapped

    def _correlation_allowed(
        self,
        context: str,
        group: sql.Parenthesis,
        parent_scope: UsageScope,
        group_start: int,
    ) -> bool | None:
        if context == "from_clause":
            return self._has_lateral(group, parent_scope, group_start)
        if context == "cte_definition":
            return False
        if context in {
            "select_list",
            "select_expression",
            "where",
            "having",
            "group_by",
            "order_by",
            "case",
            "join_on",
        }:
            return True
        return None

    def _has_lateral(
        self,
        group: sql.Parenthesis,
        parent_scope: UsageScope,
        group_start: int,
    ) -> bool:
        node = self.scope_nodes[parent_scope.id]
        for child in node.tokens:
            if child.is_whitespace:
                continue
            if not child.is_group:
                span = self.positions.get(child)
                if span is not None and span[0] >= group_start:
                    return False
                if child.match(T.Keyword, "LATERAL"):
                    return True
            elif self._span(child)[0] >= group_start:
                return False
        return False

    def _clause_at_position(
        self, scope: UsageScope, position: int
    ) -> str:
        node = self.scope_nodes[scope.id]
        boundaries: list[tuple[int, str]] = []
        for child in node.tokens:
            if child.is_whitespace:
                continue
            if isinstance(child, sql.Where):
                boundaries.append((self._span(child)[0], "where"))
            elif isinstance(child, sql.Having):
                boundaries.append((self._span(child)[0], "having"))
            elif not child.is_group and child.is_keyword:
                clause = _CLAUSE_KEYWORDS.get(child.normalized)
                if clause is not None:
                    boundaries.append((self.positions[child][0], clause))
        boundaries.sort()
        current = "prologue"
        for start, clause in boundaries:
            if position >= start:
                current = clause
            else:
                break
        return current

    def _clause_for_token(
        self, token: sql.Token, scope: UsageScope
    ) -> str | None:
        node = self.scope_nodes[scope.id]
        ancestor = token.parent
        while ancestor is not None and ancestor is not node:
            if isinstance(ancestor, sql.Where):
                return "where"
            if isinstance(ancestor, sql.Having):
                return "having"
            ancestor = ancestor.parent
        return self._clause_at_position(scope, self.positions[token][0])

    def _main_select_index(self, node: sql.TokenList) -> int | None:
        for index, child in enumerate(node.tokens):
            if not child.is_group and child.match(T.Keyword.DML, "SELECT"):
                return index
        return None

    def _collect_outputs(self, scope: UsageScope) -> None:
        node = self.scope_nodes[scope.id]
        select_index = self._main_select_index(node)
        if select_index is None:
            return

        end_index = len(node.tokens)
        for index in range(select_index + 1, len(node.tokens)):
            child = node.tokens[index]
            if isinstance(child, (sql.Where, sql.Having)):
                end_index = index
                break
            if (
                not child.is_group
                and child.is_keyword
                and child.normalized in _CLAUSE_BOUNDARIES
            ):
                end_index = index
                break

        items: list[sql.Token] = []
        for child in node.tokens[select_index + 1 : end_index]:
            if child.is_whitespace or isinstance(child, sql.Comment):
                continue
            if isinstance(child, sql.IdentifierList):
                items.extend(
                    item
                    for item in child.get_identifiers()
                    if not item.is_whitespace
                )
            else:
                items.append(child)

        for item_index, item in enumerate(items):
            if not isinstance(item, sql.Identifier):
                continue
            alias_token, style = self._find_alias_leaf(item)
            if alias_token is None:
                continue
            binding = OutputBinding(
                name=_unquote_identifier(alias_token.value),
                quoted=_is_quoted_token(alias_token),
                scope_id=scope.id,
                item_index=item_index,
                alias_style=style or "alias",
                position=self._position(alias_token),
            )
            scope.outputs.append(binding)
            self.output_alias_by_token[alias_token] = binding

    def _find_alias_leaf(
        self, identifier: sql.Identifier
    ) -> tuple[sql.Token | None, str | None]:
        as_index: int | None = None
        for index, child in enumerate(identifier.tokens):
            if not child.is_group and child.match(T.Keyword, "AS"):
                as_index = index
                break

        if as_index is not None:
            index = as_index + 1
            while (
                index < len(identifier.tokens)
                and identifier.tokens[index].is_whitespace
            ):
                index += 1
            if index < len(identifier.tokens):
                alias_child = identifier.tokens[index]
                if isinstance(alias_child, sql.Identifier):
                    leaf = self._primary_name_leaf(alias_child)
                    if leaf is not None:
                        return leaf, "as"
                elif _is_identifier_token(alias_child):
                    return alias_child, "as"
            return None, None

        significant = [
            (index, child)
            for index, child in enumerate(identifier.tokens)
            if not child.is_whitespace
        ]
        if len(significant) >= 2 and isinstance(significant[-1][1], sql.Identifier):
            alias_child = significant[-1][1]
            leaf = self._primary_name_leaf(alias_child)
            if leaf is not None:
                return leaf, "implicit"
        return None, None

    def _primary_name_leaf(self, group: sql.TokenList) -> sql.Token | None:
        if not group.is_group and _is_identifier_token(group):
            return group
        for leaf in group.flatten():
            if _is_identifier_token(leaf):
                return leaf
        return None

    def _collect_ctes(self, scope: UsageScope) -> None:
        node = self.scope_nodes[scope.id]
        with_index: int | None = None
        for index, child in enumerate(node.tokens):
            if not child.is_group and child.match(T.Keyword.CTE, "WITH"):
                with_index = index
                break
        if with_index is None:
            return
        select_index = self._main_select_index(node)
        end_index = select_index if select_index is not None else len(node.tokens)

        items: list[sql.Token] = []
        for child in node.tokens[with_index + 1 : end_index]:
            if child.is_whitespace or isinstance(child, sql.Comment):
                continue
            if isinstance(child, sql.IdentifierList):
                items.extend(
                    item
                    for item in child.get_identifiers()
                    if isinstance(item, sql.Identifier)
                )
            elif isinstance(child, sql.Identifier):
                items.append(child)

        for item in items:
            cte_name_token = next(
                (
                    child
                    for child in item.tokens
                    if not child.is_group and _is_identifier_token(child)
                ),
                None,
            )
            if cte_name_token is None:
                continue
            query_scope_id = None
            for group in self._iter_groups(item):
                if isinstance(group, sql.Parenthesis) and self._is_query_parenthesis(group):
                    query_scope_id = self.scope_id_by_node.get(group)
                    break
            part = self._name_part(cte_name_token)
            binding = RelationBinding(
                kind="cte",
                scope_id=scope.id,
                position=self._position(cte_name_token),
                parts=[part],
                alias=part,
                query_scope_id=query_scope_id,
            )
            scope.ctes.append(binding)
            self.cte_name_by_token[cte_name_token] = binding

    def _collect_relations(self, scope: UsageScope) -> None:
        node = self.scope_nodes[scope.id]
        from_index = None
        for index, child in enumerate(node.tokens):
            if not child.is_group and child.match(T.Keyword, "FROM"):
                from_index = index
                break
        if from_index is None:
            return

        end_index = len(node.tokens)
        for index in range(from_index + 1, len(node.tokens)):
            child = node.tokens[index]
            if isinstance(child, (sql.Where, sql.Having)):
                end_index = index
                break
            if (
                not child.is_group
                and child.is_keyword
                and child.normalized in _CLAUSE_BOUNDARIES
            ):
                end_index = index
                break

        for child in node.tokens[from_index + 1 : end_index]:
            if child.is_whitespace or isinstance(child, sql.Comment):
                continue
            if isinstance(child, sql.Identifier):
                self._add_relation(scope, child)
            elif isinstance(child, sql.IdentifierList):
                for item in child.get_identifiers():
                    if isinstance(item, sql.Identifier):
                        self._add_relation(scope, item)
                    elif isinstance(item, sql.Function):
                        self._add_function_relation(scope, item)
            elif isinstance(child, sql.Function):
                self._add_function_relation(scope, child)
            elif isinstance(child, sql.Parenthesis) and self._is_query_parenthesis(child):
                start, end = self._span(child)
                binding = RelationBinding(
                    kind="derived_table",
                    scope_id=scope.id,
                    position=self._position_for_span(start, end),
                    query_scope_id=self.scope_id_by_node.get(child),
                )
                scope.relations.append(binding)

    def _add_relation(self, scope: UsageScope, identifier: sql.Identifier) -> None:
        has_query = any(
            isinstance(group, sql.Parenthesis) and self._is_query_parenthesis(group)
            for group in self._iter_groups(identifier)
        )
        alias_token, _ = self._find_alias_leaf(identifier)
        parts: list[NamePart] = []
        if not has_query:
            for leaf in identifier.flatten():
                if alias_token is not None and leaf is alias_token:
                    break
                if leaf.is_keyword and leaf.normalized == "AS":
                    continue
                if _is_identifier_token(leaf):
                    parts.append(self._name_part(leaf))

        alias_part = self._name_part(alias_token) if alias_token is not None else None
        start, end = self._span(identifier)
        query_scope_id = None
        if has_query:
            for group in self._iter_groups(identifier):
                if isinstance(group, sql.Parenthesis) and self._is_query_parenthesis(group):
                    query_scope_id = self.scope_id_by_node.get(group)
                    break
        binding = RelationBinding(
            kind="derived_table" if has_query else "table",
            scope_id=scope.id,
            position=self._position_for_span(start, end),
            parts=parts,
            alias=alias_part,
            query_scope_id=query_scope_id,
        )
        scope.relations.append(binding)
        for part in parts:
            if part.token is not None:
                self.relation_token_by_token[part.token] = binding
        if alias_token is not None:
            self.relation_token_by_token[alias_token] = binding

    def _add_function_relation(
        self, scope: UsageScope, function: sql.Function
    ) -> None:
        name_token = self._primary_name_leaf(function)
        if name_token is None:
            return
        start, end = self._span(function)
        part = self._name_part(name_token)
        binding = RelationBinding(
            kind="table_function",
            scope_id=scope.id,
            position=self._position_for_span(start, end),
            parts=[part],
        )
        scope.relations.append(binding)
        self.relation_token_by_token[name_token] = binding

    def _name_part(self, token: sql.Token) -> NamePart:
        return NamePart(
            name=_unquote_identifier(token.value),
            quoted=_is_quoted_token(token),
            token=token,
        )

    def _add_occurrences(self, statement: sql.Statement) -> None:
        for token in statement.flatten():
            if not _is_identifier_token(token):
                continue
            name = _unquote_identifier(token.value)
            quoted = _is_quoted_token(token)
            if not self._name_matches_target(name, quoted):
                continue

            scope_id = self._scope_for_token(token)
            scope = self.scope_by_id[scope_id]
            position = self._position(token)
            visible_ids, lexical_ids = self._scope_chains(scope)
            clause = self._clause_for_token(token, scope)
            occurrence_id = f"occ-{self._occurrence_sequence}"
            self._occurrence_sequence += 1

            occurrence = UsageOccurrence(
                id=occurrence_id,
                target=self.target,
                name=name,
                raw=token.value,
                quoted=quoted,
                kind=UsageKind.UNKNOWN,
                confidence=Confidence.LOW.value,
                position=position,
                scope_id=scope_id,
                visible_scope_ids=visible_ids,
                lexical_scope_ids=lexical_ids,
                clause=clause,
                token=token,
            )

            output_binding = self.output_alias_by_token.get(token)
            if output_binding is not None:
                output_binding.occurrence_id = occurrence_id
                occurrence.kind = UsageKind.OUTPUT_DECLARATION
                occurrence.confidence = Confidence.HIGH.value
                occurrence.resolution = "select_output_alias"
                occurrence.resolved_scope_id = scope_id
                self.occurrences.append(occurrence)
                continue

            if token in self.cte_name_by_token:
                occurrence.kind = UsageKind.UNKNOWN
                occurrence.confidence = Confidence.HIGH.value
                occurrence.resolution = "cte_name_declaration"
                occurrence.reason = (
                    "The matched name declares a CTE relation; it is not a column use."
                )
                self.occurrences.append(occurrence)
                continue

            if token in self.relation_token_by_token:
                occurrence.kind = UsageKind.UNKNOWN
                occurrence.confidence = Confidence.HIGH.value
                occurrence.resolution = "relation_name"
                occurrence.reason = (
                    "The matched name is a table, relation, or relation alias rather than a column reference."
                )
                self.occurrences.append(occurrence)
                continue

            if self._is_function_name(token):
                occurrence.kind = UsageKind.UNKNOWN
                occurrence.confidence = Confidence.HIGH.value
                occurrence.resolution = "function_name"
                occurrence.reason = "The matched identifier is a function name."
                self.occurrences.append(occurrence)
                continue

            qualifier = self._qualifier_part(token)
            if qualifier is not None:
                self._classify_qualified(occurrence, scope, qualifier)
            else:
                self._classify_unqualified(occurrence, scope, token)

            if (
                quoted
                and self.dialect is not None
                and self.dialect.replace("-", "_") == "mysql"
                and self.ansi_quotes is False
            ):
                occurrence.kind = UsageKind.UNKNOWN
                occurrence.confidence = Confidence.LOW.value
                occurrence.reason = (
                    "In MySQL without ANSI_QUOTES, a double-quoted name may be a string literal."
                )

            self.occurrences.append(occurrence)

    def _classify_qualified(
        self,
        occurrence: UsageOccurrence,
        scope: UsageScope,
        qualifier: NamePart,
    ) -> None:
        occurrence.qualifier = qualifier.name
        occurrence.qualifier_quoted = qualifier.quoted
        qualifier_token = qualifier.token
        if qualifier_token is not None:
            occurrence.identifier_position = self._position_for_span(
                self.positions[qualifier_token][0], occurrence.position.end
            )

        local = self._resolve_relation(scope, qualifier)
        if local is not None:
            occurrence.kind = UsageKind.INPUT_REFERENCE
            occurrence.confidence = Confidence.HIGH.value
            occurrence.resolution = "qualified_local_relation"
            occurrence.resolved_scope_id = scope.id
            occurrence.resolved_relation = local.display_name
            return

        for scope_id in occurrence.visible_scope_ids[1:]:
            ancestor = self.scope_by_id[scope_id]
            outer = self._resolve_relation(ancestor, qualifier)
            if outer is not None:
                occurrence.kind = UsageKind.OUTER_REFERENCE
                occurrence.confidence = Confidence.HIGH.value
                occurrence.resolution = "qualified_correlated_reference"
                occurrence.resolved_scope_id = ancestor.id
                occurrence.resolved_relation = outer.display_name
                return

        lexical_candidates: list[str] = []
        for scope_id in occurrence.lexical_scope_ids[1:]:
            ancestor = self.scope_by_id[scope_id]
            candidate = self._resolve_relation(ancestor, qualifier)
            if candidate is not None:
                lexical_candidates.append(ancestor.id)

        occurrence.candidate_scope_ids = lexical_candidates
        if lexical_candidates and scope.correlation_allowed is False:
            occurrence.kind = UsageKind.UNKNOWN
            occurrence.confidence = Confidence.LOW.value
            occurrence.resolution = "blocked_outer_correlation"
            occurrence.reason = (
                "The qualifier matches an enclosing scope, but this subquery context "
                "cannot correlate to it without dialect-specific LATERAL support."
            )
        elif lexical_candidates and scope.correlation_allowed is None:
            occurrence.kind = UsageKind.UNKNOWN
            occurrence.confidence = Confidence.MEDIUM.value
            occurrence.resolution = "ambiguous_correlation_context"
            occurrence.reason = (
                "The enclosing scope is a possible correlation target, but the clause context is not unambiguous."
            )
        else:
            occurrence.kind = UsageKind.UNKNOWN
            occurrence.confidence = Confidence.LOW.value
            occurrence.resolution = "unresolved_qualifier"
            occurrence.reason = (
                "The qualifier does not match a relation collected from the parsed FROM/JOIN clauses."
            )

    def _classify_unqualified(
        self,
        occurrence: UsageOccurrence,
        scope: UsageScope,
        token: sql.Token,
    ) -> None:
        output_candidate = self._matching_output_alias(scope, token)
        if output_candidate is not None:
            occurrence.kind = UsageKind.UNKNOWN
            occurrence.confidence = Confidence.MEDIUM.value
            occurrence.resolution = "output_alias_or_input_column"
            occurrence.reason = (
                "The name matches a SELECT output alias visible in this clause; "
                "dialect-specific alias visibility prevents a conservative column role."
            )
            occurrence.candidate_scope_ids = [scope.id]
            return

        if scope.relations:
            occurrence.kind = UsageKind.INPUT_REFERENCE
            occurrence.confidence = (
                Confidence.MEDIUM.value
                if len(scope.relations) > 1
                else Confidence.HIGH.value
            )
            occurrence.resolution = "unqualified_local_column"
            occurrence.resolved_scope_id = scope.id
            occurrence.ambiguous = len(scope.relations) > 1
            if occurrence.ambiguous:
                occurrence.reason = (
                    "An unqualified column may match columns in more than one local relation; "
                    "the occurrence is still a local input reference."
                )
            return

        for scope_id in occurrence.visible_scope_ids[1:]:
            ancestor = self.scope_by_id[scope_id]
            if ancestor.relations or ancestor.ctes:
                occurrence.kind = UsageKind.OUTER_REFERENCE
                occurrence.confidence = Confidence.MEDIUM.value
                occurrence.resolution = "unqualified_outer_correlation_candidate"
                occurrence.resolved_scope_id = ancestor.id
                occurrence.resolved_relation = (
                    ancestor.relations[0].display_name
                    if ancestor.relations
                    else ancestor.ctes[0].display_name
                )
                occurrence.reason = (
                    "The current scope has no local FROM relation; the name may correlate outward."
                )
                return

        occurrence.kind = UsageKind.UNKNOWN
        occurrence.confidence = Confidence.LOW.value
        occurrence.resolution = "unresolved_unqualified_name"
        occurrence.reason = "No local or correlation-visible relation binding was collected."

    def _matching_output_alias(
        self, scope: UsageScope, token: sql.Token
    ) -> OutputBinding | None:
        token_start = self.positions[token][0]
        clause = self._clause_for_token(token, scope)
        for output in scope.outputs:
            if output.position.start >= token_start:
                continue
            if not self._name_matches_target(output.name, output.quoted):
                continue
            if clause in {"order_by", "group_by", "having"}:
                return output
        return None

    def _resolve_relation(
        self, scope: UsageScope, qualifier: NamePart
    ) -> RelationBinding | None:
        for relation in [*scope.relations, *scope.ctes]:
            candidates = [*relation.parts]
            if relation.alias is not None:
                candidates.append(relation.alias)
            for candidate in candidates:
                if self._parts_match(qualifier, candidate):
                    return relation
        return None

    def _scope_chains(
        self, scope: UsageScope
    ) -> tuple[list[str], list[str]]:
        lexical = [scope.id]
        visible = [scope.id]
        current = scope
        while current.parent_id is not None:
            parent = self.scope_by_id[current.parent_id]
            lexical.append(parent.id)
            if current.correlation_allowed is not True:
                break
            visible.append(parent.id)
            current = parent
        return visible, lexical

    def _scope_for_token(self, token: sql.Token) -> str:
        parent = token.parent
        while parent is not None:
            scope_id = self.scope_id_by_node.get(parent)
            if scope_id is not None:
                return scope_id
            parent = parent.parent
        return self.scopes[0].id

    def _qualifier_part(self, token: sql.Token) -> NamePart | None:
        identifier = token.parent
        while identifier is not None and not isinstance(identifier, sql.Identifier):
            identifier = identifier.parent
        if not isinstance(identifier, sql.Identifier):
            return None
        leaves = list(identifier.flatten())
        try:
            index = next(i for i, leaf in enumerate(leaves) if leaf is token)
        except StopIteration:
            return None

        previous = index - 1
        while previous >= 0 and leaves[previous].is_whitespace:
            previous -= 1
        if previous < 0 or not leaves[previous].match(T.Punctuation, "."):
            return None

        qualifier_index = previous - 1
        while qualifier_index >= 0 and leaves[qualifier_index].is_whitespace:
            qualifier_index -= 1
        if qualifier_index < 0 or not _is_identifier_token(leaves[qualifier_index]):
            return None
        return self._name_part(leaves[qualifier_index])

    def _is_function_name(self, token: sql.Token) -> bool:
        parent = token.parent
        if not isinstance(parent, sql.Identifier):
            return False
        function = parent.parent
        return (
            isinstance(function, sql.Function)
            and bool(parent.tokens)
            and parent.tokens[0] is token
        )

    def _name_matches_target(self, name: str, quoted: bool) -> bool:
        if self.case_sensitive is True:
            return name == self.target
        if self.case_sensitive is False:
            return name.casefold() == self.target.casefold()
        if quoted:
            return name == self.target
        return name.casefold() == self.target.casefold()

    def _parts_match(self, actual: NamePart, expected: NamePart) -> bool:
        if self.case_sensitive is True:
            return actual.name == expected.name
        if self.case_sensitive is False:
            return actual.name.casefold() == expected.name.casefold()
        actual_key = actual.name if actual.quoted else actual.name.casefold()
        expected_key = expected.name if expected.quoted else expected.name.casefold()
        return actual_key == expected_key

    def _build_path(self, scope: UsageScope) -> str:
        labels = [scope.label]
        parent_id = scope.parent_id
        while parent_id is not None:
            parent = self.scope_by_id.get(parent_id)
            if parent is None:
                break
            labels.append(parent.label)
            parent_id = parent.parent_id
        return " / ".join(reversed(labels))


def analyze_usage(
    sql_text: str,
    target: str = "amount",
    *,
    case_sensitive: bool | None = None,
    dialect: str | None = None,
    ansi_quotes: bool | None = None,
) -> UsageGraph:
    """Build a conservative usage graph for target in sql_text."""
    if not isinstance(sql_text, str):
        raise TypeError("sql_text must be a string")
    if not target:
        raise ValueError("target must be a non-empty identifier name")
    return _UsageGraphBuilder(
        sql_text, target, case_sensitive, dialect, ansi_quotes
    ).build()


build_usage_graph = analyze_usage
usage_graph = analyze_usage


analyze_amount_usage = analyze_usage


__all__ = [
    "Confidence",
    "NamePart",
    "OutputBinding",
    "RelationBinding",
    "SourcePosition",
    "UsageGraph",
    "UsageKind",
    "UsageOccurrence",
    "UsageScope",
    "analyze_amount_usage",
    "analyze_usage",
    "build_usage_graph",
    "usage_graph",
]
