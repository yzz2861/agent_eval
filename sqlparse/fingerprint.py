"""Conservative expression fingerprints for sqlparse.

This module turns a local SQL expression into a deterministic shape tree and
a SHA-256 fingerprint.  It is intended for grouping nearly identical
statistical expressions before choosing a cache strategy.

The normalization is deliberately narrow:

* equality-style comparison operators ('=', '<>', and '!=') may have
  their two operands exchanged;
* unparenthesized AND conjuncts are treated as an unordered set;
* parentheses, NOT, NULL, literals, operators and function
  argument order remain part of the fingerprint.

String literals, numeric spellings and unknown operators are never inferred
to be equal.  Column names may be aligned explicitly through aliases.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import sqlparse
from sqlparse import tokens as T
from sqlparse.sql import Token

FINGERPRINT_VERSION = "sqlparse-expression-fingerprint/v1"

# Only operators whose written form is itself symmetric are reordered.
# Ordered comparisons such as '>' and '<' keep their operand positions.
COMMUTATIVE_COMPARISON_OPS = frozenset({"=", "<>", "!="})

AliasInput = Mapping[str, str] | Iterable[tuple[str, str]] | None


class FingerprintError(ValueError):
    """Base class for expression fingerprint errors."""


class ExpressionParseError(FingerprintError):
    """Raised when an expression contains an unsupported shape."""


@dataclass(frozen=True)
class SourceSpan:
    """Character span of a source token in the original expression."""

    start: int | None = None
    end: int | None = None


@dataclass
class ExprNode:
    """Normalizable expression tree node with optional source provenance."""

    kind: str
    label: str = ""
    children: list[ExprNode] = field(default_factory=list)
    source: Token | None = None
    end_source: Token | None = None
    commutative: bool = False
    modifiers: tuple[str, ...] = ()
    modifier_sources: tuple[Token, ...] = ()
    modifier_spans: tuple[SourceSpan, ...] = ()
    span: SourceSpan = field(default_factory=SourceSpan)


@dataclass(frozen=True)
class ExpressionFingerprint:
    """A stable fingerprint and its canonical shape."""

    digest: str
    canonical: str
    shape: str
    root: ExprNode
    version: str = FINGERPRINT_VERSION


@dataclass(frozen=True)
class ExpressionDifference:
    """The first structural difference between two expression trees."""

    reason: str
    message: str
    path: tuple[Any, ...]
    left: ExprNode | None
    right: ExprNode | None
    left_token: Token | None
    right_token: Token | None
    left_span: SourceSpan | None
    right_span: SourceSpan | None

    def render(self) -> str:
        """Return a compact, human-readable description of the difference."""
        lines = [f"{self.reason}: {self.message}"]
        if self.left_token is not None:
            lines.append(
                f"  left node: {self.left_token.value!r} "
                f"({self.left_token.ttype})"
            )
        if self.right_token is not None:
            lines.append(
                f"  right node: {self.right_token.value!r} "
                f"({self.right_token.ttype})"
            )
        if self.path:
            lines.append("  path: " + ".".join(str(part) for part in self.path))
        return "\n".join(lines)


@dataclass(frozen=True)
class ExpressionComparison:
    """Result of comparing two expressions under one alias mapping."""

    equivalent: bool
    left: ExpressionFingerprint
    right: ExpressionFingerprint
    difference: ExpressionDifference | None


@dataclass(frozen=True)
class _AliasResolver:
    mapping: Mapping[str, str]

    def resolve(self, name: str) -> str:
        current = name
        seen: set[str] = set()
        while current in self.mapping and current not in seen:
            seen.add(current)
            current = self.mapping[current]
        return current


def _coerce_aliases(aliases: AliasInput) -> _AliasResolver:
    if aliases is None:
        return _AliasResolver({})
    if isinstance(aliases, Mapping):
        mapping = {str(key): str(value) for key, value in aliases.items()}
        return _AliasResolver(mapping)

    mapping: dict[str, str] = {}
    for pair in aliases:
        if not isinstance(pair, tuple | list) or len(pair) != 2:
            raise TypeError(
                "aliases must be a mapping or an iterable of "
                "(name, canonical) pairs"
            )
        mapping[str(pair[0])] = str(pair[1])
    return _AliasResolver(mapping)


def _normalize_operator_text(value: str) -> str:
    return " ".join(value.upper().split())


def _statement_from_expression(expression: str | Token) -> Token:
    if isinstance(expression, Token):
        return expression
    if isinstance(expression, str):
        statements = sqlparse.parse(expression)
        if not statements:
            raise ExpressionParseError("expression did not parse to a statement")
        return statements[0]
    raise TypeError("expression must be a SQL string or a sqlparse token list")


def _tokens_from_expression(
    expression: str | Token,
) -> tuple[list[Token], dict[int, SourceSpan]]:
    statement = _statement_from_expression(expression)
    leaves = list(statement.flatten())
    spans: dict[int, SourceSpan] = {}
    offset = 0
    for token in leaves:
        spans[id(token)] = SourceSpan(offset, offset + len(token.value))
        offset += len(token.value)

    tokens: list[Token] = []
    for token in leaves:
        if token.is_whitespace or token.ttype in T.Comment:
            continue
        if token.ttype is T.Punctuation and token.value == ";":
            continue
        tokens.append(token)
    return tokens, spans


class _ExpressionParser:
    """Recursive-descent parser over sqlparse's significant leaf tokens."""

    def __init__(
        self,
        tokens: list[Token],
        aliases: _AliasResolver,
        spans: Mapping[int, SourceSpan],
    ) -> None:
        self.tokens = tokens
        self.aliases = aliases
        self.spans = spans
        self.pos = 0

    def parse(self) -> ExprNode:
        root = self.parse_expression()
        if self.pos != len(self.tokens):
            leftover = self.tokens[self.pos]
            raise ExpressionParseError(
                f"unexpected token {leftover.value!r} "
                f"({leftover.ttype}) near position {self.pos}"
            )
        return root

    def parse_expression(self) -> ExprNode:
        return self._parse_or()

    def _peek(self, offset: int = 0) -> Token | None:
        index = self.pos + offset
        if 0 <= index < len(self.tokens):
            return self.tokens[index]
        return None

    def _take(self) -> Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _span(self, token: Token | None) -> SourceSpan:
        if token is None:
            return SourceSpan()
        return self.spans.get(id(token), SourceSpan())

    def _node(
        self,
        kind: str,
        label: str = "",
        *,
        source: Token | None = None,
        end_source: Token | None = None,
        children: Iterable[ExprNode] | None = None,
        commutative: bool = False,
        modifiers: tuple[str, ...] = (),
        modifier_sources: tuple[Token, ...] = (),
        modifier_spans: tuple[SourceSpan, ...] = (),
    ) -> ExprNode:
        return ExprNode(
            kind=kind,
            label=label,
            children=list(children or []),
            source=source,
            end_source=end_source,
            commutative=commutative,
            modifiers=modifiers,
            modifier_sources=modifier_sources,
            modifier_spans=modifier_spans,
            span=self._span(source),
        )

    @staticmethod
    def _is_keyword(token: Token | None, *values: str) -> bool:
        if token is None or token.ttype not in T.Keyword:
            return False
        if not values:
            return True
        return token.normalized in {value.upper() for value in values}

    @staticmethod
    def _is_punctuation(token: Token | None, value: str) -> bool:
        return (
            token is not None
            and token.ttype is T.Punctuation
            and token.value == value
        )

    @staticmethod
    def _is_operator(token: Token | None) -> bool:
        return token is not None and token.ttype in T.Operator

    @staticmethod
    def _is_name(token: Token | None) -> bool:
        return (
            token is not None
            and token.ttype in T.Name
            and token.ttype not in T.Name.Placeholder
        )

    def _expect_punctuation(self, value: str) -> Token:
        token = self._peek()
        if not self._is_punctuation(token, value):
            actual = None if token is None else token.value
            raise ExpressionParseError(f"expected {value!r}, found {actual!r}")
        return self._take()

    def _expect_keyword(self, *values: str) -> Token:
        token = self._peek()
        if not self._is_keyword(token, *values):
            actual = None if token is None else token.value
            raise ExpressionParseError(
                f"expected keyword {values!r}, found {actual!r}"
            )
        return self._take()

    def _parse_or(self) -> ExprNode:
        left = self._parse_and()
        while self._is_keyword(self._peek(), "OR"):
            operator = self._take()
            right = self._parse_and()
            left = self._node(
                "logical",
                "OR",
                source=operator,
                end_source=operator,
                children=[left, right],
            )
        return left

    def _parse_and(self) -> ExprNode:
        left = self._parse_not()
        while self._is_keyword(self._peek(), "AND"):
            operator = self._take()
            right = self._parse_not()
            if left.kind == "logical" and left.label == "AND":
                left.children.append(right)
                left.end_source = operator
            else:
                left = self._node(
                    "logical",
                    "AND",
                    source=operator,
                    end_source=operator,
                    children=[left, right],
                    commutative=True,
                )
        return left

    def _parse_not(self) -> ExprNode:
        token = self._peek()
        if self._is_keyword(token, "NOT"):
            not_token = self._take()
            operand = self._parse_not()
            return self._node(
                "not",
                "NOT",
                source=not_token,
                end_source=operand.end_source,
                children=[operand],
            )
        return self._parse_comparison()

    def _parse_comparison(self) -> ExprNode:
        left = self._parse_additive()

        while True:
            token = self._peek()
            if token is None:
                break

            if self._is_keyword(token, "IS"):
                left = self._parse_is_predicate(left)
                continue

            if self._is_keyword(token, "NOT") and self._is_keyword(
                self._peek(1), "IN"
            ):
                not_token = self._take()
                in_token = self._take()
                right = self._parse_additive()
                left = self._node(
                    "in",
                    "NOT IN",
                    source=not_token,
                    end_source=in_token,
                    children=[left, right],
                )
                continue

            if self._is_keyword(token, "NOT") and self._is_keyword(
                self._peek(1), "BETWEEN"
            ):
                not_token = self._take()
                between_token = self._take()
                low = self._parse_additive()
                self._expect_keyword("AND")
                high = self._parse_additive()
                left = self._node(
                    "between",
                    "NOT BETWEEN",
                    source=not_token,
                    end_source=high.end_source or between_token,
                    children=[left, low, high],
                )
                continue

            if self._is_keyword(token, "IN"):
                in_token = self._take()
                right = self._parse_additive()
                left = self._node(
                    "in",
                    "IN",
                    source=in_token,
                    end_source=right.source or in_token,
                    children=[left, right],
                )
                continue

            if self._is_keyword(token, "BETWEEN"):
                between_token = self._take()
                low = self._parse_additive()
                self._expect_keyword("AND")
                high = self._parse_additive()
                left = self._node(
                    "between",
                    "BETWEEN",
                    source=between_token,
                    end_source=high.end_source or high.source or between_token,
                    children=[left, low, high],
                )
                continue

            if self._is_keyword(token, "AS", "FROM"):
                keyword = self._take()
                right = self._parse_additive()
                left = self._node(
                    "predicate",
                    keyword.normalized,
                    source=keyword,
                    end_source=right.source or keyword,
                    children=[left, right],
                )
                continue

            if self._is_operator(token):
                operator = self._take()
                label = _normalize_operator_text(operator.value)
                right = self._parse_additive()
                left = self._node(
                    "binary",
                    label,
                    source=operator,
                    end_source=right.source or operator,
                    children=[left, right],
                    commutative=label in COMMUTATIVE_COMPARISON_OPS,
                )
                continue

            break

        return left

    def _parse_is_predicate(self, left: ExprNode) -> ExprNode:
        is_token = self._take()
        following = self._peek()

        if self._is_keyword(following) and _normalize_operator_text(
            following.value
        ) == "NOT NULL":
            null_token = self._take()
            return self._node(
                "is_null",
                "NULL",
                source=is_token,
                end_source=null_token,
                children=[left],
                modifiers=("NOT",),
                modifier_sources=(null_token,),
                modifier_spans=(self._span(null_token),),
            )

        if self._is_keyword(following, "NULL"):
            null_token = self._take()
            return self._node(
                "is_null",
                "NULL",
                source=is_token,
                end_source=null_token,
                children=[left],
            )

        right = self._parse_not()
        return self._node(
            "predicate",
            "IS",
            source=is_token,
            end_source=right.end_source or right.source or is_token,
            children=[left, right],
        )

    def _parse_additive(self) -> ExprNode:
        left = self._parse_multiplicative()
        while True:
            token = self._peek()
            label = _normalize_operator_text(token.value) if token is not None else ""
            if self._is_operator(token) and label in {"+", "-"}:
                operator = self._take()
                right = self._parse_multiplicative()
                left = self._node(
                    "binary",
                    label,
                    source=operator,
                    end_source=right.source or operator,
                    children=[left, right],
                )
            else:
                return left

    def _parse_multiplicative(self) -> ExprNode:
        left = self._parse_unary()
        while True:
            token = self._peek()
            label = _normalize_operator_text(token.value) if token is not None else ""
            is_star = (
                token is not None
                and token.ttype is T.Wildcard
                and token.value == "*"
            )
            if (self._is_operator(token) and label in {"*", "/", "%"}) or is_star:
                operator = self._take()
                right = self._parse_unary()
                operator_label = "*" if label == "*" else label
                left = self._node(
                    "binary",
                    operator_label,
                    source=operator,
                    end_source=right.source or operator,
                    children=[left, right],
                )
            else:
                return left

    def _parse_unary(self) -> ExprNode:
        token = self._peek()
        label = _normalize_operator_text(token.value) if token is not None else ""
        if self._is_operator(token) and label in {"+", "-"}:
            operator = self._take()
            operand = self._parse_unary()
            return self._node(
                "unary",
                label,
                source=operator,
                end_source=operand.end_source or operator,
                children=[operand],
            )
        return self._parse_primary()

    def _parse_primary(self) -> ExprNode:
        token = self._peek()
        if token is None:
            raise ExpressionParseError("unexpected end of expression")

        if self._is_punctuation(token, "("):
            return self._parse_parenthesized()

        if self._is_keyword(token, "CASE"):
            return self._parse_case()

        if self._is_name(token) or (
            self._is_keyword(token) and self._is_punctuation(self._peek(1), "(")
        ):
            callee = self._parse_qualified_name()
            if self._is_punctuation(self._peek(), "("):
                return self._parse_function_call(callee)
            return callee

        token = self._take()
        if token.ttype in T.Literal.String.Single:
            return self._node("string", token.value, source=token)
        if token.ttype in T.Literal.String.Symbol:
            return self._node(
                "column",
                self.aliases.resolve(token.value),
                source=token,
            )
        if token.ttype in T.Literal.String:
            return self._node("string", token.value, source=token)
        if token.ttype in T.Literal.Number:
            return self._node("number", token.value, source=token)
        if token.ttype in T.Name.Placeholder:
            return self._node("parameter", token.value, source=token)
        if token.ttype is T.Wildcard:
            return self._node("wildcard", token.value, source=token)
        if self._is_keyword(token):
            normalized = token.normalized
            if normalized == "NULL":
                return self._node("null", "NULL", source=token)
            if normalized in {"TRUE", "FALSE"}:
                return self._node("boolean", normalized, source=token)
            # sqlparse classifies some dialect words (for example UID) as
            # keywords even when they are used as column references.  In an
            # expression-primary position they are identifier leaves.
            return self._node(
                "column",
                self.aliases.resolve(token.value),
                source=token,
            )

        return self._node("token", token.value, source=token)

    def _parse_qualified_name(self) -> ExprNode:
        first = self._take()
        pieces = [first.value]
        end = first
        while self._is_punctuation(self._peek(), "."):
            self._take()
            part = self._peek()
            if part is None:
                raise ExpressionParseError("expected column name after '.'")
            self._take()
            pieces.extend((".", part.value))
            end = part
        raw_name = "".join(pieces)
        return self._node(
            "column",
            self.aliases.resolve(raw_name),
            source=first,
            end_source=end,
        )

    def _parse_function_call(self, callee: ExprNode) -> ExprNode:
        open_token = self._take()  # Consume '('.
        modifiers: list[str] = []
        modifier_sources: list[Token] = []
        modifier_spans: list[SourceSpan] = []
        arguments: list[ExprNode] = []

        if self._is_punctuation(self._peek(), ")"):
            close_token = self._take()
            return self._node(
                "function",
                callee.label,
                source=callee.source or open_token,
                end_source=close_token,
                children=arguments,
            )

        while True:
            modifier = self._consume_function_modifier()
            if modifier is not None:
                modifiers.append(modifier)
                modifier_sources.append(self.tokens[self.pos - 1])
                modifier_spans.append(self._span(self.tokens[self.pos - 1]))

            arguments.append(self.parse_expression())
            if self._is_punctuation(self._peek(), ","):
                self._take()
                continue
            break

        close_token = self._expect_punctuation(")")
        return self._node(
            "function",
            callee.label,
            source=callee.source or open_token,
            end_source=close_token,
            children=arguments,
            modifiers=tuple(modifiers),
            modifier_sources=tuple(modifier_sources),
            modifier_spans=tuple(modifier_spans),
        )

    def _consume_function_modifier(self) -> str | None:
        token = self._peek()
        if self._is_keyword(token, "DISTINCT", "ALL"):
            return self._take().normalized
        return None

    def _parse_parenthesized(self) -> ExprNode:
        open_token = self._take()
        children: list[ExprNode] = []

        if self._is_punctuation(self._peek(), ")"):
            close_token = self._take()
            return self._node(
                "paren",
                "",
                source=open_token,
                end_source=close_token,
                children=children,
            )

        children.append(self.parse_expression())
        while self._is_punctuation(self._peek(), ","):
            self._take()
            children.append(self.parse_expression())

        close_token = self._expect_punctuation(")")
        return self._node(
            "paren",
            "",
            source=open_token,
            end_source=close_token,
            children=children,
        )

    def _parse_case(self) -> ExprNode:
        case_token = self._take()
        case_node = self._node("case", "CASE", source=case_token)

        if not self._is_keyword(self._peek(), "WHEN"):
            operand = self.parse_expression()
            case_node.children.append(
                self._node("case_operand", "", children=[operand])
            )

        while self._is_keyword(self._peek(), "WHEN"):
            when_token = self._take()
            condition = self.parse_expression()
            then_token = self._expect_keyword("THEN")
            result = self.parse_expression()
            case_node.children.append(
                self._node(
                    "case_when",
                    "WHEN",
                    source=when_token,
                    end_source=then_token,
                    children=[condition, result],
                )
            )

        if self._is_keyword(self._peek(), "ELSE"):
            else_token = self._take()
            else_value = self.parse_expression()
            case_node.children.append(
                self._node(
                    "case_else",
                    "ELSE",
                    source=else_token,
                    end_source=else_value.end_source or else_token,
                    children=[else_value],
                )
            )

        end_token = self._peek()
        if (
            not self._is_keyword(end_token)
            or end_token.normalized.split()[0] != "END"
        ):
            raise ExpressionParseError("CASE expression is missing END")
        self._take()
        case_node.end_source = end_token
        return case_node


def _canonical_data(node: ExprNode) -> list[Any]:
    children = [_canonical_data(child) for child in node.children]
    if node.commutative:
        children.sort(
            key=lambda child: json.dumps(
                child, ensure_ascii=False, separators=(",", ":")
            )
        )
    return [node.kind, node.label, list(node.modifiers), children]


def _canonical_json(node: ExprNode) -> str:
    return json.dumps(
        _canonical_data(node), ensure_ascii=False, separators=(",", ":")
    )


def _render_shape(data: list[Any]) -> str:
    kind, label, modifiers, children = data
    modifier_text = " ".join(modifiers)
    modifier_prefix = f"{modifier_text} " if modifier_text else ""

    if kind == "column":
        return f"col:{label}"
    if kind == "string":
        return f"string:{label}"
    if kind == "number":
        return f"number:{label}"
    if kind == "null":
        return "NULL"
    if kind == "boolean":
        return label
    if kind == "parameter":
        return f"param:{label}"
    if kind == "wildcard":
        return "*"
    if kind == "unary":
        return f"{label}({_render_shape(children[0])})"
    if kind == "not":
        return f"NOT({_render_shape(children[0])})"
    if kind == "binary":
        return (
            f"({label} {_render_shape(children[0])} "
            f"{_render_shape(children[1])})"
        )
    if kind == "logical":
        return f"{label}({', '.join(_render_shape(child) for child in children)})"
    if kind == "function":
        args = ", ".join(_render_shape(child) for child in children)
        return f"{label}({modifier_prefix}{args})"
    if kind == "paren":
        return "(" + ", ".join(_render_shape(child) for child in children) + ")"
    if kind == "is_null":
        null_label = "IS NOT NULL" if modifiers else "IS NULL"
        return f"({_render_shape(children[0])} {null_label})"
    if kind == "case_when":
        return (
            f"WHEN {_render_shape(children[0])} "
            f"THEN {_render_shape(children[1])}"
        )
    if kind == "case_else":
        return f"ELSE {_render_shape(children[0])}"
    if kind == "case_operand":
        return _render_shape(children[0])

    rendered_children = ", ".join(_render_shape(child) for child in children)
    if label:
        return f"{kind}:{label}({modifier_prefix}{rendered_children})"
    return f"{kind}({modifier_prefix}{rendered_children})"


def canonicalize_expression(
    expression: str | Token, aliases: AliasInput = None
) -> ExpressionFingerprint:
    """Parse expression and return its canonical fingerprint structure."""
    alias_resolver = _coerce_aliases(aliases)
    tokens, spans = _tokens_from_expression(expression)
    parser = _ExpressionParser(tokens, alias_resolver, spans)
    root = parser.parse()

    canonical = _canonical_json(root)
    shape = _render_shape(_canonical_data(root))
    digest = hashlib.sha256(
        f"{FINGERPRINT_VERSION}\n{canonical}".encode()
    ).hexdigest()
    return ExpressionFingerprint(
        digest=digest,
        canonical=canonical,
        shape=shape,
        root=root,
    )


def fingerprint_expression(
    expression: str | Token, aliases: AliasInput = None
) -> str:
    """Return the SHA-256 fingerprint for expression."""
    return canonicalize_expression(expression, aliases).digest


# Descriptive aliases for callers that prefer the expression-fingerprint API.
expression_fingerprint = fingerprint_expression
fingerprint = fingerprint_expression


def _difference(
    reason: str,
    message: str,
    path: tuple[Any, ...],
    left: ExprNode | None,
    right: ExprNode | None,
    *,
    left_token: Token | None = None,
    right_token: Token | None = None,
    left_span: SourceSpan | None = None,
    right_span: SourceSpan | None = None,
) -> ExpressionDifference:
    if left_token is None and left is not None:
        left_token = left.source
    if right_token is None and right is not None:
        right_token = right.source
    if left_span is None and left is not None:
        left_span = left.span
    if right_span is None and right is not None:
        right_span = right.span
    return ExpressionDifference(
        reason=reason,
        message=message,
        path=path,
        left=left,
        right=right,
        left_token=left_token,
        right_token=right_token,
        left_span=left_span,
        right_span=right_span,
    )


def _diff_nodes(
    left: ExprNode, right: ExprNode, path: tuple[Any, ...] = ()
) -> ExpressionDifference | None:
    if left.kind != right.kind:
        return _difference(
            "node-kind",
            f"first node kind differs: {left.kind!r} != {right.kind!r}",
            path,
            left,
            right,
        )

    if left.label != right.label:
        return _difference(
            "node-label",
            f"first node label differs: {left.label!r} != {right.label!r}",
            path,
            left,
            right,
        )

    if left.modifiers != right.modifiers:
        for index in range(max(len(left.modifiers), len(right.modifiers))):
            left_modifier = (
                left.modifiers[index] if index < len(left.modifiers) else None
            )
            right_modifier = (
                right.modifiers[index] if index < len(right.modifiers) else None
            )
            if left_modifier != right_modifier:
                left_token = (
                    left.modifier_sources[index]
                    if index < len(left.modifier_sources)
                    else left.end_source or left.source
                )
                right_token = (
                    right.modifier_sources[index]
                    if index < len(right.modifier_sources)
                    else right.end_source or right.source
                )
                left_span = (
                    left.modifier_spans[index]
                    if index < len(left.modifier_spans)
                    else left.span
                )
                right_span = (
                    right.modifier_spans[index]
                    if index < len(right.modifier_spans)
                    else right.span
                )
                return _difference(
                    "modifier",
                    f"node modifier differs: {left_modifier!r} != "
                    f"{right_modifier!r}",
                    path + ("modifier", index),
                    left,
                    right,
                    left_token=left_token,
                    right_token=right_token,
                    left_span=left_span,
                    right_span=right_span,
                )

    if left.commutative:
        return _diff_commutative_children(left, right, path)

    left_children = left.children
    right_children = right.children
    for index, (left_child, right_child) in enumerate(
        zip(left_children, right_children, strict=False)
    ):
        difference = _diff_nodes(left_child, right_child, path + (index,))
        if difference is not None:
            return difference

    if len(left_children) > len(right_children):
        extra = left_children[len(right_children)]
        return _difference(
            "extra-child",
            f"left expression has an extra {extra.kind} node",
            path + (len(right_children),),
            extra,
            right,
            right_token=right.source,
        )
    if len(right_children) > len(left_children):
        extra = right_children[len(left_children)]
        return _difference(
            "missing-child",
            f"right expression has an extra {extra.kind} node",
            path + (len(left_children),),
            left,
            extra,
            left_token=left.source,
        )
    return None


def _diff_commutative_children(
    left: ExprNode, right: ExprNode, path: tuple[Any, ...]
) -> ExpressionDifference | None:
    used_right: set[int] = set()
    matched_left: set[int] = set()

    for left_index, left_child in enumerate(left.children):
        left_key = _canonical_json(left_child)
        for right_index, right_child in enumerate(right.children):
            if right_index in used_right:
                continue
            if _canonical_json(right_child) == left_key:
                used_right.add(right_index)
                matched_left.add(left_index)
                break

    unmatched_left = [
        child
        for index, child in enumerate(left.children)
        if index not in matched_left
    ]
    unmatched_right = [
        child
        for index, child in enumerate(right.children)
        if index not in used_right
    ]

    unmatched_left.sort(key=_canonical_json)
    unmatched_right.sort(key=_canonical_json)

    for index, (left_child, right_child) in enumerate(
        zip(unmatched_left, unmatched_right, strict=False)
    ):
        difference = _diff_nodes(
            left_child,
            right_child,
            path + ("commutative", index),
        )
        if difference is not None:
            return difference

    if len(unmatched_left) > len(unmatched_right):
        extra = unmatched_left[len(unmatched_right)]
        return _difference(
            "extra-child",
            f"left commutative group has an extra {extra.kind} node",
            path + ("commutative", len(unmatched_right)),
            extra,
            right,
            right_token=right.source,
        )
    if len(unmatched_right) > len(unmatched_left):
        extra = unmatched_right[len(unmatched_left)]
        return _difference(
            "missing-child",
            f"right commutative group has an extra {extra.kind} node",
            path + ("commutative", len(unmatched_left)),
            left,
            extra,
            left_token=left.source,
        )
    return None


def diff_expressions(
    left: str | Token, right: str | Token, aliases: AliasInput = None
) -> ExpressionDifference | None:
    """Return the first difference, or None when fingerprints match."""
    left_fp = canonicalize_expression(left, aliases)
    right_fp = canonicalize_expression(right, aliases)
    if left_fp.digest == right_fp.digest:
        return None
    return _diff_nodes(left_fp.root, right_fp.root)


def compare_expressions(
    left: str | Token, right: str | Token, aliases: AliasInput = None
) -> ExpressionComparison:
    """Compare two expressions and include the first differing node."""
    left_fp = canonicalize_expression(left, aliases)
    right_fp = canonicalize_expression(right, aliases)
    if left_fp.digest == right_fp.digest:
        return ExpressionComparison(
            equivalent=True,
            left=left_fp,
            right=right_fp,
            difference=None,
        )
    difference = _diff_nodes(left_fp.root, right_fp.root)
    return ExpressionComparison(
        equivalent=False,
        left=left_fp,
        right=right_fp,
        difference=difference,
    )


def group_expressions(
    expressions: Iterable[str | Token], aliases: AliasInput = None
) -> dict[str, list[ExpressionFingerprint]]:
    """Group expressions by fingerprint digest for hotspot analysis."""
    groups: dict[str, list[ExpressionFingerprint]] = {}
    for expression in expressions:
        fingerprint_value = canonicalize_expression(expression, aliases)
        groups.setdefault(fingerprint_value.digest, []).append(fingerprint_value)
    return groups


class ExpressionFingerprinter:
    """Reusable fingerprinter with a fixed column-alias mapping."""

    def __init__(self, aliases: AliasInput = None) -> None:
        self.aliases = aliases

    def canonicalize(self, expression: str | Token) -> ExpressionFingerprint:
        return canonicalize_expression(expression, self.aliases)

    def fingerprint(self, expression: str | Token) -> str:
        return fingerprint_expression(expression, self.aliases)

    def compare(
        self, left: str | Token, right: str | Token
    ) -> ExpressionComparison:
        return compare_expressions(left, right, self.aliases)

    def group(
        self, expressions: Iterable[str | Token]
    ) -> dict[str, list[ExpressionFingerprint]]:
        return group_expressions(expressions, self.aliases)


__all__ = [
    "COMMUTATIVE_COMPARISON_OPS",
    "FINGERPRINT_VERSION",
    "ExpressionComparison",
    "ExpressionDifference",
    "ExpressionFingerprint",
    "ExpressionFingerprinter",
    "ExpressionParseError",
    "FingerprintError",
    "SourceSpan",
    "canonicalize_expression",
    "compare_expressions",
    "diff_expressions",
    "expression_fingerprint",
    "fingerprint",
    "fingerprint_expression",
    "group_expressions",
]
