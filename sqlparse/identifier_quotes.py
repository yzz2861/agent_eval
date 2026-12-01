#!/usr/bin/env python3

"""Normalize quoted SQL identifiers for a SQLite target.

sqlparse deliberately does not assign a dialect to quoted tokens.  A
double-quoted token is lexed as :data:`sqlparse.tokens.String.Symbol`, but in
SQLite that same spelling may be either an identifier or a legacy string
literal (the "double-quoted string" misfeature).  This module therefore keeps
the original token positions and classifies every quoted token from its
syntactic role before changing only the token's quotes.

The normal form used here is SQLite's long-standing convention:

* identifiers use double quotes (``"column"``), with an embedded double
  quote represented by two double quotes;
* string literals use single quotes (``'value'``), with an embedded single
  quote represented by two single quotes;
* backtick identifiers are converted to double-quoted identifiers;
* single-quoted literals, comments, and all text outside a changed token are
  left byte-for-byte unchanged.

Every replacement is returned as a :class:`QuoteChange`.  Changes carry both
their interval in the input and their interval in the output, so the rewrite
can be reversed without reparsing the SQL.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sqlparse import lexer
from sqlparse import tokens as T
from sqlparse.exceptions import SQLParseError

__all__ = [
    "AmbiguousQuote",
    "Change",
    "ConversionResult",
    "IdentifierQuoteChange",
    "QuoteChange",
    "QuoteConversionResult",
    "QuoteRewriteResult",
    "apply_changes",
    "convert_identifier_quotes",
    "convert_identifier_quotes_batch",
    "convert_identifier_quotes_with_changes",
    "convert_quotes",
    "convert_to_sqlite_quotes",
    "invert_changes",
    "normalize",
    "normalize_identifier_quotes",
    "normalize_identifier_quotes_batch",
    "normalize_identifier_quotes_with_changes",
    "normalize_quotes",
    "normalize_sqlite_quotes",
    "quote_identifiers",
    "revert_changes",
    "rewrite",
    "rewrite_identifier_quotes",
    "rewrite_identifier_quotes_batch",
    "rewrite_identifier_quotes_with_changes",
    "rewrite_sqlite_identifier_quotes",
    "sqlite_identifier_quotes",
]


IDENTIFIER = "identifier"
STRING = "string"

_DIALECTS = {
    "auto": "auto",
    "default": "auto",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "mysql": "mysql",
    "mariadb": "mysql",
    "postgres": "ansi",
    "postgresql": "ansi",
    "psql": "ansi",
    "ansi": "ansi",
    "standard": "ansi",
    "oracle": "ansi",
    "snowflake": "ansi",
    "bigquery": "bigquery",
    "duckdb": "ansi",
    "sqlserver": "ansi",
    "tsql": "ansi",
    "db2": "ansi",
    "teradata": "ansi",
    "sybase": "ansi",
    "hql": "ansi",
    "hive": "mysql",
    "spark": "mysql",
    "sparksql": "mysql",
    "clickhouse": "auto",
    "sql": "ansi",
    "generic": "auto",
    "mssql": "ansi",
    "msaccess": "ansi",
}

_AMBIGUOUS_MODES = {
    "auto": "auto",
    "infer": "auto",
    "identifier": IDENTIFIER,
    "identifiers": IDENTIFIER,
    "id": IDENTIFIER,
    "string": STRING,
    "strings": STRING,
    "literal": STRING,
    "preserve": "preserve",
    "leave": "preserve",
    "error": "error",
    "strict": "error",
}

_COMPARISON_WORDS = {
    "LIKE", "ILIKE", "GLOB", "MATCH", "REGEXP", "RLIKE",
}
_STRING_LEADING_KEYWORDS = {
    "LIKE", "ILIKE", "GLOB", "MATCH", "REGEXP", "RLIKE", "ESCAPE",
    "IS", "ISNULL", "NOTNULL", "BETWEEN", "THEN", "ELSE",
}
_IDENTIFIER_LEADING_KEYWORDS = {
    "AS", "COLLATE", "FROM", "JOIN", "INTO", "UPDATE", "TABLE",
    "USING", "GROUP", "ORDER", "PARTITION", "WINDOW",
}
_CLAUSE_STARTERS = {
    "SELECT": "select",
    "FROM": "from",
    "WHERE": "where",
    "HAVING": "having",
    "VALUES": "values",
    "SET": "set",
    "ON": "on",
    "USING": "using",
    "LIMIT": "limit",
    "OFFSET": "offset",
    "RETURNING": "select",
    "INTO": "into",
    "UPDATE": "update",
    "DELETE": "delete",
    "INSERT": "insert",
    "WITH": "with",
    "WINDOW": "window",
}


@dataclass(frozen=True)
class QuoteChange:
    """One reversible quote replacement.

    All offsets are zero-based and *end* is exclusive.  ``start``/``end``
    address ``original`` in the input SQL.  ``output_start``/``output_end``
    address ``replacement`` in the rewritten SQL.  :meth:`inverse` returns a
    change that can be applied to the rewritten SQL to restore the original
    token.
    """

    start: int
    end: int
    original: str
    replacement: str
    output_start: int
    output_end: int
    role: str
    reason: str = ""
    ambiguous: bool = False
    source: str = ""

    @property
    def old(self) -> str:
        """Alias for :attr:`original`."""
        return self.original

    @property
    def new(self) -> str:
        """Alias for :attr:`replacement`."""
        return self.replacement

    @property
    def reverse_start(self) -> int:
        """Start of this change in the rewritten text."""
        return self.output_start

    @property
    def original_range(self) -> tuple[int, int]:
        return self.start, self.end

    @property
    def output_range(self) -> tuple[int, int]:
        return self.output_start, self.output_end

    @property
    def reverse_range(self) -> tuple[int, int]:
        return self.output_start, self.output_end

    @property
    def reverse_end(self) -> int:
        """End of this change in the rewritten text."""
        return self.output_end

    def inverse(self) -> QuoteChange:
        """Return the change that undoes this replacement."""
        return QuoteChange(
            start=self.output_start,
            end=self.output_end,
            original=self.replacement,
            replacement=self.original,
            output_start=self.start,
            output_end=self.end,
            role=self.role,
            reason=f"inverse: {self.reason}" if self.reason else "inverse",
            ambiguous=self.ambiguous,
            source=self.source,
        )

    # A few names are useful when changes are consumed by callers that do
    # not want to depend on this module's terminology.
    to_inverse = inverse

    def as_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "old": self.original,
            "new": self.replacement,
            "original": self.original,
            "replacement": self.replacement,
            "output_start": self.output_start,
            "output_end": self.output_end,
            "reverse_start": self.reverse_start,
            "reverse_end": self.reverse_end,
            "role": self.role,
            "reason": self.reason,
            "ambiguous": self.ambiguous,
            "source": self.source,
        }

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self):
        return self.as_dict().keys()

    def items(self):
        return self.as_dict().items()


IdentifierQuoteChange = QuoteChange
Change = QuoteChange


@dataclass(frozen=True)
class AmbiguousQuote:
    """An occurrence where both string and identifier readings are possible."""

    start: int
    end: int
    token: str
    value: str
    resolved_role: str
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "token": self.token,
            "value": self.value,
            "resolved_role": self.resolved_role,
            "reason": self.reason,
        }

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.as_dict().get(key, default)

    def keys(self):
        return self.as_dict().keys()

    def items(self):
        return self.as_dict().items()


class QuoteRewriteResult(str):
    """The rewritten SQL as a string, plus its change ledger.

    Subclassing :class:`str` keeps the common ``result = rewrite(sql)`` use
    site natural while making ``result.changes`` and ``result.revert()``
    available to callers that need an audit trail.
    """

    changes: tuple[QuoteChange, ...]
    ambiguous: tuple[AmbiguousQuote, ...]
    original: str
    dialect: str
    target: str

    def __new__(
        cls,
        sql: str,
        changes: Iterable[QuoteChange] = (),
        ambiguous: Iterable[AmbiguousQuote] = (),
        original: str = "",
        dialect: str = "auto",
        target: str = "sqlite",
    ) -> QuoteRewriteResult:
        obj = super().__new__(cls, sql)
        obj.changes = tuple(changes)
        obj.ambiguous = tuple(ambiguous)
        obj.original = original
        obj.dialect = dialect
        obj.target = target
        return obj

    @property
    def sql(self) -> str:
        return str(self)

    @property
    def text(self) -> str:
        return str(self)

    @property
    def changed(self) -> bool:
        return bool(self.changes)

    @property
    def change_list(self) -> list[dict[str, Any]]:
        return [change.as_dict() for change in self.changes]

    @property
    def change_objects(self) -> list[QuoteChange]:
        """The ledger as a mutable list of change objects."""
        return list(self.changes)

    @property
    def diffs(self) -> tuple[QuoteChange, ...]:
        """Alias for :attr:`changes`."""
        return self.changes

    @property
    def operations(self) -> tuple[QuoteChange, ...]:
        """Alias for :attr:`changes`."""
        return self.changes

    def revert(self, sql: str | None = None) -> str:
        """Apply the inverse ledger to ``sql`` (defaults to this result)."""
        return revert_changes(str(self) if sql is None else sql, self.changes)

    reverse = revert
    undo = revert

    def to_dict(self) -> dict[str, Any]:
        return {
            "sql": str(self),
            "original": self.original,
            "dialect": self.dialect,
            "target": self.target,
            "changes": [change.as_dict() for change in self.changes],
            "ambiguous": [item.as_dict() for item in self.ambiguous],
        }

    def as_dict(self) -> dict[str, Any]:
        return self.to_dict()


ConversionResult = QuoteRewriteResult
QuoteConversionResult = QuoteRewriteResult


@dataclass
class _Lexeme:
    ttype: Any
    value: str
    start: int
    end: int
    index: int = -1

    @property
    def upper(self) -> str:
        return self.value.upper()

    @property
    def quoted(self) -> bool:
        return bool(self.value) and self.value[0] in "`\""


@dataclass
class _Frame:
    kind: str = "root"
    clause: str | None = None
    prev: _Lexeme | None = None
    open_token: _Lexeme | None = None
    case_depth: int = 0
    between: int = 0
    open_prev: _Lexeme | None = None


@dataclass
class _CaseFrame:
    branch: str = "base"
    simple: bool = False


@dataclass(frozen=True)
class _Decision:
    role: str
    reason: str
    ambiguous: bool = False
    literal_leaning: bool = False


def _is_ignorable(token: _Lexeme) -> bool:
    return token.ttype in T.Whitespace or token.ttype in T.Comment


def _build_lexemes(sql: str) -> list[_Lexeme]:
    result = []
    offset = 0
    for ttype, value in lexer.tokenize(sql):
        end = offset + len(value)
        result.append(_Lexeme(ttype, value, offset, end))
        offset = end
    if offset != len(sql):
        # The lexer is documented to report every byte, but a custom lexer
        # extension may not.  Position-preserving callers should fail loudly
        # rather than produce an invalid change ledger.
        raise SQLParseError(
            "lexer did not consume the complete SQL text "
            f"({offset} of {len(sql)} characters)"
        )
    significant = [token for token in result if not _is_ignorable(token)]
    for index, token in enumerate(significant):
        token.index = index
    return result


def _significant(tokens: Sequence[_Lexeme]) -> list[_Lexeme]:
    return [token for token in tokens if not _is_ignorable(token)]


def _is_keyword(token: _Lexeme | None, *words: str) -> bool:
    if token is None or token.ttype not in T.Keyword:
        return False
    if not words:
        return True
    return token.upper in words


def _is_punct(token: _Lexeme | None, value: str) -> bool:
    return token is not None and token.ttype in T.Punctuation \
        and token.value == value


def _is_dot(token: _Lexeme | None) -> bool:
    return _is_punct(token, ".")


def _is_comparison(token: _Lexeme | None) -> bool:
    if token is None:
        return False
    if token.ttype in T.Operator.Comparison:
        return True
    return token.ttype in T.Keyword and token.upper in _COMPARISON_WORDS


def _normalize_dialect(value: str | None) -> str:
    key = (value or "auto").strip().lower().replace("-", "")
    if key not in _DIALECTS:
        raise SQLParseError(f"Unknown SQL dialect: {value!r}")
    return _DIALECTS[key]


def _normalize_ambiguous(value: str | bool | None) -> str:
    if value is None:
        return "auto"
    if isinstance(value, bool):
        return IDENTIFIER if value else STRING
    key = str(value).strip().lower()
    if key not in _AMBIGUOUS_MODES:
        raise SQLParseError(f"Unknown ambiguous-quote mode: {value!r}")
    return _AMBIGUOUS_MODES[key]


def _decode_double(value: str) -> str:
    """Decode the body of a double-quoted token."""
    body = value[1:-1]
    body = body.replace('""', '"')
    body = body.replace('\\"', '"')
    return body


def _decode_backtick(value: str) -> str:
    return value[1:-1].replace("``", "`")


def _decode_quoted(value: str) -> tuple[str, str]:
    if value.startswith("`"):
        return _decode_backtick(value), "backtick"
    if value.startswith('"'):
        return _decode_double(value), "double"
    return value, "unknown"


def _encode_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _encode_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _parse_span_key(key: Any) -> tuple[int, int, str | None] | None:
    if not isinstance(key, (tuple, list)):
        return None
    if len(key) == 2 and all(isinstance(x, int) for x in key):
        return key[0], key[1], None
    if len(key) == 3 and isinstance(key[0], int) and isinstance(key[1], int):
        return key[0], key[1], str(key[2])
    return None


def _coerce_role(value: Any) -> str:
    if isinstance(value, str):
        role = value.strip().lower()
        if role in (IDENTIFIER, "id", "name", "column", "table", "alias"):
            return IDENTIFIER
        if role in (STRING, "literal", "value", "text"):
            return STRING
    if value is True:
        return IDENTIFIER
    if value is False:
        return STRING
    raise SQLParseError(f"Invalid quote interpretation: {value!r}")


class _Overrides:
    def __init__(
        self,
        interpretations: Any = None,
        identifiers: Iterable[str] | None = None,
        strings: Iterable[str] | None = None,
        resolver: Callable[[Any], Any] | None = None,
    ) -> None:
        self.by_span: dict[tuple[int, int], str] = {}
        self.by_span_quote: dict[tuple[int, int, str], str] = {}
        self.by_occurrence: dict[int, str] = {}
        self.by_value: dict[str, str] = {}
        self.by_token: dict[str, str] = {}
        self.identifiers = {str(x) for x in identifiers or ()}
        self.strings = {str(x) for x in strings or ()}
        self.resolver = resolver
        self._collect(interpretations)

    def _collect(self, interpretations: Any) -> None:
        if interpretations is None:
            return
        if callable(interpretations):
            self.resolver = interpretations
            return
        if isinstance(interpretations, Mapping):
            items = interpretations.items()
        elif isinstance(interpretations, Iterable):
            items = []
            for item in interpretations:
                if isinstance(item, Mapping):
                    items.append((item.get("start"), item))
                elif isinstance(item, (tuple, list)) and len(item) >= 2:
                    items.append((item[0], item[1] if len(item) == 2 else item[2]))
                else:
                    raise SQLParseError(
                        f"Invalid quote interpretation entry: {item!r}"
                    )
        else:
            raise SQLParseError(
                f"Invalid quote interpretations: {interpretations!r}"
            )

        for key, value in items:
            # A mapping entry "span": {"role": ...} is accepted as a
            # convenience for JSON ledgers.
            if isinstance(value, Mapping):
                span = _parse_span_key(key)
                role = _coerce_role(value.get("role", value.get("as")))
                if span is None:
                    raise SQLParseError(f"Invalid span in interpretation: {key!r}")
                self._set_span(span, role)
                continue
            role = _coerce_role(value)
            if isinstance(key, int):
                self.by_occurrence[key] = role
                continue
            span = _parse_span_key(key)
            if span is not None:
                self._set_span(span, role)
                continue
            if isinstance(key, str):
                self.by_value[key] = role
                self.by_token.setdefault(key, role)
                continue
            raise SQLParseError(f"Invalid quote interpretation key: {key!r}")

    def _set_span(self, span: tuple[int, int, str | None], role: str) -> None:
        start, end, quote = span
        if quote in (None, "", "*"):
            self.by_span[(start, end)] = role
        else:
            self.by_span_quote[(start, end, str(quote))] = role

    def lookup(
        self, token: _Lexeme, occurrence: int, decoded: str, source: str
    ) -> str | None:
        if token.start is not None and token.end is not None:
            role = self.by_span_quote.get((token.start, token.end, source))
            if role is None:
                role = self.by_span.get((token.start, token.end))
            if role is not None:
                return role
        if occurrence in self.by_occurrence:
            return self.by_occurrence[occurrence]
        if token.value in self.by_token:
            return self.by_token[token.value]
        if decoded in self.by_value:
            return self.by_value[decoded]
        if decoded in self.identifiers:
            return IDENTIFIER
        if decoded in self.strings:
            return STRING
        return None

    def resolve(self, context: dict[str, Any]) -> str | None:
        if self.resolver is None:
            return None
        result = self.resolver(context)
        if result is None:
            return None
        return _coerce_role(result)


def _looks_like_function_call(
    token: _Lexeme, next_token: _Lexeme | None
) -> bool:
    return _is_punct(next_token, "(")


def _is_name_token(token: _Lexeme | None) -> bool:
    if token is None:
        return False
    if token.ttype in T.Name:
        return True
    return token.value[:1] in ('"', "`", "[")


def _classify_name_position(
    token: _Lexeme,
    prev: _Lexeme | None,
    next_token: _Lexeme | None,
    frame: _Frame,
    clause: str | None,
) -> _Decision | None:
    # Qualified names: any component adjacent to a dot is an identifier.
    if _is_dot(prev) or _is_dot(next_token):
        return _Decision(IDENTIFIER, "qualified identifier")

    # A name immediately followed by '(' is a function name.
    if _looks_like_function_call(token, next_token):
        return _Decision(IDENTIFIER, "function name")

    # Aliases and collations are names regardless of the surrounding clause.
    if _is_keyword(prev, "AS"):
        return _Decision(IDENTIFIER, "alias or type name")
    if _is_keyword(prev, "COLLATE"):
        return _Decision(IDENTIFIER, "collation name")

    # DDL / object-name positions.
    if frame.kind in ("column_defs", "insert_columns"):
        if _is_keyword(prev, "DEFAULT"):
            return _Decision(STRING, "DDL default value", literal_leaning=True)
        return _Decision(IDENTIFIER, f"name in {frame.kind}")
    if clause in ("from", "update", "into", "table", "ddl"):
        # Literal-leaning constructs inside a FROM item are still handled by
        # function/list frames below; a bare token here is a table or alias.
        if _is_keyword(prev, "DEFAULT"):
            return _Decision(STRING, "default value", literal_leaning=True)
        return _Decision(IDENTIFIER, f"table/name in {clause} clause")
    if clause == "using":
        return _Decision(IDENTIFIER, "column in USING clause")
    if clause in ("group", "order", "partition", "window"):
        return _Decision(IDENTIFIER, f"name in {clause} clause")
    return None


def _classify_operator_position(
    prev: _Lexeme | None,
    next_token: _Lexeme | None,
    frame: _Frame,
    case_frame: _CaseFrame | None,
    case_just_opened: bool,
    between_rhs: bool = False,
) -> _Decision | None:
    if between_rhs:
        return _Decision(
            STRING, "BETWEEN upper bound", literal_leaning=True,
        )
    if (
        frame.kind == "expression"
        and frame.open_token is not None
        and prev is frame.open_token
        and _is_comparison(frame.open_prev)
    ):
        return _Decision(
            STRING, "parenthesized comparison right operand",
            literal_leaning=True,
        )
    upper_prev = prev.upper if prev is not None and prev.ttype in T.Keyword \
        else None

    # CASE branch handling.  Conditions are expressions; THEN/ELSE values
    # default to literals when no schema information is available, which keeps
    # business strings in CASE from being turned into column references.
    if case_frame is not None:
        if case_frame.branch == "result":
            return _Decision(STRING, "CASE result value", literal_leaning=True)
        if case_frame.branch == "condition":
            if case_just_opened:
                return _Decision(IDENTIFIER, "simple CASE operand")
            # A WHEN guard is normally an expression; an immediate quoted
            # operand is an identifier unless it is on the right of an
            # operator (handled below by the generic operator rules).

    # Left-hand side of a comparison is an identifier in ordinary SQL.  The
    # right-hand side is literal-leaning; callers with column names equal to
    # the literal can use interpretations to override it.
    if _is_comparison(next_token):
        return _Decision(IDENTIFIER, "comparison left operand")
    if _is_comparison(prev):
        return _Decision(STRING, "comparison right operand", literal_leaning=True)
    if _is_keyword(prev, "IN"):
        return _Decision(STRING, "IN value", literal_leaning=True)
    if upper_prev in _STRING_LEADING_KEYWORDS:
        return _Decision(STRING, f"value after {upper_prev}", literal_leaning=True)
    if upper_prev in ("WHEN",) and case_frame is not None and case_frame.simple:
        return _Decision(STRING, "simple CASE WHEN value", literal_leaning=True)
    if upper_prev in ("BETWEEN", "AND") and case_frame is not None:
        return _Decision(STRING, "CASE condition value", literal_leaning=True)
    if _is_keyword(prev, "LIMIT", "OFFSET"):
        return _Decision(STRING, "limit value", ambiguous=True, literal_leaning=True)

    # Parenthesis roles.
    if frame.kind == "values":
        return _Decision(STRING, "VALUES tuple", literal_leaning=True)
    if frame.kind == "in_list":
        return _Decision(STRING, "IN list", literal_leaning=True)
    if frame.kind in ("column_list", "insert_columns"):
        return _Decision(IDENTIFIER, "column list")
    if frame.kind == "function":
        if prev is not None and _is_comparison(prev):
            return _Decision(
                STRING, "comparison right operand in function",
                literal_leaning=True,
            )
        return _Decision(IDENTIFIER, "function argument", ambiguous=True)

    # Expressions after arithmetic/concatenation operators are ambiguous.  In
    # SQLite the double-quoted spelling is often a string, but it can also be
    # a column; let the caller's identifiers/strings or mode decide.
    if prev is not None and (prev.ttype in T.Operator or prev.ttype in T.Wildcard):
        return _Decision(
            STRING, "expression operand after operator",
            ambiguous=True, literal_leaning=True,
        )
    return None


def _classify_clause_position(
    prev: _Lexeme | None,
    next_token: _Lexeme | None,
    clause: str | None,
) -> _Decision:
    upper_next = next_token.upper \
        if next_token is not None and next_token.ttype in T.Keyword else None

    # SELECT list and boolean/expression positions.
    if clause == "select":
        if _is_keyword(prev, "SELECT", "DISTINCT", "ALL") \
                or _is_punct(prev, ","):
            return _Decision(IDENTIFIER, "SELECT expression")
        if _is_punct(next_token, ",") or upper_next in (
            "FROM", "WHERE", "GROUP", "ORDER", "HAVING", "LIMIT",
            "WINDOW", "UNION", "INTERSECT", "EXCEPT",
        ):
            return _Decision(IDENTIFIER, "SELECT expression")
        # ``SELECT 1 "alias"`` and ``SELECT expr "alias"``.
        if prev is not None and not _is_comparison(prev) \
                and not _is_punct(prev, ","):
            return _Decision(IDENTIFIER, "implicit alias/name in SELECT")
        return _Decision(IDENTIFIER, "SELECT expression")

    if clause in ("where", "on", "having"):
        if _is_punct(next_token, ",") or upper_next in (
            "AND", "OR", "GROUP", "ORDER", "HAVING", "LIMIT",
        ):
            return _Decision(IDENTIFIER, "boolean expression operand")
        return _Decision(IDENTIFIER, "condition operand")

    if clause == "set":
        if _is_comparison(next_token):
            return _Decision(IDENTIFIER, "SET column")
        if _is_comparison(prev):
            return _Decision(STRING, "SET value", literal_leaning=True)
        return _Decision(IDENTIFIER, "SET name", ambiguous=True)

    if clause == "values":
        return _Decision(STRING, "VALUES value", literal_leaning=True)

    if prev is not None and _is_comparison(prev):
        return _Decision(STRING, "comparison right operand", literal_leaning=True)

    if prev is not None and _is_keyword(prev, "SELECT"):
        return _Decision(IDENTIFIER, "SELECT expression")

    # Standalone quoted tokens are much more often names in the SQL this
    # feature serves; still mark them ambiguous so a caller can be explicit.
    return _Decision(IDENTIFIER, "standalone quoted value", ambiguous=True)


def _classify_context(
    token: _Lexeme,
    prev: _Lexeme | None,
    next_token: _Lexeme | None,
    frame: _Frame,
    case_frame: _CaseFrame | None,
    case_just_opened: bool,
    clause: str | None,
    between_rhs: bool = False,
) -> _Decision:
    """Classify one quoted token from its syntactic neighbourhood."""
    decision = _classify_name_position(
        token, prev, next_token, frame, clause,
    )
    if decision is not None:
        return decision
    decision = _classify_operator_position(
        prev, next_token, frame, case_frame, case_just_opened, between_rhs,
    )
    if decision is not None:
        return decision
    return _classify_clause_position(prev, next_token, clause)


def _resolve_decision(
    decision: _Decision,
    token: _Lexeme,
    decoded: str,
    known_identifiers: set[str],
    known_strings: set[str],
    ambiguous_mode: str,
) -> tuple[str, bool, str]:
    if not decision.ambiguous:
        return decision.role, False, decision.reason

    lowered = decoded.lower()
    if decoded in known_strings or lowered in known_strings:
        return STRING, True, decision.reason + "; matched known string"
    if decoded in known_identifiers or lowered in known_identifiers:
        return IDENTIFIER, True, decision.reason + "; matched known identifier"

    if ambiguous_mode == IDENTIFIER:
        return IDENTIFIER, True, decision.reason + "; ambiguous default identifier"
    if ambiguous_mode == STRING:
        return STRING, True, decision.reason + "; ambiguous default string"
    if ambiguous_mode == "preserve":
        return "preserve", True, decision.reason + "; preserved"
    if ambiguous_mode == "error":
        raise SQLParseError(
            f"Ambiguous quoted token {token.value!r} at {token.start}:{token.end} "
            f"({decision.reason}); pass an interpretation for this range"
        )

    # auto: literal-leaning contexts become strings, name-leaning contexts
    # become identifiers.  The occurrence is still reported as ambiguous.
    if decision.literal_leaning:
        return STRING, True, decision.reason + "; auto resolved as string"
    return IDENTIFIER, True, decision.reason + "; auto resolved as identifier"


def _update_clause(frame: _Frame, word: str, next_token: _Lexeme | None,
                   pending: set[str]) -> None:
    if word in ("GROUP", "ORDER", "PARTITION"):
        pending.add(word)
    elif word == "BY" and pending:
        if "GROUP" in pending:
            frame.clause = "group"
        elif "ORDER" in pending:
            frame.clause = "order"
        elif "PARTITION" in pending:
            frame.clause = "partition"
        pending.clear()
    elif word in _CLAUSE_STARTERS:
        frame.clause = _CLAUSE_STARTERS[word]
    elif word.endswith("JOIN"):
        frame.clause = "from"
    elif word == "TABLE" and frame.clause in (None, "ddl", "create"):
        frame.clause = "table"
    elif word in ("CREATE", "ALTER", "DROP"):
        frame.clause = "ddl"


def _update_case(word: str, cases: list[_CaseFrame],
                 next_token: _Lexeme | None) -> None:
    if word == "CASE":
        cases.append(_CaseFrame(
            branch="base",
            simple=not _is_keyword(next_token, "WHEN"),
        ))
    elif word == "WHEN" and cases:
        cases[-1].branch = "condition"
    elif word in ("THEN", "ELSE") and cases:
        cases[-1].branch = "result"
    elif word == "END" and cases:
        cases.pop()


def _paren_kind(prev: _Lexeme | None, next_token: _Lexeme | None,
                parent: _Frame) -> str:
    next_upper = next_token.upper if next_token is not None else ""
    if next_upper in ("SELECT", "WITH", "VALUES") and prev is not None and (
        _is_keyword(prev, "FROM", "IN", "EXISTS", "AS")
        or _is_comparison(prev)
    ):
        return "subquery"
    if _is_keyword(prev, "IN") or _is_keyword(prev, "NOT"):
        return "in_list"
    if _is_keyword(prev, "VALUES") or parent.clause == "values":
        return "values"
    if parent.clause in ("ddl", "table") and _is_name_token(prev):
        return "column_defs"
    if _is_name_token(prev):
        if parent.clause in ("into", "insert"):
            return "insert_columns"
        return "function"
    if parent.clause in ("ddl", "table"):
        return "column_defs"
    return "expression"


def _build_contexts(
    significant: Sequence[_Lexeme],
) -> dict[int, tuple[_Frame, _CaseFrame | None, bool, str | None, bool]]:
    contexts: dict[
        int, tuple[_Frame, _CaseFrame | None, bool, str | None, bool]
    ] = {}
    frames: list[_Frame] = [_Frame()]
    cases: list[_CaseFrame] = []
    pending: set[str] = set()

    for index, token in enumerate(significant):
        frame = frames[-1]
        prev = significant[index - 1] if index else None
        next_token = significant[index + 1] if index + 1 < len(significant) else None
        case_frame = cases[-1] if cases else None
        case_just_opened = bool(cases) and prev is not None and prev.upper == "CASE"
        contexts[token.index] = (
            _Frame(
                frame.kind, frame.clause, prev, frame.open_token,
                frame.case_depth, frame.between, frame.open_prev,
            ),
            _CaseFrame(case_frame.branch, case_frame.simple)
            if case_frame is not None else None,
            case_just_opened, frame.clause, frame.between == 2,
        )

        if token.ttype in T.Keyword:
            word = token.upper
            _update_case(word, cases, next_token)
            if word == "CASE":
                frame.prev = token
                continue
            if word == "BETWEEN":
                frame.between = 1
            elif word == "AND" and frame.between == 1:
                frame.between = 2
            if frame.kind != "function":
                _update_clause(frame, word, next_token, pending)

        if _is_punct(token, "("):
            parent = frames[-1]
            kind = _paren_kind(prev, next_token, parent)
            clauses = {
                "subquery": None,
                "values": "values",
                "in_list": "in_list",
                "insert_columns": "insert_columns",
                "column_defs": "column_defs",
            }
            frames.append(_Frame(
                kind=kind,
                clause=clauses.get(kind, parent.clause),
                prev=prev,
                open_token=token,
                case_depth=len(cases),
                open_prev=prev,
            ))
            pending.clear()
            continue

        if _is_punct(token, ")"):
            if len(frames) > 1:
                closed = frames.pop()
                if len(cases) > closed.case_depth:
                    del cases[closed.case_depth:]
            pending.clear()
            continue

        if _is_punct(token, ";"):
            frames = [_Frame()]
            cases.clear()
            pending.clear()
            continue

        if _is_punct(token, ","):
            pending.clear()

        if not _is_keyword(token, "AND") and frame.between == 2:
            frame.between = 0
        frames[-1].prev = token
    return contexts


def _analyze_and_rewrite(
    sql: str,
    *,
    dialect: str,
    ambiguous_mode: str,
    overrides: _Overrides,
    ansi_quotes: bool,
    force_mysql_strings: bool,
    normalize_backticks: bool,
    normalize_double_quotes: bool,
) -> QuoteRewriteResult:
    tokens = _build_lexemes(sql)
    significant = _significant(tokens)
    contexts = _build_contexts(significant)

    # Infer names that are visible in this statement.  Returns from a table
    # or an alias are strong evidence for an otherwise ambiguous occurrence.
    known_identifiers = set(overrides.identifiers)
    known_strings = set(overrides.strings)
    for index, token in enumerate(significant):
        frame, case_frame, case_just_opened, clause, between_rhs = contexts[
            token.index
        ]
        prev = significant[index - 1] if index else None
        if token.ttype in T.Name and token.value[:1] not in ("`", "["):
            if token.value and not token.value[0].isdigit():
                known_identifiers.add(token.value)
                known_identifiers.add(token.value.lower())
        if token.quoted:
            decoded, _ = _decode_quoted(token.value)
            next_token = significant[index + 1] if index + 1 < len(significant) else None
            decision = _classify_context(
                token, prev, next_token, frame, case_frame, case_just_opened,
                clause, between_rhs,
            )
            # Only use strong (non-ambiguous) identifier classifications as
            # inference material.  Literal positions must not contaminate it.
            if decision.role == IDENTIFIER and not decision.ambiguous:
                known_identifiers.add(decoded)
                known_identifiers.add(decoded.lower())

    changes: list[QuoteChange] = []
    ambiguous: list[AmbiguousQuote] = []
    occurrence = 0

    for index, token in enumerate(significant):
        if not token.quoted:
            continue
        decoded, source = _decode_quoted(token.value)
        if source == "unknown":
            continue

        frame, case_frame, case_just_opened, clause, between_rhs = contexts[
            token.index
        ]
        prev = significant[index - 1] if index else None
        next_token = significant[index + 1] if index + 1 < len(significant) else None

        if source == "backtick":
            if not normalize_backticks:
                continue
            role = IDENTIFIER
            reason = "backtick identifier"
            is_ambiguous = False
        else:
            override = overrides.lookup(token, occurrence, decoded, source)
            if override is None and overrides.resolver is not None:
                override = overrides.resolve({
                    "sql": sql,
                    "token": token,
                    "start": token.start,
                    "end": token.end,
                    "value": decoded,
                    "source": source,
                    "occurrence": occurrence,
                    "clause": clause,
                    "previous": prev,
                    "next": next_token,
                    "frame": frame,
                })
            if override is not None:
                role = override
                reason = "caller interpretation"
                is_ambiguous = False
            elif source == "double" and not normalize_double_quotes:
                continue
            elif force_mysql_strings:
                role = STRING
                reason = "forced MySQL double-quoted string"
                is_ambiguous = False
            elif dialect == "ansi" or ansi_quotes:
                role = IDENTIFIER
                reason = "ANSI double-quoted identifier"
                is_ambiguous = False
            else:
                decision = _classify_context(
                    token, prev, next_token, frame, case_frame,
                    case_just_opened, clause, between_rhs,
                )
                if dialect == "mysql" and decision.ambiguous:
                    mysql_mode = (
                        STRING if ambiguous_mode == "auto" else ambiguous_mode
                    )
                    role, is_ambiguous, reason = _resolve_decision(
                        decision, token, decoded, known_identifiers,
                        known_strings, mysql_mode,
                    )
                else:
                    role, is_ambiguous, reason = _resolve_decision(
                        decision, token, decoded, known_identifiers,
                        known_strings, ambiguous_mode,
                    )

        occurrence += 1
        if role == "preserve":
            if is_ambiguous:
                ambiguous.append(AmbiguousQuote(
                    token.start, token.end, token.value, decoded,
                    "preserve", reason,
                ))
            continue

        if role == IDENTIFIER:
            replacement = _encode_identifier(decoded)
        else:
            replacement = _encode_string(decoded)

        if replacement == token.value:
            if is_ambiguous:
                ambiguous.append(AmbiguousQuote(
                    token.start, token.end, token.value, decoded,
                    role, reason,
                ))
            continue

        change = QuoteChange(
            start=token.start,
            end=token.end,
            original=token.value,
            replacement=replacement,
            output_start=-1,
            output_end=-1,
            role=role,
            reason=reason,
            ambiguous=is_ambiguous,
            source=source,
        )
        changes.append(change)
        if is_ambiguous:
            ambiguous.append(AmbiguousQuote(
                token.start, token.end, token.value, decoded, role, reason,
            ))

    # Fill output intervals and build the rewritten text in one pass.
    output_parts: list[str] = []
    position = 0
    output_position = 0
    adjusted: list[QuoteChange] = []
    for change in changes:
        literal = sql[position:change.start]
        output_parts.append(literal)
        output_start = output_position + len(literal)
        output_parts.append(change.replacement)
        output_end = output_start + len(change.replacement)
        output_position = output_end
        adjusted.append(QuoteChange(
            start=change.start,
            end=change.end,
            original=change.original,
            replacement=change.replacement,
            output_start=output_start,
            output_end=output_end,
            role=change.role,
            reason=change.reason,
            ambiguous=change.ambiguous,
            source=change.source,
        ))
        position = change.end
    output_parts.append(sql[position:])

    return QuoteRewriteResult(
        "".join(output_parts),
        adjusted,
        ambiguous,
        original=sql,
        dialect=dialect,
        target="sqlite",
    )


def rewrite_identifier_quotes(
    sql: str,
    *,
    dialect: str | None = None,
    source_dialect: str | None = None,
    target_dialect: str = "sqlite",
    target: str | None = None,
    ambiguous: str | bool | None = None,
    default_role: str | bool | None = None,
    interpretations: Any = None,
    overrides: Any = None,
    identifiers: Iterable[str] | None = None,
    known_identifiers: Iterable[str] | None = None,
    strings: Iterable[str] | None = None,
    known_strings: Iterable[str] | None = None,
    resolver: Callable[[Any], Any] | None = None,
    ansi_quotes: bool = False,
    double_quoted_strings: bool | None = None,
    normalize_backticks: bool = True,
    normalize_double_quotes: bool = True,
    **options: Any,
) -> QuoteRewriteResult:
    """Rewrite quoted identifiers to SQLite's double-quote convention.

    Parameters
    ----------
    sql:
        SQL text.  Offsets in the result refer to this exact input string.
    dialect / source_dialect:
        ``"sqlite"`` (default), ``"mysql"``, or an ANSI-style dialect name.
        The default ``"auto"`` classifies double quotes by syntactic role.
        Under ``"mysql"`` ambiguous double quotes default to strings while
        definite name positions (aliases, table names, and qualified names)
        stay identifiers; ``ansi_quotes`` treats all double quotes as
        identifiers.  Backticks are always identifiers.
    target_dialect:
        Only ``"sqlite"`` (the default) is currently supported.  It is
        accepted explicitly so callers can make the target clear.
    ambiguous / default_role:
        How to handle a double-quoted token for which both readings remain
        possible: ``"auto"`` (default), ``"identifier"``, ``"string"``,
        ``"preserve"``, or ``"error"``.
    interpretations / overrides:
        A mapping or iterable of per-occurrence roles.  Keys may be
        ``(start, end)`` offsets, ``(start, end, quote)`` triples, a zero-based
        occurrence number, the original quoted token, or its decoded value.
        Values are ``"identifier"`` or ``"string"``.  A callable is invoked
        with a context object and may return either role or ``None``.
    identifiers / known_identifiers, strings / known_strings:
        Name/value sets used to resolve otherwise ambiguous occurrences.
    resolver:
        Callable alternative to ``interpretations``.
    ansi_quotes / double_quoted_strings:
        Treat double quotes as identifier quotes (ANSI) or force every
        double-quoted token to be a string (``double_quoted_strings=True``).
    normalize_backticks / normalize_double_quotes:
        Permit selectively disabling either source spelling.

    Returns
    -------
    QuoteRewriteResult
        A ``str`` subclass containing the rewritten SQL; ``.changes`` is the
        per-token ledger and ``.revert()`` restores the original text.
    """
    del options  # accepted for forward compatibility

    if not isinstance(sql, str):
        raise TypeError(f"sql must be str, not {type(sql).__name__}")

    target_name = (target or target_dialect or "sqlite").strip().lower()
    if target_name not in ("sqlite", "sqlite3"):
        raise SQLParseError(
            f"Unsupported quote target {target_name!r}; only SQLite is supported"
        )

    effective_dialect = dialect or source_dialect or "auto"
    dialect_key = _normalize_dialect(effective_dialect)
    force_mysql_strings = bool(double_quoted_strings)
    if double_quoted_strings is not None:
        ansi_quotes = not bool(double_quoted_strings)

    mode = _normalize_ambiguous(default_role if ambiguous is None else ambiguous)
    interpretation_source = (
        interpretations if interpretations is not None else overrides
    )
    all_identifiers = list(identifiers or ()) + list(known_identifiers or ())
    all_strings = list(strings or ()) + list(known_strings or ())
    override_table = _Overrides(
        interpretation_source,
        identifiers=all_identifiers,
        strings=all_strings,
        resolver=resolver,
    )

    return _analyze_and_rewrite(
        sql,
        dialect=dialect_key,
        ambiguous_mode=mode,
        overrides=override_table,
        ansi_quotes=ansi_quotes,
        force_mysql_strings=force_mysql_strings,
        normalize_backticks=normalize_backticks,
        normalize_double_quotes=normalize_double_quotes,
    )


convert_identifier_quotes = rewrite_identifier_quotes
normalize_identifier_quotes = rewrite_identifier_quotes
sqlite_identifier_quotes = rewrite_identifier_quotes
normalize_quotes = rewrite_identifier_quotes
convert_quotes = rewrite_identifier_quotes
normalize_sqlite_quotes = rewrite_identifier_quotes
convert_to_sqlite_quotes = rewrite_identifier_quotes
rewrite_sqlite_identifier_quotes = rewrite_identifier_quotes
quote_identifiers = rewrite_identifier_quotes
normalize = rewrite_identifier_quotes
convert = rewrite_identifier_quotes
rewrite = rewrite_identifier_quotes


def rewrite_identifier_quotes_with_changes(
    sql: str, **options: Any
) -> tuple[str, tuple[QuoteChange, ...]]:
    """Tuple-returning helper for callers that want SQL plus a ledger."""
    result = rewrite_identifier_quotes(sql, **options)
    return str(result), result.changes


def rewrite_identifier_quotes_batch(
    queries: Iterable[str], **options: Any
) -> tuple[QuoteRewriteResult, ...]:
    """Rewrite a batch of SQL strings and keep one ledger per query."""
    return tuple(rewrite_identifier_quotes(sql, **options) for sql in queries)


normalize_identifier_quotes_with_changes = rewrite_identifier_quotes_with_changes
convert_identifier_quotes_with_changes = rewrite_identifier_quotes_with_changes
normalize_identifier_quotes_batch = rewrite_identifier_quotes_batch
convert_identifier_quotes_batch = rewrite_identifier_quotes_batch


def apply_changes(sql: str, changes: Iterable[QuoteChange]) -> str:
    """Apply changes expressed in ``sql``'s coordinates to ``sql``."""
    parts: list[str] = []
    position = 0
    for change in sorted(changes, key=lambda item: item.start):
        if change.start < position:
            raise SQLParseError("overlapping or out-of-order quote changes")
        parts.append(sql[position:change.start])
        parts.append(change.replacement)
        position = change.end
    parts.append(sql[position:])
    return "".join(parts)


def invert_changes(changes: Iterable[QuoteChange]) -> tuple[QuoteChange, ...]:
    """Return a ledger that can be applied to the rewritten SQL."""
    return tuple(change.inverse() for change in reversed(tuple(changes)))


def revert_changes(sql: str, changes: Iterable[QuoteChange]) -> str:
    """Undo a rewrite by applying the ledger's output intervals."""
    parts: list[str] = []
    position = 0
    for change in sorted(changes, key=lambda item: item.output_start):
        if change.output_start < position:
            raise SQLParseError("overlapping or out-of-order reversed quote changes")
        parts.append(sql[position:change.output_start])
        parts.append(change.original)
        position = change.output_end
    parts.append(sql[position:])
    return "".join(parts)
