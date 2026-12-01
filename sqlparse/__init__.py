#
# Copyright (C) 2009-2020 the sqlparse authors and contributors
# <see AUTHORS file>
#
# This module is part of python-sqlparse and is released under
# the BSD License: https://opensource.org/licenses/BSD-3-Clause

"""Parse SQL statements."""

# Setup namespace
from collections.abc import Generator
from typing import IO, Any

from sqlparse import (
    cli,
    engine,
    filters,
    formatter,
    identifier_quotes,
    sql,
    tokens,
)
from sqlparse.identifier_quotes import (
    AmbiguousQuote,
    Change,
    ConversionResult,
    IdentifierQuoteChange,
    QuoteChange,
    QuoteConversionResult,
    QuoteRewriteResult,
    apply_changes,
    convert_identifier_quotes,
    convert_identifier_quotes_batch,
    convert_identifier_quotes_with_changes,
    convert_quotes,
    convert_to_sqlite_quotes,
    invert_changes,
    normalize_identifier_quotes,
    normalize_identifier_quotes_batch,
    normalize_identifier_quotes_with_changes,
    normalize_quotes,
    normalize_sqlite_quotes,
    quote_identifiers,
    revert_changes,
    rewrite_identifier_quotes,
    rewrite_identifier_quotes_batch,
    rewrite_identifier_quotes_with_changes,
    rewrite_sqlite_identifier_quotes,
    sqlite_identifier_quotes,
)

__version__ = "0.6.1"
__all__ = [
    "AmbiguousQuote",
    "Change",
    "ConversionResult",
    "IdentifierQuoteChange",
    "QuoteChange",
    "QuoteConversionResult",
    "QuoteRewriteResult",
    "apply_changes",
    "cli",
    "convert_identifier_quotes",
    "convert_identifier_quotes_batch",
    "convert_identifier_quotes_with_changes",
    "convert_quotes",
    "convert_to_sqlite_quotes",
    "engine",
    "filters",
    "formatter",
    "identifier_quotes",
    "invert_changes",
    "normalize_identifier_quotes",
    "normalize_identifier_quotes_batch",
    "normalize_identifier_quotes_with_changes",
    "normalize_quotes",
    "normalize_sqlite_quotes",
    "quote_identifiers",
    "revert_changes",
    "rewrite_identifier_quotes",
    "rewrite_identifier_quotes_batch",
    "rewrite_identifier_quotes_with_changes",
    "rewrite_sqlite_identifier_quotes",
    "sql",
    "sqlite_identifier_quotes",
    "tokens",
]


def parse(
    sql: str, encoding: str | None = None
) -> tuple[sql.Statement, ...]:
    """Parse sql and return a list of statements.

    :param sql: A string containing one or more SQL statements.
    :param encoding: The encoding of the statement (optional).
    :returns: A tuple of :class:`~sqlparse.sql.Statement` instances.
    """
    return tuple(parsestream(sql, encoding))


def parsestream(
    stream: str | IO[str], encoding: str | None = None
) -> Generator[sql.Statement, None, None]:
    """Parses sql statements from file-like object.

    :param stream: A file-like object.
    :param encoding: The encoding of the stream contents (optional).
    :returns: A generator of :class:`~sqlparse.sql.Statement` instances.
    """
    stack = engine.FilterStack()
    stack.enable_grouping()
    return stack.run(stream, encoding)


def format(sql: str, encoding: str | None = None, **options: Any) -> str:
    """Format *sql* according to *options*.

    Available options are documented in :ref:`formatting`.

    In addition to the formatting options this function accepts the
    keyword "encoding" which determines the encoding of the statement.

    :returns: The formatted SQL statement as string.
    """
    quote_options = options.pop("quote_options", None)
    quote_mode = None
    for key in (
        "identifier_quotes",
        "normalize_identifier_quotes",
        "normalize_quotes",
        "quote_identifiers",
        "quote_identifier",
    ):
        if key in options:
            value = options.pop(key)
            if value:
                quote_mode = value
    if quote_mode not in (None, False, "none", "preserve"):
        quote_kwargs = dict(quote_options or {})
        for key in (
            "source_dialect",
            "target_dialect",
            "ambiguous",
            "default_role",
            "interpretations",
            "overrides",
            "identifiers",
            "known_identifiers",
            "strings",
            "known_strings",
            "resolver",
            "ansi_quotes",
            "double_quoted_strings",
        ):
            if key in options:
                quote_kwargs[key] = options.pop(key)
        if quote_mode not in (True, "sqlite", "sqlite3", "double"):
            quote_kwargs.setdefault("source_dialect", str(quote_mode))
        sql = str(rewrite_identifier_quotes(sql, **quote_kwargs))

    stack = engine.FilterStack()
    options = formatter.validate_options(options)
    stack = formatter.build_filter_stack(stack, options)
    stack.postprocess.append(filters.SerializerUnicode())
    return "".join(stack.run(sql, encoding))


def split(
    sql: str, encoding: str | None = None, strip_semicolon: bool = False
) -> list[str]:
    """Split *sql* into single statements.

    :param sql: A string containing one or more SQL statements.
    :param encoding: The encoding of the statement (optional).
    :param strip_semicolon: If True, remove trailing semicolons
        (default: False).
    :returns: A list of strings.
    """
    stack = engine.FilterStack(strip_semicolon=strip_semicolon)
    return [str(stmt).strip() for stmt in stack.run(sql, encoding)]
