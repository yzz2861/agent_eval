#
# Copyright (C) 2009-2020 the sqlparse authors and contributors
# <see AUTHORS file>
#
# This module is part of python-sqlparse and is released under
# the BSD License: https://opensource.org/licenses/BSD-3-Clause

"""Incremental re-parsing of SQL scripts.

This module is intended for tools that parse a SQL script over and over
while the user edits it, e.g. a migration script editor that re-parses on
every keystroke.  Instead of parsing the whole text again,
:class:`Script` keeps the parsed statements together with their offsets
in the source text.  When an edit is submitted via
:meth:`Script.apply_edit`, only the affected region is parsed again and
the :class:`~sqlparse.sql.Statement` objects of statements whose text did
not change are reused, with their positions recomputed.

Edits that touch quotes or procedure body delimiters (``BEGIN``/``END``
and friends) may change how the surrounding text is split into
statements.  In that case the affected region is expanded automatically:
parsing continues until the statement boundaries line up again with a
statement boundary from before the edit, so the result is always
identical to a full re-parse of the new text.
"""

from typing import IO, NamedTuple

from sqlparse import engine, lexer
from sqlparse import tokens as T
from sqlparse.sql import Statement

# Token types that a finished statement still absorbs into itself
# (mirrors StatementSplitter).  A boundary before such a token is not
# stable: the preceding statement would swallow it.
_ABSORBED = (T.Whitespace, T.Comment.Single)


class Span(NamedTuple):
    """Position of a parsed statement in the source text."""

    start: int
    """Offset of the first character of the statement."""

    end: int
    """Offset one past the last character of the statement."""

    statement: Statement
    """The parsed statement."""


class EditResult(NamedTuple):
    """Outcome of :meth:`Script.apply_edit`."""

    spans: tuple[Span, ...]
    """All statements of the edited text with recomputed positions."""

    reused: tuple[int, ...]
    """Indices into ``spans`` of statements reused from before the edit."""

    reparsed: tuple[int, ...]
    """Indices into ``spans`` of statements that were parsed again."""


def _iter_statements(text, encoding):
    stack = engine.FilterStack()
    stack.enable_grouping()
    return stack.run(text, encoding)


def _parse_spans(text, encoding):
    spans = []
    pos = 0
    for stmt in _iter_statements(text, encoding):
        pos_end = pos + len(str(stmt))
        spans.append(Span(pos, pos_end, stmt))
        pos = pos_end
    return spans


class Script:
    """A SQL script that is re-parsed incrementally as it is edited.

    :param text: A string containing zero or more SQL statements.
    :param encoding: The encoding of the text (optional).
    """

    def __init__(self, text: str, encoding: str | None = None):
        self._encoding = encoding
        self._text = text
        self._tokens = list(lexer.tokenize(text, encoding))
        self._spans = tuple(_parse_spans(text, encoding))

    @property
    def text(self) -> str:
        """The current source text."""
        return self._text

    @property
    def spans(self) -> tuple[Span, ...]:
        """The statements of the script with their positions."""
        return self._spans

    @property
    def statements(self) -> tuple[Statement, ...]:
        """The parsed statements of the script."""
        return tuple(span.statement for span in self._spans)

    def apply_edit(self, start: int, end: int, replacement: str) -> EditResult:
        """Replace ``text[start:end]`` by ``replacement`` and re-parse.

        Statements before the edited region keep their parsed
        :class:`~sqlparse.sql.Statement` objects.  The region from the
        beginning of the first statement overlapping the edit up to the
        point where statement boundaries line up with the previous parse
        again is parsed again; everything after that point is reused with
        shifted positions.  If the edit changes how preceding text is
        tokenized (e.g. an inserted or removed quote pairs with a quote
        in an earlier statement), the region is extended backwards to
        the nearest unaffected statement.  The result is identical to
        parsing the new text from scratch.

        :param start: Offset where the edit starts.
        :param end: Offset where the removed text ends.
        :param replacement: The inserted text.
        :returns: An :class:`EditResult` describing reused and re-parsed
            statements.
        """
        old_text = self._text
        if not 0 <= start <= end <= len(old_text):
            raise ValueError('invalid edit range')
        old_spans = self._spans
        old_tokens = self._tokens
        new_text = old_text[:start] + replacement + old_text[end:]
        delta = len(new_text) - len(old_text)
        new_tokens = list(lexer.tokenize(new_text, self._encoding))

        # Tokens before the edit are usually identical in both texts,
        # but an edit can also change how preceding text is tokenized:
        # an inserted or removed quote can pair with a quote in a
        # previous statement, and lookaheads can reclassify a keyword
        # (e.g. GO followed by a parenthesis becomes a function name).
        # Only the common token prefix is guaranteed to split as before.
        common = 0
        common_end = 0
        for old_tok, new_tok in zip(old_tokens, new_tokens):
            if old_tok != new_tok:
                break
            common += 1
            common_end += len(new_tok[1])

        if old_spans:
            # First old statement overlapping the edit.  Statements
            # ending exactly at the edit start are not affected by it.
            cand = None
            for idx, span in enumerate(old_spans):
                if span.end > start:
                    cand = idx
                    break
            if cand is None:
                # The edit touches only the whitespace trailing the last
                # statement.  That whitespace (and any comment in it) may
                # now be absorbed into the last statement, so the last
                # statement has to be parsed again as well.
                cand = len(old_spans) - 1

            # Walk back to the nearest statement start that is still a
            # sealed boundary in the edited text: inside the common
            # token prefix, or directly behind it if the token there
            # cannot be absorbed into the previous statement.
            while cand > 0:
                boundary = old_spans[cand].start
                if boundary < common_end:
                    break
                if boundary == common_end and (
                    common >= len(new_tokens)
                    or new_tokens[common][0] not in _ABSORBED
                ):
                    break
                cand -= 1
            prefix = old_spans[:cand]
            reparse_from = old_spans[cand].start
        else:
            prefix = old_spans
            reparse_from = 0

        # Old statements starting at or behind the end of the removed text
        # are candidates for reuse, keyed by their old offset.
        reusable = {}
        for idx in range(len(prefix), len(old_spans)):
            if old_spans[idx].start >= end:
                reusable[old_spans[idx].start] = idx

        new_spans = list(prefix)
        reused = list(range(len(prefix)))
        reparsed = []

        pos = reparse_from
        sync_at = None
        for stmt in _iter_statements(new_text[reparse_from:],
                                     self._encoding):
            pos_end = pos + len(str(stmt))
            new_spans.append(Span(pos, pos_end, stmt))
            reparsed.append(len(new_spans) - 1)
            pos = pos_end
            # If this statement ends where an old statement started (after
            # shifting by the edit size), the remaining text is unchanged
            # and splits exactly as before, so the tail can be reused.
            sync_at = reusable.get(pos - delta)
            if sync_at is not None:
                break

        if sync_at is not None:
            for idx in range(sync_at, len(old_spans)):
                span = old_spans[idx]
                new_spans.append(Span(span.start + delta, span.end + delta,
                                      span.statement))
                reused.append(len(new_spans) - 1)

        self._text = new_text
        self._tokens = new_tokens
        self._spans = tuple(new_spans)
        return EditResult(self._spans, tuple(reused), tuple(reparsed))


def parsestream(
    stream: str | IO[str], encoding: str | None = None
) -> Script:
    """Parse *stream* into a :class:`Script` for incremental updates.

    :param stream: A string or file-like object.
    :param encoding: The encoding of the stream contents (optional).
    :returns: A :class:`Script` instance.
    """
    if not isinstance(stream, str):
        stream = stream.read()
    return Script(stream, encoding)
