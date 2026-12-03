"""Tests for sqlparse.incremental."""

import io

import pytest

import sqlparse
from sqlparse import incremental


def assert_matches_full_parse(script):
    """The incremental state must equal a full re-parse of the text."""
    full = sqlparse.parse(script.text)
    assert [str(stmt) for stmt in script.statements] == \
        [str(stmt) for stmt in full]
    pos = 0
    for span, stmt in zip(script.spans, full):
        assert span.statement is not None
        assert (span.start, span.end) == (pos, pos + len(str(stmt)))
        assert script.text[span.start:span.end] == str(stmt)
        pos = span.end


def test_edit_comment_then_delete_closing_quote():
    # A short script edited twice: first a comment in the middle is
    # changed, then a closing quote is deleted.  Both incremental
    # results must equal a full re-parse, with different reuse ranges.
    script = incremental.Script(
        'SELECT 1;\n'
        '-- middle comment\n'
        'SELECT ' + chr(39) + 'a' + chr(39) + ';\n'
        'SELECT ' + chr(39) + 'b' + chr(39) + ';\n'
        'SELECT 3;\n'
    )
    assert_matches_full_parse(script)

    # Edit 1: change the comment in the middle of the script.
    start = script.text.index('middle')
    res1 = script.apply_edit(start, start + len('middle'), 'changed')
    assert_matches_full_parse(script)
    # Only the statement containing the comment was parsed again, the
    # statements before and after it were reused.
    assert res1.reparsed == (1,)
    assert res1.reused == (0, 2, 3)

    # Edit 2: delete the closing quote of the string in the middle.
    quote = script.text.index(chr(39) + 'a' + chr(39)) + 2
    res2 = script.apply_edit(quote, quote + 1, '')
    assert_matches_full_parse(script)
    # The unterminated string swallows the next statement, so the reuse
    # range differs from the first edit.
    assert res2.reused != res1.reused
    assert res2.reused == (0, 2)
    assert len(res2.spans) == 3


def test_reused_statements_keep_identity_and_shift_positions():
    script = incremental.Script('SELECT 1;\nSELECT 2;\nSELECT 3;')
    before = script.spans
    start = script.text.index('2')
    res = script.apply_edit(start, start + 1, '22')
    assert_matches_full_parse(script)
    assert res.reused == (0, 2)
    assert res.reparsed == (1,)
    # Reused statements are the very same objects ...
    assert res.spans[0].statement is before[0].statement
    assert res.spans[2].statement is before[2].statement
    assert res.spans[1].statement is not before[1].statement
    # ... with positions recomputed after the edit.
    assert res.spans[0].start == before[0].start
    assert res.spans[2].start == before[2].start + 1
    assert res.spans[2].end == before[2].end + 1


def test_procedure_body_delimiter_edit_expands_range():
    script = incremental.Script(
        'CREATE PROCEDURE p() BEGIN SELECT 1; END;\n'
        'SELECT 2;\n'
    )
    start = script.text.index(' END;')
    res = script.apply_edit(start, start + 4, ';')
    assert_matches_full_parse(script)
    # Removing END merges the following statement into the body.
    assert len(res.spans) == 1
    assert res.reused == ()
    assert res.reparsed == (0,)


def test_edit_in_trailing_whitespace():
    script = incremental.Script('SELECT 1;\n\n')
    res = script.apply_edit(len(script.text), len(script.text), '\n')
    assert_matches_full_parse(script)
    # The last statement is parsed again because the edit could add
    # text that belongs to it (see below), earlier ones are reused.
    assert res.reused == ()
    assert res.reparsed == (0,)


def test_comment_appended_to_last_statement():
    # A comment right after the semicolon is absorbed into the last
    # statement, so appending it changes the last statement.
    script = incremental.Script('SELECT 1;')
    res = script.apply_edit(len(script.text), len(script.text), '-- x\n')
    assert_matches_full_parse(script)
    assert str(script.statements[-1]) == 'SELECT 1;-- x\n'
    assert res.reparsed == (0,)


def test_edit_into_empty_script():
    script = incremental.Script('')
    res = script.apply_edit(0, 0, 'SELECT 1;')
    assert_matches_full_parse(script)
    assert res.reused == ()
    assert res.reparsed == (0,)


def test_invalid_edit_range():
    script = incremental.Script('SELECT 1;')
    with pytest.raises(ValueError):
        script.apply_edit(4, 2, 'x')
    with pytest.raises(ValueError):
        script.apply_edit(-1, 2, 'x')
    with pytest.raises(ValueError):
        script.apply_edit(0, 100, 'x')


def test_parsestream():
    script = incremental.parsestream(io.StringIO('SELECT 1;\nSELECT 2;'))
    assert_matches_full_parse(script)
    assert len(script.statements) == 2


def test_sequential_edits():
    script = incremental.Script('SELECT 1;\nSELECT 2;\nSELECT 3;\n')
    for value in (chr(39), 'x', ');', ''):
        pos = script.text.index('2')
        script.apply_edit(pos, pos, value)
        assert_matches_full_parse(script)
