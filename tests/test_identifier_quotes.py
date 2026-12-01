import sqlite3

import pytest

import sqlparse
from sqlparse import (
    apply_changes,
    invert_changes,
    revert_changes,
    rewrite_identifier_quotes,
)
from sqlparse.exceptions import SQLParseError


def test_backticks_schema_alias_reserved_words_and_embedded_quotes():
    sql = (
        'SELECT `s`.`a"b` AS `order`, `t`.`select` '
        'FROM `main`.`odd``table` AS `t` '
        'JOIN `s`.`x` `left` ON `t`.`id` = `s`.`id`'
    )
    result = rewrite_identifier_quotes(sql)

    assert str(result) == (
        'SELECT "s"."a""b" AS "order", "t"."select" '
        'FROM "main"."odd`table" AS "t" '
        'JOIN "s"."x" "left" ON "t"."id" = "s"."id"'
    )
    assert result.revert() == sql


def test_double_quoted_identifiers_stay_canonical_and_strings_become_single():
    sql = 'SELECT "status" FROM "t" WHERE "status" = "active"'
    result = rewrite_identifier_quotes(sql)

    assert str(result) == 'SELECT "status" FROM "t" WHERE "status" = \'active\''
    assert [change.replacement for change in result.changes] == ["'active'"]


def test_case_business_strings_are_not_rewritten_to_identifiers():
    sql = (
        'SELECT CASE WHEN "status" = "active" THEN "done" '
        'ELSE "other" END AS "result" FROM "t"'
    )
    result = rewrite_identifier_quotes(sql)

    assert str(result) == (
        'SELECT CASE WHEN "status" = \'active\' THEN \'done\' '
        'ELSE \'other\' END AS "result" FROM "t"'
    )
    assert all(change.role == 'string' or change.original.startswith('"')
               for change in result.changes)


def test_same_name_literal_and_identifier_can_be_overridden_by_span():
    sql = 'SELECT "status" FROM "t" WHERE "status" = "status"'
    default = rewrite_identifier_quotes(sql)
    assert str(default).endswith('= \'status\'')

    rhs_start = sql.rindex('"status"')
    forced = rewrite_identifier_quotes(
        sql,
        interpretations={(rhs_start, rhs_start + len('"status"')): 'identifier'},
    )
    assert str(forced) == sql


def test_ambiguous_modes_and_resolver():
    sql = 'SELECT "a" + "b" FROM "t"'
    auto = rewrite_identifier_quotes(sql)
    assert str(auto) == 'SELECT "a" + \'b\' FROM "t"'

    forced = rewrite_identifier_quotes(sql, ambiguous='identifier')
    assert str(forced) == sql

    with pytest.raises(SQLParseError, match='Ambiguous quoted token'):
        rewrite_identifier_quotes(sql, ambiguous='error')

    def resolver(context):
        return 'string' if context['value'] == 'b' else None

    resolved = rewrite_identifier_quotes(sql, resolver=resolver)
    assert str(resolved) == 'SELECT "a" + \'b\' FROM "t"'


def test_reversible_change_ranges_and_ledger():
    sql = 'SELECT `a", "b` AS "x" FROM "t"'
    result = rewrite_identifier_quotes(sql)

    assert apply_changes(sql, result.changes) == str(result)
    assert revert_changes(str(result), result.changes) == sql
    assert apply_changes(str(result), invert_changes(result.changes)) == sql
    assert result.revert() == sql

    for change in result.changes:
        assert sql[change.start:change.end] == change.original
        assert str(result)[change.output_start:change.output_end] == change.replacement
        assert change.inverse().start == change.output_start
        assert change.as_dict()['reverse_start'] == change.output_start


def test_mysql_double_quotes_and_ansi_quotes():
    sql = 'SELECT "name" FROM `t` WHERE `name` = "value"'

    mysql = rewrite_identifier_quotes(sql, dialect='mysql')
    assert str(mysql) == 'SELECT "name" FROM "t" WHERE "name" = \'value\''

    ansi = rewrite_identifier_quotes(sql, dialect='mysql', ansi_quotes=True)
    assert str(ansi) == 'SELECT "name" FROM "t" WHERE "name" = "value"'

    strict = rewrite_identifier_quotes(
        sql, dialect='mysql', double_quoted_strings=True
    )
    assert str(strict) == 'SELECT \'name\' FROM "t" WHERE "name" = \'value\''


def test_known_strings_resolve_an_ambiguous_function_argument():
    sql = 'SELECT coalesce("fallback", "column") FROM "t"'
    result = rewrite_identifier_quotes(sql, known_strings={'fallback'})

    assert str(result) == 'SELECT coalesce(\'fallback\', "column") FROM "t"'


def test_formatter_and_alias_modules():
    assert sqlparse.format(
        'SELECT `a` FROM `t`', identifier_quotes='sqlite'
    ) == 'SELECT "a" FROM "t"'

    from sqlparse.quotes import rewrite_identifier_quotes as quoted

    assert str(quoted('SELECT `a` FROM `t`')) == 'SELECT "a" FROM "t"'


def test_execute_converted_query_on_in_memory_table_with_quoted_columns():
    connection = sqlite3.connect(':memory:')
    connection.execute(
        'CREATE TABLE "odd table" ('
        '"select" TEXT, "a""b" TEXT, "tick`x" TEXT, "status" TEXT, '
        '"active" TEXT, "order" TEXT)'
    )
    connection.execute(
        'INSERT INTO "odd table" VALUES (?, ?, ?, ?, ?, ?)',
        ('reserved', 'double-quote', 'backtick', 'column-value',
         'column-value', 'alias'),
    )

    sql = (
        'SELECT `select` AS `order`, `a"b`, `tick``x` '
        'FROM `odd table` WHERE `status` = `active`'
    )
    result = rewrite_identifier_quotes(sql, ambiguous='identifier')

    assert str(result) == (
        'SELECT "select" AS "order", "a""b", "tick`x" '
        'FROM "odd table" WHERE "status" = "active"'
    )
    assert connection.execute(str(result)).fetchall() == [
        ('reserved', 'double-quote', 'backtick')
    ]


def test_execute_case_business_strings_with_matching_column_name():
    connection = sqlite3.connect(':memory:')
    connection.execute(
        'CREATE TABLE "ledger" ("status" TEXT, "done" TEXT)'
    )
    connection.execute('INSERT INTO "ledger" VALUES (?, ?)', ('pending', 'COLUMN'))

    sql = (
        'SELECT CASE WHEN "status" = "pending" THEN "done" '
        'ELSE \'no\' END AS "result" FROM "ledger"'
    )
    result = rewrite_identifier_quotes(sql)

    assert str(result) == (
        'SELECT CASE WHEN "status" = \'pending\' THEN \'done\' '
        'ELSE \'no\' END AS "result" FROM "ledger"'
    )
    assert connection.execute(str(result)).fetchone() == ('done',)
