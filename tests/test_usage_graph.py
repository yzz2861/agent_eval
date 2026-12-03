import json

import pytest

import sqlparse
from sqlparse import analyze_usage
from sqlparse.usage import analyze_usage as usage_module_analyze
from sqlparse.usage_graph import UsageKind

ACCEPTANCE_SQL = """
SELECT
    amount AS amount,
    (
        SELECT SUM(o.amount)
        FROM orders AS o
        WHERE o.customer_id = c.id
          AND o.amount > c.amount
    ) AS amount_from_orders,
    "amount"
FROM customers AS c
"""


def _assert_position_matches_sql(graph, occurrence):
    position = occurrence.position
    assert ACCEPTANCE_SQL[position.start : position.end] == occurrence.raw
    line = ACCEPTANCE_SQL.splitlines()[position.line - 1]
    assert line[position.column - 1 : position.column - 1 + len(occurrence.raw)] == (
        occurrence.raw
    )
    assert position.end_line == position.line


def test_acceptance_query_graph_has_expected_uses_scopes_and_positions():
    graph = analyze_usage(ACCEPTANCE_SQL)

    assert [occurrence.kind for occurrence in graph.occurrences] == [
        UsageKind.INPUT_REFERENCE,
        UsageKind.OUTPUT_DECLARATION,
        UsageKind.INPUT_REFERENCE,
        UsageKind.INPUT_REFERENCE,
        UsageKind.OUTER_REFERENCE,
        UsageKind.INPUT_REFERENCE,
    ]

    for occurrence in graph.occurrences:
        _assert_position_matches_sql(graph, occurrence)

    output_alias = graph.occurrences[1]
    local_function_column = graph.occurrences[2]
    local_where_column = graph.occurrences[3]
    correlated_outer_column = graph.occurrences[4]
    quoted_column = graph.occurrences[5]

    assert (output_alias.position.line, output_alias.position.column) == (3, 15)
    assert output_alias.resolution == "select_output_alias"
    assert output_alias.resolved_scope_id == graph.scopes[0].id

    assert (correlated_outer_column.position.line,
            correlated_outer_column.position.column) == (8, 28)
    assert correlated_outer_column.qualifier == "c"
    assert correlated_outer_column.qualifier_quoted is False
    assert correlated_outer_column.scope_id == graph.scopes[1].id
    assert correlated_outer_column.resolved_scope_id == graph.scopes[0].id
    assert correlated_outer_column.resolved_relation == "c"
    assert correlated_outer_column.visible_scope_ids == [
        graph.scopes[1].id,
        graph.scopes[0].id,
    ]

    inner_scope = graph.scope_map[correlated_outer_column.scope_id]
    root_scope = graph.scopes[0]
    assert inner_scope.kind == "subquery"
    assert inner_scope.context == "select_list"
    assert inner_scope.correlation_allowed is True
    assert inner_scope.parent_id == root_scope.id
    assert "subquery[0.0]" in inner_scope.path
    assert root_scope.outputs[0].name == "amount"
    assert root_scope.outputs[1].name == "amount_from_orders"
    assert root_scope.relations[0].alias.name == "c"
    assert inner_scope.relations[0].alias.name == "o"

    assert local_function_column.qualifier == "o"
    assert local_function_column.resolved_scope_id == inner_scope.id
    assert local_where_column.qualifier == "o"
    assert local_where_column.resolved_scope_id == inner_scope.id

    assert quoted_column.quoted is True
    assert quoted_column.raw == '"amount"'
    assert quoted_column.name == "amount"
    assert quoted_column.kind == UsageKind.INPUT_REFERENCE

    serialized = graph.to_dict()
    json.dumps(serialized, ensure_ascii=False)
    assert serialized["occurrences"][4]["kind"] == "outer_reference"
    assert serialized["scopes"][1]["outputs"] == []


def test_public_api_aliases_share_entry_point():
    assert sqlparse.analyze_usage is analyze_usage
    assert sqlparse.usage.analyze_usage is analyze_usage
    assert usage_module_analyze is analyze_usage
    assert sqlparse.build_usage_graph is analyze_usage
    assert sqlparse.analyze_amount_usage is analyze_usage

    graph = sqlparse.usage.usage_graph("SELECT amount FROM customers")
    assert graph.target == "amount"
    assert graph.occurrences[0].kind == UsageKind.INPUT_REFERENCE
    assert sqlparse.usage_graph.analyze_usage is analyze_usage


def test_nested_subquery_inside_function_creates_one_subquery_scope():
    sql = """
    SELECT
        amount AS amount,
        COALESCE(
            (
                SELECT c.amount
                FROM orders AS o
                WHERE o.id = c.id
            ),
            0
        ) AS fallback_amount
    FROM customers AS c
    """
    graph = analyze_usage(sql)
    subquery_scopes = [scope for scope in graph.scopes if scope.kind == "subquery"]
    assert len(subquery_scopes) == 1

    correlated = next(
        occurrence
        for occurrence in graph.occurrences
        if occurrence.qualifier == "c"
        and occurrence.kind == UsageKind.OUTER_REFERENCE
    )
    assert correlated.scope_id == subquery_scopes[0].id
    assert correlated.resolved_scope_id == graph.scopes[0].id
    assert subquery_scopes[0].context == "select_expression"


def test_double_quoted_reserved_word_is_identifier_in_expression_and_alias():
    expression_graph = analyze_usage(
        'SELECT "SELECT" AS selected FROM t', target="SELECT"
    )
    expression = expression_graph.occurrences[0]
    assert expression.quoted is True
    assert expression.raw == '"SELECT"'
    assert expression.name == "SELECT"
    assert expression.kind == UsageKind.INPUT_REFERENCE
    assert expression.clause == "select_list"

    alias_graph = analyze_usage(
        'SELECT amount AS "ORDER" FROM orders', target="ORDER"
    )
    alias = alias_graph.occurrences[0]
    assert alias.quoted is True
    assert alias.raw == '"ORDER"'
    assert alias.kind == UsageKind.OUTPUT_DECLARATION
    assert alias_graph.scopes[0].outputs[0].name == "ORDER"


def test_unresolved_qualifier_remains_unknown():
    graph = analyze_usage("SELECT missing.amount FROM orders")
    occurrence = graph.occurrences[0]
    assert occurrence.kind == UsageKind.UNKNOWN
    assert occurrence.resolution == "unresolved_qualifier"
    assert occurrence.reason
    assert occurrence.qualifier == "missing"


def test_derived_table_correlation_is_conservatively_unknown_without_lateral():
    sql = """
    SELECT d.amount
    FROM customers AS c
    JOIN (
        SELECT c.amount AS amount
        FROM orders AS o
    ) AS d ON d.customer_id = c.id
    """
    graph = analyze_usage(sql)

    blocked = next(
        occurrence
        for occurrence in graph.occurrences
        if occurrence.resolution == "blocked_outer_correlation"
    )
    assert blocked.kind == UsageKind.UNKNOWN
    assert blocked.qualifier == "c"
    assert graph.scopes[0].id in blocked.candidate_scope_ids
    assert graph.scope_map[blocked.scope_id].context == "from_clause"
    assert graph.scope_map[blocked.scope_id].correlation_allowed is False

    outer_derived_reference = next(
        occurrence
        for occurrence in graph.occurrences
        if occurrence.qualifier == "d" and occurrence.kind == UsageKind.INPUT_REFERENCE
    )
    assert outer_derived_reference.resolved_scope_id == graph.scopes[0].id
    assert sql[
        outer_derived_reference.position.start : outer_derived_reference.position.end
    ] == "amount"


def test_cte_body_is_local_scope_and_cte_name_is_not_column_use():
    sql = """
    WITH totals AS (
        SELECT amount
        FROM orders
    )
    SELECT amount AS total_amount
    FROM totals
    """
    graph = analyze_usage(sql)
    kinds = [(occurrence.name, occurrence.kind.value) for occurrence in graph.occurrences]
    assert ("amount", "input_reference") in kinds
    assert any(
        scope.kind == "subquery" and scope.context == "cte_definition"
        for scope in graph.scopes
    )
    cte_scope = next(scope for scope in graph.scopes if scope.kind == "subquery")
    assert cte_scope.correlation_allowed is False
    root = graph.scopes[0]
    assert any(relation.kind == "cte" and relation.display_name == "totals" for relation in root.ctes)


def test_quoted_case_folding_is_sql_like_and_can_be_disabled():
    quoted_exact = analyze_usage('SELECT "Amount" FROM t', target="amount")
    assert quoted_exact.occurrences == []

    quoted_case_insensitive = analyze_usage(
        'SELECT "Amount" FROM t', target="amount", case_sensitive=False
    )
    assert quoted_case_insensitive.occurrences[0].kind == UsageKind.INPUT_REFERENCE

    unquoted_upper = analyze_usage("SELECT AMOUNT FROM t", target="amount")
    assert unquoted_upper.occurrences[0].kind == UsageKind.INPUT_REFERENCE


def test_mysql_double_quote_dialect_ambiguity_is_unknown_only_when_requested():
    standard = analyze_usage('SELECT "amount" FROM t', dialect="mysql")
    assert standard.occurrences[0].kind == UsageKind.INPUT_REFERENCE

    ambiguous = analyze_usage(
        'SELECT "amount" FROM t', dialect="mysql", ansi_quotes=False
    )
    assert ambiguous.occurrences[0].kind == UsageKind.UNKNOWN
    assert "ANSI_QUOTES" in ambiguous.occurrences[0].reason


def test_multiple_statements_have_global_positions_and_scopes():
    sql = "SELECT amount FROM a; SELECT amount FROM b;"
    graph = analyze_usage(sql)
    assert len(graph.scopes) == 2
    assert len(graph.occurrences) == 2
    for occurrence in graph.occurrences:
        assert sql[occurrence.position.start : occurrence.position.end] == "amount"
    assert graph.occurrences[0].scope_id == graph.scopes[0].id
    assert graph.occurrences[1].scope_id == graph.scopes[1].id


def test_invalid_target_is_rejected():
    with pytest.raises(ValueError, match="target"):
        analyze_usage("SELECT amount FROM t", target="")
    with pytest.raises(TypeError):
        analyze_usage(None)
