"""Tests for conservative SQL expression fingerprints."""

import pytest

import sqlparse
from sqlparse.fingerprint import (
    ExpressionParseError,
    canonicalize_expression,
    compare_expressions,
    diff_expressions,
    fingerprint_expression,
    group_expressions,
)

ALIASES = {"oid": "order_id", "uid": "user_id"}


def test_alias_and_and_equality_normalization():
    left = "order_id = 1001 AND pay_status = 2"
    right = "pay_status = 2 AND oid = 1001"

    assert fingerprint_expression(left, ALIASES) == fingerprint_expression(
        right, ALIASES
    )
    comparison = compare_expressions(left, right, ALIASES)
    assert comparison.equivalent
    assert comparison.difference is None


def test_swapped_equality_with_function_and_alias():
    left = "DATE(created_at) = '2026-12-02' AND user_id = 7"
    right = "'2026-12-02' = DATE(created_at) AND 7 = uid"

    comparison = compare_expressions(left, right, ALIASES)
    assert comparison.equivalent
    assert comparison.left.shape == (
        "AND((= col:user_id number:7), "
        "(= DATE(col:created_at) string:'2026-12-02'))"
    )


def test_alias_pairs_and_transitive_mapping():
    assert fingerprint_expression("a = x", [("x", "b")]) == (
        fingerprint_expression("a = b")
    )
    assert fingerprint_expression("a = old_name", {"old_name": "middle",
                                                   "middle": "canonical"}) == (
        fingerprint_expression("a = canonical")
    )


@pytest.mark.parametrize(
    "left,right",
    [
        ("a = b", "b = a"),
        ("a <> b", "b <> a"),
        ("a != b", "b != a"),
        ("a AND b AND c", "c AND b AND a"),
        ("a AND b", "b AND a"),
    ],
)
def test_supported_commutative_normalization(left, right):
    assert fingerprint_expression(left) == fingerprint_expression(right)


@pytest.mark.parametrize(
    "left,right",
    [
        ("a > b", "b > a"),
        ("a + b", "b + a"),
        ("a * b", "b * a"),
        ("a OR b", "b OR a"),
        ("f(a, b)", "f(b, a)"),
    ],
)
def test_unsupported_reordering_remains_distinct(left, right):
    assert fingerprint_expression(left) != fingerprint_expression(right)


def test_string_and_number_are_distinct_and_points_to_literal():
    comparison = compare_expressions("user_id = '1001'", "user_id = 1001")

    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.reason == "node-kind"
    assert difference.left_token is not None
    assert difference.right_token is not None
    assert difference.left_token.value == "'1001'"
    assert difference.right_token.value == "1001"
    assert "String" in str(difference.left_token.ttype)
    assert "Number" in str(difference.right_token.ttype)
    assert difference.left_span.start == 10
    assert difference.right_span.start == 10


@pytest.mark.parametrize("left_value,right_value", [("100", "1000"),
                                                    ("1", "2"),
                                                    ("1", "1.0"),
                                                    ("1", "01")])
def test_different_number_spellings_are_not_merged(left_value, right_value):
    left = f"amount = {left_value}"
    right = f"amount = {right_value}"
    comparison = compare_expressions(left, right)

    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.left_token.value == left_value
    assert difference.right_token.value == right_value


def test_unknown_operators_are_preserved_and_not_commuted():
    assert fingerprint_expression("a @@ b") == fingerprint_expression("a @@ b")

    comparison = compare_expressions("tags @> '{}'", "tags <@ '{}'")
    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.reason == "node-label"
    assert difference.path == ()
    assert difference.left_token.value == "@>"
    assert difference.right_token.value == "<@"


def test_parentheses_are_part_of_the_shape():
    assert fingerprint_expression("(a = 1)") != fingerprint_expression("a = 1")

    comparison = compare_expressions("(a = 1) AND b", "a = 1 AND b")
    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.reason == "node-kind"
    assert difference.left_token.value == "("
    assert difference.right_token.value == "="


def test_not_is_preserved_as_a_node():
    assert fingerprint_expression("NOT a") != fingerprint_expression("a")
    assert fingerprint_expression("NOT (a = 1)") != fingerprint_expression("(a = 1)")
    assert fingerprint_expression("NOT NOT a") != fingerprint_expression("NOT a")

    comparison = compare_expressions("NOT (a = 1)", "a = 1")
    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.left_token.value == "NOT"


def test_null_predicate_and_not_null_are_distinct():
    assert fingerprint_expression("a IS NULL") != fingerprint_expression(
        "a IS NOT NULL"
    )
    assert fingerprint_expression("a IS NULL") != fingerprint_expression("a")
    assert fingerprint_expression("a IS NULL") != fingerprint_expression("a = 'NULL'")

    comparison = compare_expressions("a IS NULL", "a IS NOT NULL")
    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.reason == "modifier"
    assert difference.right_token.value == "NOT NULL"
    assert difference.right_span.start == 5
    assert difference.right_span.end == 13


def test_function_argument_order_is_significant():
    comparison = compare_expressions("f(a, b)", "f(b, a)")

    assert not comparison.equivalent
    difference = comparison.difference
    assert difference is not None
    assert difference.path == (0,)
    assert difference.left_token.value == "a"
    assert difference.right_token.value == "b"

    assert fingerprint_expression("f(a, b)") == fingerprint_expression("f(a, b) ")
    assert fingerprint_expression("COUNT(DISTINCT x)") != fingerprint_expression(
        "COUNT(x)"
    )


def test_diff_returns_none_for_equal_fingerprints():
    assert diff_expressions("a = 1 AND b = 2", "b = 2 AND 1 = a") is None


def test_group_expressions_by_fingerprint_with_aliases():
    expressions = [
        "order_id = 1 AND status = 2",
        "status = 2 AND oid = 1",
        "user_id = '1'",
        "user_id = 1",
        "f(a, b)",
        "f(b, a)",
    ]
    groups = group_expressions(expressions, ALIASES)

    assert len(groups) == 5
    same_group = next(
        fingerprints
        for fingerprints in groups.values()
        if any(fp.shape.startswith("AND") for fp in fingerprints)
    )
    assert len(same_group) == 2


def test_accepts_sqlparse_statement_and_is_deterministic():
    statement = sqlparse.parse("a = 1")[0]
    first = canonicalize_expression(statement)
    second = canonicalize_expression("a = 1")

    assert first.digest == second.digest
    assert first.canonical == second.canonical
    assert fingerprint_expression("a = 1") == fingerprint_expression("a = 1")


def test_incomplete_expression_raises_parse_error():
    with pytest.raises(ExpressionParseError):
        canonicalize_expression("a =")


def test_top_level_sqlparse_api_is_exported():
    assert sqlparse.fingerprint_expression is fingerprint_expression
    assert sqlparse.compare_expressions is compare_expressions
    assert sqlparse.fingerprint.__name__ == "sqlparse.fingerprint"
