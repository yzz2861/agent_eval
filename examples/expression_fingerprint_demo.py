#!/usr/bin/env python3
"""Demonstrate conservative SQL expression fingerprints.

Run from the repository root:

    python examples/expression_fingerprint_demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlparse.fingerprint import compare_expressions

EQUIVALENT_CASES = [
    {
        "title": "column alias, AND order and equality swap",
        "left": "order_id = 1001 AND pay_status = 2",
        "right": "pay_status = 2 AND oid = 1001",
        "aliases": {"oid": "order_id"},
    },
    {
        "title": "function order preserved while equality sides swap",
        "left": "DATE(created_at) = '2026-12-02' AND user_id = 7",
        "right": "'2026-12-02' = DATE(created_at) AND 7 = uid",
        "aliases": {"uid": "user_id"},
    },
]

DIFFERENT_CASES = [
    {
        "title": "string literal is not the same shape as a number",
        "left": "user_id = '1001'",
        "right": "user_id = 1001",
        "aliases": None,
    },
    {
        "title": "different numeric spellings stay different",
        "left": "amount = 100",
        "right": "amount = 1000",
        "aliases": None,
    },
    {
        "title": "unknown operators are preserved exactly",
        "left": "tags @> '{}'",
        "right": "tags <@ '{}'",
        "aliases": None,
    },
]


def format_node(token, span) -> str:
    if token is None:
        return "<no token>"
    location = ""
    if span is not None and span.start is not None and span.end is not None:
        location = f" [chars {span.start}-{span.end}]"
    return f"{token.value!r} ({token.ttype}){location}"


def print_equivalent_case(index: int, case: dict) -> None:
    comparison = compare_expressions(
        case["left"], case["right"], case["aliases"]
    )
    print(f"\nEquivalent pair {index}: {case['title']}")
    print(f"  A: {case['left']}")
    print(f"  B: {case['right']}")
    if case["aliases"]:
        print(f"  aliases: {case['aliases']}")
    print(f"  fingerprint: {comparison.left.digest}")
    print(f"  canonical shape: {comparison.left.shape}")
    print("  first difference: none")


def print_different_case(index: int, case: dict) -> None:
    comparison = compare_expressions(
        case["left"], case["right"], case["aliases"]
    )
    difference = comparison.difference
    print(f"\nDifferent pair {index}: {case['title']}")
    print(f"  A: {case['left']}")
    print(f"  B: {case['right']}")
    assert difference is not None
    print(f"  first difference reason: {difference.reason}")
    print(f"  first difference message: {difference.message}")
    print(f"  A node: {format_node(difference.left_token, difference.left_span)}")
    print(f"  B node: {format_node(difference.right_token, difference.right_span)}")
    path = " > ".join(str(part) for part in difference.path)
    print(f"  canonical path: {path or '<root>'}")
    print(f"  A shape: {comparison.left.shape}")
    print(f"  B shape: {comparison.right.shape}")


def main() -> int:
    print("sqlparse expression fingerprint samples")

    for index, case in enumerate(EQUIVALENT_CASES, start=1):
        print_equivalent_case(index, case)
        comparison = compare_expressions(
            case["left"], case["right"], case["aliases"]
        )
        assert comparison.equivalent, case["title"]

    for index, case in enumerate(DIFFERENT_CASES, start=1):
        print_different_case(index, case)
        comparison = compare_expressions(
            case["left"], case["right"], case["aliases"]
        )
        assert not comparison.equivalent, case["title"]
        assert comparison.difference is not None
        assert comparison.difference.left_token is not None
        assert comparison.difference.right_token is not None

    print("\nAll sample assertions passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
