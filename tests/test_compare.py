# SPDX-License-Identifier: MIT

"""
Tests for structured attrs instance comparisons.
"""

import attr
import pytest

from attr._compare import FieldComparisonStatus, SkipReason, compare


@attr.frozen
class FrozenSnapshot:
    name: str = attr.ib(eq=str.lower)
    ignored: str = attr.ib(eq=False)
    amount: int = attr.ib()


@attr.frozen
class FrozenSnapshotV2(FrozenSnapshot):
    new_only: str = attr.ib(default="new")


@attr.frozen
class OtherSnapshot:
    name: str = attr.ib(eq=str.lower)
    ignored: str = attr.ib(eq=False)
    amount: int = attr.ib()
    extra: str = attr.ib()


class RaisingValue:
    def __eq__(self, other):
        raise RuntimeError("cannot compare")


class NonBooleanValue:
    def __eq__(self, other):
        return "yes"


class NotImplementedValue:
    def __eq__(self, other):
        return NotImplemented


class ReflectedValue:
    def __eq__(self, other):
        return isinstance(other, NotImplementedValue)


class ReflectedRaisingValue:
    def __eq__(self, other):
        raise RuntimeError("reflected failure")


def failing_key(value):
    raise ValueError("bad key")


class TestCompare:
    def test_uses_field_equality_definitions(self):
        result = compare(
            FrozenSnapshot("Alice", "old", 1),
            FrozenSnapshot("alice", "new", 1),
        )

        assert result.equal is True
        assert result.differences == ()
        assert [field.name for field in result] == [
            "name",
            "ignored",
            "amount",
        ]

        name = result.fields[0]
        assert name.status is FieldComparisonStatus.EQUAL
        assert name.left_value == "Alice"
        assert name.right_value == "alice"
        assert name.left_comparison_value == "alice"
        assert name.right_comparison_value == "alice"

        ignored = result.fields[1]
        assert ignored.status is FieldComparisonStatus.SKIPPED
        assert ignored.skip_reason is SkipReason.EQ_DISABLED

    def test_result_objects_support_equality_protocols(self):
        left = FrozenSnapshot("Alice", "old", 1)
        right = FrozenSnapshot("alice", "new", 1)

        assert compare(left, right) == compare(left, right)
        assert compare(left, right) != compare(
            FrozenSnapshot("Alice", "old", 2),
            right,
        )

    def test_uses_cmp_using_equality_definition(self):
        comparator = attr.cmp_using(
            eq=lambda left, right: left.strip() == right.strip()
        )
        C = attr.make_class(
            "C",
            {"name": attr.ib(eq=comparator)},
            frozen=True,
        )

        result = compare(C("  Alice  "), C("Alice"))

        assert result.equal is True
        assert result.fields[0].status is FieldComparisonStatus.EQUAL

    def test_reports_only_business_equality_differences(self):
        result = compare(
            FrozenSnapshot("Alice", "old", 1),
            FrozenSnapshot("alice", "new", 2),
        )

        assert result.equal is False
        assert [field.name for field in result.differences] == ["amount"]
        assert result.fields[1].status is FieldComparisonStatus.SKIPPED

    def test_base_and_new_subclass_skip_new_version_only_fields(self):
        left = FrozenSnapshot("Alice", "old", 1)
        right = FrozenSnapshotV2("Alice", "new", 1, "created")

        result = compare(left, right)

        assert result.equal is True
        assert result.differences == ()
        assert [field.name for field in result.skipped] == [
            "ignored",
            "new_only",
        ]
        assert result.skipped[1].skip_reason is SkipReason.MISSING_FIELD

    def test_reverse_direction_reports_missing_field_without_reading_it(self):
        left = FrozenSnapshotV2("Alice", "old", 1, "created")
        right = FrozenSnapshot("Alice", "new", 1)

        result = compare(left, right)

        assert result.equal is True
        missing = result.skipped[-1]
        assert missing.name == "new_only"
        assert missing.skip_reason is SkipReason.MISSING_FIELD
        assert missing.left_value is None
        assert missing.right_value is None

    def test_common_fields_use_each_class_own_definition(self):
        left = OtherSnapshot("Alice", "ignored", 1, "left")
        right = FrozenSnapshotV2("Alice", "ignored", 1, "right")

        result = compare(left, right)
        name, ignored, amount, extra, new_only = result.fields

        assert name.status is FieldComparisonStatus.EQUAL
        assert name.left_comparison_value == "alice"
        assert ignored.status is FieldComparisonStatus.SKIPPED
        assert amount.status is FieldComparisonStatus.EQUAL
        assert extra.status is FieldComparisonStatus.SKIPPED
        assert extra.skip_reason is SkipReason.MISSING_FIELD
        assert new_only.status is FieldComparisonStatus.SKIPPED
        assert new_only.skip_reason is SkipReason.MISSING_FIELD

    def test_field_disabled_on_either_class_is_skipped(self):
        Left = attr.make_class(
            "Left",
            {"name": attr.ib(), "amount": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {
                "name": attr.ib(),
                "amount": attr.ib(eq=False),
            },
            frozen=True,
        )

        result = compare(Left("Alice", 1), Right("Alice", 2))

        assert result.equal is True
        amount = result.fields[1]
        assert amount.status is FieldComparisonStatus.SKIPPED
        assert amount.skip_reason is SkipReason.EQ_DISABLED

    def test_value_access_failure_is_unavailable(self):
        class Broken:
            __attrs_attrs__ = FrozenSnapshot.__attrs_attrs__

            @property
            def name(self):
                raise LookupError("missing name")

            @property
            def ignored(self):
                return "ignored"

            @property
            def amount(self):
                return 1

        result = compare(
            Broken(),
            FrozenSnapshot("Alice", "ignored", 1),
        )

        name = result.fields[0]
        assert name.status is FieldComparisonStatus.UNAVAILABLE
        assert isinstance(name.error, LookupError)
        assert result.equal is True
        assert [field.name for field in result.unavailable] == ["name"]

    def test_key_failure_is_unavailable_and_keeps_raw_values(self):
        BrokenKey = attr.make_class(
            "BrokenKey",
            {"name": attr.ib(eq=failing_key), "amount": attr.ib()},
            frozen=True,
        )
        Good = attr.make_class(
            "Good",
            {"name": attr.ib(eq=str.lower), "amount": attr.ib()},
            frozen=True,
        )

        result = compare(
            BrokenKey("Alice", 1),
            Good("alice", 1),
        )

        name = result.fields[0]
        assert name.status is FieldComparisonStatus.UNAVAILABLE
        assert name.left_value == "Alice"
        assert name.right_value == "alice"
        assert name.left_comparison_value is None
        assert name.right_comparison_value is None
        assert isinstance(name.error, ValueError)
        assert result.differences == ()

    def test_value_equality_failure_is_unavailable(self):
        Left = attr.make_class(
            "Left",
            {"value": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {"value": attr.ib()},
            frozen=True,
        )

        result = compare(
            Left(RaisingValue()),
            Right(RaisingValue()),
        )

        field = result.fields[0]
        assert field.status is FieldComparisonStatus.UNAVAILABLE
        assert isinstance(field.error, RuntimeError)
        assert result.equal is True

    def test_non_boolean_equality_is_unavailable(self):
        Left = attr.make_class(
            "Left",
            {"value": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {"value": attr.ib()},
            frozen=True,
        )

        result = compare(
            Left(NonBooleanValue()),
            Right(NonBooleanValue()),
        )

        field = result.fields[0]
        assert field.status is FieldComparisonStatus.UNAVAILABLE
        assert isinstance(field.error, TypeError)

    def test_not_implemented_equality_is_unavailable(self):
        Left = attr.make_class(
            "Left",
            {"value": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {"value": attr.ib()},
            frozen=True,
        )

        result = compare(
            Left(NotImplementedValue()),
            Right(NotImplementedValue()),
        )

        field = result.fields[0]
        assert field.status is FieldComparisonStatus.UNAVAILABLE
        assert isinstance(field.error, TypeError)

    def test_reflected_boolean_equality_is_used(self):
        Left = attr.make_class(
            "Left",
            {"value": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {"value": attr.ib()},
            frozen=True,
        )

        result = compare(
            Left(NotImplementedValue()),
            Right(ReflectedValue()),
        )

        field = result.fields[0]
        assert field.status is FieldComparisonStatus.EQUAL

    def test_reflected_equality_failure_is_unavailable(self):
        Left = attr.make_class(
            "Left",
            {"value": attr.ib()},
            frozen=True,
        )
        Right = attr.make_class(
            "Right",
            {"value": attr.ib()},
            frozen=True,
        )

        result = compare(
            Left(NotImplementedValue()),
            Right(ReflectedRaisingValue()),
        )

        field = result.fields[0]
        assert field.status is FieldComparisonStatus.UNAVAILABLE
        assert isinstance(field.error, RuntimeError)

    def test_requires_attrs_instances(self):
        with pytest.raises(TypeError):
            compare(object(), FrozenSnapshot("Alice", "ignored", 1))

        with pytest.raises(attr.exceptions.NotAnAttrsClassError):
            compare(  # type: ignore[arg-type]
                str, FrozenSnapshot("Alice", "ignored", 1)
            )

        with pytest.raises(TypeError):
            compare(FrozenSnapshot("Alice", "ignored", 1), object())

    def test_public_namespaces_export_api(self):
        import attrs

        names = (
            "compare",
            "CompareResult",
            "FieldComparison",
            "FieldComparisonStatus",
            "SkipReason",
        )
        assert attrs.compare is attr.compare
        assert attrs.CompareResult is attr.CompareResult
        assert attrs.FieldComparison is attr.FieldComparison
        assert attrs.FieldComparisonStatus is attr.FieldComparisonStatus
        assert attrs.SkipReason is attr.SkipReason
        for name in names:
            assert name in attr.__all__
            assert name in attrs.__all__
