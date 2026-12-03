# SPDX-License-Identifier: MIT

"""
Structural equality comparisons for attrs instances.
"""

import enum

from ._make import fields


__all__ = [
    "CompareResult",
    "FieldComparison",
    "FieldComparisonStatus",
    "SkipReason",
    "compare",
]


class FieldComparisonStatus(enum.Enum):
    """
    The result of comparing one field on two attrs instances.
    """

    EQUAL = "equal"
    UNEQUAL = "unequal"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"


class SkipReason(enum.Enum):
    """
    Why a field could not participate in an equality comparison.
    """

    EQ_DISABLED = "eq_disabled"
    MISSING_FIELD = "missing_field"


class FieldComparison:
    """
    Equality information for one field.

    Attributes:
        name: The field's attrs name.
        status: Whether the field is equal, unequal, skipped, or unavailable.
        left_value: The field value on the left instance, when available.
        right_value: The field value on the right instance, when available.
        left_comparison_value: The value supplied to equality on the left.
        right_comparison_value: The value supplied to equality on the right.
        skip_reason: Why the field was skipped, when applicable.
        error: The exception that made comparison unavailable, if any.

    .. versionadded:: 26.2.0
    """

    __slots__ = (
        "error",
        "left_comparison_value",
        "left_value",
        "name",
        "right_comparison_value",
        "right_value",
        "skip_reason",
        "status",
    )
    __hash__ = None

    def __init__(
        self,
        name,
        status,
        left_value=None,
        right_value=None,
        left_comparison_value=None,
        right_comparison_value=None,
        skip_reason=None,
        error=None,
    ):
        self.name = name
        self.status = status
        self.left_value = left_value
        self.right_value = right_value
        self.left_comparison_value = left_comparison_value
        self.right_comparison_value = right_comparison_value
        self.skip_reason = skip_reason
        self.error = error

    def __eq__(self, other):
        if other.__class__ is not self.__class__:
            return NotImplemented

        return (
            self.name,
            self.status,
            self.left_value,
            self.right_value,
            self.left_comparison_value,
            self.right_comparison_value,
            self.skip_reason,
            self.error,
        ) == (
            other.name,
            other.status,
            other.left_value,
            other.right_value,
            other.left_comparison_value,
            other.right_comparison_value,
            other.skip_reason,
            other.error,
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return NotImplemented

        return not result

    def __repr__(self):
        return (
            "FieldComparison("
            f"name={self.name!r}, status={self.status!r}, "
            f"left_value={self.left_value!r}, "
            f"right_value={self.right_value!r}, "
            f"left_comparison_value={self.left_comparison_value!r}, "
            f"right_comparison_value={self.right_comparison_value!r}, "
            f"skip_reason={self.skip_reason!r}, error={self.error!r})"
        )


class CompareResult:
    """
    The field-by-field result of comparing two attrs instances.

    Only fields with status `FieldComparisonStatus.UNEQUAL` affect attrs
    business equality. Skipped and unavailable fields do not.

    Attributes:
        left: The left attrs instance.
        right: The right attrs instance.
        fields: Comparisons in left-class field order, followed by fields that
            only exist on the right class.

    .. versionadded:: 26.2.0
    """

    __slots__ = ("fields", "left", "right")
    __hash__ = None

    def __init__(self, left, right, fields):
        self.left = left
        self.right = right
        self.fields = tuple(fields)

    @property
    def equal(self):
        """
        Return whether no available compared field is unequal.

        Unavailable fields do not make this `False`; inspect `unavailable`
        before treating the comparison as complete.
        """
        return not any(
            field.status is FieldComparisonStatus.UNEQUAL
            for field in self.fields
        )

    @property
    def differences(self):
        """
        Return fields that affect business equality.
        """
        return tuple(
            field
            for field in self.fields
            if field.status is FieldComparisonStatus.UNEQUAL
        )

    @property
    def skipped(self):
        """
        Return fields that were intentionally not compared.
        """
        return tuple(
            field
            for field in self.fields
            if field.status is FieldComparisonStatus.SKIPPED
        )

    @property
    def unavailable(self):
        """
        Return fields whose comparison values could not be prepared or used.
        """
        return tuple(
            field
            for field in self.fields
            if field.status is FieldComparisonStatus.UNAVAILABLE
        )

    def __iter__(self):
        return iter(self.fields)

    def __len__(self):
        return len(self.fields)

    def __eq__(self, other):
        if other.__class__ is not self.__class__:
            return NotImplemented

        return (
            self.left,
            self.right,
            self.fields,
        ) == (other.left, other.right, other.fields)

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return NotImplemented

        return not result

    def __repr__(self):
        return (
            f"CompareResult(left={self.left!r}, right={self.right!r}, "
            f"fields={self.fields!r})"
        )


def compare(left, right):
    """
    Compare two attrs instances using their field equality definitions.

    Common field names are compared with the `Attribute.eq` and
    `Attribute.eq_key` definitions from each instance's own class. Fields that
    only exist on one class are reported and skipped instead of being read as
    differences.

    Args:
        left: An attrs instance.
        right: An attrs instance.

    Returns:
        CompareResult: A structured field-by-field comparison.

    Raises:
        TypeError: If either argument is not a class or attrs instance.
        attrs.exceptions.NotAnAttrsClassError:
            If either argument is a non-attrs class.

    .. versionadded:: 26.2.0
    """
    left_attributes = fields(left)
    right_attributes = fields(right)
    right_by_name = {field.name: field for field in right_attributes}
    left_names = {field.name for field in left_attributes}

    results = [
        _compare_field(
            left,
            right,
            field,
            right_by_name.get(field.name),
        )
        for field in left_attributes
    ]

    results.extend(
        _compare_field(left, right, None, field)
        for field in right_attributes
        if field.name not in left_names
    )

    return CompareResult(left, right, results)


def _compare_field(left, right, left_attribute, right_attribute):
    name = (
        left_attribute.name
        if left_attribute is not None
        else right_attribute.name
    )

    skipped = _get_skipped_comparison(
        name,
        left_attribute,
        right_attribute,
    )
    if skipped is not None:
        return skipped

    values, error = _get_values(left, right, name)
    if error is not None:
        return _unavailable(name, error=error)
    left_value, right_value = values

    comparison_values, error = _get_comparison_values(
        left_attribute,
        right_attribute,
        left_value,
        right_value,
    )
    if error is not None:
        return _unavailable(
            name,
            left_value=left_value,
            right_value=right_value,
            error=error,
        )
    left_comparison_value, right_comparison_value = comparison_values

    is_equal, error = _evaluate_equality(
        name,
        left_comparison_value,
        right_comparison_value,
    )
    if error is not None:
        return _unavailable(
            name,
            left_value=left_value,
            right_value=right_value,
            left_comparison_value=left_comparison_value,
            right_comparison_value=right_comparison_value,
            error=error,
        )

    return FieldComparison(
        name=name,
        status=(
            FieldComparisonStatus.EQUAL
            if is_equal
            else FieldComparisonStatus.UNEQUAL
        ),
        left_value=left_value,
        right_value=right_value,
        left_comparison_value=left_comparison_value,
        right_comparison_value=right_comparison_value,
    )


def _get_skipped_comparison(name, left_attribute, right_attribute):
    if left_attribute is None or right_attribute is None:
        return FieldComparison(
            name=name,
            status=FieldComparisonStatus.SKIPPED,
            skip_reason=SkipReason.MISSING_FIELD,
        )

    if not left_attribute.eq or not right_attribute.eq:
        return FieldComparison(
            name=name,
            status=FieldComparisonStatus.SKIPPED,
            skip_reason=SkipReason.EQ_DISABLED,
        )

    return None


def _comparison_value(attribute, value):
    if attribute.eq_key is None:
        return value

    return attribute.eq_key(value)


def _get_values(left, right, name):
    try:
        return (getattr(left, name), getattr(right, name)), None
    except Exception as error:  # noqa: BLE001
        return None, error


def _get_comparison_values(
    left_attribute,
    right_attribute,
    left_value,
    right_value,
):
    try:
        return (
            _comparison_value(left_attribute, left_value),
            _comparison_value(right_attribute, right_value),
        ), None
    except Exception as error:  # noqa: BLE001
        return None, error


def _evaluate_equality(name, left_value, right_value):
    try:
        result = left_value.__eq__(right_value)
        if result is NotImplemented:
            reflected_result = right_value.__eq__(left_value)
            if isinstance(reflected_result, bool):
                result = reflected_result
    except Exception as error:  # noqa: BLE001
        return None, error

    if not isinstance(result, bool):
        return None, TypeError(
            f"Equality for field '{name}' did not return a boolean."
        )

    return result, None


def _unavailable(
    name,
    *,
    left_value=None,
    right_value=None,
    left_comparison_value=None,
    right_comparison_value=None,
    error,
):
    return FieldComparison(
        name=name,
        status=FieldComparisonStatus.UNAVAILABLE,
        left_value=left_value,
        right_value=right_value,
        left_comparison_value=left_comparison_value,
        right_comparison_value=right_comparison_value,
        error=error,
    )
