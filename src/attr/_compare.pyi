import enum
from collections.abc import Iterator
from typing import Any

from ._typing_compat import AttrsInstance_

class FieldComparisonStatus(enum.Enum):
    EQUAL: FieldComparisonStatus
    UNEQUAL: FieldComparisonStatus
    SKIPPED: FieldComparisonStatus
    UNAVAILABLE: FieldComparisonStatus

class SkipReason(enum.Enum):
    EQ_DISABLED: SkipReason
    MISSING_FIELD: SkipReason

class FieldComparison:
    name: str
    status: FieldComparisonStatus
    left_value: Any
    right_value: Any
    left_comparison_value: Any
    right_comparison_value: Any
    skip_reason: SkipReason | None
    error: BaseException | None

    def __init__(
        self,
        name: str,
        status: FieldComparisonStatus,
        left_value: Any = ...,
        right_value: Any = ...,
        left_comparison_value: Any = ...,
        right_comparison_value: Any = ...,
        skip_reason: SkipReason | None = ...,
        error: BaseException | None = ...,
    ) -> None: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...
    __hash__: None

class CompareResult:
    left: Any
    right: Any
    fields: tuple[FieldComparison, ...]

    def __init__(
        self, left: Any, right: Any, fields: tuple[FieldComparison, ...]
    ) -> None: ...
    @property
    def equal(self) -> bool: ...
    @property
    def differences(self) -> tuple[FieldComparison, ...]: ...
    @property
    def skipped(self) -> tuple[FieldComparison, ...]: ...
    @property
    def unavailable(self) -> tuple[FieldComparison, ...]: ...
    def __iter__(self) -> Iterator[FieldComparison]: ...
    def __len__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...
    __hash__: None

def compare(left: AttrsInstance_, right: AttrsInstance_) -> CompareResult: ...
