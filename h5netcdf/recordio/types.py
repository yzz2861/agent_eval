"""Shared data structures for netCDF classic record projection.

These types deliberately stay independent of numpy so the projector works in
environments where only the Python standard library is available.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# External netCDF-3 type tags.
NC_BYTE = 1
NC_CHAR = 2
NC_SHORT = 3
NC_INT = 4
NC_FLOAT = 5
NC_DOUBLE = 6
# CDF-5 extensions.
NC_UBYTE = 7
NC_USHORT = 8
NC_UINT = 9
NC_INT64 = 10
NC_UINT64 = 11


class _StructFormat(Enum):
    """``struct`` format character and byte size for an external type."""

    BYTE = (NC_BYTE, "b", 1, False)
    CHAR = (NC_CHAR, "c", 1, False)
    SHORT = (NC_SHORT, "h", 2, False)
    INT = (NC_INT, "i", 4, False)
    FLOAT = (NC_FLOAT, "f", 4, False)
    DOUBLE = (NC_DOUBLE, "d", 8, False)
    UBYTE = (NC_UBYTE, "B", 1, True)
    USHORT = (NC_USHORT, "H", 2, True)
    UINT = (NC_UINT, "I", 4, True)
    INT64 = (NC_INT64, "q", 8, True)
    UINT64 = (NC_UINT64, "Q", 8, True)

    def __init__(self, type_code: int, fmt: str, size: int, cdf5: bool):
        self.type_code = type_code
        self.fmt = fmt
        self.size = size
        self.cdf5 = cdf5

    @classmethod
    def from_code(cls, type_code: int) -> "_StructFormat":
        for member in cls:
            if member.type_code == type_code:
                return member
        msg = f"unsupported netCDF type code {type_code}"
        raise ValueError(msg)


@dataclass(frozen=True)
class Dimension:
    name: str
    length: int
    unlimited: bool


@dataclass(frozen=True)
class Attribute:
    name: str
    type_code: int
    values: tuple[Any, ...]


@dataclass(frozen=True)
class Variable:
    """Metadata for one variable in a netCDF classic file."""

    name: str
    type_code: int
    dimensions: tuple[Dimension, ...]
    attrs: tuple[Attribute, ...]
    size: int
    offset: int
    # Storage bookkeeping populated by the header parser.
    chunk_size: int = 0
    is_record: bool = False

    @property
    def dtype(self) -> _StructFormat:
        return _StructFormat.from_code(self.type_code)

    @property
    def shape(self) -> tuple[int, ...]:
        return tuple(dim.length for dim in self.dimensions)


@dataclass(frozen=True)
class Header:
    version: int
    stream: bool
    dimensions: tuple[Dimension, ...]
    variables: tuple[Variable, ...]
    record_dimension: Dimension | None
    record_size: int
    num_records: int
    header_size: int = 0


@dataclass(frozen=True)
class ProjectionSpec:
    """Which bytes of one record belong to a projected field.

    A field path is either ``()`` (the whole variable, including nested
    sub-arrays) or a tuple of indices into successive dimensions, with the
    leading record dimension removed.
    """

    variable: Variable
    field_path: tuple[int, ...]
    offset: int
    item_size: int
    count: int
    type_code: int

    @property
    def total_size(self) -> int:
        return self.item_size * self.count


@dataclass(frozen=True)
class FieldRange:
    """Record-index range for which a field could not be verified.

    ``start`` and ``end`` form a half-open interval; ``end`` is ``None`` when
    truncation prevents locating the end of the file's record stream.
    """

    field: str
    start: int
    end: int | None
    byte_offset: int
    reason: str


@dataclass(frozen=True)
class ProjectionResult:
    """Boundaries and values produced by a projection.

    ``values`` contains one entry per verified record, in record order.
    Multi-field projections use dictionaries keyed by field name.
    """

    fields: tuple[str, ...]
    values: list[Any]
    verified_count: int
    expected_count: int
    complete: bool
    affected: tuple[FieldRange, ...] = field(default_factory=tuple)
    header: Header | None = None
    partial_index: int | None = None
    partial_record: Any = None

    @property
    def affected_records(self) -> tuple[int, int | None]:
        if not self.affected:
            return (0, 0)
        start = min(item.start for item in self.affected)
        ends = [item.end for item in self.affected if item.end is not None]
        end = max(ends) if len(ends) == len(self.affected) else None
        return (start, end)


class NetCDFFormatError(Exception):
    """Raised when a file does not conform to the netCDF classic layout."""


class IncompleteProjection(NetCDFFormatError):
    """Raised by strict projections when a record cannot be fully verified.

    The partial :class:`ProjectionResult` is attached so callers can still
    consume every field that was verified before truncation.
    """

    def __init__(self, result: ProjectionResult):
        self.result = result
        start, end = result.affected_records
        span = f"record {start}" if end is None else f"records {start}..{end - 1}"
        fields = ", ".join(sorted({item.field for item in result.affected}))
        super().__init__(
            f"projection incomplete for {span}; unverifiable fields: {fields}"
        )
