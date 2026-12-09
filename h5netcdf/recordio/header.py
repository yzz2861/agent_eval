"""Parser for the netCDF classic (and 64-bit offset / CDF-5) header.

The parser only touches the header bytes; record data is read lazily by the
projector in :mod:`h5netcdf.recordio.format`.
"""

from __future__ import annotations

import struct
from typing import BinaryIO

from .types import (
    Attribute,
    Dimension,
    Header,
    NC_CHAR,
    NetCDFFormatError,
    Variable,
    _StructFormat,
)

MAGIC_CLASSIC = b"CDF\x01"
MAGIC_OFFSET64 = b"CDF\x02"
MAGIC_CDF5 = b"CDF\x05"
_ABSENT = 0
_PRESENT = 11


def pad4(size: int) -> int:
    """Return the 4-byte padded allocation for ``size`` bytes."""
    return (size + 3) & ~3


class _HeaderReader:
    def __init__(self, stream: BinaryIO, offset_size: int, cdf5: bool):
        self._stream = stream
        self._offset_size = offset_size
        self._cdf5 = cdf5

    def read(self, count: int, what: str = "header") -> bytes:
        data = self._stream.read(count)
        if len(data) != count:
            msg = f"truncated netCDF file while reading {what}"
            raise NetCDFFormatError(msg)
        return data

    def read_int(self, what: str = "integer") -> int:
        return struct.unpack(">i", self.read(4, what))[0]

    def read_nonneg(self, what: str = "non-negative integer") -> int:
        value = self.read_int(what)
        if value < 0:
            msg = f"expected non-negative {what}, got {value}"
            raise NetCDFFormatError(msg)
        return value

    def read_offset(self) -> int:
        if self._offset_size == 4:
            return struct.unpack(">I", self.read(4, "offset"))[0]
        return struct.unpack(">Q", self.read(8, "offset"))[0]

    def read_name(self) -> str:
        length = self.read_nonneg("name length")
        raw = self.read(length, "name")
        padding = pad4(length) - length
        if padding:
            self.read(padding, "name padding")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as err:
            msg = "netCDF names must be UTF-8 encoded"
            raise NetCDFFormatError(msg) from err

    def read_dimensions(self) -> list[Dimension]:
        tag = self.read_nonneg("dimension list tag")
        if tag == _ABSENT:
            return []
        if tag != _PRESENT:
            msg = f"invalid dimension list tag {tag}"
            raise NetCDFFormatError(msg)
        count = self.read_nonneg("dimension count")
        dimensions: list[Dimension] = []
        for index in range(count):
            name = self.read_name()
            length = self.read_nonneg("dimension length")
            unlimited = length == 0 and index == 0
            dimensions.append(Dimension(name, length, unlimited))
        return dimensions

    def read_attributes(self) -> list[Attribute]:
        tag = self.read_nonneg("attribute list tag")
        if tag == _ABSENT:
            return []
        if tag != _PRESENT:
            msg = f"invalid attribute list tag {tag}"
            raise NetCDFFormatError(msg)
        count = self.read_nonneg("attribute count")
        attributes: list[Attribute] = []
        for _ in range(count):
            name = self.read_name()
            type_code = self.read_nonneg("attribute type")
            nelems = self.read_nonneg("attribute element count")
            dtype = _StructFormat.from_code(type_code)
            if dtype.cdf5 and not self._cdf5:
                msg = f"type code {type_code} requires CDF-5"
                raise NetCDFFormatError(msg)
            raw = self.read(nelems * dtype.size, "attribute values")
            padding = pad4(nelems * dtype.size) - nelems * dtype.size
            if padding:
                self.read(padding, "attribute padding")
            if type_code == NC_CHAR:
                values: tuple[object, ...] = (raw,)
            else:
                values = struct.unpack(">" + dtype.fmt * nelems, raw)
            attributes.append(Attribute(name, type_code, values))
        return attributes

    def read_variables(
        self, dimensions: list[Dimension], num_records: int
    ) -> list[Variable]:
        tag = self.read_nonneg("variable list tag")
        if tag == _ABSENT:
            return []
        if tag != _PRESENT:
            msg = f"invalid variable list tag {tag}"
            raise NetCDFFormatError(msg)
        count = self.read_nonneg("variable count")
        variables: list[Variable] = []
        for _ in range(count):
            name = self.read_name()
            dim_count = self.read_nonneg("dimension id count")
            dim_ids = [self.read_nonneg("dimension id") for _ in range(dim_count)]
            if any(dim_id >= len(dimensions) for dim_id in dim_ids):
                msg = f"variable {name!r} references an unknown dimension"
                raise NetCDFFormatError(msg)
            var_dims = tuple(dimensions[dim_id] for dim_id in dim_ids)
            attrs = tuple(self.read_attributes())
            type_code = self.read_nonneg("variable type")
            dtype = _StructFormat.from_code(type_code)
            if dtype.cdf5 and not self._cdf5:
                msg = f"type code {type_code} requires CDF-5"
                raise NetCDFFormatError(msg)
            vsize = self.read_nonneg("variable size")  # noqa: F841
            offset = self.read_offset()
            element_count = 1
            is_record = bool(var_dims) and var_dims[0].unlimited
            for dim in var_dims:
                dim_length = num_records if dim.unlimited else dim.length
                element_count *= dim_length
            size = element_count * dtype.size
            fixed_count = 1
            for dim in var_dims[1:] if is_record else var_dims:
                fixed_count *= dim.length
            chunk_size = fixed_count * dtype.size
            variables.append(
                Variable(
                    name=name,
                    type_code=type_code,
                    dimensions=var_dims,
                    attrs=attrs,
                    size=size,
                    offset=offset,
                    chunk_size=chunk_size,
                    is_record=is_record,
                )
            )
        return variables


def parse_header(stream: BinaryIO) -> Header:
    """Parse a netCDF classic header positioned at the start of ``stream``."""
    magic = stream.read(4)
    if magic == MAGIC_CLASSIC:
        version, offset_size, cdf5 = 1, 4, False
    elif magic == MAGIC_OFFSET64:
        version, offset_size, cdf5 = 2, 8, False
    elif magic == MAGIC_CDF5:
        version, offset_size, cdf5 = 5, 8, True
    else:
        msg = "not a netCDF classic file (bad magic number)"
        raise NetCDFFormatError(msg)

    reader = _HeaderReader(stream, offset_size, cdf5)
    num_records = reader.read_int("record count")
    if num_records < 0:
        # Writers encode an empty record dimension as -1 / zero length.
        num_records = 0
    dimensions = reader.read_dimensions()
    record_dimension = next(
        (dim for dim in dimensions if dim.unlimited), None
    )
    if record_dimension is not None:
        index = dimensions.index(record_dimension)
        dimensions[index] = Dimension(
            record_dimension.name, num_records, True
        )
        record_dimension = dimensions[index]
    reader.read_attributes()
    variables = reader.read_variables(dimensions, num_records)

    record_size = 0
    for variable in variables:
        if variable.is_record:
            record_size += pad4(variable.chunk_size)

    header_size = stream.tell()
    return Header(
        version=version,
        stream=version != 1,
        dimensions=tuple(dimensions),
        variables=tuple(variables),
        record_dimension=record_dimension,
        record_size=record_size,
        num_records=num_records,
        header_size=header_size,
    )
