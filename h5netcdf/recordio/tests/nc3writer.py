"""Minimal netCDF-3 classic writer used only by the recordio tests."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from h5netcdf.recordio.header import MAGIC_CLASSIC, MAGIC_OFFSET64, pad4
from h5netcdf.recordio.types import NC_CHAR, _StructFormat


@dataclass
class _Dim:
    name: str
    length: int
    unlimited: bool = False


@dataclass
class _Var:
    name: str
    type_code: int
    dims: list[str]
    data: bytes


class NetCDF3Writer:
    def __init__(self) -> None:
        self.dims: list[_Dim] = []
        self.vars: list[_Var] = []

    def add_dim(self, name: str, length: int, unlimited: bool = False) -> None:
        self.dims.append(_Dim(name, length, unlimited))

    def add_var(
        self,
        name: str,
        type_code: int,
        dims: list[str],
        values: list[object] | bytes,
    ) -> None:
        dtype = _StructFormat.from_code(type_code)
        if type_code == NC_CHAR:
            if not isinstance(values, bytes):
                msg = "char data must be bytes"
                raise TypeError(msg)
            raw = values
        else:
            count = len(values)
            raw = struct.pack(">" + dtype.fmt * count, *values)
        self.vars.append(_Var(name, type_code, dims, raw))

    def write(self, path: str, offset64: bool = False) -> None:
        num_records = 0
        if any(dim.unlimited for dim in self.dims):
            record_dim = next(dim for dim in self.dims if dim.unlimited)
            num_records = record_dim.length
        dim_index = {dim.name: i for i, dim in enumerate(self.dims)}

        layouts: list[tuple[_Var, bool, int]] = []
        header_size = 4 + 4  # magic + numrecs
        header_size += 4 + 4  # dim tag + count
        for dim in self.dims:
            header_size += len(self._name_bytes(dim.name)) + 4
        header_size += 4  # empty global attribute list
        header_size += 4 + 4  # var tag + count
        for var in self.vars:
            header_size += len(self._name_bytes(var.name))
            header_size += 4 + 4 * len(var.dims)  # ndims + dim ids
            header_size += 4  # empty var attribute list
            header_size += 4 + 4 + (8 if offset64 else 4)
            is_record = bool(var.dims) and self.dims[
                dim_index[var.dims[0]]
            ].unlimited
            if is_record:
                per_record = len(var.data) // max(num_records, 1)
                layouts.append((var, True, pad4(per_record)))
            else:
                layouts.append((var, False, pad4(len(var.data))))

        fixed_cursor = header_size
        offsets: dict[str, int] = {}
        for var, is_record, padded in layouts:
            if not is_record:
                offsets[var.name] = fixed_cursor
                fixed_cursor += padded

        header = bytearray()
        header += MAGIC_OFFSET64 if offset64 else MAGIC_CLASSIC
        header += struct.pack(">i", num_records)
        header += struct.pack(">i", 11)
        header += struct.pack(">i", len(self.dims))
        for dim in self.dims:
            header += self._name_bytes(dim.name)
            header += struct.pack(">i", 0 if dim.unlimited else dim.length)
        header += struct.pack(">i", 0)
        header += struct.pack(">i", 11)
        header += struct.pack(">i", len(self.vars))
        for var, is_record, padded in layouts:
            header += self._name_bytes(var.name)
            header += struct.pack(">i", len(var.dims))
            for dim_name in var.dims:
                header += struct.pack(">i", dim_index[dim_name])
            header += struct.pack(">i", 0)
            header += struct.pack(">i", var.type_code)
            header += struct.pack(">i", len(var.data))
            if is_record:
                zero_offset = struct.pack(">Q", 0) if offset64 else struct.pack(">I", 0)
                header += zero_offset
            else:
                if offset64:
                    header += struct.pack(">Q", offsets[var.name])
                else:
                    header += struct.pack(">I", offsets[var.name])

        body = bytearray()
        for var, is_record, padded in layouts:
            if not is_record:
                body += var.data + b"\x00" * (padded - len(var.data))
        for record_index in range(num_records):
            for var, is_record, padded in layouts:
                if not is_record:
                    continue
                per_record = len(var.data) // num_records
                start = record_index * per_record
                piece = var.data[start : start + per_record]
                body += piece + b"\x00" * (padded - per_record)

        with open(path, "wb") as fh:
            fh.write(header)
            fh.write(body)

    @staticmethod
    def _name_bytes(name: str) -> bytes:
        raw = name.encode("utf-8")
        return (
            struct.pack(">i", len(raw))
            + raw
            + b"\x00" * (pad4(len(raw)) - len(raw))
        )
