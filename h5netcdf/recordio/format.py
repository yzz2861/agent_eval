"""Streaming compound-record projection over netCDF classic files."""

from __future__ import annotations

import os
import struct
from collections.abc import Iterator, Sequence
from typing import Any, BinaryIO, Union

from .header import pad4, parse_header
from .io import DEFAULT_BLOCK_SIZE, BlockedFile, WindowReader
from .types import (
    FieldRange,
    IncompleteProjection,
    NC_CHAR,
    NetCDFFormatError,
    ProjectionResult,
    ProjectionSpec,
    Variable,
    _StructFormat,
)

FieldSelector = Union[str, tuple[str, Sequence[int]]]
PathOrFile = Union[str, os.PathLike[str], BinaryIO]

_RAISE = "raise"
_PARTIAL = "partial"
_DROP = "drop"

_UNPACK_CACHE: dict[tuple[int, int], struct.Struct] = {}


def _unpacker(type_code: int, count: int) -> struct.Struct:
    key = (type_code, count)
    unpacker = _UNPACK_CACHE.get(key)
    if unpacker is None:
        dtype = _StructFormat.from_code(type_code)
        unpacker = struct.Struct(">" + dtype.fmt * count)
        _UNPACK_CACHE[key] = unpacker
    return unpacker


class RecordVariable:
    """Open, block-bounded view of one netCDF classic file.

    The object is a context manager; use :meth:`project` to stream projected
    record fields, :meth:`project_column` to collect one column, or
    :meth:`read_all` for the historical full-read semantics.
    """

    def __init__(
        self,
        source: PathOrFile,
        block_size: int = DEFAULT_BLOCK_SIZE,
    ):
        self._owns_stream = isinstance(source, (str, os.PathLike))
        if self._owns_stream:
            self._stream = open(source, "rb")
        else:
            self._stream = source
        try:
            self.blocked = BlockedFile(self._stream, block_size)
            self.reader = WindowReader(self.blocked)
            self.header = parse_header(self._stream)
        except Exception:
            self.close()
            raise
        self._record_base = self._compute_record_base()

    def _compute_record_base(self) -> int:
        end = self.header.header_size
        for variable in self.header.variables:
            if not variable.is_record:
                end = max(end, variable.offset + pad4(variable.size))
        return end

    def __enter__(self) -> "RecordVariable":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_stream:
            self._stream.close()

    def variable(self, name: str) -> Variable:
        for variable in self.header.variables:
            if variable.name == name:
                return variable
        msg = f"unknown variable {name!r}"
        raise KeyError(msg)

    def record_variables(self) -> tuple[Variable, ...]:
        return tuple(v for v in self.header.variables if v.is_record)

    def _build_spec(self, selector: FieldSelector) -> ProjectionSpec:
        if isinstance(selector, str):
            variable = self.variable(selector)
            indices: tuple[int, ...] = ()
            label = selector
        else:
            name, raw_indices = selector
            variable = self.variable(name)
            indices = tuple(raw_indices)
            label = self._field_label(name, indices)
        if not variable.is_record:
            msg = f"variable {variable.name!r} is not a record variable"
            raise ValueError(msg)
        fixed_dims = variable.dimensions[1:]
        if len(indices) > len(fixed_dims):
            msg = (
                f"field path {label!r} has more indices than dimensions "
                f"of {variable.name!r}"
            )
            raise ValueError(msg)
        offset = 0
        for axis, (dim, index) in enumerate(zip(fixed_dims, indices)):
            if index < 0 or index >= dim.length:
                msg = f"field path {label!r} out of bounds for dimension {dim.name}"
                raise IndexError(msg)
            offset += index * self._stride(variable, axis + 1) * variable.dtype.size
        count = 1
        for dim in fixed_dims[len(indices):]:
            count *= dim.length
        return ProjectionSpec(
            variable=variable,
            field_path=indices,
            offset=offset,
            item_size=variable.dtype.size,
            count=count,
            type_code=variable.type_code,
        )

    @staticmethod
    def _stride(variable: Variable, axis: int) -> int:
        # C-contiguous element count past axis ``axis`` of the full variable
        # (including its leading record dimension at axis 0).
        stride = 1
        for dim in variable.dimensions[axis + 1 :]:
            stride *= dim.length
        return stride

    @staticmethod
    def _field_label(name: str, indices: tuple[int, ...]) -> str:
        if not indices:
            return name
        return f"{name}[{']['.join(str(i) for i in indices)}]"

    def _record_offsets(self, variable: Variable) -> tuple[int, int]:
        """Return ``(in_record_offset, padded_chunk_size)`` for a variable."""
        offset = 0
        for candidate in self.header.variables:
            if not candidate.is_record:
                continue
            if candidate.name == variable.name:
                return offset, pad4(candidate.chunk_size)
            offset += pad4(candidate.chunk_size)
        msg = f"variable {variable.name!r} is not stored in the record section"
        raise ValueError(msg)

    def project(
        self,
        fields: FieldSelector | Sequence[FieldSelector],
        *,
        start: int = 0,
        stop: int | None = None,
        on_incomplete: str = "raise",
        keep_prefix: bool = False,
    ) -> Iterator[Any]:
        """Yield projected values record by record.

        ``on_incomplete`` is ``"raise"`` (default, raise
        :class:`IncompleteProjection`), ``"drop"`` (silently stop at the first
        unverifiable record) or ``"partial"`` (emit one final dictionary that
        reports every verified field plus the affected record range).
        """
        if on_incomplete not in {_RAISE, _PARTIAL, _DROP}:
            msg = f"invalid on_incomplete value {on_incomplete!r}"
            raise ValueError(msg)
        selectors = self._normalize_fields(fields)
        specs = [self._build_spec(selector) for selector in selectors]
        labels = tuple(self._spec_label(selector) for selector in selectors)
        if len(set(labels)) != len(labels):
            msg = "duplicate field selectors"
            raise ValueError(msg)
        total = self.header.num_records
        if stop is None:
            stop = total
        if start < 0 or stop < start or stop > total:
            msg = f"record range {start}..{stop} outside 0..{total}"
            raise IndexError(msg)
        single = len(specs) == 1
        layout = []
        for label, spec in zip(labels, specs):
            in_record = self._record_offsets(spec.variable)[0]
            layout.append(
                {
                    "label": label,
                    "key": spec.variable.name if not single else label,
                    "spec": spec,
                    "in_record": in_record,
                }
            )
        verified_count = 0
        prefix: list[Any] = []
        for record_index in range(start, stop):
            record_origin = self._record_base + record_index * self.header.record_size
            values: dict[str, Any] = {}
            affected: list[FieldRange] = []
            for entry in layout:
                spec = entry["spec"]
                field = entry["label"]
                byte_offset = (
                    record_origin + entry["in_record"] + spec.offset
                )
                self.reader.seek(byte_offset)
                data, complete = self.reader.read_exact(spec.total_size)
                if complete:
                    values[entry["key"]] = decode_values(spec.type_code, data)
                    continue
                # A partially readable field still belongs to one record; a
                # zero-byte read means the whole remaining stream is absent.
                end_record = record_index + 1 if len(data) > 0 else None
                affected.append(
                    FieldRange(
                        field=field,
                        start=record_index,
                        end=end_record,
                        byte_offset=byte_offset + len(data),
                        reason="record stream truncated before field completed",
                    )
                )
            if not affected:
                row = next(iter(values.values())) if single else values
                verified_count += 1
                if keep_prefix:
                    prefix.append(row)
                yield row
                continue
            if on_incomplete == _DROP:
                return
            partial_record = values if values else None
            result = ProjectionResult(
                fields=labels,
                values=prefix,
                verified_count=verified_count,
                expected_count=self.header.num_records,
                complete=False,
                affected=tuple(affected),
                header=self.header,
                partial_index=record_index,
                partial_record=partial_record,
            )
            if on_incomplete == _PARTIAL:
                yield result
                return
            raise IncompleteProjection(result)

    def _normalize_fields(
        self, fields: FieldSelector | Sequence[FieldSelector]
    ) -> tuple[FieldSelector, ...]:
        if isinstance(fields, str):
            return (fields,)
        if (
            isinstance(fields, tuple)
            and len(fields) == 2
            and isinstance(fields[0], str)
            and isinstance(fields[1], (list, tuple))
        ):
            return (fields,)
        return tuple(fields)

    def _spec_label(self, selector: FieldSelector) -> str:
        if isinstance(selector, str):
            return selector
        return self._field_label(selector[0], tuple(selector[1]))

    def project_column(
        self,
        field: FieldSelector,
        *,
        start: int = 0,
        stop: int | None = None,
        on_incomplete: str = "raise",
    ) -> ProjectionResult:
        selectors = self._normalize_fields(field)
        labels = tuple(self._spec_label(selector) for selector in selectors)
        collected: list[Any] = []
        affected: tuple[FieldRange, ...] = ()
        partial_index = None
        partial_record = None
        for item in self.project(
            field,
            start=start,
            stop=stop,
            on_incomplete=on_incomplete,
            keep_prefix=True,
        ):
            if isinstance(item, ProjectionResult):
                affected = item.affected
                partial_index = item.partial_index
                partial_record = item.partial_record
                collected = list(item.values)
            else:
                collected.append(item)
        verified_count = len(collected)
        return ProjectionResult(
            fields=labels,
            values=collected,
            verified_count=verified_count,
            expected_count=self.header.num_records,
            complete=not affected,
            affected=affected,
            header=self.header,
            partial_index=partial_index,
            partial_record=partial_record,
        )

    def read_all(self) -> dict[str, list[Any]]:
        """Read every record variable fully, preserving all-or-nothing semantics."""
        if self.header.record_size == 0:
            return {}
        output: dict[str, list[Any]] = {
            variable.name: [] for variable in self.record_variables()
        }
        for record_index in range(self.header.num_records):
            record_origin = self._record_base + record_index * self.header.record_size
            for variable in self.record_variables():
                in_record, padded_chunk = self._record_offsets(variable)
                self.reader.seek(record_origin + in_record)
                raw, complete = self.reader.read_exact(padded_chunk)
                if not complete:
                    msg = (
                        f"truncated netCDF record stream at record {record_index}, "
                        f"variable {variable.name!r}"
                    )
                    raise NetCDFFormatError(msg)
                data = raw[: variable.chunk_size]
                output[variable.name].append(
                    decode_values(variable.type_code, data)
                )
        return output

    def read_fixed(self, name: str) -> Any:
        """Read a non-record (independent block) variable in full."""
        variable = self.variable(name)
        if variable.is_record:
            msg = f"{name!r} is a record variable; use project() or read_all()"
            raise ValueError(msg)
        self.reader.seek(variable.offset)
        data, complete = self.reader.read_exact(variable.size)
        if not complete:
            msg = f"truncated fixed variable {name!r}"
            raise NetCDFFormatError(msg)
        return decode_values(variable.type_code, data)


def decode_values(type_code: int, raw: bytes) -> Any:
    if type_code == NC_CHAR:
        return raw
    dtype = _StructFormat.from_code(type_code)
    count = len(raw) // dtype.size
    values = _unpacker(type_code, count).unpack(raw)
    return values[0] if count == 1 else values


def project_records(
    source: PathOrFile,
    fields: FieldSelector | Sequence[FieldSelector],
    *,
    start: int = 0,
    stop: int | None = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
    on_incomplete: str = "raise",
) -> Iterator[Any]:
    """Stream projected record fields from ``source`` without buffering them."""
    with RecordVariable(source, block_size=block_size) as view:
        yield from view.project(
            fields,
            start=start,
            stop=stop,
            on_incomplete=on_incomplete,
        )


def project_record_column(
    source: PathOrFile,
    field: FieldSelector,
    *,
    start: int = 0,
    stop: int | None = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
    on_incomplete: str = "raise",
) -> ProjectionResult:
    """Collect one projected column into a :class:`ProjectionResult`."""
    with RecordVariable(source, block_size=block_size) as view:
        return view.project_column(
            field,
            start=start,
            stop=stop,
            on_incomplete=on_incomplete,
        )


def read_records(source: PathOrFile) -> dict[str, list[Any]]:
    """Full record read; raises on any truncation, like the historical reader."""
    with RecordVariable(source) as view:
        return view.read_all()
