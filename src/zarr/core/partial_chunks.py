"""Bounded diagnosis and degraded reads for short fixed-width Zarr chunks.

The regular read path decodes a whole chunk. When a raw fixed-width chunk is
truncated to a length that is not a multiple of its dtype item size, NumPy
raises the divisibility error seen for a full-range read. This module keeps
that strict behavior for normal indexing and adds a read-only local report.
"""

from __future__ import annotations

import math
import os
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

import numpy as np

from zarr.codecs.bytes import BytesCodec
from zarr.core.buffer import default_buffer_prototype
from zarr.core.indexing import BasicIndexer

if TYPE_CHECKING:
    from pathlib import Path

    from zarr.core.array import Array

STATUS_COMPLETE: Final = "complete"
STATUS_SHORT: Final = "short"
STATUS_MISSING: Final = "missing"
STATUS_LENGTH_MISMATCH: Final = "length_mismatch"
STATUS_UNREADABLE: Final = "unreadable"


def _slice_dict(value: slice) -> dict[str, int | None]:
    return {"start": value.start, "stop": value.stop, "step": value.step}


def _jsonable(value: Any) -> Any:
    if isinstance(value, slice):
        return _slice_dict(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, tuple | list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    return value


@dataclass(frozen=True, slots=True)
class CoordinateIssue:
    """A uniquely located coordinate range that cannot be fully decoded."""

    key: str
    chunk_coords: tuple[int, ...]
    coordinate_span: tuple[slice, ...]
    coordinates: tuple[Any, ...]
    reason: str
    detail: str
    expected_bytes: int | None
    actual_bytes: int
    missing_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "chunk_coords": list(self.chunk_coords),
            "coordinate_span": [_slice_dict(item) for item in self.coordinate_span],
            "coordinates": _jsonable(self.coordinates),
            "reason": self.reason,
            "detail": self.detail,
            "expected_bytes": self.expected_bytes,
            "actual_bytes": self.actual_bytes,
            "missing_bytes": self.missing_bytes,
        }


@dataclass(frozen=True, slots=True)
class ChunkDiagnosis:
    """The observed state of one chunk touched by a selection."""

    key: str
    chunk_coords: tuple[int, ...]
    coordinate_span: tuple[slice, ...]
    status: str
    expected_bytes: int | None
    actual_bytes: int
    missing_bytes: int
    itemsize: int | None
    complete_item_count: int | None
    trailing_byte_count: int
    unavailable_coordinates: tuple[Any, ...]
    error_type: str | None = None
    error_message: str | None = None
    value: np.ndarray[Any, Any] | None = field(default=None, compare=False, repr=False)
    prefix_value: np.ndarray[Any, Any] | None = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "chunk_coords": list(self.chunk_coords),
            "coordinate_span": [_slice_dict(item) for item in self.coordinate_span],
            "status": self.status,
            "expected_bytes": self.expected_bytes,
            "actual_bytes": self.actual_bytes,
            "missing_bytes": self.missing_bytes,
            "itemsize": self.itemsize,
            "complete_item_count": self.complete_item_count,
            "trailing_byte_count": self.trailing_byte_count,
            "unavailable_coordinates": _jsonable(self.unavailable_coordinates),
            "error_type": self.error_type,
            "error_message": self.error_message,
            "value": None
            if self.value is None
            else {"shape": list(self.value.shape), "dtype": str(self.value.dtype)},
            "prefix_value": None
            if self.prefix_value is None
            else {"shape": list(self.prefix_value.shape), "dtype": str(self.prefix_value.dtype)},
        }


@dataclass(frozen=True, slots=True)
class PartialChunkReport:
    """Local conclusion for every chunk touched by one query."""

    array_path: str
    shape: tuple[int, ...]
    chunk_shape: tuple[int, ...]
    dtype: str
    itemsize: int
    selection: Any
    chunks: tuple[ChunkDiagnosis, ...]
    issues: tuple[CoordinateIssue, ...]
    read_keys: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return all(chunk.status == STATUS_COMPLETE for chunk in self.chunks)

    @property
    def damaged_chunks(self) -> tuple[ChunkDiagnosis, ...]:
        return tuple(chunk for chunk in self.chunks if chunk.status != STATUS_COMPLETE)

    def to_dict(self) -> dict[str, Any]:
        return {
            "array_path": self.array_path,
            "shape": list(self.shape),
            "chunk_shape": list(self.chunk_shape),
            "dtype": self.dtype,
            "itemsize": self.itemsize,
            "selection": _jsonable(self.selection),
            "complete": self.complete,
            "read_keys": list(self.read_keys),
            "chunks": [chunk.to_dict() for chunk in self.chunks],
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True, slots=True)
class ChunkValue:
    """A decoded complete chunk region in query order."""

    key: str
    chunk_coords: tuple[int, ...]
    coordinate_span: tuple[slice, ...]
    array: np.ndarray[Any, Any]


@dataclass(frozen=True, slots=True)
class PartialChunkRead:
    """A query result with explicit incomplete-chunk state."""

    report: PartialChunkReport
    values: tuple[ChunkValue, ...]

    @property
    def array(self) -> np.ndarray[Any, Any] | None:
        return self.assemble() if self.report.complete else None

    def require_complete(self) -> PartialChunkRead:
        if not self.report.complete:
            raise PartialChunkReadError(self.report)
        return self

    def assemble(self) -> np.ndarray[Any, Any]:
        if not self.report.complete:
            raise PartialChunkReadError(self.report)
        if not self.values:
            return np.array(())
        if len(self.values) == 1:
            return self.values[0].array
        return np.concatenate([value.array for value in self.values], axis=0)


class PartialChunkReadError(RuntimeError):
    """Raised when a complete assembled array is requested from a partial report."""

    def __init__(self, report: PartialChunkReport) -> None:
        self.report = report
        keys = ", ".join(issue.key for issue in report.issues) or ", ".join(
            chunk.key for chunk in report.damaged_chunks
        )
        super().__init__(f"Cannot assemble a complete array; incomplete chunk(s): {keys}")


def _coerce_array(array: Array | str | Path) -> Array:
    if isinstance(array, (str, os.PathLike)):
        import zarr

        return zarr.open_array(array, mode="r")
    return array


def _supports_raw_diagnosis(array: Array) -> bool:
    metadata = array.metadata
    if metadata.zarr_format == 3:
        return (
            isinstance(array.serializer, BytesCodec) and not array.compressors and not array.filters
        )
    return getattr(metadata, "compressor", None) is None and not getattr(metadata, "filters", None)


def _stored_dtype(array: Array) -> np.dtype[Any]:
    serializer = array.serializer
    if isinstance(serializer, BytesCodec):
        return serializer._stored_dtype(array.metadata.dtype)
    return array.metadata.dtype.to_native_dtype()


def _global_coordinates(
    coordinate_span: tuple[slice, ...],
    codec_shape: tuple[int, ...],
    local_indices: tuple[int, ...],
) -> tuple[Any, ...]:
    if not local_indices:
        return ()
    if len(coordinate_span) == 1:
        start = coordinate_span[0].start or 0
        return tuple(start + index for index in local_indices)

    coordinates: list[tuple[int, ...]] = []
    for flat_index in local_indices:
        local_coords = np.unravel_index(flat_index, codec_shape)
        coordinates.append(
            tuple(
                (coordinate_span[axis].start or 0) + int(local_coords[axis])
                for axis in range(len(coordinate_span))
            )
        )
    return tuple(coordinates)


def _read_chunk_buffer(array: Array, key: str, retry_attempts: int) -> Any:
    chunk_path = array.store_path / key
    attempts = max(1, retry_attempts)
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            return chunk_path.get_sync(prototype=default_buffer_prototype())
        except OSError as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(min(0.01 * (2**attempt), 0.1))
    if last_error is not None:
        raise last_error
    raise RuntimeError("Chunk read retry loop completed without an exception or result")


def _decode_raw_view(
    buffer: Any, dtype: np.dtype[Any], shape: tuple[int, ...] | None = None
) -> np.ndarray[Any, Any]:
    raw = np.asarray(buffer.as_array_like())
    viewed = raw.view(dtype=dtype)
    if shape is not None:
        viewed = viewed.reshape(shape)
    return viewed


def _diagnose_chunk(
    array: Array,
    projection: Any,
    *,
    include_values: bool,
    retry_attempts: int,
) -> tuple[ChunkDiagnosis, CoordinateIssue | None]:
    chunk_coords = tuple(projection.chunk_coords)
    key = str(array.metadata.encode_chunk_key(chunk_coords))
    grid_spec = array._chunk_grid[chunk_coords]
    if grid_spec is None:
        raise IndexError(f"Chunk coordinates {chunk_coords!r} are outside the chunk grid")

    coordinate_span = tuple(grid_spec.slices)
    codec_shape = tuple(grid_spec.codec_shape)
    native_dtype = array.dtype
    itemsize = int(native_dtype.itemsize)
    expected_items = math.prod(codec_shape)
    expected_bytes = expected_items * itemsize

    try:
        buffer = _read_chunk_buffer(array, key, retry_attempts)
    except Exception as exc:
        diagnosis = ChunkDiagnosis(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            status=STATUS_UNREADABLE,
            expected_bytes=expected_bytes,
            actual_bytes=0,
            missing_bytes=0,
            itemsize=itemsize,
            complete_item_count=None,
            trailing_byte_count=0,
            unavailable_coordinates=(),
            error_type=type(exc).__name__,
            error_message=str(exc),
        )
        issue = CoordinateIssue(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            coordinates=(),
            reason="CHUNK_READ_FAILED",
            detail=f"Reading chunk {key} failed: {type(exc).__name__}: {exc}",
            expected_bytes=expected_bytes,
            actual_bytes=0,
            missing_bytes=0,
        )
        return diagnosis, issue

    if buffer is None:
        coordinates = _global_coordinates(
            coordinate_span, codec_shape, tuple(range(expected_items))
        )
        detail = f"Chunk {key} is absent from the store; expected {expected_bytes} bytes."
        diagnosis = ChunkDiagnosis(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            status=STATUS_MISSING,
            expected_bytes=expected_bytes,
            actual_bytes=0,
            missing_bytes=expected_bytes,
            itemsize=itemsize,
            complete_item_count=0,
            trailing_byte_count=0,
            unavailable_coordinates=coordinates,
        )
        issue = CoordinateIssue(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            coordinates=coordinates,
            reason="CHUNK_KEY_MISSING",
            detail=detail,
            expected_bytes=expected_bytes,
            actual_bytes=0,
            missing_bytes=expected_bytes,
        )
        return diagnosis, issue

    actual_bytes = len(buffer)
    stored_dtype = _stored_dtype(array)

    if actual_bytes == expected_bytes:
        value: np.ndarray[Any, Any] | None = None
        if include_values:
            try:
                value = _decode_raw_view(buffer, stored_dtype, codec_shape)
                if stored_dtype != native_dtype:
                    value = value.astype(native_dtype)
            except Exception as exc:
                diagnosis = ChunkDiagnosis(
                    key=key,
                    chunk_coords=chunk_coords,
                    coordinate_span=coordinate_span,
                    status=STATUS_UNREADABLE,
                    expected_bytes=expected_bytes,
                    actual_bytes=actual_bytes,
                    missing_bytes=0,
                    itemsize=itemsize,
                    complete_item_count=expected_items,
                    trailing_byte_count=0,
                    unavailable_coordinates=(),
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                )
                issue = CoordinateIssue(
                    key=key,
                    chunk_coords=chunk_coords,
                    coordinate_span=coordinate_span,
                    coordinates=(),
                    reason="CHUNK_DECODE_FAILED",
                    detail=f"Decoding complete chunk {key} failed: {type(exc).__name__}: {exc}",
                    expected_bytes=expected_bytes,
                    actual_bytes=actual_bytes,
                    missing_bytes=0,
                )
                return diagnosis, issue

        return (
            ChunkDiagnosis(
                key=key,
                chunk_coords=chunk_coords,
                coordinate_span=coordinate_span,
                status=STATUS_COMPLETE,
                expected_bytes=expected_bytes,
                actual_bytes=actual_bytes,
                missing_bytes=0,
                itemsize=itemsize,
                complete_item_count=expected_items,
                trailing_byte_count=0,
                unavailable_coordinates=(),
                value=value,
            ),
            None,
        )

    if actual_bytes > expected_bytes:
        detail = (
            f"Chunk {key} contains {actual_bytes} bytes; expected {expected_bytes}. "
            "The store returned more bytes than the fixed-width chunk layout allows."
        )
        diagnosis = ChunkDiagnosis(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            status=STATUS_LENGTH_MISMATCH,
            expected_bytes=expected_bytes,
            actual_bytes=actual_bytes,
            missing_bytes=actual_bytes - expected_bytes,
            itemsize=itemsize,
            complete_item_count=None,
            trailing_byte_count=0,
            unavailable_coordinates=(),
            error_type="ChunkLengthMismatch",
            error_message=detail,
        )
        issue = CoordinateIssue(
            key=key,
            chunk_coords=chunk_coords,
            coordinate_span=coordinate_span,
            coordinates=(),
            reason="CHUNK_LENGTH_TOO_LARGE",
            detail=detail,
            expected_bytes=expected_bytes,
            actual_bytes=actual_bytes,
            missing_bytes=actual_bytes - expected_bytes,
        )
        return diagnosis, issue

    complete_items, trailing_bytes = divmod(actual_bytes, itemsize)
    local_indices = tuple(range(complete_items, expected_items))
    coordinates = _global_coordinates(coordinate_span, codec_shape, local_indices)
    prefix_value: np.ndarray[Any, Any] | None = None
    if include_values and complete_items > 0:
        prefix_byte_count = complete_items * itemsize
        prefix_raw = np.asarray(buffer.as_array_like())[:prefix_byte_count]
        prefix_value = prefix_raw.view(dtype=stored_dtype)
        if stored_dtype != native_dtype:
            prefix_value = prefix_value.astype(native_dtype)
        prefix_value = prefix_value.reshape((complete_items,))

    reason = "SHORT_CHUNK_TAIL" if trailing_bytes else "SHORT_CHUNK"
    detail = (
        f"Chunk {key} is short: stored {actual_bytes} of {expected_bytes} bytes "
        f"({expected_bytes - actual_bytes} missing). The {native_dtype} item size is "
        f"{itemsize} byte(s); {trailing_bytes} trailing byte(s) are present but do not "
        "complete a fixed-width item."
    )
    diagnosis = ChunkDiagnosis(
        key=key,
        chunk_coords=chunk_coords,
        coordinate_span=coordinate_span,
        status=STATUS_SHORT,
        expected_bytes=expected_bytes,
        actual_bytes=actual_bytes,
        missing_bytes=expected_bytes - actual_bytes,
        itemsize=itemsize,
        complete_item_count=complete_items,
        trailing_byte_count=trailing_bytes,
        unavailable_coordinates=coordinates,
        prefix_value=prefix_value,
    )
    issue = CoordinateIssue(
        key=key,
        chunk_coords=chunk_coords,
        coordinate_span=coordinate_span,
        coordinates=coordinates,
        reason=reason,
        detail=detail,
        expected_bytes=expected_bytes,
        actual_bytes=actual_bytes,
        missing_bytes=expected_bytes - actual_bytes,
    )
    return diagnosis, issue


def _collect(
    array: Array | str | Path,
    selection: Any,
    *,
    include_values: bool,
    retry_attempts: int,
) -> tuple[PartialChunkReport, list[Any]]:
    resolved_array = _coerce_array(array)
    if not _supports_raw_diagnosis(resolved_array):
        raise ValueError(
            "Partial chunk diagnosis currently supports uncompressed fixed-width chunks "
            "without array-codec transforms."
        )
    if selection is None:
        selection = slice(None)

    indexer = BasicIndexer(selection, resolved_array.shape, resolved_array._chunk_grid)
    projections = list(indexer)
    diagnoses: list[ChunkDiagnosis] = []
    issues: list[CoordinateIssue] = []
    for projection in projections:
        diagnosis, issue = _diagnose_chunk(
            resolved_array,
            projection,
            include_values=include_values,
            retry_attempts=retry_attempts,
        )
        diagnoses.append(diagnosis)
        if issue is not None:
            issues.append(issue)

    try:
        chunk_shape = tuple(resolved_array.chunks)
    except NotImplementedError:
        chunk_shape = (
            tuple(resolved_array._chunk_grid.chunk_shape)
            if resolved_array._chunk_grid.is_regular
            else ()
        )

    report = PartialChunkReport(
        array_path=str(resolved_array.path),
        shape=tuple(resolved_array.shape),
        chunk_shape=chunk_shape,
        dtype=str(resolved_array.dtype),
        itemsize=int(resolved_array.dtype.itemsize),
        selection=selection,
        chunks=tuple(diagnoses),
        issues=tuple(issues),
        read_keys=tuple(diagnosis.key for diagnosis in diagnoses),
    )
    return report, projections


def inspect_partial_chunks(
    array: Array | str | Path,
    selection: Any = None,
    *,
    include_values: bool = True,
    retry_attempts: int = 2,
) -> PartialChunkReport:
    """Inspect only the chunks touched by selection and report local state.

    The function never replaces a short chunk with fill values. Complete
    chunks expose decoded NumPy arrays when include_values is true; short
    chunks expose precisely incomplete coordinates and a decodable prefix.
    """
    report, _ = _collect(
        array,
        selection,
        include_values=include_values,
        retry_attempts=retry_attempts,
    )
    return report


def read_partial_chunks(
    array: Array | str | Path,
    selection: Any = None,
    *,
    retry_attempts: int = 2,
) -> PartialChunkRead:
    """Read touched chunks while preserving per-chunk success and failure state."""
    report, projections = _collect(
        array,
        selection,
        include_values=True,
        retry_attempts=retry_attempts,
    )
    values: list[ChunkValue] = []
    for diagnosis, projection in zip(report.chunks, projections, strict=True):
        if diagnosis.status != STATUS_COMPLETE or diagnosis.value is None:
            continue
        selected_value = diagnosis.value[projection.chunk_selection]
        values.append(
            ChunkValue(
                key=diagnosis.key,
                chunk_coords=diagnosis.chunk_coords,
                coordinate_span=diagnosis.coordinate_span,
                array=selected_value,
            )
        )
    return PartialChunkRead(report=report, values=tuple(values))


__all__ = [
    "ChunkDiagnosis",
    "ChunkValue",
    "CoordinateIssue",
    "PartialChunkRead",
    "PartialChunkReadError",
    "PartialChunkReport",
    "inspect_partial_chunks",
    "read_partial_chunks",
]
