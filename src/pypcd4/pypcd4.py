from __future__ import annotations

import random
import re
import string
import struct
from dataclasses import dataclass
from enum import Enum
from io import BufferedReader, BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, List, Literal, Optional, Sequence, Tuple, Union, cast

import lzf
import numpy as np
import numpy.typing as npt
from pydantic import BaseModel, NonNegativeInt, PositiveInt

from .pointcloud2 import (
    NPTYPE_TO_PFTYPE,
    build_dtype_from_msg,
    sensor_msgs__msg__PointCloud2,
)

if TYPE_CHECKING:
    from sensor_msgs.msg import PointCloud2
    from std_msgs.msg import Header

PathLike = Union[str, Path]

MetaDataVersion = Literal[".7", "0.7"]
MetaDataViewPoint = Tuple[float, float, float, float, float, float, float]
DEFAULT_VIEWPOINT: MetaDataViewPoint = (0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)

NUMPY_TYPE_TO_PCD_TYPE: dict[
    npt.DTypeLike,
    Tuple[str, int],
] = {
    np.dtype("uint8"): ("U", 1),
    np.dtype("uint16"): ("U", 2),
    np.dtype("uint32"): ("U", 4),
    np.dtype("uint64"): ("U", 8),
    np.dtype("int8"): ("I", 1),
    np.dtype("int16"): ("I", 2),
    np.dtype("int32"): ("I", 4),
    np.dtype("int64"): ("I", 8),
    np.dtype("float32"): ("F", 4),
    np.dtype("float64"): ("F", 8),
}

PCD_TYPE_TO_NUMPY_TYPE: dict[
    Tuple[str, int],
    npt.DTypeLike,
] = {
    ("F", 4): np.float32,
    ("F", 8): np.float64,
    ("U", 1): np.uint8,
    ("U", 2): np.uint16,
    ("U", 4): np.uint32,
    ("U", 8): np.uint64,
    ("I", 1): np.int8,
    ("I", 2): np.int16,
    ("I", 4): np.int32,
    ("I", 8): np.int64,
}

HEADER_PATTERN = re.compile(r"(\w+)\s+([\w\s\.\-?\d+\.?\d*]+)")


class Encoding(str, Enum):
    ASCII = "ascii"
    BINARY = "binary"
    BINARY_COMPRESSED = "binary_compressed"
    BINARYSCOMPRESSED = "binaryscompressed"


class LoadStatus(str, Enum):
    """How completely a PCD file's payload matches its header.

    ``MISSING_LAST_POINT`` means the payload ends exactly at a point-record
    boundary, but one or more whole trailing points are absent.
    ``MISSING_LAST_FIELD`` means the last point record starts but is missing
    only its final field (or part of that final field).
    ``INCOMPLETE_ROW`` means a data row/record is malformed in a way that
    cannot be interpreted as just the final field being absent.
    ``INCOMPLETE_ROW_ORGANIZATION`` means all declared points are present,
    but ``WIDTH * HEIGHT`` does not describe the declared point count.
    """

    COMPLETE = "complete"
    MISSING_LAST_POINT = "missing_last_point"
    MISSING_LAST_FIELD = "missing_last_field"
    INCOMPLETE_ROW = "incomplete_row"
    INCOMPLETE_ROW_ORGANIZATION = "incomplete_row_organization"

    # Common spelling variants are aliases of the same status value.
    MISSING_POINT = "missing_last_point"
    TRUNCATED_POINT = "missing_last_point"
    MISSING_FIELD = "missing_last_field"
    TRUNCATED_FIELD = "missing_last_field"
    INVALID_ROW = "incomplete_row"
    INVALID_ROW_ORGANIZATION = "incomplete_row_organization"
    INCOMPLETE_ROW_LAYOUT = "incomplete_row_organization"


# Descriptive aliases kept so callers can use the terminology that fits their
# application without importing a differently named enum.
PointCloudStatus = LoadStatus
IntegrityStatus = LoadStatus


@dataclass(frozen=True)
class PointCloudDiagnostics:
    declared_points: int
    available_points: int
    status: LoadStatus
    partial_record_bytes: int = 0
    row_layout_valid: bool = True

    @property
    def missing_points(self) -> int:
        return max(self.declared_points - self.available_points, 0)

    @property
    def declared_count(self) -> int:
        return self.declared_points

    @property
    def available_count(self) -> int:
        return self.available_points

    @property
    def total_points(self) -> int:
        return self.declared_points

    @property
    def loaded_points(self) -> int:
        return self.available_points

    @property
    def is_complete(self) -> bool:
        return self.status is LoadStatus.COMPLETE

    @property
    def has_missing_points(self) -> bool:
        return self.missing_points > 0

    @property
    def is_truncated(self) -> bool:
        return not self.is_complete

    @property
    def reason(self) -> LoadStatus:
        return self.status


class MetaData(BaseModel):
    fields: Tuple[str, ...]
    size: Tuple[PositiveInt, ...]
    type: Tuple[Literal["F", "U", "I"], ...]
    count: Tuple[PositiveInt, ...]
    points: NonNegativeInt
    width: NonNegativeInt
    height: NonNegativeInt = 1
    version: MetaDataVersion = "0.7"
    viewpoint: MetaDataViewPoint = DEFAULT_VIEWPOINT
    data: Encoding = Encoding.BINARY_COMPRESSED

    @staticmethod
    def parse_header(lines: List[str]) -> MetaData:
        """
        Parse a header in accordance with the PCD (Point Cloud Data) file format.
        See https://pointclouds.org/documentation/tutorials/pcd_file_format.html.

        Args:
            lines (List[str]): A list of lines of the header

        Raises:
            pydantic.ValidationError: If the header is invalid

        Returns:
            MetaData: Parsed MetaData object
        """

        _header = {}
        for line in lines:
            if line.startswith("#") or len(line) < 2:  # noqa: PLR2004
                continue

            if (match := re.match(HEADER_PATTERN, line)) is None:
                continue

            value = match.group(2).split()
            if (key := match.group(1).lower()) in ["version", "data"]:
                _header[key] = value[0]
            elif key in ["width", "height", "points"]:
                _header[key] = int(value[0])
            elif key in ["fields"]:
                _header[key] = tuple(
                    [
                        "#$%&~~"
                        + "".join(random.choices(string.ascii_letters + string.digits, k=6))
                        if s == "_"
                        else s
                        for s in value
                    ]
                )
            elif key in ["type"]:
                _header[key] = tuple(value)
            elif key in ["size", "count"]:
                _header[key] = tuple(int(v) for v in value)
            elif key in ["viewpoint"]:
                _header[key] = tuple(float(v) for v in value)
            else:
                pass

        return _validate_metadata(_header)

    def compose_header(self, data: Optional[Encoding] = None) -> str:
        header: List[str] = []

        header.append(f"VERSION {self.version}")
        header.append(
            f"FIELDS {' '.join(['_' if s.startswith('#$%&~~') else s for s in self.fields])}"
        )
        header.append(f"SIZE {' '.join([str(v) for v in self.size])}")
        header.append(f"TYPE {' '.join(self.type)}")
        header.append(f"COUNT {' '.join([str(v) for v in self.count])}")
        header.append(f"WIDTH {self.width}")
        header.append(f"HEIGHT {self.height}")
        header.append(f"VIEWPOINT {' '.join([str(v) for v in self.viewpoint])}")
        header.append(f"POINTS {self.points}")
        header.append(f"DATA {(data or self.data).value}")

        return "\n".join(header) + "\n"

    def build_dtype(self) -> np.dtype[np.void]:
        field_names: List[str] = []
        np_types: List[npt.DTypeLike] = []

        for i, field in enumerate(self.fields):
            np_type: npt.DTypeLike = np.dtype(PCD_TYPE_TO_NUMPY_TYPE[(self.type[i], self.size[i])])

            if (count := self.count[i]) == 1:
                field_names.append(field)
                np_types.append(np_type)
            else:
                field_names.extend([f"{field}__{i:04d}" for i in range(count)])
                np_types.extend([np_type] * count)

        return np.dtype([x for x in zip(field_names, np_types)])

    def derive(self, **overrides: object) -> MetaData:
        """Returns a copy of this MetaData with only the given fields overridden

        Every field not named in `overrides` is carried over unchanged from
        this instance, instead of falling back to MetaData's own defaults
        (which is what happens when building a MetaData from scratch, e.g.
        via `_validate_metadata`). Use this when deriving one PointCloud
        from another -- concatenating, filtering, selecting fields -- so
        metadata like `viewpoint` isn't silently lost in the process.
        """

        try:
            return self.model_copy(update=overrides)
        except AttributeError:
            return self.copy(update=overrides)


def _dtype_names(dtype: np.dtype) -> Tuple[str, ...]:
    # `dtype.names` is None for non-structured dtypes, but every dtype this
    # library builds (via MetaData.build_dtype() / build_dtype_from_msg())
    # is structured, so this always holds.
    assert dtype.names is not None
    return dtype.names


def _merge_viewpoints(viewpoints: Sequence[MetaDataViewPoint]) -> MetaDataViewPoint:
    # A combined point cloud only has one meaningful viewpoint if every
    # source agreed on it in the first place -- there's no way to average
    # or otherwise reconcile acquisition poses that actually differ.
    first, *rest = viewpoints
    if all(viewpoint == first for viewpoint in rest):
        return first

    return DEFAULT_VIEWPOINT


def _validate_metadata(data: dict) -> MetaData:
    try:
        return MetaData.model_validate(data)
    except AttributeError:
        return MetaData.parse_obj(data)


def _row_layout_is_valid(metadata: MetaData) -> bool:
    return metadata.width * metadata.height == metadata.points


@dataclass(frozen=True)
class _FieldSelection:
    metadata: MetaData
    names: Tuple[str, ...]
    source_indices: Tuple[int, ...]
    offsets: Tuple[int, ...]
    dtypes: Tuple[np.dtype, ...]
    record_size: int

    @property
    def last_offset(self) -> int:
        if not self.offsets:
            return 0
        return self.offsets[-1] + self.dtypes[-1].itemsize

    @property
    def required_bytes(self) -> int:
        if not self.offsets:
            return 0
        return max(offset + dtype.itemsize for offset, dtype in zip(self.offsets, self.dtypes))

    @property
    def final_field_bytes(self) -> int:
        if not self.offsets:
            return 0
        ends = [offset + dtype.itemsize for offset, dtype in zip(self.offsets, self.dtypes)]
        return self.dtypes[ends.index(max(ends))].itemsize


def _expanded_field_layout(
    metadata: MetaData,
) -> Tuple[Tuple[str, ...], Tuple[int, ...], Tuple[np.dtype, ...]]:
    names: List[str] = []
    offsets: List[int] = []
    dtypes: List[np.dtype] = []
    offset = 0
    for i, (field, count) in enumerate(zip(metadata.fields, metadata.count)):
        dt = np.dtype(PCD_TYPE_TO_NUMPY_TYPE[(metadata.type[i], metadata.size[i])])
        for j in range(count):
            names.append(field if count == 1 else f"{field}__{j:04d}")
            offsets.append(offset)
            dtypes.append(dt)
            offset += dt.itemsize

    return tuple(names), tuple(offsets), tuple(dtypes)


def _resolve_field_selection(
    metadata: MetaData, fields: Optional[Sequence[str]]
) -> Optional[_FieldSelection]:
    if fields is None:
        return None

    requested = (fields,) if isinstance(fields, str) else tuple(fields)
    expanded_names, expanded_offsets, expanded_dtypes = _expanded_field_layout(metadata)
    layout_by_name = dict(zip(expanded_names, zip(expanded_offsets, expanded_dtypes)))

    selected_names: List[str] = []
    selected_indices: List[int] = []
    for field in requested:
        if field in layout_by_name:
            selected_names.append(field)
            selected_indices.append(expanded_names.index(field))
            continue

        # A collapsed multi-count name selects all of its expanded values.
        if field in metadata.fields:
            field_index = metadata.fields.index(field)
            matching = [
                name for name in expanded_names if name == field or name.startswith(f"{field}__")
            ]
            if metadata.count[field_index] > 1 and all(
                name.startswith(f"{field}__") for name in matching
            ):
                selected_names.extend(matching)
                selected_indices.extend(expanded_names.index(name) for name in matching)
                continue

        raise ValueError(f"Invalid field name(s): {requested}")

    offsets = tuple(expanded_offsets[i] for i in selected_indices)
    dtypes = tuple(expanded_dtypes[i] for i in selected_indices)
    selected_metadata = metadata.derive(
        fields=tuple(selected_names),
        size=tuple(dt.itemsize for dt in dtypes),
        type=tuple(NUMPY_TYPE_TO_PCD_TYPE[dt][0] for dt in dtypes),
        count=(1,) * len(selected_names),
    )

    return _FieldSelection(
        metadata=selected_metadata,
        names=tuple(selected_names),
        source_indices=tuple(selected_indices),
        offsets=offsets,
        dtypes=dtypes,
        record_size=metadata.build_dtype().itemsize,
    )


def _selected_dtype(selection: _FieldSelection) -> np.dtype:
    return np.dtype([(name, dt) for name, dt in zip(selection.names, selection.dtypes)])


def _make_diagnostics(
    metadata: MetaData,
    available_points: int,
    *,
    partial_record_bytes: int = 0,
    status: Optional[LoadStatus] = None,
) -> PointCloudDiagnostics:
    row_layout_valid = _row_layout_is_valid(metadata)

    if status is None:
        if available_points < metadata.points:
            if partial_record_bytes == 0:
                status = LoadStatus.MISSING_LAST_POINT
            else:
                record_size = metadata.build_dtype().itemsize
                last_field_bytes = metadata.size[-1] * metadata.count[-1]
                # A record whose missing tail fits entirely within its last
                # field is the "only the last attribute is missing" case.
                # Anything larger means an earlier field was also cut off,
                # which is a malformed row rather than a missing tail field.
                if (record_size - partial_record_bytes) <= last_field_bytes:
                    status = LoadStatus.MISSING_LAST_FIELD
                else:
                    status = LoadStatus.INCOMPLETE_ROW
        elif not row_layout_valid:
            status = LoadStatus.INCOMPLETE_ROW_ORGANIZATION
        else:
            status = LoadStatus.COMPLETE

    return PointCloudDiagnostics(
        declared_points=metadata.points,
        available_points=available_points,
        status=status,
        partial_record_bytes=partial_record_bytes,
        row_layout_valid=row_layout_valid,
    )


def _read_binary_payload(
    fp: BufferedReader, expected_bytes: int, chunk_size: Optional[int]
) -> bytes:
    if chunk_size is None:
        return fp.read(expected_bytes)

    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    chunks: List[bytes] = []
    remaining = expected_bytes
    while remaining > 0:
        chunk = fp.read(min(chunk_size, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def _ascii_line_is_complete(
    column_count: int, expected_columns: int, selection: Optional[_FieldSelection]
) -> bool:
    if selection is not None:
        return column_count >= expected_columns
    return column_count == expected_columns


def _ascii_partial_status(
    column_count: int,
    expected_columns: int,
    metadata: MetaData,
    selection: Optional[_FieldSelection],
) -> LoadStatus:
    if selection is not None:
        missing_selected = [index for index in selection.source_indices if index >= column_count]
        if missing_selected and all(
            index == selection.source_indices[-1] for index in missing_selected
        ):
            return LoadStatus.MISSING_LAST_FIELD
        return LoadStatus.INCOMPLETE_ROW

    if column_count > expected_columns:
        return LoadStatus.INCOMPLETE_ROW

    missing_columns = expected_columns - column_count
    if missing_columns in (1, metadata.count[-1]):
        return LoadStatus.MISSING_LAST_FIELD
    return LoadStatus.INCOMPLETE_ROW


def _parse_ascii_data(
    fp: BufferedReader, metadata: MetaData, selection: Optional[_FieldSelection] = None
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    dtype = _selected_dtype(selection) if selection is not None else metadata.build_dtype()
    if selection is not None:
        expected_columns = max(selection.source_indices) + 1 if selection.source_indices else 0
    else:
        expected_columns = sum(metadata.count)
    expected_points = metadata.points
    complete_lines: List[bytes] = []
    status: Optional[LoadStatus] = None

    while len(complete_lines) < expected_points:
        bline = fp.readline()
        if not bline:
            break

        line = bline.strip()
        if not line or line.startswith(b"#"):
            continue

        columns = line.split()
        if _ascii_line_is_complete(len(columns), expected_columns, selection):
            complete_lines.append(line + b"\n")
            continue

        # Keep every complete row before the malformed one, but never pad the
        # malformed row into a normal point.
        status = _ascii_partial_status(len(columns), expected_columns, metadata, selection)
        break

    if status is None and len(complete_lines) < expected_points:
        status = LoadStatus.MISSING_LAST_POINT

    if complete_lines:
        if selection is None:
            pc_data = np.loadtxt(
                BytesIO(b"".join(complete_lines)), dtype=dtype, delimiter=None, ndmin=1
            )
        else:
            pc_data = np.loadtxt(
                BytesIO(b"".join(complete_lines)),
                dtype=dtype,
                delimiter=None,
                usecols=selection.source_indices,
                ndmin=1,
            )
    else:
        pc_data = np.empty(0, dtype=dtype)

    return pc_data, _make_diagnostics(metadata, len(pc_data), status=status)


def _parse_binary_data(
    fp: BufferedReader,
    metadata: MetaData,
    chunk_size: Optional[int],
    selection: Optional[_FieldSelection] = None,
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    dtype = metadata.build_dtype()
    expected_bytes = metadata.points * dtype.itemsize
    buffer = _read_binary_payload(fp, expected_bytes, chunk_size)

    if selection is not None:
        selected_dtype = _selected_dtype(selection)
        available_points = 0
        partial_record_bytes = 0
        for point_index in range(metadata.points):
            record_start = point_index * selection.record_size
            bytes_in_record = min(selection.record_size, max(0, len(buffer) - record_start))
            if bytes_in_record >= selection.required_bytes:
                available_points += 1
                continue
            partial_record_bytes = bytes_in_record
            break

        pc_data = np.empty(available_points, dtype=selected_dtype)
        for name, offset, field_dtype in zip(selection.names, selection.offsets, selection.dtypes):
            if available_points == 0:
                continue
            pc_data[name] = np.ndarray(
                shape=(available_points,),
                dtype=field_dtype,
                buffer=buffer,
                offset=offset,
                strides=(selection.record_size,),
            )

        status: Optional[LoadStatus] = None
        if available_points < metadata.points:
            if partial_record_bytes == 0:
                status = LoadStatus.MISSING_LAST_POINT
            elif selection.required_bytes - partial_record_bytes <= selection.final_field_bytes:
                status = LoadStatus.MISSING_LAST_FIELD
            else:
                status = LoadStatus.INCOMPLETE_ROW

        return pc_data, _make_diagnostics(
            metadata,
            len(pc_data),
            partial_record_bytes=partial_record_bytes,
            status=status,
        )

    available_points = len(buffer) // dtype.itemsize
    available_bytes = available_points * dtype.itemsize
    partial_record_bytes = len(buffer) - available_bytes
    pc_data = np.frombuffer(buffer[:available_bytes], dtype=dtype)

    return pc_data, _make_diagnostics(
        metadata, len(pc_data), partial_record_bytes=partial_record_bytes
    )


def _read_compressed_payload(fp: BufferedReader) -> bytes:
    header = fp.read(8)
    if len(header) != 8:
        raise RuntimeError("Failed to read compressed PCD size header")

    compressed_size, uncompressed_size = struct.unpack("II", header)
    compressed = fp.read(compressed_size)
    if len(compressed) != compressed_size:
        raise RuntimeError(
            f"Failed to read compressed PCD data. "
            f"Expected {compressed_size} bytes, but got {len(compressed)}"
        )

    try:
        return lzf.decompress(compressed, uncompressed_size)
    except Exception as exc:
        raise RuntimeError(f"Failed to decompress PCD data: {exc}") from exc


def _compressed_field_counts(
    usable_bytes: int, points: int, offsets: Sequence[int], dtypes: Sequence[np.dtype]
) -> Tuple[List[int], List[int]]:
    field_counts: List[int] = []
    field_starts: List[int] = []
    for offset, field_dtype in zip(offsets, dtypes):
        field_start = offset * points
        field_bytes = field_dtype.itemsize * points
        field_starts.append(field_start)
        bytes_in_buffer = max(0, min(field_bytes, usable_bytes - field_start))
        field_counts.append(bytes_in_buffer // field_dtype.itemsize)
    return field_counts, field_starts


def _compressed_truncation_status(field_counts: Sequence[int], points: int) -> Optional[LoadStatus]:
    available_points = min(field_counts, default=points)
    if available_points >= points:
        return None
    if all(count == available_points for count in field_counts):
        return LoadStatus.MISSING_LAST_POINT
    if all(count == points for count in field_counts[:-1]):
        return LoadStatus.MISSING_LAST_FIELD
    return LoadStatus.INCOMPLETE_ROW


def _parse_compressed_selection(
    buffer: bytes,
    metadata: MetaData,
    selection: _FieldSelection,
    usable_bytes: int,
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    selected_dtype = _selected_dtype(selection)
    field_counts, field_starts = _compressed_field_counts(
        usable_bytes, metadata.points, selection.offsets, selection.dtypes
    )
    available_points = min(field_counts, default=metadata.points)
    pc_data = np.empty(available_points, dtype=selected_dtype)
    for name, field_start, field_dtype in zip(selection.names, field_starts, selection.dtypes):
        field_available_bytes = min(available_points, metadata.points) * field_dtype.itemsize
        if field_available_bytes:
            pc_data[name] = np.frombuffer(
                buffer[field_start : field_start + field_available_bytes], dtype=field_dtype
            )

    return pc_data, _make_diagnostics(
        metadata,
        len(pc_data),
        partial_record_bytes=max(0, usable_bytes - available_points * selection.record_size),
        status=_compressed_truncation_status(field_counts, metadata.points),
    )


def _parse_compressed_all(
    buffer: bytes, metadata: MetaData, usable_bytes: int
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    dtype = metadata.build_dtype()
    offsets = [0]
    for name in _dtype_names(dtype)[:-1]:
        offsets.append(offsets[-1] + dtype[name].itemsize)

    field_dtypes = [dtype[name] for name in _dtype_names(dtype)]
    field_counts, _ = _compressed_field_counts(usable_bytes, metadata.points, offsets, field_dtypes)

    available_points = min(field_counts, default=metadata.points)
    available_points = min(available_points, metadata.points)

    pc_data = np.zeros(available_points, dtype=dtype)
    offset = 0
    for name, field_count in zip(_dtype_names(dtype), field_counts):
        dt = dtype[name]
        field_bytes = dt.itemsize * metadata.points
        field_available = min(field_count, available_points) * dt.itemsize
        if field_available:
            pc_data[name] = np.frombuffer(buffer[offset : offset + field_available], dtype=dt)
        offset += field_bytes

    partial_record_bytes = max(0, usable_bytes - available_points * dtype.itemsize)
    return pc_data, _make_diagnostics(
        metadata,
        len(pc_data),
        partial_record_bytes=partial_record_bytes,
        status=_compressed_truncation_status(field_counts, metadata.points),
    )


def _parse_compressed_data(
    fp: BufferedReader,
    metadata: MetaData,
    selection: Optional[_FieldSelection] = None,
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    buffer = _read_compressed_payload(fp)
    dtype = metadata.build_dtype()
    usable_bytes = min(len(buffer), metadata.points * dtype.itemsize)
    if selection is not None:
        return _parse_compressed_selection(buffer, metadata, selection, usable_bytes)
    return _parse_compressed_all(buffer, metadata, usable_bytes)


def _parse_pc_data(
    fp: BufferedReader,
    metadata: MetaData,
    chunk_size: Optional[int] = None,
    selection: Optional[_FieldSelection] = None,
) -> Tuple[npt.NDArray, PointCloudDiagnostics]:
    if metadata.points == 0:
        dtype = _selected_dtype(selection) if selection is not None else metadata.build_dtype()
        return np.empty(0, dtype), _make_diagnostics(metadata, 0)

    if metadata.data == Encoding.ASCII:
        return _parse_ascii_data(fp, metadata, selection)
    if metadata.data == Encoding.BINARY:
        return _parse_binary_data(fp, metadata, chunk_size, selection)
    return _parse_compressed_data(fp, metadata, selection)


def _compose_pc_data(
    points: Union[npt.NDArray, Sequence[npt.NDArray]], metadata: MetaData
) -> npt.NDArray:
    arrays = tuple(points.T) if isinstance(points, np.ndarray) else points

    return np.rec.fromarrays(arrays, dtype=metadata.build_dtype())


class PointCloud:
    def __init__(
        self,
        metadata: MetaData,
        pc_data: npt.NDArray,
        diagnostics: Optional[PointCloudDiagnostics] = None,
    ) -> None:
        self.metadata = metadata
        self.pc_data = pc_data
        self._diagnostics = diagnostics or _make_diagnostics(metadata, len(pc_data))

    @staticmethod
    def from_fileobj(
        fp: BufferedReader,
        fields: Optional[Sequence[str]] = None,
        chunk_size: Optional[int] = None,
    ) -> PointCloud:
        lines: List[str] = []
        for bline in fp:
            if (line := bline.decode(encoding="utf-8").strip()).startswith("#") or not line:
                continue

            lines.append(line)

            if line.startswith("DATA") or len(lines) >= 10:
                break

        metadata = MetaData.parse_header(lines)
        selection = _resolve_field_selection(metadata, fields)
        pc_data, diagnostics = _parse_pc_data(fp, metadata, chunk_size, selection)

        fp.seek(0)

        output_metadata = selection.metadata if selection is not None else metadata
        return PointCloud(output_metadata, pc_data, diagnostics)

    @staticmethod
    def from_path(
        path: PathLike,
        fields: Optional[Sequence[str]] = None,
        chunk_size: Optional[int] = None,
    ) -> PointCloud:
        """Create PointCloud from file path

        Args:
            path (PathLike): File path
            fields (Optional[Sequence[str]]): Restrict the returned cloud to these fields.
            chunk_size (Optional[int]): Read binary payloads in at most this many bytes per call.

        Raises:
            FileNotFoundError: Raise if `path` does not exist.

        Returns:
            PointCloud: PointCloud object

        >>> PointCloud.from_path("test.pcd")
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=10000
            width=10000 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )
        """

        with open(path, mode="rb") as fp:
            return PointCloud.from_fileobj(fp, fields=fields, chunk_size=chunk_size)

    @staticmethod
    def from_points(
        points: Union[npt.NDArray, List[npt.NDArray], Tuple[npt.NDArray, ...]],
        fields: Sequence[str],
        types: Sequence[npt.DTypeLike],
        count: Optional[Sequence[int]] = None,
    ) -> PointCloud:
        """Create PointCloud from 2D numpy array or sequence of 1D numpy arrays of each field

        Args:
            points (Union[npt.NDArray, List[npt.NDArray], Tuple[npt.NDArray, ...]]): Numpy array
            fields (Sequence[str]): Field names for each numpy array or sequence of numpy arrays
            types (Sequence[npt.DTypeLike]): Numpy type for each numpy array or
                sequence of numpy arrays
            count (Optional[Sequence[int]], optional): Number of values for each numpy array or
                sequence of numpy arrays. If None, set to 1 for all fields. Defaults to None.

        Raises:
            TypeError: Raise if `points` type is neither `npt.NDArray` nor `Sequence[npt.NDArray]`.

        Returns:
            PointCloud: PointCloud object

        >>> PointCloud.from_points(
                np.array([[1, 2, 3], [4, 5, 6]]),
                ("x", "y", "z"),
                (np.float32, np.float32, np.float32)
            )
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=2
            width=2 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )

        >>> PointCloud.from_points(
                [
                    np.array([1, 2, 3]),
                    np.array([4, 5, 6])
                ],
                ("x", "y", "z"),
                (np.float32, np.float32, np.float32)
            )
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=2
            width=2 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )
        """

        if not isinstance(points, (np.ndarray, list, tuple)):
            raise TypeError(
                "`points` must be a `np.ndarray`, `List[np.ndarray]` or `Tuple[np.ndarray]` type, "
                f"but got `{type(points).__name__}` type"
            )

        if len(fields) != len(types):
            raise ValueError(
                f"`fields` and `types` must have the same length, "
                f"but got {len(fields)} fields and {len(types)} types"
            )

        num_fields = points.shape[1] if isinstance(points, np.ndarray) else len(points)
        if num_fields != len(fields):
            raise ValueError(
                f"`points` must have {len(fields)} fields {fields}, but got {num_fields} fields"
            )

        if count is None:
            count = [1] * len(tuple(fields))

        pcd_types, sizes = [], []
        for type_ in types:
            t, s = NUMPY_TYPE_TO_PCD_TYPE[np.dtype(type_)]
            pcd_types.append(t)
            sizes.append(s)

        num_points = len(points) if isinstance(points, np.ndarray) else len(points[0])

        metadata = _validate_metadata(
            {
                "fields": fields,
                "size": sizes,
                "type": pcd_types,
                "count": count,
                "width": num_points,
                "points": num_points,
            }
        )

        return PointCloud(metadata, _compose_pc_data(points, metadata))

    @staticmethod
    def from_xyz_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z")
        types = (np.float32, np.float32, np.float32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzi_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity")
        types = (np.float32, np.float32, np.float32, np.float32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzl_points(points: npt.NDArray, label_type: npt.DTypeLike = np.float32) -> PointCloud:
        fields = ("x", "y", "z", "label")
        types = (np.float32, np.float32, np.float32, label_type)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzrgb_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "rgb")
        types = (np.float32, np.float32, np.float32, np.float32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzrgbl_points(
        points: npt.NDArray, label_type: npt.DTypeLike = np.float32
    ) -> PointCloud:
        fields = ("x", "y", "z", "rgb", "label")
        types = (np.float32, np.float32, np.float32, np.float32, label_type)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzil_points(
        points: npt.NDArray, label_type: npt.DTypeLike = np.float32
    ) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "label")
        types = (np.float32, np.float32, np.float32, np.float32, label_type)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzirgb_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "rgb")
        types = (np.float32, np.float32, np.float32, np.float32, np.float32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzirgbl_points(
        points: npt.NDArray, label_type: npt.DTypeLike = np.float32
    ) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "rgb", "label")
        types = (np.float32, np.float32, np.float32, np.float32, np.float32, label_type)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzt_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "sec", "nsec")
        types = (np.float32, np.float32, np.float32, np.uint32, np.uint32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzir_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "ring")
        types = (np.float32, np.float32, np.float32, np.float32, np.uint16)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzirt_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "ring", "time")
        types = (np.float32, np.float32, np.float32, np.float32, np.uint16, np.float32)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzit_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "timestamp")
        types = (np.float32, np.float32, np.float32, np.float32, np.float64)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzis_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "stamp")
        types = (np.float32, np.float32, np.float32, np.float32, np.float64)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzisc_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "stamp", "classification")
        types = (np.float32, np.float32, np.float32, np.float32, np.float64, np.uint8)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzrgbs_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "rgb", "stamp")
        types = (np.float32, np.float32, np.float32, np.float32, np.float64)

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzirgbs_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "rgb", "stamp")
        types = (
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.float64,
        )

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyzirgbsc_points(points: npt.NDArray) -> PointCloud:
        fields = ("x", "y", "z", "intensity", "rgb", "stamp", "classification")
        types = (
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.float64,
            np.uint8,
        )

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_xyziradt_points(points: npt.NDArray) -> PointCloud:
        fields = (
            "x",
            "y",
            "z",
            "intensity",
            "ring",
            "azimuth",
            "distance",
            "return_type",
            "time_stamp",
        )
        types = (
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.uint16,
            np.float32,
            np.float32,
            np.uint8,
            np.float64,
        )

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_ouster_points(points: npt.NDArray) -> PointCloud:
        fields = (
            "x",
            "y",
            "z",
            "intensity",
            "t",
            "reflectivity",
            "ring",
            "ambient",
            "range",
        )
        types = (
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.float32,
            np.uint16,
            np.uint8,
            np.uint16,
            np.uint32,
        )

        return PointCloud.from_points(points, fields, types)

    @staticmethod
    def from_list(pcs: List[PointCloud]) -> PointCloud:
        """Concatenates a list of point clouds together

        The result is always unorganized (height=1), since concatenation
        doesn't in general preserve a valid 2D grid structure. `viewpoint`
        carries over if every point cloud in `pcs` agrees on it, and resets
        to the default otherwise -- there's no way to combine different
        acquisition poses into one.

        Args:
            pcs (List[PointCloud]): Point clouds to concatenate

        Returns:
            PointCloud: Concatenated point cloud
        """

        if not all(pc.fields == pcs[0].fields and pc.types == pcs[0].types for pc in pcs):
            raise ValueError("from_list: All PointClouds must have the same fields and types")

        points = sum(pc.points for pc in pcs)
        metadata = pcs[0].metadata.derive(
            points=points,
            width=points,
            height=1,
            viewpoint=_merge_viewpoints([pc.metadata.viewpoint for pc in pcs]),
            data=Encoding.BINARY_COMPRESSED,
        )

        return PointCloud(metadata, np.concatenate([pc.pc_data for pc in pcs]))

    @staticmethod
    def from_msg(msg: sensor_msgs__msg__PointCloud2) -> PointCloud:
        """Create a PointCloud from a ROS/ROS 2 sensor_msgs.msg.PointCloud2 message

        Args:
            msg: The ROS/ROS 2 sensor_msgs/PointCloud2 message

        Returns:
            The PointCloud
        """

        pc_data = np.frombuffer(msg.data, build_dtype_from_msg(msg))
        metadata = _validate_metadata(
            {
                "fields": _dtype_names(pc_data.dtype),
                "size": [
                    NUMPY_TYPE_TO_PCD_TYPE[pc_data[name].dtype][1]
                    for name in _dtype_names(pc_data.dtype)
                ],
                "type": [
                    NUMPY_TYPE_TO_PCD_TYPE[pc_data[name].dtype][0]
                    for name in _dtype_names(pc_data.dtype)
                ],
                "count": [1] * len(_dtype_names(pc_data.dtype)),
                "points": len(pc_data),
                "width": msg.width,
                "height": msg.height,
                "version": "0.7",
                "viewpoint": (0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0),
                "data": Encoding.BINARY,
            }
        )

        return PointCloud(metadata, pc_data)

    def to_msg(self, header: Optional["Header"] = None) -> "PointCloud2":
        """Create a ROS/ROS 2 sensor_msgs.msg.PointCloud2 message from the PointCloud

        Args:
            header: The header to use for the message.
                    If None, a default header will be used. Default: None.

        Returns:
            The ROS/ROS 2 sensor_msgs/PointCloud2 message
        """
        ROS_MSG_AVAILABLE = False
        try:
            from sensor_msgs.msg import PointCloud2, PointField
            from std_msgs.msg import Header

            ROS_MSG_AVAILABLE = True
            try:
                from builtin_interfaces.msg import Time  # ROS2  # type: ignore
            except ImportError:
                from std_msgs.msg import Time  # ROS1  # type: ignore
        except ImportError:
            pass

        if not ROS_MSG_AVAILABLE:
            try:
                # Fallback to rosbags
                from rosbags.typesys.stores.latest import (
                    builtin_interfaces__msg__Time as Time,
                )
                from rosbags.typesys.stores.latest import (
                    sensor_msgs__msg__PointCloud2 as PointCloud2,
                )
                from rosbags.typesys.stores.latest import (
                    sensor_msgs__msg__PointField as PointField,
                )
                from rosbags.typesys.stores.latest import (
                    std_msgs__msg__Header as Header,
                )

                ROS_MSG_AVAILABLE = True
            except ImportError:
                pass

        if not ROS_MSG_AVAILABLE:
            raise ImportError(
                "The PointCloud.to_msg() method requires ROS `sensor_msgs` or the `rosbags` pkg.\n"
                "Please install either:\n"
                "  - ROS/ROS2 (check official documentation), or\n"
                "  - rosbags via `pip install rosbags`."
            )
        fields = []
        itemsize = 0
        row_step = 0
        offset = 0
        for field, type_, count in zip(self.fields, self.types, self.counts):
            type_ = np.dtype(type_)

            itemsize += type_.itemsize
            row_step += type_.itemsize * self.points

            fields.append(
                PointField(
                    name=field,
                    offset=offset,
                    datatype=NPTYPE_TO_PFTYPE[type_],
                    count=count,
                )
            )
            offset += type_.itemsize * count

        data = self.pc_data.reshape(-1).view(np.uint8)

        if header is None:
            try:
                header = Header(stamp=Time(sec=0, nanosec=0), frame_id="")
            except (TypeError, AttributeError):
                header = Header(stamp=Time(0), frame_id="", seq=0)

        msg = PointCloud2(
            header=header,
            height=1,
            width=self.points,
            is_dense=False,
            is_bigendian=False,
            fields=fields,
            point_step=itemsize,
            row_step=len(data),
            data=data,
        )

        return msg

    @staticmethod
    def encode_rgb(rgb: npt.NDArray | list[npt.NDArray]) -> npt.NDArray:
        """
        Encode Nx3 uint8 array with RGB values to
        Nx1 float32 array with bit-packed RGB
        """

        if isinstance(rgb, np.ndarray):
            if rgb.ndim == 1:
                rgb = rgb[:, None]
        else:
            rgb = np.hstack([v[:, None] if v.ndim == 1 else v for v in rgb])

        rgb_u32 = rgb.astype(np.uint32)
        rgb_u32 = np.array(
            (rgb_u32[:, 0] << 16) | (rgb_u32[:, 1] << 8) | (rgb_u32[:, 2] << 0),
            dtype=np.uint32,
        )
        return rgb_u32.view(np.float32)

    @staticmethod
    def decode_rgb(rgb: npt.NDArray) -> npt.NDArray:
        """
        Decode Nx1 float32 array with bit-packed RGB to
        Nx3 uint8 array with RGB values
        """

        rgb = rgb.view(np.uint32)

        r = np.asarray((rgb >> 16) & 255, dtype=np.uint8).reshape(-1, 1)
        g = np.asarray((rgb >> 8) & 255, dtype=np.uint8).reshape(-1, 1)
        b = np.asarray(rgb & 255, dtype=np.uint8).reshape(-1, 1)

        return np.hstack((r, g, b)).reshape(-1, 3)

    @property
    def fields(self) -> Tuple[str, ...]:
        """
        Returns fields of the point cloud

        Returns:
            Tuple[str, ...]: Tuple of field names for each field

        Note:
            If the field count is not 1, the field names will be suffixed with __0000, __0001, etc.
            If you don't want this behavior, use the `pc.metadata.fields` instead.

        >>> pc1.metadata.count
        (1, 1, 1)

        >>> pc1.fields
        ("x", "y", "z")

        >>> pc2.metadata.count
        (1, 1, 2)

        >>> pc2.fields
        ("x", "y", "z__0000", "z__0001")

        >>> pc2.metadata.fields
        ("x", "y", "z")
        """

        fields = []
        for field, count in zip(self.metadata.fields, self.metadata.count):
            if count == 1:
                fields.append(field)
            else:
                fields.extend(f"{field}__{c:04d}" for c in range(count))

        return tuple(fields)

    @property
    def types(self) -> Tuple[npt.DTypeLike, ...]:
        """Returns types of the point cloud

        Returns:
            Tuple[npt.DTypeLike, ...]: Tuple of numpy types for each field

        Note:
            If the field count is not 1, the type will be repeated for the number of fields

        >>> pc1.metadata.count
        (1, 1, 1)

        >>> pc1.types
        (np.float32, np.int32, np.float32)

        >>> pc2.metadata.count
        (1, 2, 1)

        >>> pc2.types
        (np.float32, np.int32, np.int32, np.float32)
        """

        types = []
        for ts, count in zip(zip(self.metadata.type, self.metadata.size), self.metadata.count):
            if count == 1:
                types.append(PCD_TYPE_TO_NUMPY_TYPE[ts])
            else:
                types.extend(PCD_TYPE_TO_NUMPY_TYPE[ts] for _ in range(count))

        return tuple(types)

    @property
    def counts(self) -> Tuple[PositiveInt, ...]:
        """Returns number of elements in each field

        Returns:
            Tuple[PositiveInt, ...]: Tuple of number of elements in each field

        Note:
            If the field count is not 1, the count will be repeated for the number of its counts
            If you don't want this behavior, use the `pc.metadata.count` instead.

        >>> pc1.metadata.count
        (1, 1, 1)

        >>> pc2.metadata.count
        (1, 2, 1)

        >>> pc2.counts
        (1, 1, 1, 1)
        """

        return (1,) * sum(self.metadata.count)

    @property
    def points(self) -> int:
        """Returns the point count declared by the PCD header.

        This is the complete/declared count. For a truncated file it can be
        larger than the number of point records that were actually available;
        use :attr:`available_points` (or :func:`len`) for the usable count.

        Returns:
            int: The point count declared by the header

        >>> pc.points
        1000
        """

        return self.metadata.points

    @property
    def declared_points(self) -> int:
        """Return the complete point count declared by the PCD header."""

        return self.metadata.points

    @property
    def expected_points(self) -> int:
        """Alias for :attr:`declared_points`."""

        return self.declared_points

    @property
    def total_points(self) -> int:
        """Alias for :attr:`declared_points`."""

        return self.declared_points

    @property
    def declared_count(self) -> int:
        """Alias for :attr:`declared_points`."""

        return self.declared_points

    @property
    def complete_points(self) -> int:
        """Alias for :attr:`declared_points`."""

        return self.declared_points

    @property
    def available_points(self) -> int:
        """Return the number of complete point records that can be used."""

        return len(self.pc_data)

    @property
    def loaded_points(self) -> int:
        """Alias for :attr:`available_points`."""

        return self.available_points

    @property
    def usable_points(self) -> int:
        """Alias for :attr:`available_points`."""

        return self.available_points

    @property
    def actual_points(self) -> int:
        """Alias for :attr:`available_points`."""

        return self.available_points

    @property
    def available_count(self) -> int:
        """Alias for :attr:`available_points`."""

        return self.available_points

    @property
    def missing_points(self) -> int:
        """Return how many declared points are not available as full records."""

        return max(self.declared_points - self.available_points, 0)

    @property
    def diagnostics(self) -> PointCloudDiagnostics:
        """Return declared/available counts and the payload-integrity result."""

        return self._diagnostics

    @property
    def status(self) -> LoadStatus:
        """Return the integrity status of the loaded payload."""

        return self._diagnostics.status

    @property
    def load_status(self) -> LoadStatus:
        """Alias for :attr:`status`."""

        return self.status

    @property
    def reason(self) -> LoadStatus:
        """Alias for :attr:`status`."""

        return self.status

    @property
    def is_complete(self) -> bool:
        """Return whether every declared point is available and row layout is valid."""

        return self._diagnostics.is_complete

    @property
    def is_truncated(self) -> bool:
        """Return whether the loaded payload differs from a complete file."""

        return not self.is_complete

    @property
    def has_missing_points(self) -> bool:
        """Return whether at least one declared point is unavailable."""

        return self._diagnostics.has_missing_points

    @property
    def incomplete_points(self) -> int:
        """Alias for :attr:`missing_points`."""

        return self.missing_points

    @property
    def row_layout_valid(self) -> bool:
        """Return whether the header's WIDTH * HEIGHT equals POINTS."""

        return self._diagnostics.row_layout_valid

    @property
    def has_incomplete_row_organization(self) -> bool:
        return not self.row_layout_valid

    @property
    def missing_last_point(self) -> bool:
        return self.status is LoadStatus.MISSING_LAST_POINT

    @property
    def missing_last_field(self) -> bool:
        return self.status is LoadStatus.MISSING_LAST_FIELD

    @property
    def incomplete_row(self) -> bool:
        return self.status is LoadStatus.INCOMPLETE_ROW

    @property
    def incomplete_row_organization(self) -> bool:
        return self.status is LoadStatus.INCOMPLETE_ROW_ORGANIZATION

    def numpy(self, fields: Optional[Sequence[str]] = None) -> npt.NDArray:
        """Returns numpy array of the point cloud

        Args:
            fields (Optional[Sequence[str]], optional): Fields to return.
                If None, all fields are returned. Defaults to None.

        Returns:
            npt.NDArray: Numpy array of the point cloud

        >>> pc.fields
        ("x", "y", "z")

        >>> pc.numpy()
        array([[0.0, 0.1, 0.2],
               [0.3, 0.4, 0.5],
               ...,
               [0.9, 1.0, 1.1]])

        >>> pc.numpy(("x", "y"))
        array([[0.0, 0.1],
               [0.3, 0.4],
               ...,
               [0.9, 1.0]])

        >>> pc.numpy(("x", "y", "z"))
        array([[0.0, 0.1, 0.2],
               [0.3, 0.4, 0.5],
               ...,
               [0.9, 1.0, 1.1]])
        """

        if fields is None:
            fields = self.fields

        if len(fields) == 0:
            return np.empty((0, 0))

        if self.metadata.points == 0:
            return np.empty((0, len(fields)))

        _stack = tuple(self.pc_data[field] for field in fields)

        return np.vstack(_stack).T

    def _save_as_ascii(self, fp: BinaryIO) -> None:
        """Saves point cloud to a file as a ascii

        Args:
            fp (BinaryIO): io buffer.
        """

        format = []
        for type, count in zip(self.metadata.type, self.metadata.count):
            if type == "F":
                format.extend(["%.10f"] * count)
            elif type == "I":
                format.extend(["%d"] * count)
            else:
                format.extend(["%u"] * count)

        np.savetxt(fp, self.pc_data, format)

    def _save_as_binary(self, fp: BinaryIO) -> None:
        """Saves point cloud to a file as a binary

        Args:
            path (PathLike): Path to the file
        """

        fp.write(self.pc_data.tobytes())

    def _save_as_binary_compressed(self, fp: BinaryIO) -> None:
        """Saves point cloud to a file as a binary compressed

        Args:
            fp (BinaryIO): io buffer.
        """

        uncompressed = b"".join(
            np.ascontiguousarray(self.pc_data[field]).tobytes()
            for field in _dtype_names(self.pc_data.dtype)
        )

        if (compressed := lzf.compress(uncompressed)) is None:
            fp.seek(0)
            self.save(fp, encoding=Encoding.BINARY)
            return

        fp.write(struct.pack("II", len(compressed), len(uncompressed)))
        fp.write(compressed)

    def _metadata_for_save(self) -> MetaData:
        """Build a header that describes exactly the records being written.

        A truncated in-memory cloud can still declare more points than its
        payload contains. Saving the raw header in that state produces a file
        that lies about its size, so only complete available records are
        written and the header is normalized to that count. Field definitions
        (FIELDS/SIZE/TYPE/COUNT) are carried over one-to-one.
        """

        available_points = self.available_points
        preserves_layout = (
            available_points == self.metadata.points
            and self.metadata.width * self.metadata.height == available_points
            and self.metadata.height >= 1
        )

        if preserves_layout:
            width = self.metadata.width
            height = self.metadata.height
        elif available_points == 0:
            width = 0
            height = 1
        else:
            # A subset of points is not guaranteed to form the original grid.
            width = available_points
            height = 1

        return self.metadata.derive(
            points=available_points,
            width=width,
            height=height,
        )

    def save(self, fp: Union[PathLike, BinaryIO], encoding: Encoding = Encoding.BINARY) -> None:
        """Saves point cloud to a file

        Args:
            fp (Union[PathLike, BinaryIO]): Path to the file or io buffer.
            encoding (Encoding, optional): Encoding to use. Defaults to Encoding.BINARY_COMPRESSED.
        """

        is_open = False
        if isinstance(fp, Path):
            fp = fp.open(mode="wb")
            is_open = True
        elif isinstance(fp, str):
            fp = open(fp, mode="wb")
            is_open = True

        try:
            header = self._metadata_for_save().compose_header(data=encoding).encode()
            fp.write(header)

            if self.available_points < 1:
                return

            if encoding == Encoding.ASCII:
                self._save_as_ascii(fp)
            elif encoding == Encoding.BINARY:
                self._save_as_binary(fp)
            else:
                self._save_as_binary_compressed(fp)
        finally:
            if is_open:
                fp.close()

    def __add__(self, other: PointCloud) -> PointCloud:
        """Concatenates two point clouds together

        The result is always unorganized (height=1), since concatenation
        doesn't in general preserve a valid 2D grid structure. `viewpoint`
        carries over if both point clouds agree on it, and resets to the
        default otherwise -- there's no way to combine two different
        acquisition poses into one.

        Args:
            other (PointCloud): Point cloud to concatenate with

        Returns:
            PointCloud: Concatenated point cloud

        >>> pc1 = PointCloud.from_xyz_points(np.random.rand(10000, 3))
        >>> pc2 = PointCloud.from_xyz_points(np.random.rand(10000, 3))

        >>> pc1 + pc2
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=20000
            width=20000 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )
        """

        if self.fields != other.fields:
            raise ValueError(
                "add: Can't concatenate point clouds with different fields. "
                f"({self.fields} vs. {other.fields})"
            )
        if self.types != other.types:
            raise ValueError(
                "add: Can't concatenate point clouds with different types. "
                f"({self.types} vs. {other.types})"
            )

        points = self.points + other.points
        metadata = self.metadata.derive(
            points=points,
            width=points,
            height=1,
            viewpoint=_merge_viewpoints([self.metadata.viewpoint, other.metadata.viewpoint]),
            data=Encoding.BINARY_COMPRESSED,
        )

        return PointCloud(metadata, np.concatenate([self.pc_data, other.pc_data]))

    def __getitem__(
        self, subscript: Union[slice, str, list[str], tuple[str, ...], npt.NDArray[np.bool_]]
    ) -> PointCloud:
        """Returns a point cloud with only the points that match the subscript

        A slice or boolean mask selects a subset of points from the same
        scan, so `viewpoint` and the encoding always carry over unchanged;
        `height` resets to 1 since an arbitrary subset of points isn't
        guaranteed to form a valid 2D grid. Selecting by field name doesn't
        touch which points exist, so every metadata field other than
        `fields`/`size`/`type`/`count` carries over unchanged, `height`
        included.

        Args:
            subscript (Union[slice, npt.NDArray[np.bool_]]): Subscript to match.

        Returns:
            PointCloud: Point cloud with only the points that match the subscript.

        >>> pc = PointCloud.from_xyz_points(np.random.rand(10000, 3))

        >>> pc[3:8]
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=5
            width=5 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )

        >>> mask = (pc.pc_data["x"] > 0.5) & (pc.pc_data["y"] < 0.5)
        >>> pc[mask]
        PointCloud(
            fields=('x', 'y', 'z') size=(4, 4, 4) type=('F', 'F', 'F') count=(1, 1, 1) points=2593
            width=2593 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )

        >>> pc[("x", "y")]
        PointCloud(
            fields=('x', 'y') size=(4, 4) type=('F', 'F') count=(1, 1) points=10000
            width=10000 height=1 version='0.7' viewpoint=(0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0)
            data=<Encoding.BINARY_COMPRESSED: 'binary_compressed'>
        )
        """

        if isinstance(subscript, slice):
            pc_data = self.pc_data[subscript]
            metadata = self.metadata.derive(points=len(pc_data), width=len(pc_data), height=1)
        elif isinstance(subscript, np.ndarray):
            mask = subscript.squeeze()
            if mask.ndim != 1:
                raise ValueError(f"Mask array must be 1-dimensional but got {mask.ndim}")

            pc_data = self.pc_data[mask]
            metadata = self.metadata.derive(points=len(pc_data), width=len(pc_data), height=1)
        elif isinstance(subscript, str) or all(isinstance(s, str) for s in cast(tuple, subscript)):
            if isinstance(subscript, str):
                subscript = (subscript,)

            subscript = cast(tuple, subscript)

            if not np.isin(subscript, self.fields).all():
                raise ValueError(f"Invalid field name(s): {subscript}")

            selected_types = [self.pc_data[field].dtype for field in subscript]
            pcd_types_and_sizes = [NUMPY_TYPE_TO_PCD_TYPE[dt] for dt in selected_types]
            metadata = self.metadata.derive(
                fields=subscript,
                size=tuple(size for _, size in pcd_types_and_sizes),
                type=tuple(pcd_type for pcd_type, _ in pcd_types_and_sizes),
                count=(1,) * len(subscript),
            )
            pc_data = _compose_pc_data(tuple(self.pc_data[field] for field in subscript), metadata)
        else:
            raise ValueError(f"Invalid subscript type: {type(subscript).__name__}")

        if isinstance(subscript, tuple) and all(isinstance(s, str) for s in subscript):
            # Field selection does not change which point records exist, so
            # retain the original truncation/row-layout diagnostics.
            return PointCloud(metadata, pc_data, self._diagnostics)

        return PointCloud(metadata, pc_data)

    def __str__(self) -> str:
        return f"PointCloud({self.metadata})"

    def __len__(self) -> int:
        return self.available_points
