"""Coordinate-preserving partial access to incomplete OME-TIFF series.

The OME metadata maps every logical T/C/Z plane to a TIFF IFD and its
stored byte ranges. This module uses that mapping directly. It inventories
planes without stacking pixel data and can verify a located plane together
with its immediate neighbors. Damaged planes are reported at their original
coordinates; healthy planes retain their original indices and can be
exported independently.
"""

from __future__ import annotations

import contextlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

import numpy as np

from .tifffile import TiffFile

__all__ = [
    'OME_METADATA_LIMIT',
    'OMEPlaneReport',
    'OMEArchiveReport',
    'OMEPartialArchive',
    'inspect_ome_archive',
    'locate_ome_plane',
    'export_ome_plane',
]

OME_METADATA_LIMIT = 128 * 1024


def _jsonable(value: Any) -> Any:
    """Convert NumPy and mapping values to JSON-serializable data."""
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _is_short_read(exc: BaseException) -> bool:
    """Return whether an exception describes an incomplete plane read."""
    text = str(exc).lower()
    return (
        'failed to read' in text
        or 'short read' in text
        or 'truncated' in text
        or 'incomplete or truncated stream' in text
    )


class _CountingStream:
    """Count bytes passed through a binary stream."""

    __slots__ = ('stream', 'bytes_read', 'reads', 'ranges')

    def __init__(self, stream: Any) -> None:
        self.stream = stream
        self.bytes_read = 0
        self.reads = 0
        self.ranges: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:
        start = self.stream.tell()
        data = self.stream.read(size)
        count = len(data)
        self.bytes_read += count
        self.reads += 1
        self.ranges.append((start, count))
        return data

    def readinto(self, buffer: Any) -> int:
        start = self.stream.tell()
        count = self.stream.readinto(buffer)
        if count is None:
            count = 0
        count = int(count)
        self.bytes_read += count
        self.reads += 1
        self.ranges.append((start, count))
        return count

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.stream.seek(offset, whence)

    def tell(self) -> int:
        return self.stream.tell()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)


@dataclass
class OMEPlaneReport:
    """One logical OME plane and its physical TIFF storage mapping."""

    index: int
    coordinates: dict[str, int]
    axes: str
    coordinate_labels: dict[str, Any] = field(default_factory=dict)
    page_index: int | None = None
    ifd_offset: int | None = None
    data_offsets: list[int] = field(default_factory=list)
    data_byte_counts: list[int] = field(default_factory=list)
    declared_bytes: int = 0
    shape: list[int] | None = None
    dtype: str | None = None
    status: str = 'mapped'
    readable: bool | None = None
    error: str | None = None
    bytes_read: int | None = None


@dataclass
class OMEArchiveReport:
    """Coordinate-preserving inventory and verification result."""

    source: str | None
    axes: str
    shape: list[int]
    plane_axes: list[str]
    sizes: dict[str, int]
    coordinates: dict[str, list[Any]]
    planes: list[OMEPlaneReport]
    metadata_bytes: int | None = None
    metadata_byte_limit: int = OME_METADATA_LIMIT
    metadata_within_limit: bool | None = None
    candidate_index: int | None = None
    neighbor_indices: list[int] = field(default_factory=list)
    verified_indices: list[int] = field(default_factory=list)

    @property
    def mapped_indices(self) -> list[int]:
        return [
            plane.index
            for plane in self.planes
            if plane.page_index is not None
        ]

    @property
    def available_indices(self) -> list[int]:
        return [
            plane.index
            for plane in self.planes
            if plane.status in {'mapped', 'available'}
        ]

    @property
    def damaged_indices(self) -> list[int]:
        return [
            plane.index
            for plane in self.planes
            if plane.status in {'damaged', 'unreadable'}
        ]

    @property
    def missing_indices(self) -> list[int]:
        return [
            plane.index
            for plane in self.planes
            if plane.status == 'missing_page'
        ]

    @property
    def has_known_defect(self) -> bool:
        return bool(self.damaged_indices or self.missing_indices)

    def plane(self, index: int) -> OMEPlaneReport:
        return self.planes[index]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, default=str
        )


class OMEPartialArchive:
    """Lazy OME plane index with bounded per-plane verification."""

    def __init__(
        self,
        source: Any,
        *,
        metadata_byte_limit: int = OME_METADATA_LIMIT,
        series_index: int = 0,
    ) -> None:
        self._metadata_limit = int(metadata_byte_limit)
        self._counter: _CountingStream | None = None
        self._stream: Any = None
        self._owned_stream = False
        self._owned_tif = False
        self.source_name: str | None = None

        if isinstance(source, TiffFile):
            self.tif = source
            self.source_name = getattr(source, 'filename', None)
        else:
            if isinstance(source, (str, bytes, os.PathLike)):
                path = os.fspath(source)
                self._stream = open(path, 'rb')
                self._owned_stream = True
                stream: Any = self._stream
                self.source_name = (
                    path if isinstance(path, str) else os.fsdecode(path)
                )
            elif hasattr(source, 'read') and hasattr(source, 'seek'):
                stream = source
                self.source_name = getattr(source, 'name', None)
            else:
                msg = 'source must be a path, binary stream, or TiffFile'
                raise TypeError(msg)

            self._counter = _CountingStream(stream)
            self.tif = TiffFile(self._counter)
            self._owned_tif = True
            if not self.source_name:
                self.source_name = getattr(self.tif, 'filename', None)

        try:
            if not getattr(self.tif, 'is_ome', False):
                msg = 'TiffFile does not contain OME metadata'
                raise ValueError(msg)
            series_sequence = self.tif.series
            if series_index >= len(series_sequence):
                msg = f'OME series {series_index} not found'
                raise IndexError(msg)
            self.series = series_sequence[series_index]
            if self.series.kind != 'ome':
                msg = f'series {series_index} is not an OME series'
                raise ValueError(msg)
            self._build_layout()
        except BaseException:
            self.close()
            raise

    def _build_layout(self) -> None:
        axes = self.series.axes
        self.axes = axes
        self.shape = [int(value) for value in self.series.shape]

        if 'Y' in axes:
            plane_axis_count = axes.index('Y')
        else:
            plane_axis_count = max(0, len(axes) - 2)
        self.plane_axes = list(axes[:plane_axis_count])
        self.plane_sizes = {
            axis: self.shape[axes.index(axis)] for axis in self.plane_axes
        }

        self.coordinates: dict[str, list[Any]] = {}
        for axis in self.plane_axes:
            values = self.series.coords.get(axis)
            size = self.plane_sizes[axis]
            if values is not None and len(values) == size:
                self.coordinates[axis] = _jsonable(values)

        pages = list(self.series._pages)
        self.planes: list[OMEPlaneReport] = []
        plane_shape = tuple(self.plane_sizes.values())

        for index, page in enumerate(pages):
            if plane_shape:
                coordinate_values = np.unravel_index(index, plane_shape)
            else:
                coordinate_values = (index,)
            coordinates = {
                axis: int(value)
                for axis, value in zip(self.plane_axes, coordinate_values)
            }
            labels = {
                axis: self.coordinates[axis][coordinates[axis]]
                for axis in self.plane_axes
                if axis in self.coordinates
                and coordinates[axis] < len(self.coordinates[axis])
            }
            report = OMEPlaneReport(
                index=index,
                coordinates=coordinates,
                axes=axes,
                coordinate_labels=labels,
            )

            if page is None:
                report.status = 'missing_page'
                report.readable = False
                report.error = 'OME logical plane has no TIFF page'
            else:
                report.page_index = getattr(page, 'index', None)
                report.ifd_offset = getattr(page, 'offset', None)
                report.data_offsets = [
                    int(offset) for offset in getattr(page, 'dataoffsets', ())
                ]
                report.data_byte_counts = [
                    int(count) for count in getattr(page, 'databytecounts', ())
                ]
                report.declared_bytes = sum(report.data_byte_counts)
                page_shape = getattr(page, 'shape', None)
                report.shape = (
                    [int(value) for value in page_shape]
                    if page_shape is not None
                    else None
                )
                dtype = getattr(page, 'dtype', None)
                report.dtype = str(dtype) if dtype is not None else None

            self.planes.append(report)

        self.metadata_bytes = (
            self._counter.bytes_read if self._counter is not None else None
        )
        self.metadata_within_limit = (
            self.metadata_bytes <= self._metadata_limit
            if self.metadata_bytes is not None
            else None
        )
        self.candidate_index: int | None = None
        self.neighbor_indices: list[int] = []
        self.verified_indices: list[int] = []

    def find_plane_indices(self, coordinate: Mapping[str, int]) -> list[int]:
        """Return canonical plane indices matching all coordinates."""
        if not isinstance(coordinate, Mapping):
            msg = 'coordinate must be a mapping of axis names to integers'
            raise TypeError(msg)
        matches = []
        for plane in self.planes:
            if all(
                plane.coordinates.get(axis) == int(value)
                for axis, value in coordinate.items()
            ):
                matches.append(plane.index)
        return matches

    def resolve_index(
        self,
        index: int | None = None,
        coordinate: Mapping[str, int] | None = None,
    ) -> int:
        """Resolve a canonical index or an original T/C coordinate."""
        if index is not None:
            resolved = int(index)
        elif coordinate is not None:
            matches = self.find_plane_indices(coordinate)
            if not matches:
                msg = f'no OME plane matches coordinate {dict(coordinate)!r}'
                raise KeyError(msg)
            if len(matches) != 1:
                msg = (
                    f'coordinate {dict(coordinate)!r} matches planes '
                    f'{matches}; specify the canonical index or full coordinate'
                )
                raise ValueError(msg)
            resolved = matches[0]
        else:
            msg = 'either index or coordinate is required'
            raise ValueError(msg)

        if not 0 <= resolved < len(self.planes):
            msg = f'plane index {resolved} is out of range'
            raise IndexError(msg)
        return resolved

    def verify_plane(
        self, index: int, *, export: bool = False
    ) -> OMEPlaneReport | np.ndarray[Any, Any] | None:
        """Read and decode one plane only; do not stack the series."""
        plane_index = int(index)
        report = self.planes[plane_index]
        page = self.series._pages[plane_index]
        before = (
            self._counter.bytes_read if self._counter is not None else None
        )

        try:
            if page is None:
                msg = 'OME logical plane has no TIFF page'
                raise ValueError(msg)
            array = page.asarray()
        except Exception as exc:  # report per-plane failure
            report.status = 'damaged' if _is_short_read(exc) else 'unreadable'
            report.readable = False
            report.error = f'{type(exc).__name__}: {exc}'
            if self._counter is not None and before is not None:
                report.bytes_read = self._counter.bytes_read - before
            if export:
                raise
            return report

        report.status = 'available'
        report.readable = True
        report.error = None
        if report.shape is None:
            report.shape = [int(value) for value in array.shape]
        report.dtype = str(array.dtype)
        if self._counter is not None and before is not None:
            report.bytes_read = self._counter.bytes_read - before
        if plane_index not in self.verified_indices:
            self.verified_indices.append(plane_index)
        if export:
            return array
        return report

    def verify_candidate(
        self,
        index: int | None = None,
        coordinate: Mapping[str, int] | None = None,
        *,
        neighbors: bool = True,
    ) -> OMEArchiveReport:
        """Verify the located plane and at most its two neighbors."""
        candidate = self.resolve_index(index, coordinate)
        indices = {candidate}
        if neighbors:
            if candidate > 0:
                indices.add(candidate - 1)
            if candidate + 1 < len(self.planes):
                indices.add(candidate + 1)

        for plane_index in sorted(indices):
            self.verify_plane(plane_index)

        self.candidate_index = candidate
        self.neighbor_indices = [
            plane_index
            for plane_index in sorted(indices)
            if plane_index != candidate
        ]
        self.verified_indices = sorted(set(self.verified_indices) | indices)
        return self.report()

    def export_plane(
        self,
        index: int | None = None,
        coordinate: Mapping[str, int] | None = None,
    ) -> np.ndarray[Any, Any]:
        """Export one complete plane by index or original coordinate."""
        plane_index = self.resolve_index(index, coordinate)
        array = self.verify_plane(plane_index, export=True)
        if not isinstance(array, np.ndarray):
            msg = f'plane {plane_index} is not available for export'
            raise ValueError(msg)
        return array

    def report(self) -> OMEArchiveReport:
        """Return the current coordinate-preserving report."""
        return OMEArchiveReport(
            source=self.source_name,
            axes=self.axes,
            shape=self.shape,
            plane_axes=self.plane_axes,
            sizes=self.plane_sizes,
            coordinates=self.coordinates,
            planes=self.planes,
            metadata_bytes=self.metadata_bytes,
            metadata_byte_limit=self._metadata_limit,
            metadata_within_limit=self.metadata_within_limit,
            candidate_index=self.candidate_index,
            neighbor_indices=list(self.neighbor_indices),
            verified_indices=list(self.verified_indices),
        )

    def close(self) -> None:
        """Close resources owned by this archive reader."""
        if self._owned_tif:
            with contextlib.suppress(Exception):
                self.tif.close()
        if self._owned_stream and self._stream is not None:
            with contextlib.suppress(Exception):
                self._stream.close()

    def __enter__(self) -> OMEPartialArchive:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


def inspect_ome_archive(
    source: Any,
    *,
    verify: bool = False,
    candidate: int | None = None,
    coordinate: Mapping[str, int] | None = None,
    neighbors: bool = True,
    metadata_byte_limit: int = OME_METADATA_LIMIT,
) -> OMEArchiveReport:
    """Inventory an OME archive and optionally verify one candidate.

    With verify false only OME XML and TIFF directory metadata are read.
    With a candidate or coordinate, only that plane and its neighbors are
    decoded. With verify true every mapped plane is checked separately;
    the complete series array is never constructed.
    """
    with OMEPartialArchive(
        source, metadata_byte_limit=metadata_byte_limit
    ) as archive:
        if candidate is not None or coordinate is not None:
            return archive.verify_candidate(
                index=candidate,
                coordinate=coordinate,
                neighbors=neighbors,
            )
        if verify:
            for plane_index in range(len(archive.planes)):
                archive.verify_plane(plane_index)
        return archive.report()


def locate_ome_plane(
    source: Any,
    *,
    index: int | None = None,
    coordinate: Mapping[str, int] | None = None,
    neighbors: bool = True,
    metadata_byte_limit: int = OME_METADATA_LIMIT,
) -> OMEArchiveReport:
    """Verify a candidate plane at its original coordinate and neighbors."""
    return inspect_ome_archive(
        source,
        candidate=index,
        coordinate=coordinate,
        neighbors=neighbors,
        metadata_byte_limit=metadata_byte_limit,
    )


def export_ome_plane(
    source: Any,
    *,
    index: int | None = None,
    coordinate: Mapping[str, int] | None = None,
) -> np.ndarray[Any, Any]:
    """Read one complete OME plane without reading the whole series."""
    with OMEPartialArchive(source) as archive:
        return archive.export_plane(index=index, coordinate=coordinate)
