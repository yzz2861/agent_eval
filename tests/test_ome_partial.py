"""Tests for coordinate-preserving partial OME-TIFF plane reporting."""

from __future__ import annotations

import io
import json
from pathlib import Path

import numpy as np
import pytest

import tifffile
from tifffile.ome_partial import (
    OME_METADATA_LIMIT,
    OMEPartialArchive,
    export_ome_plane,
    inspect_ome_archive,
    locate_ome_plane,
)


class BrokenRangeStream(io.BytesIO):
    """Binary stream that simulates one missing byte interval."""

    def __init__(self, raw: bytes, missing: tuple[tuple[int, int], ...] = ()):
        super().__init__(raw)
        self.missing = missing
        self.access_ranges: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:
        start = self.tell()
        end = (
            len(self.getbuffer()) if size is None or size < 0 else start + size
        )
        for missing_start, missing_end in self.missing:
            if missing_start <= start < missing_end:
                end = start
                break
            if start < missing_start < end:
                end = missing_start
        data = super().read(end - start)
        self.access_ranges.append((start, len(data)))
        return data

    def readinto(self, target: object) -> int:
        view = memoryview(target).cast('B')  # type: ignore[arg-type]
        data = self.read(len(view))
        view[: len(data)] = data
        return len(data)


def write_tcxy_ome(
    tmp_path: Path,
    *,
    time_count: int = 3,
    channel_count: int = 2,
    height: int = 8,
    width: int = 8,
    name: str = 'series.ome.tif',
) -> tuple[Path, np.ndarray]:
    data = np.arange(
        time_count * channel_count * height * width, dtype=np.uint16
    ).reshape(time_count, channel_count, height, width)
    path = tmp_path / name
    tifffile.imwrite(
        path,
        data,
        ome=True,
        metadata={'axes': 'TCYX'},
        photometric='minisblack',
    )
    return path, data


def test_complete_ome_keeps_tcyx_order_and_exports_planes(
    tmp_path: Path,
) -> None:
    path, data = write_tcxy_ome(tmp_path)

    report = inspect_ome_archive(path)

    assert report.axes == 'TCYX'
    assert report.shape == [3, 2, 8, 8]
    assert report.plane_axes == ['T', 'C']
    assert report.sizes == {'T': 3, 'C': 2}
    assert len(report.planes) == 6
    assert [plane.coordinates for plane in report.planes] == [
        {'T': 0, 'C': 0},
        {'T': 0, 'C': 1},
        {'T': 1, 'C': 0},
        {'T': 1, 'C': 1},
        {'T': 2, 'C': 0},
        {'T': 2, 'C': 1},
    ]
    assert all(plane.status == 'mapped' for plane in report.planes)
    assert [plane.page_index for plane in report.planes] == list(range(6))

    with tifffile.TiffFile(path) as tif:
        series = tif.series[0]
        assert series.axes == 'TCYX'
        assert series.shape == (3, 2, 8, 8)
        assert np.array_equal(series.asarray(), data)
        method_report = tif.inspect_ome_partial()
        assert len(method_report.planes) == 6
        method_candidate = tif.inspect_ome_partial(
            coordinate={'T': 2, 'C': 0}, neighbors=False
        )
        assert method_candidate.candidate_index == 4
        assert method_candidate.planes[4].status == 'available'

    for index in range(6):
        time_index, channel_index = divmod(index, 2)
        plane = export_ome_plane(path, index=index)
        assert plane.shape == (8, 8)
        assert plane.dtype == np.uint16
        assert np.array_equal(plane, data[time_index, channel_index])

    serialized = json.loads(report.to_json())
    assert serialized['planes'][4]['coordinates'] == {'T': 2, 'C': 0}


def test_400_plane_damage_reports_coordinate_and_bounded_access(
    tmp_path: Path,
) -> None:
    path, data = write_tcxy_ome(
        tmp_path,
        time_count=20,
        channel_count=20,
        height=4,
        width=4,
        name='series-400.ome.tif',
    )
    raw = path.read_bytes()
    inventory = inspect_ome_archive(io.BytesIO(raw))

    candidate_index = 47
    coordinate = {'T': 2, 'C': 7}
    candidate = inventory.planes[candidate_index]
    assert candidate.coordinates == coordinate
    offset = candidate.data_offsets[0]
    byte_count = candidate.data_byte_counts[0]
    missing = [(offset + byte_count * 3 // 4, offset + byte_count)]
    stream = BrokenRangeStream(raw, missing)

    with OMEPartialArchive(stream) as archive:
        layout_ranges = list(stream.access_ranges)
        report = archive.verify_candidate(coordinate=coordinate)
        verification_ranges = stream.access_ranges[len(layout_ranges) :]

        neighbor_46 = archive.export_plane(index=46)
        neighbor_48 = archive.export_plane(index=48)
        far_plane = archive.export_plane(coordinate={'T': 19, 'C': 19})
        with pytest.raises(ValueError, match='failed to read'):
            archive.export_plane(index=candidate_index)

    assert report.candidate_index == candidate_index
    assert report.neighbor_indices == [46, 48]
    assert report.verified_indices == [46, 47, 48]
    assert report.damaged_indices == [47]
    assert report.missing_indices == []

    damaged = report.planes[47]
    assert damaged.coordinates == {'T': 2, 'C': 7}
    assert damaged.status == 'damaged'
    assert damaged.readable is False
    assert 'failed to read 32 bytes, got 24' in damaged.error
    assert damaged.bytes_read == 24

    assert report.planes[46].status == 'available'
    assert report.planes[46].coordinates == {'T': 2, 'C': 6}
    assert report.planes[46].bytes_read == 32
    assert report.planes[48].status == 'available'
    assert report.planes[48].coordinates == {'T': 2, 'C': 8}
    assert report.planes[48].bytes_read == 32

    assert np.array_equal(neighbor_46, data[2, 6])
    assert np.array_equal(neighbor_48, data[2, 8])
    assert np.array_equal(far_plane, data[19, 19])

    assert report.metadata_bytes is not None
    assert report.metadata_bytes <= OME_METADATA_LIMIT
    assert report.metadata_within_limit is True

    payload_intervals = [
        (
            plane.data_offsets[0],
            plane.data_offsets[0] + plane.data_byte_counts[0],
        )
        for plane in inventory.planes
    ]
    for read_offset, read_count in layout_ranges:
        for payload_start, payload_end in payload_intervals:
            assert not (
                read_offset < payload_end
                and read_offset + read_count > payload_start
            )

    expected_verification_ranges = [
        (inventory.planes[46].data_offsets[0], 32),
        (offset, 24),
        (inventory.planes[48].data_offsets[0], 32),
    ]
    assert verification_ranges == expected_verification_ranges


def test_partial_coordinate_is_ambiguous(
    tmp_path: Path,
) -> None:
    path, _ = write_tcxy_ome(tmp_path)
    with pytest.raises(ValueError, match='matches planes'):
        locate_ome_plane(path, coordinate={'T': 2})


def test_non_ome_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / 'plain.tif'  # type: ignore[operator]
    tifffile.imwrite(path, np.zeros((4, 4), dtype=np.uint8), metadata=None)
    with pytest.raises(ValueError, match='OME metadata'):
        inspect_ome_archive(path)


def test_archive_does_not_close_caller_tifffile(
    tmp_path: Path,
) -> None:
    path, _ = write_tcxy_ome(tmp_path)
    with tifffile.TiffFile(path) as tif:
        archive = OMEPartialArchive(tif)
        report = archive.report()
        assert len(report.planes) == 6
        archive.close()
        assert not tif.filehandle.closed
