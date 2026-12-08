"""Regression tests for isolated batch tile reads."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import tracemalloc
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import numpy as np
import pytest

import tifffile
from tifffile import TileBatchReader


class ShortTailBytesIO(io.BytesIO):
    """BytesIO that hides the final bytes of selected file ranges."""

    def __init__(self, raw: bytes, holes: list[tuple[int, int]] = ()) -> None:
        super().__init__(raw)
        self.holes = holes

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        start = self.tell()
        end = len(self.getbuffer()) if size < 0 else start + size
        for hole_start, hole_end in self.holes:
            if hole_start <= start < hole_end:
                end = start
                break
            if start < hole_start < end:
                end = hole_start
                break
        return super().read(end - start)


class RecordingBytesIO(io.BytesIO):
    """Record read ranges for read-budget assertions."""

    def __init__(self, raw: bytes) -> None:
        super().__init__(raw)
        self.ranges: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        start = self.tell()
        data = super().read(size)
        self.ranges.append((start, len(data)))
        return data


@pytest.fixture(scope="module")
def raster() -> tuple[np.ndarray, bytes, tuple[int, int]]:
    image = np.arange(512 * 512, dtype=np.uint16).reshape(512, 512)
    stream = io.BytesIO()
    tifffile.imwrite(
        stream,
        image,
        compression="deflate",
        tile=(64, 64),
        metadata=None,
    )
    raw = stream.getvalue()
    with tifffile.TiffFile(io.BytesIO(raw)) as tif:
        page = tif.pages[0]
        start = page.dataoffsets[17]
        count = page.databytecounts[17]
    hole = (start + count - 8, start + count)
    return image, raw, hole


def signature(batch: tifffile.TileBatchResult) -> list[tuple[Any, ...]]:
    return [
        (
            result.index,
            result.status,
            result.ok,
            result.checksum,
            result.defect.encoded_range if result.defect else None,
            result.defect.missing_pixel_bounds if result.defect else None,
            result.error_type,
        )
        for result in batch
    ]


def test_selective_compressed_tile_batch_isolation(
    raster: tuple[np.ndarray, bytes, tuple[int, int]],
) -> None:
    image, raw, hole = raster
    damaged = ShortTailBytesIO(raw, [hole])

    batch = tifffile.read_tile_batch(damaged, [0, 17, 21])

    assert isinstance(batch, list)
    assert [result.index for result in batch] == [0, 17, 21]
    by_index = batch.by_index()
    tile0 = by_index[0]
    tile17 = by_index[17]
    tile21 = by_index[21]

    assert tile0.ok and tile21.ok
    assert not tile17.ok
    assert tile17.status == "truncated"
    assert tile17.error is not None
    assert "truncated" in tile17.error_message.casefold()
    assert tile17.defect is not None
    assert tile17.defect.encoded_range == hole
    assert tile17.defect.missing_encoded_bytes == 8
    assert tile17.defect.bytes_read == tile17.bytecount - 8
    assert tile17.defect.missing_pixel_bounds is not None
    missing_x0, missing_y0, missing_x1, missing_y1 = (
        tile17.defect.missing_pixel_bounds
    )
    assert (missing_x0, missing_y0) >= (64, 128)
    assert (missing_x1, missing_y1) <= (128, 192)
    assert tile17.defect.recovered_samples is not None
    assert tile17.defect.recovered_samples > 4000

    for result, x, y in ((tile0, 0, 0), (tile21, 320, 128)):
        expected = image[y : y + 64, x : x + 64]
        assert result.pixels is not None
        assert result.pixels.shape == (64, 64)
        assert np.array_equal(result.pixels, expected)
        assert result.indices[3] == x
        assert result.indices[2] == y
        assert result.position == (x, y)
        assert result.tile_bounds == (x, y, x + 64, y + 64)
        assert result.crc32 == zlib.crc32(expected.tobytes()) & 0xFFFFFFFF
        assert result.sha256 == hashlib.sha256(expected.tobytes()).hexdigest()

    complete = tifffile.read_tile_batch(io.BytesIO(raw), [0, 17, 21])
    assert complete.ok
    complete_by_index = complete.by_index()
    for index in (0, 21):
        assert by_index[index].checksum == complete_by_index[index].checksum
        assert np.array_equal(
            by_index[index].pixels, complete_by_index[index].pixels
        )


def test_same_request_is_stable_and_repeatable(
    raster: tuple[np.ndarray, bytes, tuple[int, int]],
) -> None:
    _image, raw, hole = raster
    with TileBatchReader(ShortTailBytesIO(raw, [hole])) as reader:
        first = signature(reader.read([0, 17, 21]))
        second = signature(reader.read([0, 17, 21]))
    assert first == second

    fresh = tifffile.read_tile_batch(
        ShortTailBytesIO(raw, [hole]), [0, 17, 21]
    )
    assert signature(fresh) == first


def test_rectangle_queries_and_concurrency_memory(
    tmp_path: Path,
    raster: tuple[np.ndarray, bytes, tuple[int, int]],
) -> None:
    image, raw, _hole = raster
    filename = tmp_path / "tiles-512.tif"  # type: ignore[operator]
    filename.write_bytes(raw)

    queries = [
        (column * 64, row * 64, 64, 64)
        for row in range(4)
        for column in range(8)
    ][:30]

    with TileBatchReader(filename, checksum=("crc32",)) as reader:
        tracemalloc.start()
        single = reader.read_rectangles([queries[0]])
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert single.ok
        assert peak < 512 * 1024

        with ThreadPoolExecutor(max_workers=30) as executor:
            batches = list(
                executor.map(
                    lambda query: reader.read_rectangles([query]), queries
                )
            )

    assert len(batches) == 30
    for query, batch in zip(queries, batches, strict=True):
        assert batch.ok
        result = batch[0]
        x, y, width, height = query
        expected = image[y : y + height, x : x + width]
        assert result.pixels is not None
        assert np.array_equal(result.pixels, expected)


def test_batch_reads_only_selected_tile_ranges(
    raster: tuple[np.ndarray, bytes, tuple[int, int]],
) -> None:
    _image, raw, _hole = raster
    recording = RecordingBytesIO(raw)
    with tifffile.TiffFile(recording) as tif:
        recording.ranges.clear()
        with TileBatchReader(tif, checksum=False) as reader:
            batch = reader.read([0, 17, 21])

    assert batch.ok
    page = tif.pages[0]
    expected_starts = {int(page.dataoffsets[index]) for index in (0, 17, 21)}
    assert recording.ranges
    assert {start for start, _size in recording.ranges} <= expected_starts
    assert sum(size for _start, size in recording.ranges) < 32 * 1024


def test_request_mapping_and_rectangle_expansion(
    raster: tuple[np.ndarray, bytes, tuple[int, int]],
) -> None:
    _image, raw, _hole = raster
    with TileBatchReader(io.BytesIO(raw), checksum=False) as reader:
        sized = reader.read([{"x": 320, "y": 128, "width": 64, "height": 64}])
        assert [result.index for result in sized] == [21]
        assert sized[0].pixels is not None

        bounded = reader.read(
            [{"left": 64, "top": 128, "right": 192, "bottom": 192}]
        )
        assert [result.index for result in bounded] == [17, 18]
        assert all(result.ok for result in bounded)

        by_tile_key = reader.read([{"tile": 21}])
        assert [result.index for result in by_tile_key] == [21]

        tuple_indices = reader.read((0, 1, 2, 3))
        assert [result.index for result in tuple_indices] == [0, 1, 2, 3]
