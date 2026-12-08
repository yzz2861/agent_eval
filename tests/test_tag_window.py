"""Tests for bounded window reads of long TIFF tags."""

from __future__ import annotations

import io

import numpy
import pytest

import tifffile
from tifffile import (
    TagEndpointReport,
    TagWindow,
    read_tag_endpoints,
    read_tag_window,
)

TAG_CODE = 65010
TAG_COUNT = 30000
HEAD_TAIL_COUNT = 2


class CountingBytesIO(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.read_bytes = 0
        self.max_read_size = 0
        self.max_read_length = 0

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        requested = len(self.getbuffer()) - self.tell() if size < 0 else size
        data = super().read(size)
        self.read_bytes += len(data)
        self.max_read_size = max(self.max_read_size, requested)
        self.max_read_length = max(self.max_read_length, len(data))
        return data


def make_long_tag_tiff(byteorder: str, *, bigtiff: bool = False) -> bytes:
    values = numpy.arange(TAG_COUNT, dtype=numpy.uint32)
    output = io.BytesIO()
    tifffile.imwrite(
        output,
        numpy.zeros((32, 32), dtype=numpy.uint16),
        metadata=None,
        byteorder=byteorder,
        bigtiff=bigtiff,
        extratags=[(TAG_CODE, "I", TAG_COUNT, values.tolist(), False)],
    )
    return output.getvalue()


@pytest.mark.parametrize("byteorder", ["<", ">"])
def test_tag_endpoints_window_parity_and_read_budget(
    byteorder: str,
) -> None:
    raw = make_long_tag_tiff(byteorder)
    stream = CountingBytesIO(raw)

    with tifffile.TiffFile(stream) as tiff:
        page = tiff.pages[0]
        tag = page.tags[TAG_CODE]

        assert page.shape == (32, 32)
        assert tag.code == TAG_CODE
        assert tag.dtype == tifffile.DATATYPE.LONG
        assert tag.count == TAG_COUNT
        assert tag.valuebytecount == TAG_COUNT * 4
        assert tag._value is None

        stream.read_bytes = 0
        stream.max_read_size = 0
        stream.max_read_length = 0

        report = tag.read_endpoints(HEAD_TAIL_COUNT)
        assert isinstance(report, TagEndpointReport)
        assert report.code == TAG_CODE
        assert report.byteorder == byteorder
        assert report.declared_count == TAG_COUNT
        assert report.complete is True
        assert report.truncated is False
        assert report.head.values == (0, 1)
        assert report.tail.values == (TAG_COUNT - 2, TAG_COUNT - 1)
        assert report.values == (0, 1, TAG_COUNT - 2, TAG_COUNT - 1)
        assert report.available_tail is report.tail

        assert stream.read_bytes <= 16 * 1024
        assert stream.max_read_size <= 16 * 1024
        assert stream.max_read_length <= 16 * 1024
        assert stream.read_bytes == 2 * HEAD_TAIL_COUNT * 4
        assert tag._value is None

        windows = [
            tag.read_window(10, 14),
            tag.read_window(TAG_COUNT - 3, TAG_COUNT),
            tag.read_window(slice(-3, -1)),
            read_tag_window(tag, 0, 1),
        ]
        assert isinstance(windows[0], TagWindow)
        assert windows[0].values == (10, 11, 12, 13)
        assert windows[1].values == (29997, 29998, 29999)
        assert windows[2].values == (29997, 29998)
        assert windows[3].values == (0,)

        endpoints = read_tag_endpoints(tag, HEAD_TAIL_COUNT)
        assert endpoints.values == report.values

        full_value = tag.value
        expected = numpy.arange(TAG_COUNT, dtype=numpy.uint32)
        assert numpy.array_equal(numpy.asarray(full_value), expected)

        changed = tag.read_window(5000, 5003)
        assert changed.values == (5000, 5001, 5002)
        assert tuple(changed) == tuple(full_value[5000:5003].tolist())


@pytest.mark.parametrize("byteorder", ["<", ">"])
@pytest.mark.parametrize(
    ("cut_bytes", "available_count", "physical_tail"),
    [
        (40, 10, (8, 9)),
        (10, 2, (0, 1)),
    ],
)
def test_truncated_tag_separates_confirmed_and_declared(
    byteorder: str,
    cut_bytes: int,
    available_count: int,
    physical_tail: tuple[int, int],
) -> None:
    raw = make_long_tag_tiff(byteorder)
    with tifffile.TiffFile(io.BytesIO(raw)) as complete:
        tag_offset = complete.pages[0].tags[TAG_CODE].valueoffset

    broken = raw[: tag_offset + cut_bytes]
    with tifffile.TiffFile(io.BytesIO(broken)) as tiff:
        page = tiff.pages[0]
        tag = page.tags[TAG_CODE]

        assert tag is not None
        assert tag.count == TAG_COUNT
        assert page.imagewidth == 32
        assert page.imagelength == 32
        assert page.bitspersample == 16
        assert page.samplesperpixel == 1

        report = tag.read_endpoints(2)
        head = report.head
        declared_tail = report.tail

        assert head.complete is True
        assert head.values == (0, 1)
        assert head.available_count == available_count
        assert head.available_range == (0, available_count)
        assert head.missing_count == TAG_COUNT - available_count

        assert declared_tail.complete is False
        assert declared_tail.values == ()
        assert declared_tail.confirmed_range == (
            TAG_COUNT - 2,
            TAG_COUNT - 2,
        )

        assert report.complete is False
        assert report.truncated is True
        assert report.declared_count == TAG_COUNT
        assert report.confirmed_range == (0, available_count)
        assert report.tail is declared_tail
        assert report.available_tail.values == physical_tail
        assert report.verified_values == (0, 1, *physical_tail)

        partial_window = tag.read_window(0, 3)
        if cut_bytes == 10:
            assert partial_window.values == (0, 1)
            assert partial_window.complete is False
            assert partial_window.confirmed_stop == 2
            assert partial_window.partial_bytes == 2
        else:
            assert partial_window.values == (0, 1, 2)
            assert partial_window.complete is True


def test_bigtiff_little_endian_window() -> None:
    raw = make_long_tag_tiff("<", bigtiff=True)
    stream = CountingBytesIO(raw)

    with tifffile.TiffFile(stream) as tiff:
        tag = tiff.pages[0].tags[TAG_CODE]
        report = tag.read_endpoints(2)

        assert tiff.tiff.is_bigtiff is True
        assert report.byteorder == "<"
        assert report.values == (0, 1, TAG_COUNT - 2, TAG_COUNT - 1)
        assert report.complete is True
        assert stream.read_bytes <= 16 * 1024
