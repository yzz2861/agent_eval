"""Tests for locating EXIF data in WebP containers."""

import io
import struct

import pytest

import exifread
from exifread.core.exceptions import ExifNotFound, InvalidExif
from exifread.core.find_exif import find_webp_exif


def _chunk(fourcc: bytes, payload: bytes, pad: bool = True) -> bytes:
    padded = payload + (b"\x00" if pad and len(payload) & 1 else b"")
    return fourcc + struct.pack("<L", len(payload)) + padded


def _tiff(make: bytes = b"Device A") -> bytes:
    value_offset = 8 + 2 + 12 + 4
    return b"".join(
        [
            b"II*\x00",
            struct.pack("<L", 8),
            struct.pack("<H", 1),
            struct.pack("<HHI", 0x010F, 2, len(make) + 1),
            struct.pack("<L", value_offset),
            struct.pack("<L", 0),
            make,
            b"\x00",
        ]
    )


def _webp(body) -> bytes:
    if not isinstance(body, bytes):
        body = b"".join(body)
    return b"RIFF" + struct.pack("<L", len(body) + 4) + b"WEBP" + body


def _vp8x() -> bytes:
    return _chunk(b"VP8X", b"\x08" + b"\x00" * 9)


def _exif(make: bytes = b"Device A") -> bytes:
    return _chunk(b"EXIF", b"Exif\x00\x00" + _tiff(make))


def _tags(data: bytes):
    with io.BytesIO(data) as fh:
        return exifread.process_file(fh, details=False, builtin_types=True)


@pytest.mark.parametrize("size", (5, 6))
def test_unknown_chunk_before_exif(size):
    data = _webp([_vp8x(), _chunk(b"JUNK", b"x" * size), _exif(b"Device B")])
    assert _tags(data)["Image Make"] == "Device B"


def test_exif_consistent_at_different_alignments():
    first = _webp([_vp8x(), _chunk(b"JUNK", b"x" * 5), _exif(b"Aligned")])
    second = _webp([_vp8x(), _chunk(b"JUNK", b"x" * 6), _exif(b"Aligned")])
    assert _tags(first)["Image Make"] == _tags(second)["Image Make"] == "Aligned"


def test_missing_padding_is_invalid():
    data = _webp([_vp8x(), _chunk(b"JUNK", b"x" * 5, pad=False), _exif()])
    with io.BytesIO(data) as fh:
        fh.seek(12)
        with pytest.raises(InvalidExif):
            find_webp_exif(fh)


def test_missing_exif_header_is_invalid():
    data = _webp([_vp8x(), _chunk(b"EXIF", _tiff())])
    with io.BytesIO(data) as fh:
        fh.seek(12)
        with pytest.raises(InvalidExif):
            find_webp_exif(fh)


def test_missing_final_padding_keeps_complete_metadata():
    payload = b"Exif\x00\x00" + _tiff(b"Finals")
    assert len(payload) & 1
    data = _webp([_vp8x(), _chunk(b"EXIF", payload, pad=False)])
    assert _tags(data)["Image Make"] == "Finals"


def test_no_metadata_is_not_found():
    data = _webp([_vp8x(), _chunk(b"VP8 ", b"image-data")])
    with io.BytesIO(data) as fh:
        fh.seek(12)
        with pytest.raises(ExifNotFound):
            find_webp_exif(fh)


def test_truncated_chunk_header_is_invalid():
    data = _webp([_vp8x(), b"EXIF"])
    with io.BytesIO(data) as fh:
        fh.seek(12)
        with pytest.raises(InvalidExif):
            find_webp_exif(fh)


class _ReadCounter(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        result = super().read(size)
        self.bytes_read += len(result)
        return result


def test_large_unknown_chunks_are_not_read():
    chunks = [_vp8x()]
    for index in range(8):
        chunks.append(_chunk(b"JUNK", bytes([index]) * (512 * 1024)))
    chunks.append(_exif(b"Bounded"))
    data = _webp(chunks)

    fh = _ReadCounter(data)
    tags = exifread.process_file(fh, details=False, builtin_types=True)

    assert tags["Image Make"] == "Bounded"
    assert fh.bytes_read < 4096


def test_legacy_entry_point_accepts_valid_webp():
    data = _webp([_vp8x(), _exif(b"Legacy")])
    with io.BytesIO(data) as fh:
        fh.seek(12)
        offset, endian = find_webp_exif(fh)
    assert data[offset : offset + 2] == b"II"
    assert endian == b"I"
    assert _tags(data)["Image Make"] == "Legacy"
