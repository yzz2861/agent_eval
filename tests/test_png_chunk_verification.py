"""Resource-free tests for verified PNG eXIf chunk handling."""

import struct
import zlib
from pathlib import Path
from typing import List, Tuple

import pytest

import exifread
from exifread.core.exceptions import (
    PngChunkChecksumMismatchError,
    PngChunkTruncatedError,
)
from exifread.core.find_exif import determine_type, find_png_exif
from exifread.core.png import (
    PngChunkStatus,
    extract_png_metadata,
    inspect_png_chunk,
)

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
DEVICE_MAKE = "ARCHIVE-MAKE"
DEVICE_MODEL = "PNG-DEVICE-130"
LARGE_IMAGE_SIZE = 32 * 1024 * 1024
MEBIBYTE = 1024 * 1024


def build_exif_payload() -> bytes:
    """Build a little-endian TIFF/EXIF payload with Make and Model tags."""
    make_bytes = DEVICE_MAKE.encode("ascii") + b"\x00"
    model_bytes = DEVICE_MODEL.encode("ascii") + b"\x00"
    ifd_offset = 8
    ifd_size = 2 + 12 * 2 + 4
    make_offset = ifd_offset + ifd_size
    model_offset = make_offset + len(make_bytes)

    payload = bytearray(b"II*\x00" + struct.pack("<I", ifd_offset))
    payload += struct.pack("<H", 2)
    entries = (
        (0x010F, len(make_bytes), make_offset),
        (0x0110, len(model_bytes), model_offset),
    )
    for tag, count, value_offset in entries:
        payload += struct.pack("<HHI", tag, 2, count)
        payload += struct.pack("<I", value_offset)
    payload += struct.pack("<I", 0)
    payload += make_bytes + model_bytes
    return bytes(payload)


def build_png_chunk(
    chunk_type: bytes,
    payload: bytes,
    *,
    checksum_state: str = "verified",
) -> bytes:
    """Build one PNG chunk in one of the three checked states."""
    header = struct.pack(">I", len(payload)) + chunk_type
    if checksum_state == "chunk_end_missing":
        return header + payload

    crc = zlib.crc32(chunk_type + payload) & 0xFFFFFFFF
    if checksum_state == "checksum_mismatch":
        crc ^= 0x00000001

    return header + payload + struct.pack(">I", crc)


def build_three_state_png(exif_payload: bytes, checksum_state: str) -> bytes:
    image_payload = b"healthy-image-block" * 8
    png = PNG_SIGNATURE
    png += build_png_chunk(b"IDAT", image_payload)
    png += build_png_chunk(b"eXIf", exif_payload, checksum_state=checksum_state)
    if checksum_state != "chunk_end_missing":
        png += build_png_chunk(b"IEND", b"")
    return png


class ReadRecorder:
    """Count read intervals through a real binary file handle."""

    def __init__(self, path: Path) -> None:
        self._file = path.open("rb")
        self.reads: List[Tuple[int, int, int]] = []

    def read(self, size: int = -1) -> bytes:
        start = self._file.tell()
        if size is None or size < 0:
            data = self._file.read()
            requested = len(data)
        else:
            data = self._file.read(size)
            requested = size
        self.reads.append((start, len(data), requested))
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def close(self) -> None:
        self._file.close()

    def overlap_bytes(self, start: int, end: int) -> int:
        total = 0
        for read_start, read_length, _ in self.reads:
            read_end = read_start + read_length
            total += max(0, min(read_end, end) - max(read_start, start))
        return total


def write_large_idat(file_handle, image_size: int) -> None:
    """Write a complete 32 MiB IDAT chunk with a valid CRC."""
    file_handle.write(struct.pack(">I", image_size) + b"IDAT")
    crc = zlib.crc32(b"IDAT")
    block = b"\x00" * MEBIBYTE
    written = 0
    while written < image_size:
        chunk = block[: min(len(block), image_size - written)]
        file_handle.write(chunk)
        crc = zlib.crc32(chunk, crc)
        written += len(chunk)
    file_handle.write(struct.pack(">I", crc & 0xFFFFFFFF))


@pytest.mark.parametrize(
    ("checksum_state", "expected_status", "strict_error"),
    (
        (
            "verified",
            PngChunkStatus.VERIFIED.value,
            None,
        ),
        (
            "checksum_mismatch",
            PngChunkStatus.CHECKSUM_MISMATCH.value,
            PngChunkChecksumMismatchError,
        ),
        (
            "chunk_end_missing",
            PngChunkStatus.CHUNK_END_MISSING.value,
            PngChunkTruncatedError,
        ),
    ),
)
def test_three_checksum_states_record_extraction_and_strict_behavior(
    tmp_path: Path,
    checksum_state: str,
    expected_status: str,
    strict_error,
) -> None:
    exif_payload = build_exif_payload()
    png_path = tmp_path / f"{checksum_state}.png"
    png_path.write_bytes(build_three_state_png(exif_payload, checksum_state))

    result = extract_png_metadata(png_path, builtin_types=True)

    assert result["status"] == expected_status
    assert result.chunk_status == PngChunkStatus(expected_status)
    assert result["device_name"] == DEVICE_MODEL
    assert result["make"] == DEVICE_MAKE
    assert result["model"] == DEVICE_MODEL
    assert result["tags"]["Image Make"] == DEVICE_MAKE
    assert result["tags"]["Image Model"] == DEVICE_MODEL
    assert result["manifest_eligible"] is (checksum_state == "verified")

    evidence = result.evidence
    assert evidence.payload == exif_payload
    idat_chunk = build_png_chunk(b"IDAT", b"healthy-image-block" * 8)
    assert evidence.data_offset == len(PNG_SIGNATURE) + len(idat_chunk) + 8

    if checksum_state == "verified":
        assert evidence.stored_crc == evidence.calculated_crc
        assert evidence.checksum_valid is True
        assert evidence.error is None
    elif checksum_state == "checksum_mismatch":
        assert evidence.stored_crc != evidence.calculated_crc
        assert evidence.checksum_valid is False
        assert "CRC mismatch" in evidence.error
    else:
        assert evidence.stored_crc is None
        assert evidence.calculated_crc is not None
        assert evidence.checksum_valid is None
        assert "missing" in evidence.error

    with png_path.open("rb") as file_handle:
        loose_tags = exifread.process_file(
            file_handle, strict=False, builtin_types=True
        )
    assert loose_tags["Image Make"] == DEVICE_MAKE
    assert loose_tags["Image Model"] == DEVICE_MODEL

    with png_path.open("rb") as file_handle:
        if strict_error is None:
            strict_tags = exifread.process_file(
                file_handle, strict=True, builtin_types=True
            )
            assert strict_tags["Image Make"] == DEVICE_MAKE
            assert strict_tags["Image Model"] == DEVICE_MODEL
        else:
            with pytest.raises(strict_error):
                exifread.process_file(file_handle, strict=True, builtin_types=True)


def test_legacy_png_entry_keeps_valid_result_and_three_tuple(
    tmp_path: Path,
) -> None:
    exif_payload = build_exif_payload()
    png_path = tmp_path / "legacy.png"
    png_path.write_bytes(build_three_state_png(exif_payload, "verified"))

    with png_path.open("rb") as file_handle:
        tags = exifread.process_file(file_handle, builtin_types=True)
    assert tags["Image Make"] == DEVICE_MAKE
    assert tags["Image Model"] == DEVICE_MODEL

    with png_path.open("rb") as file_handle:
        detection = determine_type(file_handle)
    assert len(detection) == 3

    with png_path.open("rb") as file_handle:
        file_handle.read(12)
        offset, endian = find_png_exif(file_handle, b"")
    assert endian == b"I"
    idat_chunk = build_png_chunk(b"IDAT", b"healthy-image-block" * 8)
    assert offset == len(PNG_SIGNATURE) + len(idat_chunk) + 8


def test_large_healthy_idat_never_reads_image_body(tmp_path: Path) -> None:
    png_path = tmp_path / "large-32mib.png"
    exif_payload = build_exif_payload()

    with png_path.open("wb") as output:
        output.write(PNG_SIGNATURE)
        write_large_idat(output, LARGE_IMAGE_SIZE)
        output.write(build_png_chunk(b"eXIf", exif_payload))
        output.write(build_png_chunk(b"IEND", b""))

    image_body_start = len(PNG_SIGNATURE) + 8
    image_body_end = image_body_start + LARGE_IMAGE_SIZE
    assert png_path.stat().st_size == (
        image_body_end
        + 4
        + len(build_png_chunk(b"eXIf", exif_payload))
        + len(build_png_chunk(b"IEND", b""))
    )

    recorder = ReadRecorder(png_path)
    try:
        result = extract_png_metadata(recorder, builtin_types=True)
    finally:
        recorder.close()

    assert result["status"] == PngChunkStatus.VERIFIED.value
    assert result["device_name"] == DEVICE_MODEL
    assert recorder.overlap_bytes(image_body_start, image_body_end) == 0
    assert sum(read_length for _, read_length, _ in recorder.reads) <= 1024
    assert max(requested for _, _, requested in recorder.reads) <= len(exif_payload)

    recorder = ReadRecorder(png_path)
    try:
        strict_tags = exifread.process_file(recorder, strict=True, builtin_types=True)
    finally:
        recorder.close()

    assert strict_tags["Image Model"] == DEVICE_MODEL
    assert recorder.overlap_bytes(image_body_start, image_body_end) == 0


def test_inspect_png_chunk_accepts_file_like_object(tmp_path: Path) -> None:
    png_path = tmp_path / "file-like.png"
    png_path.write_bytes(build_three_state_png(build_exif_payload(), "verified"))

    with png_path.open("rb") as file_handle:
        evidence = inspect_png_chunk(file_handle)

    assert evidence.chunk_type == b"eXIf"
    assert evidence.status is PngChunkStatus.VERIFIED
    assert evidence.checksum_valid is True
