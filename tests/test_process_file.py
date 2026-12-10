"""Basic tests."""

import io
import logging
from pathlib import Path

import pytest

import exifread
from exifread import DEFAULT_STOP_TAG

RESOURCES_ROOT = Path(__file__).parent / "resources"


class TrackingBytesIO(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.read_events = []

    def read(self, size=-1):
        position = self.tell()
        data = super().read(size)
        self.read_events.append((position, len(data), data))
        return data


def _tiff_with_make(null_terminated):
    make = b"Camera\x00" if null_terminated else b"Camera7"
    make_count = 10
    make_offset = 50
    date = b"2026:12:11 10:11:12\x00"
    date_offset = make_offset + make_count

    tiff = bytearray(b"II\x2a\x00\x08\x00\x00\x00")
    tiff += (3).to_bytes(2, "little")
    tiff += (
        (0x0100).to_bytes(2, "little")
        + (3).to_bytes(2, "little")
        + (1).to_bytes(4, "little")
        + (640).to_bytes(2, "little")
        + b"\x00\x00"
    )
    tiff += (
        (0x010F).to_bytes(2, "little")
        + (2).to_bytes(2, "little")
        + make_count.to_bytes(4, "little")
        + make_offset.to_bytes(4, "little")
    )
    tiff += (
        (0x0132).to_bytes(2, "little")
        + (2).to_bytes(2, "little")
        + len(date).to_bytes(4, "little")
        + date_offset.to_bytes(4, "little")
    )
    tiff += (0).to_bytes(4, "little")
    tiff += make.ljust(make_count, b"\x00") + date
    return bytes(tiff), make, make_offset, make_count


def _jpeg_with_tiff(tiff, make_offset):
    payload = b"Exif\x00\x00" + tiff
    app1 = b"\xff\xe1" + (len(payload) + 2).to_bytes(2, "big") + payload
    neighbor_payload = b"XMP\x00" + b"NEIGHBOR-METADATA-SENTINEL"
    neighbor = (
        b"\xff\xe2" + (len(neighbor_payload) + 2).to_bytes(2, "big") + neighbor_payload
    )
    pixels = b"\xff\xda" + b"PIXEL-SENTINEL"
    exif_offset = 12
    tiff_end = exif_offset + len(tiff)
    make_position = exif_offset + make_offset
    return b"\xff\xd8" + app1 + neighbor + pixels, tiff_end, make_position


def _jpeg_segment(marker_id, payload):
    return bytes([0xFF, marker_id]) + (len(payload) + 2).to_bytes(2, "big") + payload


@pytest.mark.parametrize("as_jpeg", (False, True))
@pytest.mark.parametrize("break_position", (0, 3, 6, 7))
def test_truncated_ascii_field_stays_inside_tiff(as_jpeg, break_position):
    tiff, make, make_offset, make_count = _tiff_with_make(null_terminated=False)
    truncated_tiff = tiff[: make_offset + break_position]
    expected_make = truncated_tiff[make_offset:]

    if as_jpeg:
        image, boundary, make_position = _jpeg_with_tiff(truncated_tiff, make_offset)
        handle = TrackingBytesIO(image)
    else:
        boundary = len(truncated_tiff)
        make_position = make_offset
        handle = TrackingBytesIO(truncated_tiff)

    tags = exifread.process_file(handle, details=False)

    assert tags["Image ImageWidth"].values == [640]
    assert tags["Image Make"].values == expected_make
    assert tags["Image Make"].field_offset == make_offset
    assert tags["Image Make"].field_length == make_count
    if break_position:
        make_reads = [
            event
            for event in handle.read_events
            if event[0] == make_position and event[1] == break_position
        ]
        assert len(make_reads) == 1
        assert make_reads[0][2] == expected_make
    assert all(
        position + length <= boundary
        for position, length, _ in handle.read_events
        if length
    )
    assert not any(b"SENTINEL" in data for _, _, data in handle.read_events)


@pytest.mark.parametrize("as_jpeg", (False, True))
def test_null_terminated_and_unterminated_short_records_differ(as_jpeg, caplog):
    values = {}
    for null_terminated in (False, True):
        tiff, make, make_offset, _ = _tiff_with_make(null_terminated)
        truncated_tiff = tiff[: make_offset + 7]
        image, _, _ = (
            _jpeg_with_tiff(truncated_tiff, make_offset)
            if as_jpeg
            else (
                truncated_tiff,
                len(truncated_tiff),
                make_offset,
            )
        )
        values[null_terminated] = exifread.process_file(
            io.BytesIO(image), details=False
        )["Image Make"].values

    assert values[False] == b"Camera7"
    assert values[True] == b"Camera\x00"
    assert "Truncated unterminated ASCII field Make" in caplog.text
    assert "Truncated ASCII field Make" in caplog.text


def test_stop_tag_does_not_read_later_jpeg_metadata_or_pixels():
    tiff, _, make_offset, _ = _tiff_with_make(null_terminated=False)
    truncated_tiff = tiff[: make_offset + 7]
    image, boundary, _ = _jpeg_with_tiff(truncated_tiff, make_offset)
    handle = TrackingBytesIO(image)

    tags = exifread.process_file(handle, details=False, stop_tag="ImageWidth")

    assert "Image Make" not in tags
    assert tags["Image ImageWidth"].values == [640]
    assert all(
        position + length <= boundary
        for position, length, _ in handle.read_events
        if length
    )
    assert not any(b"SENTINEL" in data for _, _, data in handle.read_events)


def test_jpeg_scanner_skips_segments_before_exif():
    tiff, _, make_offset, _ = _tiff_with_make(null_terminated=False)
    truncated_tiff = tiff[: make_offset + 7]
    payload = b"Exif\x00\x00" + truncated_tiff
    app0 = _jpeg_segment(0xE0, b"JFIF\x00" + b"\x00" * 10)
    app2 = _jpeg_segment(0xE2, b"XMP\x00" + b"NEIGHBOR-METADATA-SENTINEL")
    app14 = _jpeg_segment(0xEE, b"Adobe" + b"\x00" * 8)
    app1 = _jpeg_segment(0xE1, payload)
    boundary = 2 + len(app0) + len(app2) + len(app14) + len(app1)
    image = b"\xff\xd8" + app0 + app2 + app14 + app1
    handle = TrackingBytesIO(image)

    tags = exifread.process_file(handle, details=False, stop_tag="ImageWidth")

    assert tags["Image ImageWidth"].values == [640]
    assert all(
        position + length <= boundary
        for position, length, _ in handle.read_events
        if length
    )
    assert not any(b"SENTINEL" in data for _, _, data in handle.read_events)


def test_jpeg_scanner_skips_short_non_exif_app1():
    tiff, _, make_offset, _ = _tiff_with_make(null_terminated=False)
    truncated_tiff = tiff[: make_offset + 7]
    short_app1 = _jpeg_segment(0xE1, b"XMP")
    exif_app1 = _jpeg_segment(0xE1, b"Exif\x00\x00" + truncated_tiff)
    image = b"\xff\xd8" + short_app1 + exif_app1
    boundary = 2 + len(short_app1) + len(exif_app1)
    handle = TrackingBytesIO(image)

    tags = exifread.process_file(handle, details=False, stop_tag="ImageWidth")

    assert tags["Image ImageWidth"].values == [640]
    assert all(
        position + length <= boundary
        for position, length, _ in handle.read_events
        if length
    )


def test_corrupted_exception():
    file_path = RESOURCES_ROOT / "jpg/corrupted.jpg"
    with open(file_path, "rb") as fh:
        with pytest.raises(ValueError) as err:
            exifread.process_file(fh=fh, strict=True)
        assert "tag 0x089C" in str(err.value)


def test_corrupted_pass():
    file_path = RESOURCES_ROOT / "jpg/corrupted.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, strict=False)
    assert "EXIF Contrast" in tags
    assert len(tags) == 69


@pytest.mark.parametrize("builtin_types", (True, False))
@pytest.mark.parametrize(
    "stop_tag, tag_count", (("ColorSpace", 39), (DEFAULT_STOP_TAG, 51))
)
def test_stop_at_tag(builtin_types, stop_tag, tag_count):
    file_path = RESOURCES_ROOT / "jpg/Canon_40D.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(
            fh=fh, stop_tag=stop_tag, builtin_types=builtin_types
        )
    assert len(tags) == tag_count


@pytest.mark.parametrize("extract_thumbnail", (True, False))
def test_makernote_extract(extract_thumbnail):
    file_path = RESOURCES_ROOT / "jpg/Canon_DIGITAL_IXUS_400.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(
            fh=fh, extract_thumbnail=extract_thumbnail, details=True
        )
    assert "MakerNote AESetting" in tags


@pytest.mark.parametrize("extract_thumbnail", (True, False))
def test_no_makernote_extract(extract_thumbnail):
    file_path = RESOURCES_ROOT / "jpg/Canon_DIGITAL_IXUS_400.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(
            fh=fh, extract_thumbnail=extract_thumbnail, details=False
        )
    assert "MakerNote AESetting" not in tags


@pytest.mark.parametrize("details", (True, False))
def test_thumbnail_extract(details):
    file_path = RESOURCES_ROOT / "jpg/Canon_40D.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, extract_thumbnail=True, details=details)
    assert len(tags["JPEGThumbnail"]) == 1378


@pytest.mark.parametrize("details", (True, False))
def test_no_thumbnail_extract(details):
    file_path = RESOURCES_ROOT / "jpg/Canon_40D.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, extract_thumbnail=False, details=details)
    assert "JPEGThumbnail" not in tags


@pytest.mark.parametrize("strict", (True, False))
def test_no_exif(strict):
    file_path = RESOURCES_ROOT / "jpg/xmp/no_exif.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, details=True, strict=strict)
    assert not tags


@pytest.mark.parametrize("strict", (True, False))
def test_invalid_exif(strict):
    file_path = RESOURCES_ROOT / "jpg/invalid/image00971.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, details=True, strict=strict)
    assert not tags


@pytest.mark.parametrize(
    "file_path, message",
    (
        ("jpg/tests/30-type_error.jpg", "corrupted IFD: EXIF"),
        ("jpg/tests/35-empty.jpg", "corrupted field RecordingMode"),
        ("jpg/tests/45-gps_ifd.jpg", "No values found for GPS SubIFD"),
    ),
)
def test_warning_messages(caplog, file_path, message):
    """
    We already capture this in the dump file.
    Need to make sure it's the logger capturing this rather than a print() statement or equivalent.
    """
    caplog.set_level(logging.WARNING)
    with open(RESOURCES_ROOT / file_path, "rb") as fh:
        exifread.process_file(fh=fh, details=True)
    assert message in caplog.text


def test_stop_tag_with_thumbnail_extract():
    """
    Stop at `Orientation` tag and extract thumbnail.
    Fails since the `Orientation` tag comes before the `JPEGInterchangeFormatLength` tag.
    Should not raise an Exception.
    """
    file_path = RESOURCES_ROOT / "jpg/tests/Xiaomi_Mi_9T_KeyError.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(fh=fh, details=False, stop_tag="Orientation")
    assert tags


@pytest.mark.parametrize("details", (True, False))
@pytest.mark.parametrize("truncate_tags", (True, False))
@pytest.mark.parametrize("stop_tag", ("WhiteBalance", DEFAULT_STOP_TAG))
def test_builtin_types(stop_tag, details, truncate_tags):
    """
    When ``builtin_types=True``, always convert to Python types.
    Test with various other options to make sure they don't interfere.
    The "WhiteBalance" tag is after al the tags tested so must not have an impact.
    """
    file_path = RESOURCES_ROOT / "jpg/Canon_DIGITAL_IXUS_400.jpg"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(
            fh=fh,
            builtin_types=True,
            stop_tag=stop_tag,
            details=details,
            truncate_tags=truncate_tags,
        )
    # Short mapped to string value
    assert tags["EXIF ColorSpace"] == "sRGB"
    # Short
    assert isinstance(tags["EXIF ExifImageLength"], int)
    assert tags["EXIF ExifImageLength"] == 75
    # Ratio
    assert isinstance(tags["EXIF ExposureTime"], float)
    assert tags["EXIF ExposureTime"] == 0.005
    # ASCII
    assert tags["Image Make"] == "Canon"
    # Unknown / Undefined
    assert tags["EXIF FlashPixVersion"] == "0100"


def test_xmp_no_tag():
    """Read XMP data not in an Exif tag."""

    file_path = RESOURCES_ROOT / "tiff/Arbitro.tiff"
    with open(file_path, "rb") as fh:
        tags = exifread.process_file(
            fh=fh,
            builtin_types=True,
        )
    assert len(tags["Image ApplicationNotes"]) == 323
