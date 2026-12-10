"""Extract EXIF from JPEG files."""

from typing import BinaryIO, Tuple

from exifread.core.exceptions import InvalidExif
from exifread.core.utils import ord_
from exifread.exif_log import get_logger

logger = get_logger()


def _file_size(fh: BinaryIO) -> int:
    position = fh.tell()
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(position)
    return size


def find_jpeg_exif(
    fh: BinaryIO, data: bytes, fake_exif: int
) -> Tuple[int, bytes, int, int]:
    logger.debug(
        "JPEG format recognized data[0:2]=0x%X%X", ord_(data[0]), ord_(data[1])
    )

    file_size = _file_size(fh)
    base = 2
    while True:
        if base >= file_size:
            raise InvalidExif("No EXIF header found.")
        fh.seek(base)
        marker = fh.read(4)
        if len(marker) < 4 or marker[0:1] != b"\xff":
            raise InvalidExif("Unexpected/unhandled segment type or file content.")

        marker_id = marker[1]
        if marker_id in (0xD9, 0xDA):
            raise InvalidExif("No EXIF header found.")

        segment_length = (ord_(marker[2]) << 8) + ord_(marker[3])
        if segment_length < 2:
            raise InvalidExif("Invalid JPEG segment length.")

        segment_end = base + 2 + segment_length
        if marker_id == 0xE0:
            fake_exif = 1
        elif marker_id == 0xE1:
            fh.seek(base + 4)
            payload = fh.read(6)
            if len(payload) == 6 and payload == b"Exif\x00\x00":
                offset = base + 10
                fh.seek(offset)
                endian = fh.read(1)
                return offset, endian, fake_exif, segment_end

        base = segment_end
