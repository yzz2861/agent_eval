"""Find EXIF data in WebP files."""

import struct
from typing import BinaryIO, Iterator, NamedTuple, Optional, Tuple

from exifread.core.exceptions import ExifNotFound, InvalidExif
from exifread.exif_log import get_logger

logger = get_logger()

RIFF_HEADER_SIZE = 12
CHUNK_HEADER_SIZE = 8
EXIF_HEADER = b"Exif\x00\x00"


class WebPChunk(NamedTuple):
    """A single chunk in a RIFF/WebP container.

    ``start`` points at the chunk's FourCC, while ``payload_offset`` points at
    the first byte after the chunk size. ``size`` does not include the RIFF
    padding byte that follows an odd-sized payload.
    """

    fourcc: bytes
    start: int
    payload_offset: int
    size: int

    @property
    def payload_end(self) -> int:
        return self.payload_offset + self.size

    @property
    def end(self) -> int:
        """Offset of the next chunk, including the optional padding byte."""
        return self.payload_end + (self.size & 1)


def _file_size(fh: BinaryIO) -> int:
    """Return the file size without reading any of its contents."""
    position = fh.tell()
    fh.seek(0, 2)
    size = fh.tell()
    fh.seek(position)
    return size


def _container_size(fh: BinaryIO) -> int:
    """Return the end of the RIFF payload, bounded by the real file size."""
    file_size = _file_size(fh)
    position = fh.tell()
    try:
        fh.seek(4)
        riff_size = fh.read(4)
    finally:
        fh.seek(position)

    if len(riff_size) != 4:
        raise InvalidExif("Invalid webp file header.")

    declared_end = CHUNK_HEADER_SIZE + struct.unpack("<L", riff_size)[0]
    if RIFF_HEADER_SIZE <= declared_end <= file_size:
        return declared_end
    return file_size


def iter_webp_chunks(
    fh: BinaryIO, start: int = RIFF_HEADER_SIZE, end: Optional[int] = None
) -> Iterator[WebPChunk]:
    """Yield chunk headers without reading chunk payloads.

    Chunk payloads are skipped with ``seek``. A chunk with an odd payload has
    a mandatory zero padding byte which is also skipped. This is what keeps a
    five-byte private chunk from shifting every following FourCC by one byte.
    """
    if end is None:
        end = _container_size(fh)

    position = start
    while position < end:
        if end - position < CHUNK_HEADER_SIZE:
            raise InvalidExif("Invalid webp file chunk header.")

        fh.seek(position)
        header = fh.read(CHUNK_HEADER_SIZE)
        if len(header) != CHUNK_HEADER_SIZE:
            raise InvalidExif("Invalid webp file chunk header.")

        fourcc = header[0:4]
        size = struct.unpack("<L", header[4:8])[0]
        chunk = WebPChunk(fourcc, position, position + CHUNK_HEADER_SIZE, size)

        if chunk.payload_end > end:
            raise InvalidExif("Invalid webp chunk size.")

        if size & 1:
            if chunk.payload_end == end:
                logger.warning("WebP chunk is missing its final padding byte.")
            else:
                fh.seek(chunk.payload_end)
                if fh.read(1) != b"\x00":
                    raise InvalidExif("Invalid webp chunk padding.")

        yield chunk
        position = chunk.end


def _find_exif_in_chunk(fh: BinaryIO, chunk: WebPChunk) -> Tuple[int, bytes]:
    """Return the TIFF offset and endian byte for an EXIF chunk."""
    if chunk.size < len(EXIF_HEADER) + 4:
        raise InvalidExif("Invalid webp EXIF header.")

    fh.seek(chunk.payload_offset)
    if fh.read(len(EXIF_HEADER)) != EXIF_HEADER:
        raise InvalidExif("Invalid webp EXIF header.")

    tiff_offset = chunk.payload_offset + len(EXIF_HEADER)
    fh.seek(tiff_offset)
    tiff_header = fh.read(4)

    if tiff_header[0:2] == b"II":
        valid_magic = tiff_header[2:4] == b"*\x00"
    elif tiff_header[0:2] == b"MM":
        valid_magic = tiff_header[2:4] == b"\x00*"
    else:
        valid_magic = False

    if len(tiff_header) != 4 or not valid_magic:
        raise InvalidExif("Invalid webp EXIF TIFF header.")

    return tiff_offset, tiff_header[0:1]


class WebPExifFinder:
    """Locate the EXIF payload in a RIFF/WebP container."""

    file_handle: BinaryIO

    def __init__(self, file_handle: BinaryIO) -> None:
        self.file_handle = file_handle

    def find_exif(self) -> Tuple[int, bytes]:
        """Return the absolute TIFF header offset and endian byte."""
        position = self.file_handle.tell()
        if position == 0:
            header = self.file_handle.read(RIFF_HEADER_SIZE)
            if (
                len(header) != RIFF_HEADER_SIZE
                or header[0:4] != b"RIFF"
                or header[8:12] != b"WEBP"
            ):
                raise ExifNotFound("Webp file does not have exif data.")
            position = RIFF_HEADER_SIZE

        for chunk in iter_webp_chunks(self.file_handle, start=position):
            logger.debug("WebP found chunk %r at %d", chunk.fourcc, chunk.start)
            if chunk.fourcc == b"EXIF":
                return _find_exif_in_chunk(self.file_handle, chunk)

        raise ExifNotFound("Webp file does not have exif data.")


WEBPExifFinder = WebPExifFinder


def find_webp_exif(fh: BinaryIO) -> Tuple[int, bytes]:
    """Compatibility entry point for locating EXIF data in a WebP file."""
    return WebPExifFinder(fh).find_exif()
