"""PNG chunk inspection with final integrity evidence."""

from __future__ import annotations

import io
import zlib
from enum import Enum
from os import PathLike
from typing import Any, BinaryIO, Dict, NamedTuple, Optional, Tuple, Union

from exifread.core.exceptions import ExifNotFound, InvalidExif
from exifread.exif_log import get_logger
from exifread.tags import DEFAULT_STOP_TAG

logger = get_logger()

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_CHUNK_HEADER_SIZE = 8
PNG_CRC_SIZE = 4
PNG_EXIF_CHUNK_TYPE = b"eXIf"


class PngChunkStatus(str, Enum):
    """Final state of the PNG chunk selected for metadata extraction."""

    VERIFIED = "verified"
    CHECKSUM_MISMATCH = "checksum_mismatch"
    CHUNK_END_MISSING = "chunk_end_missing"
    NOT_FOUND = "not_found"
    MALFORMED = "malformed"


class PngChunkEvidence(NamedTuple):
    """Location and integrity result for one selected PNG chunk."""

    chunk_type: bytes
    header_offset: int
    data_offset: int
    declared_size: int
    status: PngChunkStatus
    payload: Optional[bytes]
    stored_crc: Optional[int]
    calculated_crc: Optional[int]
    error: Optional[str] = None

    @property
    def checksum_valid(self) -> Optional[bool]:
        """Return ``True``, ``False``, or ``None`` when no CRC was available."""
        if self.status is PngChunkStatus.VERIFIED:
            return True
        if self.status is PngChunkStatus.CHECKSUM_MISMATCH:
            return False
        return None

    @property
    def complete(self) -> bool:
        """Return whether the declared chunk and its CRC were fully present."""
        return self.status in (
            PngChunkStatus.VERIFIED,
            PngChunkStatus.CHECKSUM_MISMATCH,
        )


class PngMetadataResult(Dict[str, Any]):
    """Mapping and attribute view of a PNG metadata extraction result."""

    def __init__(
        self,
        evidence: PngChunkEvidence,
        tags: Dict[str, Any],
        device_name: Optional[str],
        device_make: Optional[str],
        device_model: Optional[str],
    ) -> None:
        super().__init__(
            status=evidence.status.value,
            chunk_status=evidence.status,
            evidence=evidence,
            tags=tags,
            device_name=device_name,
            make=device_make,
            model=device_model,
            verified=evidence.status is PngChunkStatus.VERIFIED,
            checksum_valid=evidence.checksum_valid,
            manifest_eligible=(
                evidence.status is PngChunkStatus.VERIFIED and device_name is not None
            ),
            chunk_type=evidence.chunk_type.decode("ascii", "replace"),
            header_offset=evidence.header_offset,
            data_offset=evidence.data_offset,
            declared_size=evidence.declared_size,
            stored_crc=evidence.stored_crc,
            calculated_crc=evidence.calculated_crc,
            error=evidence.error,
        )

    @property
    def evidence(self) -> PngChunkEvidence:
        return self["evidence"]

    @property
    def status(self) -> str:
        return self["status"]

    @property
    def chunk_status(self) -> PngChunkStatus:
        return self["chunk_status"]

    @property
    def tags(self) -> Dict[str, Any]:
        return self["tags"]

    @property
    def device_name(self) -> Optional[str]:
        return self["device_name"]

    @property
    def manifest_eligible(self) -> bool:
        return self["manifest_eligible"]


def _read_exact(fh: BinaryIO, size: int) -> bytes:
    """Read exactly ``size`` bytes, returning fewer only at end of file."""
    parts = []
    remaining = size
    while remaining > 0:
        chunk = fh.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _chunk_crc(chunk_type: bytes, payload: bytes) -> int:
    return zlib.crc32(chunk_type + payload) & 0xFFFFFFFF


def _read_selected_chunk(
    fh: BinaryIO,
    chunk_type: bytes,
    header_offset: int,
    data_offset: int,
    declared_size: int,
) -> PngChunkEvidence:
    payload = _read_exact(fh, declared_size)
    calculated_crc = _chunk_crc(chunk_type, payload)

    if len(payload) < declared_size:
        return PngChunkEvidence(
            chunk_type=chunk_type,
            header_offset=header_offset,
            data_offset=data_offset,
            declared_size=declared_size,
            status=PngChunkStatus.CHUNK_END_MISSING,
            payload=payload,
            stored_crc=None,
            calculated_crc=calculated_crc,
            error=(
                f"chunk data is truncated: expected {declared_size} bytes, "
                f"received {len(payload)}"
            ),
        )

    crc_bytes = _read_exact(fh, PNG_CRC_SIZE)
    if len(crc_bytes) < PNG_CRC_SIZE:
        return PngChunkEvidence(
            chunk_type=chunk_type,
            header_offset=header_offset,
            data_offset=data_offset,
            declared_size=declared_size,
            status=PngChunkStatus.CHUNK_END_MISSING,
            payload=payload,
            stored_crc=None,
            calculated_crc=calculated_crc,
            error="chunk CRC at the block end is missing or incomplete",
        )

    stored_crc = int.from_bytes(crc_bytes, "big")
    if stored_crc == calculated_crc:
        status = PngChunkStatus.VERIFIED
        error = None
    else:
        status = PngChunkStatus.CHECKSUM_MISMATCH
        error = (
            f"chunk CRC mismatch: stored 0x{stored_crc:08x}, "
            f"calculated 0x{calculated_crc:08x}"
        )

    return PngChunkEvidence(
        chunk_type=chunk_type,
        header_offset=header_offset,
        data_offset=data_offset,
        declared_size=declared_size,
        status=status,
        payload=payload,
        stored_crc=stored_crc,
        calculated_crc=calculated_crc,
        error=error,
    )


def inspect_png_chunk(
    fh: BinaryIO,
    chunk_type: bytes = PNG_EXIF_CHUNK_TYPE,
    *,
    occurrence: int = 0,
    auto_seek: bool = True,
    verify_signature: bool = True,
    start_offset: int = 0,
) -> PngChunkEvidence:
    """
    Walk PNG chunk headers and verify the selected chunk's final CRC.

    Unselected chunk payloads are skipped with ``seek``; their bytes are not
    read into memory. Only the selected chunk's payload and CRC are read.
    """
    if isinstance(chunk_type, str):
        chunk_type = chunk_type.encode("ascii")
    if len(chunk_type) != PNG_CHUNK_HEADER_SIZE - 4:
        raise ValueError("PNG chunk type must be exactly four ASCII bytes")
    if occurrence < 0:
        raise ValueError("chunk occurrence must be non-negative")

    if auto_seek:
        fh.seek(0)
    if verify_signature:
        signature = _read_exact(fh, len(PNG_SIGNATURE))
        if signature != PNG_SIGNATURE:
            raise InvalidExif("PNG signature not found")
    else:
        fh.seek(start_offset)

    matching_seen = 0
    while True:
        header_offset = fh.tell()
        header = _read_exact(fh, PNG_CHUNK_HEADER_SIZE)
        if not header:
            raise ExifNotFound(
                f"PNG chunk {chunk_type.decode('ascii', 'replace')!r} not found"
            )
        if len(header) < PNG_CHUNK_HEADER_SIZE:
            return PngChunkEvidence(
                chunk_type=chunk_type,
                header_offset=header_offset,
                data_offset=header_offset + len(header),
                declared_size=0,
                status=PngChunkStatus.CHUNK_END_MISSING,
                payload=header,
                stored_crc=None,
                calculated_crc=None,
                error="PNG chunk header is incomplete",
            )

        declared_size = int.from_bytes(header[:4], "big")
        current_type = header[4:8]
        data_offset = header_offset + PNG_CHUNK_HEADER_SIZE

        if current_type == chunk_type:
            if matching_seen == occurrence:
                return _read_selected_chunk(
                    fh, current_type, header_offset, data_offset, declared_size
                )
            matching_seen += 1

        chunk_end = data_offset + declared_size + PNG_CRC_SIZE
        fh.seek(chunk_end)

        if current_type == b"IEND":
            raise ExifNotFound(
                f"PNG chunk {chunk_type.decode('ascii', 'replace')!r} not found"
            )


verify_png_chunk = inspect_png_chunk


def strict_error_for_evidence(
    evidence: PngChunkEvidence,
) -> Optional[Exception]:
    """Return the strict-mode error for a non-verified selected chunk."""
    if evidence.status is PngChunkStatus.CHECKSUM_MISMATCH:
        from exifread.core.exceptions import PngChunkChecksumMismatchError

        return PngChunkChecksumMismatchError(
            evidence.error or "PNG chunk checksum mismatch"
        )
    if evidence.status is PngChunkStatus.CHUNK_END_MISSING:
        from exifread.core.exceptions import PngChunkTruncatedError

        return PngChunkTruncatedError(evidence.error or "PNG chunk end is missing")
    return None


def _open_source(
    source: Union[BinaryIO, str, bytes, PathLike[Any]],
) -> Tuple[BinaryIO, bool]:
    if isinstance(source, bytes):
        return io.BytesIO(source), True
    if isinstance(source, (str, PathLike)):
        return open(source, "rb"), True
    return source, False


def _tag_text(tags: Dict[str, Any], tag_name: str) -> Optional[str]:
    tag = tags.get(tag_name)
    if tag is None:
        return None
    value = getattr(tag, "printable", tag)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def extract_png_metadata(
    source: Union[BinaryIO, str, bytes, PathLike[Any]],
    *,
    chunk_type: bytes = PNG_EXIF_CHUNK_TYPE,
    occurrence: int = 0,
    stop_tag: str = DEFAULT_STOP_TAG,
    details: bool = True,
    truncate_tags: bool = True,
    extract_thumbnail: bool = False,
    builtin_types: bool = False,
    decode_metadata: bool = True,
) -> PngMetadataResult:
    """
    Verify the selected PNG chunk and extract its EXIF metadata.

    Integrity problems are returned in ``PngMetadataResult.status`` instead of
    being hidden by the metadata reader. The large image payload is skipped by
    seeking and is never read while checking the selected metadata chunk.
    """
    fh, owns_file = _open_source(source)
    try:
        evidence = inspect_png_chunk(fh, chunk_type=chunk_type, occurrence=occurrence)

        tags: Dict[str, Any] = {}
        if (
            decode_metadata
            and evidence.payload
            and evidence.payload[:2] in (b"II", b"MM")
        ):
            from exifread import process_file

            tags = process_file(
                fh,
                stop_tag=stop_tag,
                details=details,
                strict=False,
                debug=False,
                truncate_tags=truncate_tags,
                auto_seek=True,
                extract_thumbnail=extract_thumbnail,
                builtin_types=builtin_types,
            )

        device_make = _tag_text(tags, "Image Make")
        device_model = _tag_text(tags, "Image Model")
        device_name = device_model or device_make

        return PngMetadataResult(
            evidence=evidence,
            tags=tags,
            device_name=device_name,
            device_make=device_make,
            device_model=device_model,
        )
    finally:
        if owns_file:
            fh.close()
