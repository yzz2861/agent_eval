"""Diagnostic scanning for LAS extended variable length records (EVLRs).

The regular VLRList reader is optimized for the happy path and reads the
declared payload with a single read call.  A truncated file can therefore
produce a short payload without an explicit signal.  The scanner in this
module keeps header-only queries cheap: payload bytes are skipped with seeks
unless callers explicitly ask for a full decode.
"""

from __future__ import annotations

import io
import os
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING, BinaryIO, List, NamedTuple, Optional, Union

from ..errors import LaspyException
from .known import vlr_factory
from .vlr import VLR
from .vlrlist import VLRList

if TYPE_CHECKING:
    from ..header import LasHeader
    from ..lasreader import LasReader

EVLR_HEADER_SIZE = 60
VLR_HEADER_SIZE = 54

USER_ID_OFFSET = 2
RECORD_ID_OFFSET = 18
EVLR_RECORD_LENGTH_OFFSET = 20
VLR_RECORD_LENGTH_OFFSET = 20
EVLR_DESCRIPTION_OFFSET = 28
VLR_DESCRIPTION_OFFSET = 22
STRING_FIELD_SIZE = 32
USER_ID_SIZE = 16
RECORD_ID_SIZE = 2
EVLR_RECORD_LENGTH_SIZE = 8
VLR_RECORD_LENGTH_SIZE = 2


class MetadataStatus(str, Enum):
    """Overall state of the trailing metadata section."""

    COMPLETE = "complete"
    TRUNCATED = "truncated"
    ABSENT = "absent"


class EntryStatus(str, Enum):
    """State of one declared metadata frame."""

    COMPLETE = "complete"
    HEADER_TRUNCATED = "header_truncated"
    PAYLOAD_TRUNCATED = "payload_truncated"


class ByteRange(NamedTuple):
    """Half-open byte range [start, end)."""

    start: int
    end: int

    @property
    def length(self) -> int:
        return max(0, self.end - self.start)

    @property
    def stop(self) -> int:
        return self.end

    @property
    def start_offset(self) -> int:
        return self.start

    @property
    def end_offset(self) -> int:
        return self.end


@dataclass(frozen=True)
class EvlrEntryReport:
    """Range and parsing state for one EVLR/VLR frame."""

    index: int
    offset: int
    header_size: int
    payload_offset: int
    declared_length: Optional[int]
    available_length: Optional[int]
    declared_range: ByteRange
    actual_range: ByteRange
    status: EntryStatus
    user_id: Optional[Union[str, bytes]] = None
    record_id: Optional[int] = None
    description: Optional[Union[str, bytes]] = None
    record: Optional[VLR] = None
    detail: Optional[str] = None

    @property
    def complete(self) -> bool:
        return self.status is EntryStatus.COMPLETE

    @property
    def declared_end(self) -> int:
        return self.declared_range.end

    @property
    def actual_end(self) -> int:
        return self.actual_range.end


@dataclass
class EvlrScanReport:
    """Declared and observed ranges for a sequence of trailing metadata."""

    status: MetadataStatus
    declared_count: int
    start_offset: int
    file_size: Optional[int]
    declared_range: ByteRange
    actual_range: ByteRange
    entries: List[EvlrEntryReport] = field(default_factory=list)
    records: VLRList = field(default_factory=VLRList)
    point_range: Optional[ByteRange] = None
    trailing_bytes: int = 0
    header_bytes_read: int = 0
    payload_bytes_read: int = 0
    message: Optional[str] = None

    @property
    def is_complete(self) -> bool:
        return self.status is MetadataStatus.COMPLETE

    @property
    def is_truncated(self) -> bool:
        return self.status is MetadataStatus.TRUNCATED

    @property
    def is_absent(self) -> bool:
        return self.status is MetadataStatus.ABSENT

    @property
    def truncated_entry(self) -> Optional[EvlrEntryReport]:
        return next(
            (
                entry
                for entry in self.entries
                if entry.status is not EntryStatus.COMPLETE
            ),
            None,
        )

    @property
    def complete_records(self) -> VLRList:
        return VLRList(
            entry.record
            for entry in self.entries
            if entry.complete and entry.record is not None
        )

    @property
    def declared_start(self) -> int:
        return self.declared_range.start

    @property
    def declared_end(self) -> int:
        return self.declared_range.end

    @property
    def actual_start(self) -> int:
        return self.actual_range.start

    @property
    def actual_end(self) -> int:
        return self.actual_range.end

    @property
    def declared_byte_range(self) -> ByteRange:
        return self.declared_range

    @property
    def actual_byte_range(self) -> ByteRange:
        return self.actual_range

    @property
    def declared_length(self) -> int:
        return self.declared_range.length

    @property
    def actual_length(self) -> int:
        return self.actual_range.length

    @property
    def bytes_read(self) -> int:
        return self.header_bytes_read + self.payload_bytes_read

    def raise_for_truncation(self) -> None:
        if self.is_truncated:
            raise LaspyException(self.message or "Truncated EVLR metadata")

    def to_dict(self) -> dict:
        return {
            "status": self.status.value,
            "declared_count": self.declared_count,
            "start_offset": self.start_offset,
            "file_size": self.file_size,
            "declared_range": tuple(self.declared_range),
            "actual_range": tuple(self.actual_range),
            "point_range": tuple(self.point_range) if self.point_range else None,
            "trailing_bytes": self.trailing_bytes,
            "header_bytes_read": self.header_bytes_read,
            "payload_bytes_read": self.payload_bytes_read,
            "message": self.message,
            "entries": [
                {
                    "index": entry.index,
                    "status": entry.status.value,
                    "offset": entry.offset,
                    "declared_range": tuple(entry.declared_range),
                    "actual_range": tuple(entry.actual_range),
                    "declared_length": entry.declared_length,
                    "available_length": entry.available_length,
                    "user_id": entry.user_id,
                    "record_id": entry.record_id,
                    "description": entry.description,
                    "detail": entry.detail,
                }
                for entry in self.entries
            ],
        }


def point_range_for_header(header: "LasHeader") -> Optional[ByteRange]:
    """Logical byte range occupied by uncompressed point records.

    Compressed LAZ data includes block tables and compressed blocks, so the
    header point count and uncompressed record size do not describe its
    on-disk byte extent.
    """
    if header.are_points_compressed:
        return None

    start = int(header.offset_to_point_data)
    end = start + int(header.point_count) * int(header.point_format.size)
    return ByteRange(start, end)


def _stream_size(stream: BinaryIO) -> Optional[int]:
    fileno = getattr(stream, "fileno", None)
    if callable(fileno):
        try:
            return int(os.fstat(fileno()).st_size)
        except (OSError, ValueError, io.UnsupportedOperation):
            pass

    try:
        if stream.seekable():
            current_position = stream.tell()
            stream.seek(0, io.SEEK_END)
            size = int(stream.tell())
            stream.seek(current_position, io.SEEK_SET)
            return size
    except (OSError, ValueError, io.UnsupportedOperation):
        pass
    return None


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _decode_fixed_field(raw: bytes) -> Union[str, bytes]:
    value = raw.split(b"\x00", 1)[0]
    try:
        return value.decode("ascii")
    except UnicodeDecodeError:
        return raw


def absent_evlr_report(
    *,
    start_offset: int,
    file_size: Optional[int],
    point_range: Optional[ByteRange],
) -> EvlrScanReport:
    empty_range = ByteRange(start_offset, start_offset)
    return EvlrScanReport(
        status=MetadataStatus.ABSENT,
        declared_count=0,
        start_offset=start_offset,
        file_size=file_size,
        declared_range=empty_range,
        actual_range=ByteRange(start_offset, start_offset),
        point_range=point_range,
        message="The LAS header declares zero EVLRs",
    )


def scan_evlr_frames(
    stream: BinaryIO,
    *,
    start_offset: int,
    count: int,
    extended: bool = True,
    read_payloads: bool = False,
    point_range: Optional[ByteRange] = None,
    file_size: Optional[int] = None,
    restore_position: bool = True,
) -> EvlrScanReport:
    """Scan metadata frames without silently accepting a short payload.

    When read_payloads is false, only fixed-size frame headers are read; each
    declared payload is skipped by seeking to its declared end. Complete
    payloads are decoded only when read_payloads is true. A truncated final
    frame is reported in entries and in the report status, while all
    preceding complete records remain available.
    """
    if count < 0:
        raise ValueError("metadata record count cannot be negative")
    if not stream.seekable():
        raise LaspyException("EVLR range diagnostics require a seekable stream")

    if file_size is None:
        file_size = _stream_size(stream)

    saved_position = stream.tell()
    header_size = EVLR_HEADER_SIZE if extended else VLR_HEADER_SIZE
    length_offset = EVLR_RECORD_LENGTH_OFFSET
    length_size = EVLR_RECORD_LENGTH_SIZE if extended else VLR_RECORD_LENGTH_SIZE
    description_offset = EVLR_DESCRIPTION_OFFSET if extended else VLR_DESCRIPTION_OFFSET
    metadata_name = "EVLR" if extended else "VLR"

    try:
        if count == 0:
            return absent_evlr_report(
                start_offset=start_offset,
                file_size=file_size,
                point_range=point_range,
            )

        entries: List[EvlrEntryReport] = []
        records = VLRList()
        cursor = int(start_offset)
        declared_end = cursor
        header_bytes_read = 0
        payload_bytes_read = 0
        truncated = False
        message: Optional[str] = None

        for index in range(count):
            stream.seek(cursor, io.SEEK_SET)
            header_block = _read_exact(stream, header_size)
            header_bytes_read += len(header_block)

            if len(header_block) < header_size:
                entry = EvlrEntryReport(
                    index=index,
                    offset=cursor,
                    header_size=header_size,
                    payload_offset=cursor + header_size,
                    declared_length=None,
                    available_length=len(header_block),
                    declared_range=ByteRange(cursor, cursor + header_size),
                    actual_range=ByteRange(cursor, cursor + len(header_block)),
                    status=EntryStatus.HEADER_TRUNCATED,
                    detail=(
                        f"expected {header_size} header bytes, got {len(header_block)}"
                    ),
                )
                entries.append(entry)
                declared_end = cursor + header_size
                truncated = True
                message = (
                    f"Truncated {metadata_name} header at offset {cursor}: "
                    f"expected {header_size} bytes, found {len(header_block)}"
                )
                break

            user_id = _decode_fixed_field(
                header_block[USER_ID_OFFSET : USER_ID_OFFSET + USER_ID_SIZE]
            )
            record_id = int.from_bytes(
                header_block[RECORD_ID_OFFSET : RECORD_ID_OFFSET + RECORD_ID_SIZE],
                byteorder="little",
                signed=False,
            )
            declared_length = int.from_bytes(
                header_block[length_offset : length_offset + length_size],
                byteorder="little",
                signed=False,
            )
            description = _decode_fixed_field(
                header_block[
                    description_offset : description_offset + STRING_FIELD_SIZE
                ]
            )

            payload_offset = cursor + header_size
            frame_declared_end = payload_offset + declared_length
            declared_end = frame_declared_end
            available_payload = (
                None if file_size is None else max(0, file_size - payload_offset)
            )

            if file_size is not None and frame_declared_end > file_size:
                entry = EvlrEntryReport(
                    index=index,
                    offset=cursor,
                    header_size=header_size,
                    payload_offset=payload_offset,
                    declared_length=declared_length,
                    available_length=available_payload,
                    declared_range=ByteRange(cursor, frame_declared_end),
                    actual_range=ByteRange(cursor, file_size),
                    status=EntryStatus.PAYLOAD_TRUNCATED,
                    user_id=user_id,
                    record_id=record_id,
                    description=description,
                    detail=(
                        f"declared payload length {declared_length}; "
                        f"{available_payload} payload bytes are available"
                    ),
                )

                if read_payloads and available_payload is not None:
                    payload = _read_exact(stream, available_payload)
                    payload_bytes_read += len(payload)
                    partial_record = VLR(
                        user_id=user_id,
                        record_id=record_id,
                        description=description,
                        record_data=payload,
                    )
                    records.append(partial_record)
                    entry = replace(entry, record=partial_record)

                entries.append(entry)
                truncated = True
                message = (
                    f"Truncated {metadata_name} payload at offset {cursor}: "
                    f"record {user_id!r}#{record_id} declares "
                    f"{declared_length} payload bytes but only "
                    f"{available_payload} are available"
                )
                break

            record: Optional[VLR] = None
            if read_payloads:
                payload = _read_exact(stream, declared_length)
                payload_bytes_read += len(payload)
                if len(payload) < declared_length:
                    entry = EvlrEntryReport(
                        index=index,
                        offset=cursor,
                        header_size=header_size,
                        payload_offset=payload_offset,
                        declared_length=declared_length,
                        available_length=len(payload),
                        declared_range=ByteRange(cursor, frame_declared_end),
                        actual_range=ByteRange(cursor, payload_offset + len(payload)),
                        status=EntryStatus.PAYLOAD_TRUNCATED,
                        user_id=user_id,
                        record_id=record_id,
                        description=description,
                        detail=(
                            f"short payload read: expected {declared_length}, "
                            f"got {len(payload)}"
                        ),
                    )
                    partial_record = VLR(
                        user_id=user_id,
                        record_id=record_id,
                        description=description,
                        record_data=payload,
                    )
                    records.append(partial_record)
                    entry = replace(entry, record=partial_record)
                    entries.append(entry)
                    truncated = True
                    message = (
                        f"Short {metadata_name} payload read at offset {cursor}: "
                        f"expected {declared_length} bytes, got {len(payload)}"
                    )
                    break

                raw_record = VLR(
                    user_id=user_id,
                    record_id=record_id,
                    description=description,
                    record_data=payload,
                )
                record = vlr_factory(raw_record)
                records.append(record)
            else:
                stream.seek(frame_declared_end, io.SEEK_SET)

            entries.append(
                EvlrEntryReport(
                    index=index,
                    offset=cursor,
                    header_size=header_size,
                    payload_offset=payload_offset,
                    declared_length=declared_length,
                    available_length=declared_length,
                    declared_range=ByteRange(cursor, frame_declared_end),
                    actual_range=ByteRange(cursor, frame_declared_end),
                    status=EntryStatus.COMPLETE,
                    user_id=user_id,
                    record_id=record_id,
                    description=description,
                    record=record,
                )
            )
            cursor = frame_declared_end

        if truncated:
            status = MetadataStatus.TRUNCATED
            actual_end = (
                file_size
                if file_size is not None
                else max(entry.actual_range.end for entry in entries)
            )
            actual_range = ByteRange(start_offset, actual_end)
            trailing_bytes = 0
        else:
            status = MetadataStatus.COMPLETE
            actual_end = file_size if file_size is not None else declared_end
            actual_range = ByteRange(start_offset, actual_end)
            trailing_bytes = max(0, actual_end - declared_end)
            if trailing_bytes:
                message = (
                    f"{trailing_bytes} unaccounted bytes follow the declared "
                    f"{metadata_name} sequence"
                )

        return EvlrScanReport(
            status=status,
            declared_count=count,
            start_offset=start_offset,
            file_size=file_size,
            declared_range=ByteRange(start_offset, declared_end),
            actual_range=actual_range,
            entries=entries,
            records=records,
            point_range=point_range,
            trailing_bytes=trailing_bytes,
            header_bytes_read=header_bytes_read,
            payload_bytes_read=payload_bytes_read,
            message=message,
        )
    finally:
        if restore_position:
            try:
                stream.seek(saved_position, io.SEEK_SET)
            except OSError:
                pass


def inspect_evlrs(
    source: Union[str, os.PathLike[str], BinaryIO, "LasReader"],
    *,
    read_payloads: bool = False,
    header: Optional["LasHeader"] = None,
) -> EvlrScanReport:
    """Inspect EVLR ranges from a path, binary stream, or LasReader.

    Paths and readers use the LAS header already parsed by laspy. A raw
    stream must either be positioned at the start of the file and have a
    header supplied, or the caller should use scan_evlr_frames directly.
    """
    if isinstance(source, (str, os.PathLike)):
        path = os.fspath(source)
        with open(path, "rb") as stream:
            if header is None:
                from ..header import LasHeader

                header = LasHeader.read_from(stream, read_evlrs=False)
            return scan_evlr_frames(
                stream,
                start_offset=header.start_of_first_evlr,
                count=header.number_of_evlrs,
                extended=True,
                read_payloads=read_payloads,
                point_range=point_range_for_header(header),
                restore_position=False,
            )

    if hasattr(source, "diagnose_evlrs"):
        return source.diagnose_evlrs(read_payloads=read_payloads)

    if hasattr(source, "read") and header is not None:
        return scan_evlr_frames(
            source,
            start_offset=header.start_of_first_evlr,
            count=header.number_of_evlrs,
            extended=True,
            read_payloads=read_payloads,
            point_range=point_range_for_header(header),
            restore_position=True,
        )

    raise TypeError(
        "inspect_evlrs expects a path, LasReader, or seekable binary stream "
        "with a LasHeader"
    )


scan_evlrs = inspect_evlrs
diagnose_evlrs = inspect_evlrs
read_evlr_diagnostics = inspect_evlrs

EvlrDiagnosticReport = EvlrScanReport
EvlrRangeReport = EvlrScanReport
