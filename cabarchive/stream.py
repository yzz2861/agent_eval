#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2026 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+

"""Sequential, memory-bounded reading of concatenated Cabinet archives.

The :class:`~cabarchive.archive.CabArchive` parser understands one MSCF
cabinet at the start of a buffer.  A receiving end that is handed several
independent CABs back-to-back therefore only sees the first one, and a
final cabinet whose tail is missing is reported as a generic parse failure
without saying *which* archive was truncated.

This module walks a pre-allocated input buffer with a byte cursor.  Every
cabinet is bounded by the ``cbCabinet`` size in its own header and is parsed
through a :class:`memoryview`, so the input buffer is never copied or
duplicated per archive.  Complete cabinets are delivered as independent
:class:`~cabarchive.archive.CabArchive` objects (same member names in
different cabinets stay in their own namespace), while a short final cabinet
is reported with its zero-based sequence index, one-based ordinal and the
exact number of missing bytes.

Example::

    report = receive_cabinets(buffer)
    for delivery in report.deliveries:
        print(delivery.ordinal, delivery.names)
        data = delivery.archive["shared.bin"].buf
    if report.truncation:
        print(report.truncation.ordinal, report.truncation.missing_bytes)
"""

from __future__ import annotations

import hashlib
import ntpath
import struct
import zlib
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple, Union

from cabarchive.archive import CabArchive
from cabarchive.errors import CorruptionError, NotSupportedError
from cabarchive.file import CabFile
from cabarchive.utils import (
    FMT_CFHEADER,
    FMT_CFHEADER_RESERVE,
    FMT_CFFOLDER,
    FMT_CFFILE,
    FMT_CFDATA,
    _checksum_compute,
)

COMPRESSION_MASK_TYPE = 0x000F
COMPRESSION_TYPE_NONE = 0x0000
COMPRESSION_TYPE_MSZIP = 0x0001
COMPRESSION_TYPE_QUANTUM = 0x0002
COMPRESSION_TYPE_LZX = 0x0003

CFHEADER_SIZE = struct.calcsize(FMT_CFHEADER)
CFHEADER_RESERVE_SIZE = struct.calcsize(FMT_CFHEADER_RESERVE)
CFFOLDER_SIZE = struct.calcsize(FMT_CFFOLDER)
CFFILE_SIZE = struct.calcsize(FMT_CFFILE)
CFDATA_SIZE = struct.calcsize(FMT_CFDATA)

BufferLike = Union[bytes, bytearray, memoryview]


class SequentialCabError(CorruptionError):
    """Base class for errors while walking a sequence of cabinets."""


class CabinetSignatureError(SequentialCabError):
    """The bytes at a cabinet boundary do not start with ``MSCF``."""

    def __init__(self, offset: int, signature: bytes) -> None:
        self.offset: int = offset
        self.signature: bytes = signature
        super().__init__(
            f"Expected the MSCF cabinet signature at offset {offset}, "
            f"got {signature!r}"
        )


class CabinetTruncatedError(SequentialCabError):
    """A cabinet in the sequence is shorter than its header declares."""

    def __init__(
        self,
        index: int,
        offset: int,
        declared_size: Optional[int],
        available_size: int,
        missing_bytes: int,
        stage: str = "cabinet-size",
    ) -> None:
        self.index: int = index  # zero-based position in the input sequence
        self.ordinal: int = index + 1  # one-based archive number
        self.offset: int = offset
        self.declared_size: Optional[int] = declared_size
        self.available_size: int = available_size
        self.missing_bytes: int = missing_bytes
        self.stage: str = stage
        if declared_size is None:
            extent = "the fixed 36-byte cabinet header"
        else:
            extent = f"{declared_size} declared cabinet byte(s)"
        super().__init__(
            "Cabinet #{ordinal} (sequence index {index}) at offset {offset} "
            "is truncated at stage {stage}: {extent} are required but only "
            "{available} byte(s) remain in the pre-allocated input buffer "
            "({missing} byte(s) missing)".format(
                ordinal=self.ordinal,
                index=index,
                offset=offset,
                stage=stage,
                extent=extent,
                available=available_size,
                missing=missing_bytes,
            )
        )


class CabinetParseError(SequentialCabError):
    """A complete-in-range cabinet could not be decoded."""

    def __init__(
        self, index: int, message: str, cause: Optional[BaseException] = None
    ) -> None:
        self.index: int = index
        self.ordinal: int = index + 1
        self.cause: Optional[BaseException] = cause
        super().__init__(f"Cabinet #{self.ordinal}: {message}")


@dataclass(frozen=True)
class CabinetIdentifier:
    """Stable identity of one delivered cabinet within the input sequence."""

    index: int  # zero-based sequence position
    ordinal: int  # one-based archive number
    offset: int  # start byte in the input buffer
    size: int  # header-declared (and observed) cabinet size
    set_id: int  # CFHEADER.setID
    cabinet_number: int  # CFHEADER.iCabinet
    source: Optional[str] = None  # optional label for the input buffer
    digest: Optional[str] = None  # SHA-256 of the complete cabinet bytes


@dataclass
class CabinetDelivery:
    """One fully delivered cabinet: identity, ordered members and content."""

    identifier: CabinetIdentifier
    archive: CabArchive
    members: List[CabFile] = field(default_factory=list)

    @property
    def index(self) -> int:
        return self.identifier.index

    @property
    def ordinal(self) -> int:
        return self.identifier.ordinal

    @property
    def offset(self) -> int:
        return self.identifier.offset

    @property
    def size(self) -> int:
        return self.identifier.size

    @property
    def names(self) -> List[str]:
        """Member names in CFFILE order."""
        return [member.filename or "" for member in self.members]

    def __getitem__(self, name: str) -> CabFile:
        return self.archive[name]

    def __contains__(self, name: object) -> bool:
        return name in self.archive

    def __iter__(self):
        return iter(self.archive)

    def __len__(self) -> int:
        return len(self.archive)

    def __repr__(self) -> str:
        return (
            f"CabinetDelivery(ordinal={self.ordinal}, "
            f"offset={self.offset}, names={self.names!r})"
        )


@dataclass
class CabinetTruncation:
    """Structured truncation status for the cabinet that could not finish."""

    index: int
    ordinal: int
    offset: int
    declared_size: Optional[int]
    available_size: int
    missing_bytes: int
    stage: str
    source: Optional[str]
    error: CabinetTruncatedError

    @classmethod
    def from_error(
        cls, error: CabinetTruncatedError, source: Optional[str] = None
    ) -> "CabinetTruncation":
        return cls(
            index=error.index,
            ordinal=error.ordinal,
            offset=error.offset,
            declared_size=error.declared_size,
            available_size=error.available_size,
            missing_bytes=error.missing_bytes,
            stage=error.stage,
            source=source,
            error=error,
        )


@dataclass
class CabinetSequenceReport:
    """Result of draining a sequence: complete deliveries plus tail status."""

    deliveries: List[CabinetDelivery] = field(default_factory=list)
    truncation: Optional[CabinetTruncation] = None

    @property
    def complete(self) -> List[CabinetDelivery]:
        return self.deliveries

    @property
    def archives(self) -> List[CabArchive]:
        """Independent per-cabinet dictionaries, one per complete archive."""
        return [delivery.archive for delivery in self.deliveries]

    @property
    def ok(self) -> bool:
        return self.truncation is None

    def names_by_archive(self) -> List[List[str]]:
        """Member names grouped by their own cabinet."""
        return [delivery.names for delivery in self.deliveries]

    def __iter__(self):
        return iter(self.deliveries)

    def __len__(self) -> int:
        return len(self.deliveries)

    def __getitem__(self, index: int) -> CabinetDelivery:
        return self.deliveries[index]


@dataclass(frozen=True)
class _HeaderFields:
    signature: bytes
    size: int
    off_cffile: int
    version_minor: int
    version_major: int
    nr_folders: int
    nr_files: int
    flags: int
    set_id: int
    cabinet_number: int


@dataclass(frozen=True)
class _FolderInfo:
    offset: int
    data_blocks: int
    compression: int


@dataclass(frozen=True)
class _FileMeta:
    name: str
    size: int
    folder_offset: int
    folder_index: int
    date_value: int
    time_value: int
    attributes: int


@dataclass(frozen=True)
class _DataBlock:
    header_offset: int
    data_offset: int
    compressed_size: int
    uncompressed_size: int
    checksum: int


def _decode_member_name(raw: bytes, attributes: int) -> str:
    """Decode a NUL-free CFFILE name using the attribute flag if present."""
    if attributes & 0x0080:
        return raw.decode("utf-8")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        # Legacy non-Unicode cabinet names are commonly CP1252 on Windows.
        return raw.decode("cp1252")


def _verify_data_checksum(
    data_view: memoryview, block: _DataBlock, cabinet_index: int
) -> None:
    if block.checksum == 0:
        return
    checksum_actual = _checksum_compute(data_view)
    header = struct.pack("<HH", block.compressed_size, block.uncompressed_size)
    checksum_actual = _checksum_compute(header, checksum_actual)
    if checksum_actual != block.checksum:
        raise CorruptionError(
            "Invalid checksum in cabinet #{index} at offset {offset:x}: "
            "expected {expected:x}, got {actual:x}".format(
                index=cabinet_index + 1,
                offset=block.header_offset,
                expected=block.checksum,
                actual=checksum_actual,
            )
        )


class CabinetSequenceReader:
    """Cursor over a pre-allocated buffer containing back-to-back CABs.

    The buffer is retained through a :class:`memoryview` and never copied.
    Call :meth:`read_next` repeatedly; a clean end of input raises
    :class:`StopIteration`, while a short/malformed next cabinet raises the
    matching :class:`SequentialCabError` carrying the archive ordinal.
    """

    def __init__(
        self,
        buf: BufferLike,
        *,
        flatten: bool = False,
        verify_checksums: bool = True,
        digest: bool = True,
        source: Optional[str] = None,
    ) -> None:
        self._buffer: memoryview = memoryview(buf)
        self._flatten: bool = flatten
        self._verify_checksums: bool = verify_checksums
        self._digest: bool = digest
        self._source: Optional[str] = source
        self._position: int = 0
        self._index: int = 0
        self.deliveries: List[CabinetDelivery] = []
        self.truncation: Optional[CabinetTruncation] = None

    @property
    def buffer(self) -> memoryview:
        return self._buffer

    @property
    def position(self) -> int:
        return self._position

    @property
    def index(self) -> int:
        return self._index

    @property
    def at_end(self) -> bool:
        return self._position >= len(self._buffer)

    def read_next(self) -> CabinetDelivery:
        """Consume and fully deliver the next cabinet in the buffer."""
        if self._position >= len(self._buffer):
            raise StopIteration("No more cabinet data")

        index = self._index
        start = self._position
        header = self._read_header(start, index)
        end = start + header.size
        cabinet_view = self._buffer[start:end]

        identifier = CabinetIdentifier(
            index=index,
            ordinal=index + 1,
            offset=start,
            size=header.size,
            set_id=header.set_id,
            cabinet_number=header.cabinet_number,
            source=self._source,
            digest=(hashlib.sha256(cabinet_view).hexdigest() if self._digest else None),
        )

        try:
            delivery = self._parse_cabinet(cabinet_view, identifier)
        except CabinetTruncatedError:
            raise
        except (CorruptionError, NotSupportedError, struct.error, zlib.error) as exc:
            raise CabinetParseError(index, str(exc), exc) from exc

        self._position = end
        self._index += 1
        self.deliveries.append(delivery)
        return delivery

    def __iter__(self) -> "CabinetSequenceReader":
        return self

    def __next__(self) -> CabinetDelivery:
        return self.read_next()

    def _read_header(self, start: int, index: int) -> _HeaderFields:
        total = len(self._buffer)
        remaining = total - start
        if remaining < CFHEADER_SIZE:
            raise CabinetTruncatedError(
                index=index,
                offset=start,
                declared_size=None,
                available_size=remaining,
                missing_bytes=CFHEADER_SIZE - remaining,
                stage="cfheader",
            )
        try:
            fields = struct.unpack_from(FMT_CFHEADER, self._buffer, start)
        except struct.error as exc:
            raise CabinetTruncatedError(
                index=index,
                offset=start,
                declared_size=None,
                available_size=remaining,
                missing_bytes=CFHEADER_SIZE - remaining,
                stage="cfheader",
            ) from exc
        (
            signature,
            size,
            off_cffile,
            version_minor,
            version_major,
            nr_folders,
            nr_files,
            flags,
            set_id,
            cabinet_number,
        ) = fields
        if signature != b"MSCF":
            raise CabinetSignatureError(start, bytes(signature))
        if size < CFHEADER_SIZE:
            raise CabinetParseError(
                index,
                f"header declares cabinet size {size}, smaller than "
                f"the {CFHEADER_SIZE}-byte CFHEADER",
            )
        end = start + size
        if end > total:
            raise CabinetTruncatedError(
                index=index,
                offset=start,
                declared_size=size,
                available_size=remaining,
                missing_bytes=end - total,
                stage="cabinet-size",
            )
        return _HeaderFields(
            signature=signature,
            size=size,
            off_cffile=off_cffile,
            version_minor=version_minor,
            version_major=version_major,
            nr_folders=nr_folders,
            nr_files=nr_files,
            flags=flags,
            set_id=set_id,
            cabinet_number=cabinet_number,
        )

    def _parse_cabinet(
        self, cab: memoryview, identifier: CabinetIdentifier
    ) -> CabinetDelivery:
        index = identifier.index
        cabinet_size = len(cab)
        (
            _signature,
            declared_size,
            off_cffile,
            version_minor,
            version_major,
            nr_folders,
            nr_files,
            flags,
            _set_id,
            _cabinet_number,
        ) = struct.unpack_from(FMT_CFHEADER, cab, 0)

        if declared_size != cabinet_size:
            raise CorruptionError("Bounded cabinet view does not match header size")
        if version_major != 1 or version_minor != 3:
            raise NotSupportedError(
                f"Cabinet version {version_major}.{version_minor} not supported"
            )
        if nr_files == 0:
            raise CorruptionError("The cab file is empty")
        if off_cffile > cabinet_size:
            raise CorruptionError("CFFILE offset is beyond the cabinet end")

        cursor = CFHEADER_SIZE
        reserved_folder_size = 0
        reserved_block_size = 0
        if flags & 0x0004:
            if cursor + CFHEADER_RESERVE_SIZE > cabinet_size:
                raise CorruptionError("Truncated CFHEADER reserve fields")
            (
                reserved_header_size,
                reserved_folder_size,
                reserved_block_size,
            ) = struct.unpack_from(FMT_CFHEADER_RESERVE, cab, cursor)
            cursor += CFHEADER_RESERVE_SIZE + reserved_header_size

        folders: List[_FolderInfo] = []
        for _ in range(nr_folders):
            if cursor + CFFOLDER_SIZE > cabinet_size:
                raise CorruptionError("Truncated CFFOLDER record")
            folder_offset, data_blocks, compression_raw = struct.unpack_from(
                FMT_CFFOLDER, cab, cursor
            )
            compression = compression_raw & COMPRESSION_MASK_TYPE
            if data_blocks == 0:
                raise CorruptionError("No CFDATA blocks")
            if compression == COMPRESSION_TYPE_QUANTUM:
                raise NotSupportedError("Quantum compression not supported")
            if compression == COMPRESSION_TYPE_LZX:
                raise NotSupportedError("LZX compression not supported")
            if compression not in (
                COMPRESSION_TYPE_NONE,
                COMPRESSION_TYPE_MSZIP,
            ):
                raise NotSupportedError(
                    f"Compression type 0x{compression:x} not supported"
                )
            folders.append(
                _FolderInfo(
                    offset=folder_offset,
                    data_blocks=data_blocks,
                    compression=compression,
                )
            )
            cursor += CFFOLDER_SIZE + reserved_folder_size

        file_metas: List[_FileMeta] = []
        cursor = off_cffile
        for _ in range(nr_files):
            if cursor + CFFILE_SIZE > cabinet_size:
                raise CorruptionError("Truncated CFFILE record")
            (
                file_size,
                folder_offset,
                folder_index,
                date_value,
                time_value,
                attributes,
            ) = struct.unpack_from(FMT_CFFILE, cab, cursor)
            cursor += CFFILE_SIZE

            scan_length = min(256, cabinet_size - cursor)
            name_blob = bytes(cab[cursor : cursor + scan_length])
            nul_index = name_blob.find(b"\x00")
            if nul_index < 0:
                raise CorruptionError(
                    f"CFFILE filename at offset {cursor} is not NUL-terminated"
                )
            name = _decode_member_name(name_blob[:nul_index], attributes)
            if self._flatten:
                name = ntpath.basename(name)
            cursor += nul_index + 1

            if folder_index >= len(folders):
                raise CorruptionError(
                    f"CFFILE {name!r} references unknown folder {folder_index}"
                )
            file_metas.append(
                _FileMeta(
                    name=name,
                    size=file_size,
                    folder_offset=folder_offset,
                    folder_index=folder_index,
                    date_value=date_value,
                    time_value=time_value,
                    attributes=attributes,
                )
            )

        archive = CabArchive()
        file_objects: List[Optional[CabFile]] = [None] * len(file_metas)
        files_by_folder: Dict[int, List[int]] = {}
        for file_index, meta in enumerate(file_metas):
            files_by_folder.setdefault(meta.folder_index, []).append(file_index)

        for folder_index, folder in enumerate(folders):
            blocks = self._read_data_blocks(cab, folder, reserved_block_size, index)
            folder_size = sum(block.uncompressed_size for block in blocks)
            for file_index in files_by_folder.get(folder_index, ()):
                meta = file_metas[file_index]
                if meta.folder_offset + meta.size > folder_size:
                    raise CorruptionError(
                        f"File {meta.name!r} extends past its folder data"
                    )

            folder_file_indices = files_by_folder.get(folder_index, [])
            single_full_folder = (
                len(folder_file_indices) == 1
                and file_metas[folder_file_indices[0]].folder_offset == 0
                and file_metas[folder_file_indices[0]].size == folder_size
            )

            if single_full_folder:
                # The common large-member case: the decompressed folder is
                # exactly the delivered payload.  Fill one pre-allocated
                # bytearray in 32 KiB blocks and hand that same buffer to
                # CabFile, avoiding a second 4 MiB allocation/copy.
                meta = file_metas[folder_file_indices[0]]
                payload = bytearray(folder_size)
                written = 0
                previous_block = b""
                for block in blocks:
                    chunk, previous_block = self._decode_block(
                        cab, block, folder.compression, previous_block, index
                    )
                    payload[written : written + len(chunk)] = chunk
                    written += len(chunk)
                if written != folder_size:
                    raise CorruptionError(
                        f"Folder {folder_index} decompressed to {written} "
                        f"bytes, expected {folder_size}"
                    )
                file_objects[folder_file_indices[0]] = self._build_file(meta, payload)
                continue

            folder_data = bytearray(folder_size)
            written = 0
            previous_block = b""
            for block in blocks:
                chunk, previous_block = self._decode_block(
                    cab, block, folder.compression, previous_block, index
                )
                folder_data[written : written + len(chunk)] = chunk
                written += len(chunk)
            if written != folder_size:
                raise CorruptionError(
                    f"Folder {folder_index} decompressed to {written} "
                    f"bytes, expected {folder_size}"
                )
            for file_index in folder_file_indices:
                meta = file_metas[file_index]
                content = bytes(
                    folder_data[meta.folder_offset : meta.folder_offset + meta.size]
                )
                file_objects[file_index] = self._build_file(meta, content)
            del folder_data

        members: List[CabFile] = []
        for meta, cab_file in zip(file_metas, file_objects):
            if cab_file is None:
                raise CorruptionError(f"Missing decoded content for {meta.name!r}")
            archive[meta.name] = cab_file
            members.append(cab_file)

        return CabinetDelivery(identifier=identifier, archive=archive, members=members)

    def _read_data_blocks(
        self,
        cab: memoryview,
        folder: _FolderInfo,
        reserved_block_size: int,
        cabinet_index: int,
    ) -> List[_DataBlock]:
        blocks: List[_DataBlock] = []
        cursor = folder.offset
        header_size = CFDATA_SIZE + reserved_block_size
        for _ in range(folder.data_blocks):
            if cursor + CFDATA_SIZE > len(cab):
                raise CorruptionError(
                    f"Truncated CFDATA header in cabinet #{cabinet_index + 1}"
                )
            checksum, compressed_size, uncompressed_size = struct.unpack_from(
                FMT_CFDATA, cab, cursor
            )
            data_offset = cursor + header_size
            data_end = data_offset + compressed_size
            if data_end > len(cab):
                raise CorruptionError(
                    f"CFDATA data in cabinet #{cabinet_index + 1} at offset "
                    f"{cursor} extends past the cabinet end"
                )
            blocks.append(
                _DataBlock(
                    header_offset=cursor,
                    data_offset=data_offset,
                    compressed_size=compressed_size,
                    uncompressed_size=uncompressed_size,
                    checksum=checksum,
                )
            )
            cursor = data_end
        return blocks

    def _decode_block(
        self,
        cab: memoryview,
        block: _DataBlock,
        compression: int,
        previous_block: bytes,
        cabinet_index: int,
    ) -> Tuple[BufferLike, bytes]:
        data_view = cab[block.data_offset : block.data_offset + block.compressed_size]
        if self._verify_checksums:
            _verify_data_checksum(data_view, block, cabinet_index)

        if compression == COMPRESSION_TYPE_NONE:
            if block.compressed_size != block.uncompressed_size:
                raise CorruptionError(
                    "Uncompressed CFDATA size mismatch: "
                    f"{block.compressed_size} != {block.uncompressed_size}"
                )
            return data_view, b""

        if data_view[:2] != b"CK":
            raise CorruptionError(
                "Invalid MSZIP header "
                f"{bytes(data_view[:2]).decode('ascii', 'replace')!r}"
            )

        decompressor = zlib.decompressobj(-zlib.MAX_WBITS, zdict=previous_block)
        try:
            chunk = decompressor.decompress(data_view[2:])
            chunk += decompressor.flush()
        except zlib.error as exc:
            raise CorruptionError("Failed to decompress MSZIP CFDATA block") from exc
        if len(chunk) != block.uncompressed_size:
            raise CorruptionError(
                "Decompressor result invalid, expected "
                f"{block.uncompressed_size}, got {len(chunk)}"
            )
        return chunk, chunk

    @staticmethod
    def _build_file(meta: _FileMeta, content: BufferLike) -> CabFile:
        cab_file = CabFile()
        cab_file._date_decode(meta.date_value)
        cab_file._time_decode(meta.time_value)
        cab_file._attr_decode(meta.attributes)
        cab_file.buf = content  # type: ignore[assignment]
        cab_file.filename = meta.name
        return cab_file


def iter_cabinets(
    buf: BufferLike,
    *,
    flatten: bool = False,
    verify_checksums: bool = True,
    digest: bool = True,
    source: Optional[str] = None,
) -> Iterator[CabinetDelivery]:
    """Yield complete cabinets from a concatenated buffer, in order.

    The first two (or more) complete cabinets are yielded before a short
    final cabinet raises :class:`CabinetTruncatedError`; the exception
    carries ``index``/``ordinal`` and ``missing_bytes`` so the caller can
    name the exact archive that failed.
    """
    reader = CabinetSequenceReader(
        buf,
        flatten=flatten,
        verify_checksums=verify_checksums,
        digest=digest,
        source=source,
    )
    while not reader.at_end:
        yield reader.read_next()


def receive_cabinets(
    buf: BufferLike,
    *,
    flatten: bool = False,
    verify_checksums: bool = True,
    digest: bool = True,
    source: Optional[str] = None,
    strict: bool = False,
) -> CabinetSequenceReport:
    """Consume a whole concatenated buffer and return a sequence report.

    Complete cabinets are available in ``report.deliveries`` (and
    ``report.archives``).  A truncated tail cabinet is captured as
    ``report.truncation`` by default; pass ``strict=True`` to raise
    :class:`CabinetTruncatedError` instead after the earlier deliveries have
    been returned to the caller.
    """
    reader = CabinetSequenceReader(
        buf,
        flatten=flatten,
        verify_checksums=verify_checksums,
        digest=digest,
        source=source,
    )
    report = CabinetSequenceReport()
    while not reader.at_end:
        try:
            delivery = reader.read_next()
        except CabinetTruncatedError as exc:
            truncation = CabinetTruncation.from_error(exc, source=source)
            reader.truncation = truncation
            report.truncation = truncation
            if strict:
                raise
            break
        report.deliveries.append(delivery)
    return report


# Issue-oriented aliases for callers that prefer explicit parse wording.
parse_cabinet_sequence = receive_cabinets
parse_concatenated_cabinets = receive_cabinets
read_cabinet_sequence = receive_cabinets
iter_concatenated_cabinets = iter_cabinets
