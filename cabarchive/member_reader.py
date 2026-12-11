#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Memory-bounded reading of one member from a CAB archive.

The regular CabArchive parser validates and decompresses every CFDATA block
in every folder before a member can be addressed.  The reader in this module
parses only cabinet metadata and then follows the MSZIP block chain needed by
the requested member.  Decompressed blocks are not collected for the whole
folder; only the rolling history required by the next MSZIP block and the
requested member bytes are retained.
"""

from typing import Dict, List, NamedTuple
import ntpath
import struct
import zlib

from .errors import CorruptionError, NotSupportedError
from .utils import (
    FMT_CFHEADER,
    FMT_CFHEADER_RESERVE,
    FMT_CFFILE,
    FMT_CFFOLDER,
    FMT_CFDATA,
    _checksum_compute,
)

COMPRESSION_MASK_TYPE = 0x000F
COMPRESSION_TYPE_NONE = 0x0000
COMPRESSION_TYPE_MSZIP = 0x0001


class FolderLayout(NamedTuple):
    """Location and compression metadata for one CFFOLDER."""

    data_offset: int
    block_count: int
    compression: int
    reserved_block_size: int


class MemberLayout(NamedTuple):
    """Location of one CFFILE member in its folder decompressed stream."""

    filename: str
    folder_index: int
    uncompressed_offset: int
    size: int


class CabMetadata:
    """Parsed header, folder and file metadata without CFDATA output."""

    def __init__(self, buf: bytes, flatten: bool = False) -> None:
        self.buf = buf
        self.flatten = flatten
        self.folders: List[FolderLayout] = []
        self.members: List[MemberLayout] = []
        self.by_name: Dict[str, MemberLayout] = {}
        self._parse()

    def _unpack(self, fmt: str, offset: int, description: str):
        try:
            return struct.unpack_from(fmt, self.buf, offset)
        except struct.error as exc:
            raise CorruptionError(f"Truncated or invalid {description}") from exc

    def _require_bytes(self, offset: int, size: int, description: str) -> None:
        if offset < 0 or size < 0 or offset + size > len(self.buf):
            raise CorruptionError(f"Truncated {description}")

    def _parse(self) -> None:
        header_size = struct.calcsize(FMT_CFHEADER)
        (
            signature,
            _declared_size,
            off_cffile,
            version_minor,
            version_major,
            nr_folders,
            nr_files,
            flags,
            _set_id,
            idx_cabinet,
        ) = self._unpack(FMT_CFHEADER, 0, "CFHEADER")

        if signature != b"MSCF":
            raise NotSupportedError("Data is not application/vnd.ms-cab-compressed")
        if version_major != 1 or version_minor != 3:
            raise NotSupportedError(
                f"Version {version_major}.{version_minor} not supported"
            )
        if idx_cabinet != 0:
            raise NotSupportedError("Chained cab file not supported")
        if nr_files == 0:
            raise CorruptionError("The cab file is empty")
        if off_cffile > len(self.buf):
            raise CorruptionError("Cab file corrupt: CFFILE table is outside data")

        position = header_size
        reserved_folder_size = 0
        reserved_block_size = 0
        if flags & 0x0004:
            (
                reserved_header_size,
                reserved_folder_size,
                reserved_block_size,
            ) = self._unpack(FMT_CFHEADER_RESERVE, position, "CFHEADERRESERVE")
            position += struct.calcsize(FMT_CFHEADER_RESERVE)
            position += reserved_header_size

        for folder_index in range(nr_folders):
            folder_size = struct.calcsize(FMT_CFFOLDER)
            self._require_bytes(position, folder_size, "CFFOLDER")
            data_offset, block_count, compression_raw = self._unpack(
                FMT_CFFOLDER, position, "CFFOLDER"
            )
            compression = compression_raw & COMPRESSION_MASK_TYPE
            if block_count == 0:
                raise CorruptionError("No CFDATA blocks")
            if compression not in (
                COMPRESSION_TYPE_NONE,
                COMPRESSION_TYPE_MSZIP,
            ):
                if compression == 0x0002:
                    raise NotSupportedError("Quantum compression not supported")
                if compression == 0x0003:
                    raise NotSupportedError("LZX compression not supported")
                raise NotSupportedError(
                    f"Compression type 0x{compression:x} not supported"
                )
            self.folders.append(
                FolderLayout(
                    data_offset=data_offset,
                    block_count=block_count,
                    compression=compression,
                    reserved_block_size=reserved_block_size,
                )
            )
            position += folder_size + reserved_folder_size

        file_offset = off_cffile
        for _ in range(nr_files):
            file_entry_size = struct.calcsize(FMT_CFFILE)
            self._require_bytes(file_offset, file_entry_size, "CFFILE")
            (
                file_size,
                uncompressed_offset,
                folder_index,
                _date,
                _time,
                _attributes,
            ) = self._unpack(FMT_CFFILE, file_offset, "CFFILE")

            name_start = file_offset + file_entry_size
            name_end = self.buf.find(b"\x00", name_start, name_start + 256)
            if name_end < 0:
                raise CorruptionError("CFFILE filename is not NUL-terminated")
            try:
                filename = self.buf[name_start:name_end].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CorruptionError("Invalid CFFILE filename encoding") from exc

            if folder_index >= len(self.folders):
                raise CorruptionError(
                    f"CFFILE {filename!r} references missing folder " f"{folder_index}"
                )
            if self.flatten:
                filename = ntpath.basename(filename)

            member = MemberLayout(
                filename=filename,
                folder_index=folder_index,
                uncompressed_offset=uncompressed_offset,
                size=file_size,
            )
            self.members.append(member)
            self.by_name[filename] = member
            file_offset = name_end + 1


class CabMemberReader:
    """Read one named member using its CAB MSZIP dependency chain."""

    def __init__(self, buf: bytes, *, flatten: bool = False) -> None:
        if not isinstance(buf, bytes):
            raise TypeError("CabMemberReader requires the complete CAB bytes")
        self._buf = buf
        self._metadata = CabMetadata(buf, flatten=flatten)

    @property
    def names(self) -> List[str]:
        """Return member names in CFFILE order."""
        return [member.filename for member in self._metadata.members]

    @property
    def metadata(self) -> CabMetadata:
        """Return parsed archive metadata."""
        return self._metadata

    def resolve_member(self, name: str) -> MemberLayout:
        """Resolve exact, path-normalized or unique basename member name."""
        try:
            return self._metadata.by_name[name]
        except KeyError:
            pass

        requested = ntpath.normpath(name.replace("/", "\\"))
        matches = []
        for member in self._metadata.members:
            stored = ntpath.normpath(member.filename.replace("/", "\\"))
            if stored == requested or ntpath.basename(stored) == ntpath.basename(
                requested
            ):
                matches.append(member)
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise KeyError(name)
        raise KeyError(
            f"Ambiguous member name {name!r}: "
            f"{[member.filename for member in matches]}"
        )

    def read(self, name: str) -> bytes:
        """Return the complete decompressed bytes of one member."""
        return self._read_member(self.resolve_member(name))

    def read_member(self, name: str) -> bytes:
        """Alias for read."""
        return self.read(name)

    def extract_member(self, name: str) -> bytes:
        """Alias for read."""
        return self.read(name)

    def __getitem__(self, name: str) -> bytes:
        return self.read(name)

    def _verify_checksum(
        self,
        block_index: int,
        header_offset: int,
        expected_checksum: int,
        compressed_size: int,
        uncompressed_size: int,
        payload: memoryview,
    ) -> None:
        if expected_checksum == 0:
            return
        actual_checksum = _checksum_compute(payload)
        header_seed = struct.pack("<HH", compressed_size, uncompressed_size)
        actual_checksum = _checksum_compute(header_seed, actual_checksum)
        if actual_checksum != expected_checksum:
            raise CorruptionError(
                "Invalid checksum at {:x} in CFDATA block {}, "
                "expected {:x}, got {:x}".format(
                    header_offset,
                    block_index,
                    expected_checksum,
                    actual_checksum,
                )
            )

    def _decode_block(
        self,
        folder: FolderLayout,
        block_index: int,
        header_offset: int,
        checksum: int,
        compressed_size: int,
        uncompressed_size: int,
        payload: memoryview,
        previous_output: bytes,
    ) -> bytes:
        self._verify_checksum(
            block_index,
            header_offset,
            checksum,
            compressed_size,
            uncompressed_size,
            payload,
        )
        if folder.compression == COMPRESSION_TYPE_NONE:
            if compressed_size != uncompressed_size:
                raise CorruptionError(
                    "Mismatched data {} != {} in CFDATA block {}".format(
                        compressed_size, uncompressed_size, block_index
                    )
                )
            return bytes(payload)

        if payload[:2] != b"CK":
            magic = bytes(payload[:2]).decode("ascii", errors="replace")
            raise CorruptionError(
                f"Compression header invalid {magic!r} "
                f"in CFDATA block {block_index}"
            )

        try:
            decompressor = zlib.decompressobj(-zlib.MAX_WBITS, zdict=previous_output)
            output = decompressor.decompress(payload[2:])
            output += decompressor.flush()
        except zlib.error as exc:
            raise CorruptionError(
                f"Failed to decompress CFDATA block {block_index}"
            ) from exc

        if len(output) != uncompressed_size:
            raise CorruptionError(
                "decompressor result invalid for CFDATA block {}, "
                "expected {:x}, got {:x}".format(
                    block_index, uncompressed_size, len(output)
                )
            )
        return output

    def _read_member(self, member: MemberLayout) -> bytes:
        if member.size == 0:
            return b""

        folder = self._metadata.folders[member.folder_index]
        target_start = member.uncompressed_offset
        target_end = target_start + member.size
        result = bytearray(member.size)
        copied_size = 0
        logical_offset = 0
        previous_output = b""
        header_position = folder.data_offset
        buffer_view = memoryview(self._buf)
        cfd_header_size = struct.calcsize(FMT_CFDATA)

        for block_index in range(folder.block_count):
            if header_position + cfd_header_size > len(self._buf):
                raise CorruptionError(f"Truncated CFDATA header in block {block_index}")

            checksum, compressed_size, uncompressed_size = struct.unpack_from(
                FMT_CFDATA, self._buf, header_position
            )
            payload_offset = (
                header_position + cfd_header_size + folder.reserved_block_size
            )
            payload_end = payload_offset + compressed_size
            if payload_end > len(self._buf):
                raise CorruptionError(
                    f"CFDATA block {block_index} is only partially written"
                )

            payload = buffer_view[payload_offset:payload_end]
            block_output = self._decode_block(
                folder,
                block_index,
                header_position,
                checksum,
                compressed_size,
                uncompressed_size,
                payload,
                previous_output,
            )

            block_start = logical_offset
            block_end = block_start + uncompressed_size
            overlap_start = max(target_start, block_start)
            overlap_end = min(target_end, block_end)
            if overlap_end > overlap_start:
                source_start = overlap_start - block_start
                source_end = overlap_end - block_start
                destination_start = overlap_start - target_start
                segment = block_output[source_start:source_end]
                overlap_size = overlap_end - overlap_start
                if len(segment) != overlap_size:
                    raise CorruptionError(
                        f"CFDATA block {block_index} did not cover member data"
                    )
                result[destination_start : destination_start + overlap_size] = segment
                copied_size += overlap_size

            previous_output = block_output
            logical_offset = block_end
            header_position = payload_end

            if logical_offset >= target_end:
                break

        if copied_size != member.size:
            raise CorruptionError(
                f"Member {member.filename!r} is incomplete: "
                f"copied {copied_size} of {member.size} bytes"
            )
        return bytes(result)


def read_member(buf: bytes, name: str, *, flatten: bool = False) -> bytes:
    """Read one member from an in-memory CAB blob without extracting folder."""
    return CabMemberReader(buf, flatten=flatten).read(name)


def extract_member(buf: bytes, name: str, *, flatten: bool = False) -> bytes:
    """Alias for read_member."""
    return read_member(buf, name, flatten=flatten)


def read_cab_member(buf: bytes, name: str, *, flatten: bool = False) -> bytes:
    """Alias for read_member."""
    return read_member(buf, name, flatten=flatten)


CabArchiveReader = CabMemberReader
CabRangeReader = CabMemberReader
read_archive_member = read_member
read_range_member = read_member
