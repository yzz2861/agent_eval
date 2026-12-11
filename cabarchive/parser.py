#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+
#
# pylint: disable=protected-access,too-few-public-methods

from typing import List, Optional, Tuple, TYPE_CHECKING
import struct
import zlib
import ntpath

from cabarchive.errors import CabEntryError, CorruptionError, NotSupportedError
from cabarchive.file import CabFile
from cabarchive.utils import (
    FMT_CFHEADER,
    FMT_CFHEADER_RESERVE,
    FMT_CFFOLDER,
    FMT_CFFILE,
    FMT_CFDATA,
    _checksum_compute,
)

if TYPE_CHECKING:
    from cabarchive.archive import CabArchive

COMPRESSION_MASK_TYPE = 0x000F
COMPRESSION_TYPE_NONE = 0x0000
COMPRESSION_TYPE_MSZIP = 0x0001
COMPRESSION_TYPE_QUANTUM = 0x0002
COMPRESSION_TYPE_LZX = 0x0003

DEFAULT_LEGACY_ENCODING = "cp1252"


class _Folder:
    """Location and decompression state for one CFFOLDER."""

    __slots__ = ("data_offset", "ndatab", "compression", "blocks", "size")

    def __init__(self, data_offset: int, ndatab: int, compression: int) -> None:
        self.data_offset = data_offset
        self.ndatab = ndatab
        self.compression = compression
        self.blocks: Optional[List[Tuple[int, int, int, int]]] = None
        self.size: int = 0


class CabArchiveParser:
    def __init__(
        self,
        cfarchive: "CabArchive",
        flattern: bool = False,
        encoding: Optional[str] = None,
    ):
        if isinstance(flattern, str) and encoding is None:
            encoding = flattern
            flattern = False
        self.cfarchive: "CabArchive" = cfarchive
        self.flattern: bool = flattern
        self.encoding: str = encoding or DEFAULT_LEGACY_ENCODING
        self._folders: List[_Folder] = []
        self._buf: bytes = b""
        self._header_reserved: bytes = b""
        self._rsvd_block: int = 0
        self._ndatabsz: int = 0

    def _decode_filename(
        self, index: int, raw: bytes, declared_unicode: bool, offset: Optional[int] = None
    ) -> Tuple[Optional[str], Optional[str], str, Optional[str]]:
        """Decode a directory name without ever failing the whole archive."""
        if declared_unicode:
            encoding = "utf-8"
            source = "unicode"
        else:
            encoding = self.encoding
            source = "legacy"
        try:
            return raw.decode(encoding), encoding, source, None
        except (LookupError, UnicodeDecodeError) as e:
            message = f"cannot decode filename as {encoding}: {e}"
            error = CabEntryError(index, raw, message, encoding, offset=offset)
            self.cfarchive._add_error(error)
            return None, None, "corrupt", str(error)

    def parse_cffile(self, offset: int) -> int:
        """Parse a CFFILE entry"""
        entry_offset = offset
        try:
            (usize, uoffset, index, date, time, fattr) = struct.unpack_from(
                FMT_CFFILE, self._buf, offset
            )
        except struct.error as e:
            raise CorruptionError from e

        # parse filename, keeping the exact bytes stored in the directory
        offset += struct.calcsize(FMT_CFFILE)
        filename_blob = bytes(memoryview(self._buf)[offset : offset + 255])
        end = filename_blob.find(b"\x00")
        if end < 0:
            raw_filename = filename_blob
            i = 255
        else:
            raw_filename = filename_blob[:end]
            i = end

        f = CabFile()
        f._date_decode(date)
        f._time_decode(time)
        f._attr_decode(fattr)
        entry_index = len(self.cfarchive.entries)
        filename, name_encoding, name_source, name_error = self._decode_filename(
            entry_index, raw_filename, f.is_name_utf8, offset=entry_offset
        )
        f._set_parsed_name(
            filename,
            raw_filename,
            name_encoding,
            name_source,
            name_error,
        )
        if name_source == "corrupt":
            f._name_exception = self.cfarchive.entry_errors.get(entry_index)

        f._size = usize
        f._folder_index = index
        f._offset = uoffset
        f._loader = self.read_entry

        if self.flattern and filename:
            basename = ntpath.basename(filename)
            if basename != filename:
                f._filename = basename
                f._raw_filename = None
                f._filename_dirty = True
        self.cfarchive._add_entry(f)

        # return offset to next entry
        return struct.calcsize(FMT_CFFILE) + i + 1

    def parse_cffolder(self, offset: int) -> None:
        """Parse a CFFOLDER entry, deferring CFDATA decompression."""
        try:
            (data_offset, ndatab, compression) = struct.unpack_from(
                FMT_CFFOLDER, self._buf, offset
            )
            compression &= COMPRESSION_MASK_TYPE
        except struct.error as e:
            raise CorruptionError from e

        # no data blocks?
        if ndatab == 0 and not self._ndatabsz:
            raise CorruptionError("No CFDATA blocks")

        # no compression is supported
        if compression not in [COMPRESSION_TYPE_NONE, COMPRESSION_TYPE_MSZIP]:
            if compression == COMPRESSION_TYPE_QUANTUM:
                raise NotSupportedError("Quantum compression not supported")
            if compression == COMPRESSION_TYPE_LZX:
                raise NotSupportedError("LZX compression not supported")
            raise NotSupportedError(f"Compression type 0x{compression:x} not supported")

        self._folders.append(_Folder(data_offset, ndatab, compression))

    def _scan_blocks(self, folder: _Folder) -> List[Tuple[int, int, int, int]]:
        """Read CFDATA headers without allocating decompressed folder data."""
        if folder.blocks is not None:
            return folder.blocks

        blocks: List[Tuple[int, int, int, int]] = []
        offset = folder.data_offset
        hdr_sz = struct.calcsize(FMT_CFDATA) + self._rsvd_block
        if self._ndatabsz:
            while offset < self._ndatabsz:
                checksum, blob_comp, blob_uncomp = self._unpack_cfdata(offset)
                data_offset = offset + hdr_sz
                self._check_block_bounds(data_offset, blob_comp, offset)
                if folder.compression == COMPRESSION_TYPE_NONE and (
                    blob_comp != blob_uncomp
                ):
                    raise CorruptionError(
                        "Mismatched data %i != %i" % (blob_comp, blob_uncomp)
                    )
                blocks.append((data_offset, blob_comp, blob_uncomp, checksum))
                offset = data_offset + blob_comp
        else:
            for _ in range(folder.ndatab):
                checksum, blob_comp, blob_uncomp = self._unpack_cfdata(offset)
                data_offset = offset + hdr_sz
                self._check_block_bounds(data_offset, blob_comp, offset)
                if folder.compression == COMPRESSION_TYPE_NONE and (
                    blob_comp != blob_uncomp
                ):
                    raise CorruptionError(
                        "Mismatched data %i != %i" % (blob_comp, blob_uncomp)
                    )
                blocks.append((data_offset, blob_comp, blob_uncomp, checksum))
                offset = data_offset + blob_comp

        if not blocks and not self._ndatabsz:
            raise CorruptionError("No CFDATA blocks")
        folder.blocks = blocks
        folder.size = sum(block[2] for block in blocks)
        return blocks

    def _unpack_cfdata(self, offset: int) -> Tuple[int, int, int]:
        try:
            return struct.unpack_from(FMT_CFDATA, self._buf, offset)
        except struct.error as e:
            raise CorruptionError("Truncated CFDATA header") from e

    def _check_block_bounds(self, data_offset: int, blob_comp: int, offset: int) -> None:
        if data_offset + blob_comp > len(self._buf):
            raise CorruptionError(
                "CFDATA at 0x%x runs past end of archive" % offset
            )

    def _verify_block(
        self, checksum: int, blob_comp: int, blob_uncomp: int, payload: memoryview
    ) -> None:
        if checksum == 0:
            return
        checksum_actual = _checksum_compute(payload)
        hdr = struct.pack("<HH", blob_comp, blob_uncomp)
        checksum_actual = _checksum_compute(hdr, checksum_actual)
        if checksum_actual != checksum:
            raise CorruptionError(
                "Invalid checksum at block data, expected {:x}, got {:x}".format(
                    checksum, checksum_actual
                )
            )

    def _entry_label(self, cffile: CabFile) -> str:
        raw = cffile.raw_filename or b""
        label = f"entry {cffile.entry_index}"
        if raw:
            label += f" (raw filename 0x{raw.hex()})"
        return label

    def _folder_for_entry(self, cffile: CabFile) -> _Folder:
        if cffile._folder_index is None or cffile._folder_index >= len(self._folders):
            raise CorruptionError(
                f"{self._entry_label(cffile)} references missing CFFOLDER "
                f"{cffile._folder_index}"
            )
        return self._folders[cffile._folder_index]

    def read_entry(self, cffile: CabFile) -> bytes:
        """Decompress only the blocks needed for one entry."""
        folder = self._folder_for_entry(cffile)
        start = cffile._offset or 0
        size = cffile._size or 0
        if size == 0:
            return b""
        try:
            blocks = self._scan_blocks(folder)
            end = start + size
            if end > folder.size:
                raise CorruptionError(
                    f"is outside its CFFOLDER "
                    f"(offset {start} + size {size} > {folder.size})"
                )
            if folder.compression == COMPRESSION_TYPE_NONE:
                return self._read_uncompressed(cffile, blocks, start, end)
            return self._read_mszip(cffile, blocks, start, end)
        except CorruptionError as e:
            raise CorruptionError(f"{self._entry_label(cffile)}: {e}") from e

    def _read_uncompressed(
        self,
        cffile: CabFile,
        blocks: List[Tuple[int, int, int, int]],
        start: int,
        end: int,
    ) -> bytes:
        out = bytearray(end - start)
        pos = 0
        for data_offset, blob_comp, blob_uncomp, checksum in blocks:
            if pos >= end:
                break
            if pos + blob_uncomp <= start:
                pos += blob_uncomp
                continue
            payload = memoryview(self._buf)[data_offset : data_offset + blob_comp]
            self._verify_block(checksum, blob_comp, blob_uncomp, payload)
            chunk_start = max(start, pos)
            chunk_end = min(end, pos + blob_uncomp)
            out[chunk_start - start : chunk_end - start] = payload[
                chunk_start - pos : chunk_end - pos
            ]
            pos += blob_uncomp
        if pos < end:
            raise CorruptionError(
                f"folder ended at {pos}, expected at least {end}"
            )
        return bytes(out)

    def _read_mszip(
        self,
        cffile: CabFile,
        blocks: List[Tuple[int, int, int, int]],
        start: int,
        end: int,
    ) -> bytes:
        out = bytearray(end - start)
        zdict = b""
        pos = 0
        for data_offset, blob_comp, blob_uncomp, checksum in blocks:
            if pos >= end:
                break
            payload = memoryview(self._buf)[data_offset : data_offset + blob_comp]
            self._verify_block(checksum, blob_comp, blob_uncomp, payload)
            if payload[:2] != b"CK":
                raise CorruptionError(
                    "Compression header invalid "
                    f"{payload[:2].tobytes().decode(errors='replace')}"
                )
            decompress = zlib.decompressobj(-zlib.MAX_WBITS, zdict=zdict)
            try:
                buf = decompress.decompress(payload[2:])
                buf += decompress.flush()
            except zlib.error as e:
                raise CorruptionError("Failed to decompress") from e
            if len(buf) != blob_uncomp:
                raise CorruptionError(
                    "decompressor result invalid, expected {:x}, got {:x}".format(
                        blob_uncomp, len(buf)
                    )
                )
            if pos + blob_uncomp > start:
                chunk_start = max(start, pos)
                chunk_end = min(end, pos + blob_uncomp)
                out[chunk_start - start : chunk_end - start] = buf[
                    chunk_start - pos : chunk_end - pos
                ]
            zdict = buf[-32768:]
            pos += blob_uncomp
        if pos < end:
            raise CorruptionError(
                f"folder ended at {pos}, expected at least {end}"
            )
        return bytes(out)

    def parse(self, buf: bytes) -> None:
        # used as internal state
        self._buf = buf
        self._folders = []

        offset: int = 0

        # read the file header
        try:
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
                idx_cabinet,
            ) = struct.unpack_from(FMT_CFHEADER, self._buf, 0)
        except struct.error as e:
            raise CorruptionError from e
        offset += struct.calcsize(FMT_CFHEADER)

        # check magic bytes
        if signature != b"MSCF":
            raise NotSupportedError("Data is not application/vnd.ms-cab-compressed")

        # check size matches
        if size > len(self._buf):
            raise CorruptionError(
                "File size 0x{:x} does not match header 0x{:x} (delta 0x{:x})".format(
                    len(self._buf), size, len(self._buf) - size
                )
            )

        # check version
        if version_major != 1 or version_minor != 3:
            raise NotSupportedError(
                f"Version {version_major}.{version_minor} not supported"
            )

        # chained cabs not supported
        if idx_cabinet != 0:
            raise NotSupportedError("Chained cab file not supported")

        # verify we actually have data
        if nr_files == 0:
            raise CorruptionError("The cab file is empty")

        # verify we got complete data
        if off_cffile > len(self._buf):
            raise CorruptionError("Cab file corrupt")

        # reserved sizes
        if flags & 0x0004:
            try:
                (rsvd_hdr, rsvd_folder, rsvd_block) = struct.unpack_from(
                    FMT_CFHEADER_RESERVE, self._buf, offset
                )
            except struct.error as e:
                raise CorruptionError from e
            offset += struct.calcsize(FMT_CFHEADER_RESERVE)
            self._header_reserved = buf[offset : offset + rsvd_hdr]
            offset += rsvd_hdr
            self._rsvd_block = rsvd_block
        else:
            rsvd_folder = 0
            self._rsvd_block = 0

        # read this so we can do round-trip
        self.cfarchive.set_id = set_id

        # if the only folder is >= 2GB then CFFOLDER.ndatab will overflow
        if len(self._buf) >= 0x8000 * 0xFFFF and nr_folders == 1:
            self._ndatabsz = len(self._buf)

        # parse CFFOLDER
        for _ in range(nr_folders):
            self.parse_cffolder(offset)
            offset += struct.calcsize(FMT_CFFOLDER) + rsvd_folder

        # parse CFFILEs
        for _ in range(nr_files):
            off_cffile += self.parse_cffile(off_cffile)

        # keep the parser alive so CabFile.buf can load entries lazily
        self.cfarchive._parser = self
