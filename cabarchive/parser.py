#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Copyright (C) 2015-2020 Richard Hughes <richard@hughsie.com>
#
# SPDX-License-Identifier: LGPL-2.1+
#
# pylint: disable=protected-access,too-few-public-methods

from dataclasses import dataclass
from typing import Dict, List, Optional, TYPE_CHECKING
import ntpath
import struct
import zlib

from cabarchive.file import CabFile
from cabarchive.utils import (
    FMT_CFHEADER,
    FMT_CFHEADER_RESERVE,
    FMT_CFFOLDER,
    FMT_CFFILE,
    FMT_CFDATA,
    _checksum_compute,
)
from cabarchive.errors import CorruptionError, NotSupportedError

if TYPE_CHECKING:
    from cabarchive.archive import CabArchive

COMPRESSION_MASK_TYPE = 0x000F
COMPRESSION_TYPE_NONE = 0x0000
COMPRESSION_TYPE_MSZIP = 0x0001
COMPRESSION_TYPE_QUANTUM = 0x0002
COMPRESSION_TYPE_LZX = 0x0003


@dataclass(frozen=True)
class _FolderPlan:
    data_offset: int
    block_count: int
    compression: int


@dataclass(frozen=True)
class _FilePlan:
    filename: str
    record_offset: int
    size: int
    data_offset: int
    folder_index: int
    date: int
    time: int
    attributes: int
    next_offset: int


class CabArchiveParser:
    def __init__(self, cfarchive: "CabArchive", flattern: bool = False):
        self.cfarchive: "CabArchive" = cfarchive
        self.flattern: bool = flattern
        self._folder_data: List[bytes] = []
        self._folder_plans: List[_FolderPlan] = []
        self._file_plans: List[_FilePlan] = []
        self._pending_files: Dict[str, CabFile] = {}
        self._buf: bytes = b""
        self._header_reserved: bytes = b""
        self._zdict: Optional[bytes] = None
        self._rsvd_block: int = 0
        self.stats: Dict[str, int] = {}
        self._reset_stats()

    def _reset_stats(self) -> None:
        self.stats = {
            "cfolders": 0,
            "cffiles_seen": 0,
            "cfdata_blocks": 0,
            "cfdata_header_bytes": 0,
            "cfdata_payload_bytes": 0,
            "cfdata_uncompressed_bytes": 0,
        }

    def _unpack(self, fmt: str, offset: int):
        try:
            return struct.unpack_from(fmt, self._buf, offset)
        except struct.error as exc:
            raise CorruptionError("Cabinet record is truncated") from exc

    def _ensure_range(self, offset: int, size: int, description: str) -> None:
        if offset < 0 or size < 0 or offset + size > len(self._buf):
            raise CorruptionError(f"{description} extends past end of cabinet")

    def parse_cffile(self, offset: int) -> int:
        """Parse one CFFILE entry and publish it immediately.

        This retained entry point is useful for callers that have already
        loaded folder data.  The main ``parse`` path uses the staged plan
        instead so a later bad member cannot publish an earlier partial set.
        """
        plan = self._parse_file_plan(offset)
        cabfile = self._materialize_file_plan(plan)
        self.cfarchive[plan.filename] = cabfile
        return plan.next_offset - offset

    def _parse_file_plan(self, offset: int) -> _FilePlan:
        (
            usize,
            uoffset,
            folder_index,
            date,
            time,
            fattr,
        ) = self._unpack(FMT_CFFILE, offset)

        name_start = offset + struct.calcsize(FMT_CFFILE)
        nul_offset = self._buf.find(b"\0", name_start)
        if nul_offset < 0:
            raise CorruptionError("CFFILE filename is missing its terminator")
        name_bytes = self._buf[name_start:nul_offset]
        try:
            filename = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CorruptionError("CFFILE filename is not valid UTF-8") from exc

        if self.flattern:
            filename = ntpath.basename(filename)
        if not filename:
            raise CorruptionError("CFFILE filename is empty")
        if folder_index >= len(self._folder_plans):
            raise CorruptionError(
                f"CFFILE {filename!r} references invalid CFFOLDER {folder_index}"
            )

        self.stats["cffiles_seen"] += 1
        return _FilePlan(
            filename=filename,
            record_offset=offset,
            size=usize,
            data_offset=uoffset,
            folder_index=folder_index,
            date=date,
            time=time,
            attributes=fattr,
            next_offset=nul_offset + 1,
        )

    def _materialize_file_plan(self, plan: _FilePlan) -> CabFile:
        folder_data = self._folder_data[plan.folder_index]
        try:
            data = folder_data[plan.data_offset : plan.data_offset + plan.size]
        except IndexError as exc:
            raise CorruptionError(f"Failed to get buf for {plan.filename}") from exc
        if len(data) != plan.size:
            raise CorruptionError(
                "Corruption inside archive, %s is size %i but expected size %i"
                % (plan.filename, len(data), plan.size)
            )

        cabfile = CabFile()
        cabfile._date_decode(plan.date)
        cabfile._time_decode(plan.time)
        cabfile._attr_decode(plan.attributes)
        cabfile.buf = bytes(data)
        cabfile.filename = plan.filename
        return cabfile

    def parse_cffolder(self, offset: int) -> None:
        """Parse one CFFOLDER entry and load its CFDATA blocks."""
        plan = self._parse_folder_plan(offset)
        self._folder_plans.append(plan)
        self._load_folder_plan(plan)

    def _parse_folder_plan(self, offset: int) -> _FolderPlan:
        data_offset, ndatab, compression = self._unpack(FMT_CFFOLDER, offset)
        compression &= COMPRESSION_MASK_TYPE

        if ndatab == 0:
            raise CorruptionError("No CFDATA blocks")
        if compression not in [
            COMPRESSION_TYPE_NONE,
            COMPRESSION_TYPE_MSZIP,
        ]:
            if compression == COMPRESSION_TYPE_QUANTUM:
                raise NotSupportedError("Quantum compression not supported")
            if compression == COMPRESSION_TYPE_LZX:
                raise NotSupportedError("LZX compression not supported")
            raise NotSupportedError(f"Compression type 0x{compression:x} not supported")

        self.stats["cfolders"] += 1
        return _FolderPlan(
            data_offset=data_offset,
            block_count=ndatab,
            compression=compression,
        )

    def _load_folder_plan(
        self, plan: _FolderPlan, consume_to_end: bool = False
    ) -> None:
        chunks: List[bytes] = []
        offset = plan.data_offset
        if consume_to_end:
            while offset < len(self._buf):
                advance, buf = self.parse_cfdata(offset, plan.compression)
                chunks.append(buf)
                offset += advance
        else:
            for _ in range(plan.block_count):
                advance, buf = self.parse_cfdata(offset, plan.compression)
                chunks.append(buf)
                offset += advance
        self._folder_data.append(b"".join(chunks))

    def parse_cfdata(self, offset: int, compression: int) -> tuple[int, bytes]:
        """Parse a CFDATA entry. Returns both offset and decompressed data."""
        checksum, blob_comp, blob_uncomp = self._unpack(FMT_CFDATA, offset)
        if compression == COMPRESSION_TYPE_NONE and blob_comp != blob_uncomp:
            raise CorruptionError("Mismatched data %i != %i" % (blob_comp, blob_uncomp))
        hdr_sz = struct.calcsize(FMT_CFDATA) + self._rsvd_block
        payload_start = offset + hdr_sz
        payload_end = payload_start + blob_comp
        self._ensure_range(payload_start, blob_comp, "CFDATA payload")

        buf_cfdata = memoryview(self._buf)[payload_start:payload_end]
        self.stats["cfdata_blocks"] += 1
        self.stats["cfdata_header_bytes"] += hdr_sz
        self.stats["cfdata_payload_bytes"] += blob_comp

        # verify checksum
        if checksum != 0:
            checksum_actual = _checksum_compute(buf_cfdata)
            hdr = struct.pack("<HH", blob_comp, blob_uncomp)
            checksum_actual = _checksum_compute(hdr, checksum_actual)
            if checksum_actual != checksum:
                raise CorruptionError(
                    "Invalid checksum at {:x}, expected {:x}, got {:x}".format(
                        offset, checksum, checksum_actual
                    )
                )

        # decompress Zlib data after removing *another* header...
        if compression == COMPRESSION_TYPE_MSZIP:
            if buf_cfdata[:2] != b"CK":
                raise CorruptionError(
                    "Compression header invalid {}".format(bytes(buf_cfdata[:2]).hex())
                )
            if self._zdict is None:
                raise CorruptionError("failed to set up decompressor")
            decompress = zlib.decompressobj(-zlib.MAX_WBITS, zdict=self._zdict)
            try:
                buf = decompress.decompress(buf_cfdata[2:])
                buf += decompress.flush()
            except zlib.error as exc:
                raise CorruptionError("Failed to decompress") from exc
            self._zdict = buf
        else:
            buf = bytes(buf_cfdata)
        if len(buf) != blob_uncomp:
            raise CorruptionError(
                "decompressor result invalid, expected {:x}, got {:x}".format(
                    blob_uncomp, len(buf)
                )
            )
        self.stats["cfdata_uncompressed_bytes"] += len(buf)
        return (hdr_sz + blob_comp, buf)

    def parse(self, buf: bytes) -> None:
        # used as internal state
        self._buf = buf
        self._folder_data = []
        self._folder_plans = []
        self._file_plans = []
        self._pending_files = {}
        self._header_reserved = b""
        self._zdict = b""
        self._reset_stats()

        offset: int = 0

        # read the file header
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
        ) = self._unpack(FMT_CFHEADER, 0)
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
        rsvd_folder = 0
        if flags & 0x0004:
            rsvd_hdr, rsvd_folder, rsvd_block = self._unpack(
                FMT_CFHEADER_RESERVE, offset
            )
            offset += struct.calcsize(FMT_CFHEADER_RESERVE)
            self._ensure_range(offset, rsvd_hdr, "CFHEADER reserved header")
            self._header_reserved = bytes(self._buf[offset : offset + rsvd_hdr])
            offset += rsvd_hdr
            self._rsvd_block = rsvd_block
        else:
            self._rsvd_block = 0

        # Parse folder metadata first.  This gives the member table enough
        # information to validate every CFFILE reference.
        folder_table_offset = offset
        for _ in range(nr_folders):
            plan = self._parse_folder_plan(folder_table_offset)
            self._folder_plans.append(plan)
            folder_table_offset += struct.calcsize(FMT_CFFOLDER) + rsvd_folder

        # Parse and validate the complete member table before reading any
        # CFDATA body.  A corrupt tail entry therefore fails during planning
        # and cannot force parsing of an unrelated large body.
        file_offset = off_cffile
        for _ in range(nr_files):
            plan = self._parse_file_plan(file_offset)
            self._file_plans.append(plan)
            file_offset = plan.next_offset

        # The only known overflow workaround uses the whole remaining buffer
        # as one folder data stream.
        consume_to_end = len(self._buf) >= 0x8000 * 0xFFFF and nr_folders == 1
        for plan in self._folder_plans:
            self._load_folder_plan(plan, consume_to_end=consume_to_end)

        # Materialize members into staging storage.  Nothing is published to
        # the destination archive until every member has been read and checked.
        pending_files: Dict[str, CabFile] = {}
        for plan in self._file_plans:
            pending_files[plan.filename] = self._materialize_file_plan(plan)
        self._pending_files = pending_files

        # Commit the complete patch/manifest as one visible generation.
        self.cfarchive.set_id = set_id
        for filename, cabfile in self._pending_files.items():
            self.cfarchive[filename] = cabfile

        # allow reuse of the parser state object
        self._zdict = None
