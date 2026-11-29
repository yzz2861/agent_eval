"""Structural interval accounting for Mach-O files.

This module deliberately does not validate a code signature, evaluate a
trust policy, or hash any code pages.  It only turns the declared Mach-O
structures into an interval ledger that can be used by a preservation or
forensic tool before it decides what may safely be removed.

Two coordinate systems are exposed for every slice-relative declaration:

* ``slice_start``/``slice_end`` are relative to the start of the Mach-O
  image (the slice).
* ``file_start``/``file_end`` are relative to the start of the complete
  input file, including a FAT container when present.

The exclusive intervals are a partition of the complete input file.  Code
pages are an overlay derived from CodeDirectory blobs: their byte ranges are
reported separately, and a code page does not take ownership of bytes that
also belong to a segment or the signature container.  Overlap records are
evidence only and never participate in the byte totals.
"""

from __future__ import print_function

import argparse
import bisect
import json
import os
import struct
import sys

from macholib.mach_o import CPU_TYPE_NAMES, get_cpu_subtype


__all__ = [
    "MachOLedger",
    "analyze",
    "build_ledger",
    "build_interval_ledger",
]


FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SYMSEG = 0x3
LC_DYSYMTAB = 0xB
LC_TWOLEVEL_HINTS = 0x16
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_CODE_SEGMENT_SPLIT_INFO = 0x1E
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_NOTE = 0x31
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

CSMAGIC_REQUIREMENT = 0xFADE0C00
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_DETACHED_SIGNATURE = 0xFADE0CC1
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172

CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_RESOURCEDIR = 3
CSSLOT_APPLICATION = 4
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 6
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSSLOT_SIGNATURESLOT = 0x10000

CS_HASH_TYPE_NAMES = {
    1: "SHA1",
    2: "SHA256",
    3: "SHA256_TRUNCATED",
    4: "SHA384",
    5: "SHA512",
}

LC_NAMES = {
    LC_SEGMENT: "LC_SEGMENT",
    LC_SYMTAB: "LC_SYMTAB",
    LC_SYMSEG: "LC_SYMSEG",
    LC_DYSYMTAB: "LC_DYSYMTAB",
    LC_TWOLEVEL_HINTS: "LC_TWOLEVEL_HINTS",
    LC_SEGMENT_64: "LC_SEGMENT_64",
    LC_CODE_SIGNATURE: "LC_CODE_SIGNATURE",
    LC_CODE_SEGMENT_SPLIT_INFO: "LC_CODE_SEGMENT_SPLIT_INFO",
    LC_ENCRYPTION_INFO: "LC_ENCRYPTION_INFO",
    LC_DYLD_INFO: "LC_DYLD_INFO",
    LC_DYLD_INFO_ONLY: "LC_DYLD_INFO_ONLY",
    LC_FUNCTION_STARTS: "LC_FUNCTION_STARTS",
    LC_DATA_IN_CODE: "LC_DATA_IN_CODE",
    LC_DYLIB_CODE_SIGN_DRS: "LC_DYLIB_CODE_SIGN_DRS",
    LC_ENCRYPTION_INFO_64: "LC_ENCRYPTION_INFO_64",
    LC_LINKER_OPTIMIZATION_HINT: "LC_LINKER_OPTIMIZATION_HINT",
    LC_NOTE: "LC_NOTE",
    LC_DYLD_EXPORTS_TRIE: "LC_DYLD_EXPORTS_TRIE",
    LC_DYLD_CHAINED_FIXUPS: "LC_DYLD_CHAINED_FIXUPS",
}

SLOT_NAMES = {
    CSSLOT_CODEDIRECTORY: "code-directory",
    CSSLOT_INFOSLOT: "info",
    CSSLOT_REQUIREMENTS: "requirements",
    CSSLOT_RESOURCEDIR: "resource-directory",
    CSSLOT_APPLICATION: "application",
    CSSLOT_ENTITLEMENTS: "entitlements",
    CSSLOT_DER_ENTITLEMENTS: "der-entitlements",
    CSSLOT_SIGNATURESLOT: "cms-signature",
}

CATEGORY_PRIORITY = {
    "fat-metadata": 100,
    "signature-container": 90,
    "mach-header": 80,
    "load-command": 78,
    "linkedit-data": 70,
    "segment": 60,
    "unclassified": 0,
}

_OWNER = "owner"
_COVERAGE = "coverage"
_EVIDENCE = "evidence"
_ZERO_FILL_SECTION_TYPES = frozenset((0x1, 0xC, 0x12))
MAX_CODE_PAGE_CLAIMS = 250000


def _range(start, end):
    return {"start": int(start), "end": int(end), "size": int(end - start)}


def _merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def _intersect_ranges(left, right):
    result = []
    left = _merge_ranges(left)
    right = _merge_ranges(right)
    i = j = 0
    while i < len(left) and j < len(right):
        start = max(left[i][0], right[j][0])
        end = min(left[i][1], right[j][1])
        if start < end:
            result.append((start, end))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return result


class _Claim(object):
    def __init__(
        self,
        claim_id,
        sequence,
        slice_index,
        source,
        kind,
        category,
        role,
        priority,
        reported_file_start,
        reported_file_end,
        reported_slice_start,
        reported_slice_end,
        file_start,
        file_end,
        slice_start,
        slice_end,
        attributes,
    ):
        self.claim_id = claim_id
        self.sequence = sequence
        self.slice_index = slice_index
        self.source = source
        self.kind = kind
        self.category = category
        self.role = role
        self.priority = priority
        self.reported_file_start = reported_file_start
        self.reported_file_end = reported_file_end
        self.reported_slice_start = reported_slice_start
        self.reported_slice_end = reported_slice_end
        self.file_start = file_start
        self.file_end = file_end
        self.slice_start = slice_start
        self.slice_end = slice_end
        self.attributes = attributes or {}
        self.issues = []

    @property
    def size(self):
        return self.file_end - self.file_start

    @property
    def complete(self):
        return not self.issues

    @property
    def participates(self):
        return self.role in (_OWNER, _COVERAGE)

    def to_dict(self):
        return {
            "id": self.claim_id,
            "sequence": self.sequence,
            "slice_index": self.slice_index,
            "source": self.source,
            "kind": self.kind,
            "category": self.category,
            "role": self.role,
            "priority": self.priority,
            "complete": self.complete,
            "incomplete": not self.complete,
            "file_start": self.file_start,
            "file_end": self.file_end,
            "file_size": self.size,
            "slice_start": self.slice_start,
            "slice_end": self.slice_end,
            "slice_size": (
                None
                if self.slice_start is None
                else self.slice_end - self.slice_start
            ),
            "reported_file_start": self.reported_file_start,
            "reported_file_end": self.reported_file_end,
            "reported_slice_start": self.reported_slice_start,
            "reported_slice_end": self.reported_slice_end,
            "attributes": self.attributes,
            "issues": list(self.issues),
        }


class _Slice(object):
    def __init__(self, index, file_offset, reported_size, cputype, cpusubtype):
        self.index = index
        self.file_offset = file_offset
        self.reported_size = reported_size
        self.cputype = cputype
        self.cpusubtype = cpusubtype
        self.actual_size = 0
        self.format = None
        self.endian = None
        self.header = None
        self.commands = []
        self.claims = []
        self.code_page_claims = []
        self.code_signatures = []
        self.issues = []

    @property
    def file_end(self):
        return self.file_offset + self.actual_size

    def to_dict(self):
        cpu_name = CPU_TYPE_NAMES.get(self.cputype, str(self.cputype))
        subtype_name = None
        if self.cputype is not None and self.cpusubtype is not None:
            subtype_name = get_cpu_subtype(self.cputype, self.cpusubtype)
        return {
            "index": self.index,
            "cputype": self.cputype,
            "cpusubtype": self.cpusubtype,
            "cpu_name": cpu_name,
            "cpu_subtype_name": subtype_name,
            "format": self.format,
            "endian": self.endian,
            "file_offset": self.file_offset,
            "file_end": self.file_end,
            "file_size": self.actual_size,
            "reported_file_size": self.reported_size,
            "complete": len(self.issues) == 0,
            "incomplete": len(self.issues) != 0,
            "header": self.header,
            "commands": self.commands,
            "code_signatures": self.code_signatures,
            "code_page_claim_count": len(self.code_page_claims),
            "claim_ids": [claim.claim_id for claim in self.claims],
            "issues": list(self.issues),
        }


class MachOLedger(object):
    """A structural, non-authenticating Mach-O interval ledger."""

    def __init__(
        self, data, filename="<memory>", include_code_pages=True
    ):
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes or bytearray")
        self.data = bytes(data)
        self.filename = filename
        self.file_size = len(self.data)
        self.format = "unknown"
        self.endian = None
        self.is_64 = None
        self.include_code_pages = include_code_pages
        self.fat = None
        self.slices = []
        self.claims = []
        self.issues = []
        self.intervals = []
        self.overlaps = []
        self.coverage = {}
        self.accounting = {}
        self._sequence = 0
        self._parse()
        self._finalize()

    def __repr__(self):
        return "<MachOLedger filename=%r format=%s slices=%d bytes=%d>" % (
            self.filename,
            self.format,
            len(self.slices),
            self.file_size,
        )

    @property
    def complete(self):
        return not self.issues

    def _record_issue(self, code, message, slice_ledger=None, claim=None, **details):
        issue = {"code": code, "message": message}
        if claim is not None:
            issue["claim_id"] = claim.claim_id
            if slice_ledger is None and claim.slice_index is not None:
                slice_ledger = self.slices[claim.slice_index]
        if slice_ledger is not None:
            issue["slice_index"] = slice_ledger.index
        issue.update(details)
        self.issues.append(issue)
        if slice_ledger is not None:
            slice_ledger.issues.append(issue)
        if claim is not None:
            claim.issues.append(issue)
        return issue

    def _add_claim(
        self,
        source,
        kind,
        category,
        slice_ledger=None,
        role=_OWNER,
        priority=None,
        reported_slice_start=None,
        reported_slice_size=None,
        file_start=None,
        file_end=None,
        attributes=None,
        out_of_bounds_code=None,
        out_of_bounds_message=None,
    ):
        reported_file_start = None
        reported_file_end = None
        reported_slice_end = None
        slice_start = None
        slice_end = None
        actual_start = 0
        actual_end = 0
        out_of_bounds = False

        if slice_ledger is not None and reported_slice_start is not None:
            reported_slice_end = reported_slice_start + reported_slice_size
            reported_file_start = slice_ledger.file_offset + reported_slice_start
            reported_file_end = slice_ledger.file_offset + reported_slice_end
            bounded_start = min(max(reported_slice_start, 0), slice_ledger.actual_size)
            bounded_end = min(
                max(reported_slice_end, bounded_start), slice_ledger.actual_size
            )
            slice_start = bounded_start
            slice_end = bounded_end
            actual_start = slice_ledger.file_offset + bounded_start
            actual_end = slice_ledger.file_offset + bounded_end
            out_of_bounds = (
                reported_slice_start < 0
                or reported_slice_size < 0
                or reported_slice_end > slice_ledger.actual_size
            )
        else:
            reported_file_start = file_start
            reported_file_end = file_end
            if file_start is not None and file_end is not None:
                actual_start = min(max(file_start, 0), self.file_size)
                actual_end = min(max(file_end, actual_start), self.file_size)
                out_of_bounds = file_start < 0 or file_end < file_start
                out_of_bounds = out_of_bounds or file_end > self.file_size

        if priority is None:
            priority = CATEGORY_PRIORITY.get(category, 0)
        sequence = self._sequence
        self._sequence += 1
        prefix = "fat" if slice_ledger is None else "s%d" % slice_ledger.index
        claim_id = "%s:%s:%04d" % (prefix, kind, sequence)
        claim = _Claim(
            claim_id,
            sequence,
            None if slice_ledger is None else slice_ledger.index,
            source,
            kind,
            category,
            role,
            priority,
            reported_file_start,
            reported_file_end,
            reported_slice_start,
            reported_slice_end,
            actual_start,
            actual_end,
            slice_start,
            slice_end,
            attributes,
        )
        self.claims.append(claim)
        if slice_ledger is not None:
            slice_ledger.claims.append(claim)
            if role == _COVERAGE and kind == "code-page-candidate":
                slice_ledger.code_page_claims.append(claim)

        if out_of_bounds:
            code = out_of_bounds_code or "range-outside-slice"
            message = out_of_bounds_message or (
                "declared range extends outside the available slice"
            )
            self._record_issue(
                code,
                message,
                slice_ledger=slice_ledger,
                claim=claim,
                reported_file_start=reported_file_start,
                reported_file_end=reported_file_end,
                reported_slice_start=reported_slice_start,
                reported_slice_end=reported_slice_end,
                actual_file_start=actual_start,
                actual_file_end=actual_end,
                actual_slice_start=slice_start,
                actual_slice_end=slice_end,
            )
        return claim

    def _u32(self, offset, endian=None):
        if offset < 0 or offset + 4 > self.file_size:
            return None
        return struct.unpack_from((endian or self.endian) + "I", self.data, offset)[0]

    def _u64(self, offset, endian=None):
        if offset < 0 or offset + 8 > self.file_size:
            return None
        return struct.unpack_from((endian or self.endian) + "Q", self.data, offset)[0]

    def _parse(self):
        if self.file_size < 4:
            self._record_issue(
                "truncated-file", "file is too short to contain any Mach-O magic"
            )
            return
        magic_be = struct.unpack_from(">I", self.data, 0)[0]
        if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
            self._parse_fat(">", magic_be == FAT_MAGIC_64)
        elif magic_be in (FAT_CIGAM, FAT_CIGAM_64):
            self._parse_fat("<", magic_be == FAT_CIGAM_64)
        elif magic_be in (MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64):
            self.format = "thin"
            self.endian = ">" if magic_be in (MH_MAGIC, MH_MAGIC_64) else "<"
            self.is_64 = magic_be in (MH_MAGIC_64, MH_CIGAM_64)
            self._parse_slice(0, 0, self.file_size, None, None)
        else:
            self._record_issue(
                "unknown-macho-magic",
                "input does not start with a known Mach-O or FAT magic",
                magic=magic_be,
            )

    def _parse_fat(self, endian, is_64):
        self.format = "fat64" if is_64 else "fat"
        self.endian = endian
        self.is_64 = is_64
        if self.file_size < 8:
            self._record_issue(
                "truncated-fat-header", "FAT header is shorter than 8 bytes"
            )
            self._add_claim(
                "FAT header",
                "fat-header",
                "fat-metadata",
                file_start=0,
                file_end=min(self.file_size, 8),
            )
            return

        magic = struct.unpack_from(endian + "I", self.data, 0)[0]
        nfat_arch = struct.unpack_from(endian + "I", self.data, 4)[0]
        self.fat = {
            "magic": magic,
            "magic_name": (
                "FAT_MAGIC_64" if is_64 else "FAT_MAGIC"
            ),
            "endian": "big" if endian == ">" else "little",
            "nfat_arch": nfat_arch,
            "architectures": [],
        }
        header_claim = self._add_claim(
            "FAT header",
            "fat-header",
            "fat-metadata",
            file_start=0,
            file_end=8,
        )
        entry_size = 32 if is_64 else 20
        table_reported_end = 8 + nfat_arch * entry_size
        available_entries = min(nfat_arch, max(0, (self.file_size - 8) // entry_size))
        if table_reported_end > self.file_size:
            self._record_issue(
                "fat-arch-table-truncated",
                "FAT architecture table extends beyond the file",
                claim=header_claim,
                declared_entries=nfat_arch,
                available_entries=available_entries,
                entry_size=entry_size,
                table_reported_end=table_reported_end,
                file_size=self.file_size,
            )

        partial_start = 8 + available_entries * entry_size
        if partial_start < min(table_reported_end, self.file_size):
            self._add_claim(
                "FAT architecture table tail",
                "fat-arch-table-tail",
                "fat-metadata",
                file_start=partial_start,
                file_end=min(table_reported_end, self.file_size),
            )

        arch_ranges = []
        for index in range(available_entries):
            offset = 8 + index * entry_size
            if is_64:
                values = struct.unpack_from(endian + "iiQQII", self.data, offset)
                cputype, cpusubtype, slice_offset, slice_size, align, reserved = values
            else:
                values = struct.unpack_from(endian + "iiIII", self.data, offset)
                cputype, cpusubtype, slice_offset, slice_size, align = values
                reserved = None
            self._add_claim(
                "FAT architecture %d" % index,
                "fat-arch",
                "fat-metadata",
                file_start=offset,
                file_end=offset + entry_size,
                attributes={
                    "architecture_index": index,
                    "cputype": cputype,
                    "cpusubtype": cpusubtype,
                    "slice_offset": slice_offset,
                    "slice_size": slice_size,
                    "align": align,
                    "reserved": reserved,
                },
            )
            arch = {
                "index": index,
                "cputype": cputype,
                "cpusubtype": cpusubtype,
                "offset": slice_offset,
                "size": slice_size,
                "align": align,
                "reserved": reserved,
            }
            self.fat["architectures"].append(arch)
            arch_ranges.append((slice_offset, slice_offset + slice_size, index))
            if slice_size == 0:
                self._record_issue(
                    "empty-fat-slice",
                    "FAT architecture declares an empty slice",
                    architecture_index=index,
                )
            if slice_offset < table_reported_end and slice_size > 0:
                self._record_issue(
                    "fat-slice-overlaps-metadata",
                    "FAT slice starts inside the FAT header or architecture table",
                    architecture_index=index,
                    slice_offset=slice_offset,
                    metadata_end=table_reported_end,
                )
            self._parse_slice(
                index,
                slice_offset,
                slice_size,
                cputype,
                cpusubtype,
            )

        arch_ranges.sort()
        previous_end = None
        previous_index = None
        for start, end, index in arch_ranges:
            if previous_end is not None and start < previous_end:
                self._record_issue(
                    "overlapping-fat-slices",
                    "FAT architecture slices overlap",
                    left_architecture=previous_index,
                    right_architecture=index,
                    overlap_start=start,
                    overlap_end=min(previous_end, end),
                )
            if previous_end is None or end > previous_end:
                previous_end = end
                previous_index = index

    def _parse_slice(self, index, file_offset, reported_size, cputype, cpusubtype):
        slice_ledger = _Slice(
            index, file_offset, reported_size, cputype, cpusubtype
        )
        self.slices.append(slice_ledger)
        available = max(0, min(reported_size, self.file_size - file_offset))
        slice_ledger.actual_size = available
        if file_offset < 0 or file_offset + reported_size > self.file_size:
            self._record_issue(
                "slice-out-of-file",
                "declared slice extends beyond the complete file",
                slice_ledger=slice_ledger,
                file_offset=file_offset,
                reported_size=reported_size,
                available_size=available,
            )
        if available < 4:
            self._record_issue(
                "truncated-slice",
                "slice is too short to contain a Mach-O magic",
                slice_ledger=slice_ledger,
            )
            return

        magic_be = struct.unpack_from(">I", self.data, file_offset)[0]
        if magic_be in (MH_MAGIC, MH_MAGIC_64):
            endian = ">"
            is_64 = magic_be == MH_MAGIC_64
        elif magic_be in (MH_CIGAM, MH_CIGAM_64):
            endian = "<"
            is_64 = magic_be == MH_CIGAM_64
        else:
            self._record_issue(
                "unknown-macho-magic",
                "slice does not start with a known Mach-O magic",
                slice_ledger=slice_ledger,
                magic=magic_be,
            )
            return

        slice_ledger.endian = "big" if endian == ">" else "little"
        slice_ledger.format = "macho64" if is_64 else "macho32"
        header_size = 32 if is_64 else 28
        header_actual = min(header_size, available)
        header_claim = self._add_claim(
            "Mach-O header",
            "mach-header",
            "mach-header",
            slice_ledger=slice_ledger,
            reported_slice_start=0,
            reported_slice_size=header_size,
            out_of_bounds_code="truncated-mach-header",
            out_of_bounds_message="Mach-O header extends outside the slice",
        )
        if header_actual < 28:
            return

        if header_actual < header_size:
            fmt = endian + "IiiIIII"
        else:
            fmt = endian + ("IiiIIII" if not is_64 else "IiiIIIII")
        values = struct.unpack_from(fmt, self.data, file_offset)
        if is_64 and header_actual >= header_size:
            (
                magic,
                cputype,
                cpusubtype,
                filetype,
                ncmds,
                sizeofcmds,
                flags,
                reserved,
            ) = values
        else:
            magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = values
            reserved = None
        slice_ledger.cputype = cputype
        slice_ledger.cpusubtype = cpusubtype
        slice_ledger.header = {
            "magic": magic,
            "cputype": cputype,
            "cpusubtype": cpusubtype,
            "filetype": filetype,
            "ncmds": ncmds,
            "sizeofcmds": sizeofcmds,
            "flags": flags,
            "reserved": reserved,
            "header_size": header_size,
            "load_command_region_slice_start": header_size,
            "load_command_region_slice_end": header_size + sizeofcmds,
        }
        self._parse_load_commands(
            slice_ledger, endian, is_64, header_size, ncmds, sizeofcmds
        )

    def _parse_load_commands(
        self, slice_ledger, endian, is_64, header_size, ncmds, sizeofcmds
    ):
        actual_size = slice_ledger.actual_size
        declared_end = header_size + sizeofcmds
        actual_end = min(declared_end, actual_size)
        if declared_end > actual_size:
            self._record_issue(
                "load-command-region-truncated",
                "sizeofcmds extends outside the slice",
                slice_ledger=slice_ledger,
                declared_end=declared_end,
                actual_end=actual_size,
            )

        cursor = header_size
        parsed = 0
        while parsed < ncmds:
            absolute = slice_ledger.file_offset + cursor
            if cursor + 8 > actual_end:
                claim = None
                if cursor < actual_end:
                    claim = self._add_claim(
                        "truncated load command %d" % parsed,
                        "load-command",
                        "load-command",
                        slice_ledger=slice_ledger,
                        reported_slice_start=cursor,
                        reported_slice_size=actual_end - cursor,
                    )
                self._record_issue(
                    "truncated-load-command-header",
                    "load command header is missing or truncated",
                    slice_ledger=slice_ledger,
                    claim=claim,
                    command_index=parsed,
                    slice_offset=cursor,
                    available_size=max(0, actual_end - cursor),
                )
                break

            cmd, cmdsize = struct.unpack_from(endian + "II", self.data, absolute)
            if cmdsize < 8:
                claim = None
                if cursor < actual_end:
                    claim = self._add_claim(
                        "%s (invalid)" % LC_NAMES.get(cmd, "cmd 0x%x" % cmd),
                        "load-command",
                        "load-command",
                        slice_ledger=slice_ledger,
                        reported_slice_start=cursor,
                        reported_slice_size=actual_end - cursor,
                    )
                self._record_issue(
                    "invalid-command-size",
                    "load command cmdsize is smaller than load_command",
                    slice_ledger=slice_ledger,
                    claim=claim,
                    command_index=parsed,
                    cmd=cmd,
                    cmdsize=cmdsize,
                    slice_offset=cursor,
                )
                break

            command_slice_end = cursor + cmdsize
            actual_command_end = min(command_slice_end, actual_size)
            complete = command_slice_end <= actual_end
            name = LC_NAMES.get(cmd, "cmd 0x%x" % cmd)
            claim = self._add_claim(
                name,
                "load-command",
                "load-command",
                slice_ledger=slice_ledger,
                reported_slice_start=cursor,
                reported_slice_size=cmdsize,
                out_of_bounds_code="load-command-truncated",
                out_of_bounds_message="load command payload extends outside the slice",
                attributes={"command_index": parsed, "cmd": cmd, "name": name},
            )
            if command_slice_end > declared_end:
                complete = False
                self._record_issue(
                    "load-command-exceeds-sizeofcmds",
                    "load command extends beyond the declared sizeofcmds",
                    slice_ledger=slice_ledger,
                    claim=claim,
                    command_index=parsed,
                    cmd=cmd,
                    cmdsize=cmdsize,
                    declared_end=declared_end,
                )

            command_info = {
                "index": parsed,
                "cmd": cmd,
                "name": name,
                "cmdsize": cmdsize,
                "slice_start": cursor,
                "slice_end": cursor + min(cmdsize, max(0, actual_size - cursor)),
                "file_start": slice_ledger.file_offset + cursor,
                "file_end": slice_ledger.file_offset + actual_command_end,
                "complete": complete and not claim.issues,
                "incomplete": not (complete and not claim.issues),
                "claim_id": claim.claim_id,
                "fields": {},
            }
            self._parse_command_fields(
                slice_ledger,
                endian,
                is_64,
                cmd,
                cursor,
                cmdsize,
                actual_command_end,
                parsed,
                command_info,
                claim,
            )
            command_data_claims = [
                item
                for item in slice_ledger.claims
                if item is not claim
                and item.attributes.get("command_index") == parsed
            ]
            command_info["data_claim_ids"] = [
                item.claim_id for item in command_data_claims
            ]
            if any(not item.complete for item in command_data_claims):
                self._record_issue(
                    "command-data-range-incomplete",
                    "command declares data that is not completely available",
                    slice_ledger=slice_ledger,
                    claim=claim,
                    command_index=parsed,
                    cmd=cmd,
                    command_name=name,
                )
            command_info["complete"] = complete and not claim.issues
            command_info["incomplete"] = not command_info["complete"]
            slice_ledger.commands.append(command_info)
            parsed += 1
            cursor = command_slice_end
            if cursor >= actual_size:
                if parsed < ncmds:
                    self._record_issue(
                        "missing-load-commands",
                        "ncmds declares more commands than fit in the slice",
                        slice_ledger=slice_ledger,
                        command_index=parsed,
                        parsed_commands=parsed,
                        declared_commands=ncmds,
                    )
                break

        if cursor < actual_end:
            trailing_claim = self._add_claim(
                "unparsed load-command area",
                "load-command",
                "load-command",
                slice_ledger=slice_ledger,
                reported_slice_start=cursor,
                reported_slice_size=actual_end - cursor,
            )
            self._record_issue(
                "load-command-area-mismatch",
                "parsed commands do not consume all of sizeofcmds",
                slice_ledger=slice_ledger,
                claim=trailing_claim,
                parsed_commands=parsed,
                declared_commands=ncmds,
                remaining_start=cursor,
                remaining_end=actual_end,
            )
        elif cursor > declared_end:
            self._record_issue(
                "load-command-area-overrun",
                "parsed commands extend beyond sizeofcmds",
                slice_ledger=slice_ledger,
                parsed_commands=parsed,
                declared_commands=ncmds,
                cursor=cursor,
                declared_end=declared_end,
            )

    def _parse_command_fields(
        self,
        slice_ledger,
        endian,
        is_64,
        cmd,
        cmd_slice_start,
        cmdsize,
        actual_command_end,
        command_index,
        command_info,
        claim,
    ):
        payload_start = cmd_slice_start + 8
        payload = command_info["fields"]

        def has(offset, size):
            return offset >= payload_start and offset + size <= actual_command_end

        def u32(offset):
            return self._u32(slice_ledger.file_offset + offset, endian)

        def u64(offset):
            return self._u64(slice_ledger.file_offset + offset, endian)

        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            segment_size = 64 if cmd == LC_SEGMENT_64 else 48
            section_size = 80 if cmd == LC_SEGMENT_64 else 68
            if not has(payload_start, segment_size):
                self._record_issue(
                    "truncated-segment-command",
                    "segment command is too short for its fixed fields",
                    slice_ledger=slice_ledger,
                    claim=claim,
                    command_index=command_index,
                )
                return
            segname = self.data[
                slice_ledger.file_offset + payload_start : slice_ledger.file_offset
                + payload_start
                + 16
            ].rstrip(b"\x00").decode("latin-1")
            if cmd == LC_SEGMENT_64:
                vmaddr = u64(payload_start + 16)
                vmsize = u64(payload_start + 24)
                fileoff = u64(payload_start + 32)
                filesize = u64(payload_start + 40)
                nsects = u32(payload_start + 56)
            else:
                vmaddr = u32(payload_start + 16)
                vmsize = u32(payload_start + 20)
                fileoff = u32(payload_start + 24)
                filesize = u32(payload_start + 28)
                nsects = u32(payload_start + 40)
            payload.update(
                {
                    "segname": segname,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "nsects": nsects,
                }
            )
            if filesize:
                segment_claim = self._add_claim(
                    "%s segment" % segname,
                    "segment",
                    "segment",
                    slice_ledger=slice_ledger,
                    reported_slice_start=fileoff,
                    reported_slice_size=filesize,
                    out_of_bounds_code="segment-range-outside-slice",
                    out_of_bounds_message="segment file range extends outside the slice",
                    attributes={
                        "segname": segname,
                        "vmaddr": vmaddr,
                        "vmsize": vmsize,
                        "fileoff": fileoff,
                        "filesize": filesize,
                        "nsects": nsects,
                        "command_index": command_index,
                    },
                )
                command_info["segment_claim_id"] = segment_claim.claim_id

            available_sections = 0
            if nsects:
                section_table_start = payload_start + segment_size
                available_sections = max(
                    0, (actual_command_end - section_table_start) // section_size
                )
                if available_sections < nsects:
                    self._record_issue(
                        "truncated-segment-section-table",
                        "segment command declares more sections than are present",
                        slice_ledger=slice_ledger,
                        claim=claim,
                        command_index=command_index,
                        declared_sections=nsects,
                        available_sections=available_sections,
                    )
            for section_index in range(min(nsects or 0, available_sections)):
                section_start = payload_start + segment_size + section_index * section_size
                sectname = self.data[
                    slice_ledger.file_offset
                    + section_start : slice_ledger.file_offset
                    + section_start
                    + 16
                ].rstrip(b"\x00").decode("latin-1")
                section_segname = self.data[
                    slice_ledger.file_offset
                    + section_start
                    + 16 : slice_ledger.file_offset
                    + section_start
                    + 32
                ].rstrip(b"\x00").decode("latin-1")
                if cmd == LC_SEGMENT_64:
                    addr = u64(section_start + 32)
                    size = u64(section_start + 40)
                    offset = u32(section_start + 48)
                    flags = u32(section_start + 64)
                else:
                    addr = u32(section_start + 32)
                    size = u32(section_start + 36)
                    offset = u32(section_start + 40)
                    flags = u32(section_start + 56)
                section_type = (flags or 0) & 0xFF
                if size and section_type not in _ZERO_FILL_SECTION_TYPES:
                    self._add_claim(
                        "%s,%s section" % (section_segname, sectname),
                        "section",
                        "segment",
                        slice_ledger=slice_ledger,
                        role=_EVIDENCE,
                        reported_slice_start=offset,
                        reported_slice_size=size,
                        out_of_bounds_code="section-range-outside-slice",
                        out_of_bounds_message="section file range extends outside the slice",
                        attributes={
                            "sectname": sectname,
                            "segname": section_segname,
                            "addr": addr,
                            "size": size,
                            "offset": offset,
                            "flags": flags,
                            "section_index": section_index,
                            "command_index": command_index,
                        },
                    )
            return

        if cmd == LC_SYMTAB:
            if not has(payload_start, 16):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                endian + "IIII", self.data, slice_ledger.file_offset + payload_start
            )
            nlist_size = 16 if is_64 else 12
            payload.update(
                {
                    "symoff": symoff,
                    "nsyms": nsyms,
                    "stroff": stroff,
                    "strsize": strsize,
                }
            )
            self._add_linkedit_range(
                slice_ledger,
                "LC_SYMTAB symbol table",
                symoff,
                nsyms * nlist_size,
                command_index,
                command_info["name"],
            )
            self._add_linkedit_range(
                slice_ledger,
                "LC_SYMTAB string table",
                stroff,
                strsize,
                command_index,
                command_info["name"],
            )
            return

        if cmd == LC_DYSYMTAB:
            fields = (
                "ilocalsym",
                "nlocalsym",
                "iextdefsym",
                "nextdefsym",
                "iundefsym",
                "nundefsym",
                "tocoff",
                "ntoc",
                "modtaboff",
                "nmodtab",
                "extrefsymoff",
                "nextrefsyms",
                "indirectsymoff",
                "nindirectsyms",
                "extreloff",
                "nextrel",
                "locreloff",
                "nlocrel",
            )
            if not has(payload_start, len(fields) * 4):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            values = struct.unpack_from(
                endian + "I" * len(fields),
                self.data,
                slice_ledger.file_offset + payload_start,
            )
            values = dict(zip(fields, values))
            payload.update(values)
            module_size = 56 if is_64 else 52
            extras = (
                ("tocoff", "ntoc", 8, "table of contents"),
                ("modtaboff", "nmodtab", module_size, "module table"),
                ("extrefsymoff", "nextrefsyms", 4, "external references"),
                ("indirectsymoff", "nindirectsyms", 4, "indirect symbols"),
                ("extreloff", "nextrel", 8, "external relocations"),
                ("locreloff", "nlocrel", 8, "local relocations"),
            )
            for offset_field, count_field, item_size, label in extras:
                self._add_linkedit_range(
                    slice_ledger,
                    "LC_DYSYMTAB %s" % label,
                    values[offset_field],
                    values[count_field] * item_size,
                    command_index,
                    command_info["name"],
                )
            return

        if cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            names = (
                "rebase",
                "bind",
                "weak_bind",
                "lazy_bind",
                "export",
            )
            if not has(payload_start, 40):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            values = struct.unpack_from(
                endian + "I" * 10,
                self.data,
                slice_ledger.file_offset + payload_start,
            )
            for index, name in enumerate(names):
                offset = values[index * 2]
                size = values[index * 2 + 1]
                payload["%s_off" % name] = offset
                payload["%s_size" % name] = size
                self._add_linkedit_range(
                    slice_ledger,
                    "%s %s" % (command_info["name"], name),
                    offset,
                    size,
                    command_index,
                    command_info["name"],
                )
            return

        if cmd in (
            LC_CODE_SIGNATURE,
            LC_CODE_SEGMENT_SPLIT_INFO,
            LC_FUNCTION_STARTS,
            LC_DATA_IN_CODE,
            LC_DYLIB_CODE_SIGN_DRS,
            LC_LINKER_OPTIMIZATION_HINT,
            LC_DYLD_EXPORTS_TRIE,
            LC_DYLD_CHAINED_FIXUPS,
        ):
            if not has(payload_start, 8):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            dataoff, datasize = struct.unpack_from(
                endian + "II", self.data, slice_ledger.file_offset + payload_start
            )
            payload.update({"dataoff": dataoff, "datasize": datasize})
            if cmd == LC_CODE_SIGNATURE:
                self._add_code_signature(
                    slice_ledger,
                    dataoff,
                    datasize,
                    command_index,
                    command_info["name"],
                    claim,
                    command_info,
                )
            else:
                self._add_linkedit_range(
                    slice_ledger,
                    command_info["name"],
                    dataoff,
                    datasize,
                    command_index,
                    command_info["name"],
                )
            return

        if cmd == LC_SYMSEG:
            if not has(payload_start, 8):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            offset, size = struct.unpack_from(
                endian + "II", self.data, slice_ledger.file_offset + payload_start
            )
            payload.update({"offset": offset, "size": size})
            self._add_linkedit_range(
                slice_ledger,
                "LC_SYMSEG",
                offset,
                size,
                command_index,
                command_info["name"],
            )
            return

        if cmd == LC_TWOLEVEL_HINTS:
            if not has(payload_start, 8):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            offset, nhints = struct.unpack_from(
                endian + "II", self.data, slice_ledger.file_offset + payload_start
            )
            payload.update({"offset": offset, "nhints": nhints})
            self._add_linkedit_range(
                slice_ledger,
                "LC_TWOLEVEL_HINTS",
                offset,
                nhints * 4,
                command_index,
                command_info["name"],
            )
            return

        if cmd == LC_NOTE:
            if not has(payload_start, 32):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            owner = self.data[
                slice_ledger.file_offset + payload_start : slice_ledger.file_offset
                + payload_start
                + 16
            ].rstrip(b"\x00").decode("latin-1")
            offset = u64(payload_start + 16)
            size = u64(payload_start + 24)
            payload.update({"data_owner": owner, "offset": offset, "size": size})
            self._add_linkedit_range(
                slice_ledger,
                "LC_NOTE %s" % owner,
                offset,
                size,
                command_index,
                command_info["name"],
            )
            return

        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            required = 16 if cmd == LC_ENCRYPTION_INFO_64 else 12
            if not has(payload_start, required):
                return self._short_command(slice_ledger, claim, command_index, cmd)
            cryptoff, cryptsize, cryptid = struct.unpack_from(
                endian + "III", self.data, slice_ledger.file_offset + payload_start
            )
            payload.update(
                {"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid}
            )
            if cryptsize:
                self._add_claim(
                    "%s encrypted range" % command_info["name"],
                    "encrypted-range",
                    "segment",
                    slice_ledger=slice_ledger,
                    reported_slice_start=cryptoff,
                    reported_slice_size=cryptsize,
                    out_of_bounds_code="encrypted-range-outside-slice",
                    out_of_bounds_message="encrypted range extends outside the slice",
                    attributes={
                        "cryptoff": cryptoff,
                        "cryptsize": cryptsize,
                        "cryptid": cryptid,
                        "command_index": command_index,
                    },
                )
            return

    def _short_command(self, slice_ledger, claim, command_index, cmd):
        self._record_issue(
            "short-command-payload",
            "load command payload is shorter than its fixed fields",
            slice_ledger=slice_ledger,
            claim=claim,
            command_index=command_index,
            cmd=cmd,
            command_name=LC_NAMES.get(cmd, str(cmd)),
        )

    def _add_linkedit_range(
        self, slice_ledger, source, dataoff, datasize, command_index, command_name
    ):
        if dataoff is None or datasize is None or datasize == 0:
            return None
        return self._add_claim(
            source,
            "linkedit-data",
            "linkedit-data",
            slice_ledger=slice_ledger,
            reported_slice_start=dataoff,
            reported_slice_size=datasize,
            out_of_bounds_code="linkedit-data-range-outside-slice",
            out_of_bounds_message="link edit data range extends outside the slice",
            attributes={
                "command": command_name,
                "command_index": command_index,
                "dataoff": dataoff,
                "datasize": datasize,
            },
        )

    def _add_code_signature(
        self,
        slice_ledger,
        dataoff,
        datasize,
        command_index,
        command_name,
        command_claim,
        command_info,
    ):
        signature = self._add_claim(
            command_name,
            "code-signature",
            "signature-container",
            slice_ledger=slice_ledger,
            reported_slice_start=dataoff,
            reported_slice_size=datasize,
            out_of_bounds_code="code-signature-range-outside-slice",
            out_of_bounds_message=(
                "LC_CODE_SIGNATURE data range extends outside the slice"
            ),
            attributes={
                "command": command_name,
                "command_index": command_index,
                "dataoff": dataoff,
                "datasize": datasize,
                "is_system_trust_authentication": False,
            },
        )
        command_info["signature_claim_id"] = signature.claim_id
        signature_info = {
            "claim_id": signature.claim_id,
            "command_index": command_index,
            "dataoff": dataoff,
            "datasize": datasize,
            "complete": signature.complete,
            "incomplete": not signature.complete,
            "code_directories": [],
            "blobs": [],
        }
        slice_ledger.code_signatures.append(signature_info)
        if datasize == 0:
            self._record_issue(
                "empty-code-signature",
                "LC_CODE_SIGNATURE declares an empty signature container",
                slice_ledger=slice_ledger,
                claim=signature,
            )
            signature_info["complete"] = False
            signature_info["incomplete"] = True
            return
        self._parse_signature_container(
            slice_ledger, signature, signature_info
        )
        signature_info["complete"] = signature.complete
        signature_info["incomplete"] = not signature.complete
        for code_directory in signature_info["code_directories"]:
            code_directory["complete"] = signature.complete
            code_directory["incomplete"] = not signature.complete

    def _parse_signature_container(
        self, slice_ledger, signature, signature_info
    ):
        if signature.size < 12:
            self._record_issue(
                "truncated-code-signature-superblob",
                "code signature container is shorter than a SuperBlob header",
                slice_ledger=slice_ledger,
                claim=signature,
                actual_size=signature.size,
            )
            return

        base = signature.file_start
        magic = struct.unpack_from(">I", self.data, base)[0]
        if magic == CSMAGIC_CODEDIRECTORY:
            self._parse_code_directory(
                slice_ledger,
                signature,
                signature_info,
                base,
                signature.file_end,
                CSSLOT_CODEDIRECTORY,
                0,
            )
            return
        if magic not in (CSMAGIC_EMBEDDED_SIGNATURE, CSMAGIC_DETACHED_SIGNATURE):
            self._record_issue(
                "unknown-code-signature-magic",
                "signature container does not start with a SuperBlob magic",
                slice_ledger=slice_ledger,
                claim=signature,
                magic=magic,
            )
            return

        length, count = struct.unpack_from(">II", self.data, base + 4)
        declared_end = base + length
        super_end = min(declared_end, signature.file_end)
        if length < 12:
            self._record_issue(
                "invalid-code-signature-superblob-length",
                "SuperBlob length is smaller than its fixed header",
                slice_ledger=slice_ledger,
                claim=signature,
                superblob_length=length,
            )
            super_end = base + 12
        if declared_end > signature.file_end:
            self._record_issue(
                "truncated-code-signature-superblob",
                "SuperBlob length extends outside the signature container",
                slice_ledger=slice_ledger,
                claim=signature,
                superblob_length=length,
                actual_size=signature.size,
            )
        super_claim = self._add_claim(
            "code signature SuperBlob",
            "signature-superblob",
            "signature-container",
            slice_ledger=slice_ledger,
            role=_EVIDENCE,
            file_start=base,
            file_end=super_end,
            attributes={
                "magic": magic,
                "length": length,
                "count": count,
                "parent_claim_id": signature.claim_id,
            },
        )
        if length < 12:
            return

        available_entries = max(0, (super_end - (base + 12)) // 8)
        entries = min(count, available_entries)
        if entries < count:
            self._record_issue(
                "truncated-code-signature-index",
                "SuperBlob index declares more entries than are present",
                slice_ledger=slice_ledger,
                claim=signature,
                declared_entries=count,
                available_entries=entries,
            )
        seen_code_directories = set()
        for index in range(entries):
            entry_offset = base + 12 + index * 8
            slot_type, blob_offset = struct.unpack_from(">II", self.data, entry_offset)
            blob_start = base + blob_offset
            if blob_start + 8 > super_end:
                self._record_issue(
                    "code-signature-blob-outside-container",
                    "SuperBlob index points outside the signature container",
                    slice_ledger=slice_ledger,
                    claim=signature,
                    blob_index=index,
                    slot_type=slot_type,
                    blob_offset=blob_offset,
                )
                continue
            blob_magic, blob_length = struct.unpack_from(">II", self.data, blob_start)
            blob_declared_end = blob_start + blob_length
            blob_end = min(blob_declared_end, super_end)
            if blob_length < 8:
                self._record_issue(
                    "invalid-code-signature-blob-length",
                    "signature blob length is smaller than its header",
                    slice_ledger=slice_ledger,
                    claim=signature,
                    blob_index=index,
                    slot_type=slot_type,
                    blob_length=blob_length,
                )
                blob_end = min(blob_start + 8, super_end)
            elif blob_declared_end > super_end:
                self._record_issue(
                    "truncated-code-signature-blob",
                    "signature blob extends outside the SuperBlob",
                    slice_ledger=slice_ledger,
                    claim=signature,
                    blob_index=index,
                    slot_type=slot_type,
                    blob_length=blob_length,
                    available_size=super_end - blob_start,
                )
            blob_name = SLOT_NAMES.get(slot_type, "slot-0x%x" % slot_type)
            blob_info = {
                "index": index,
                "slot_type": slot_type,
                "slot_name": blob_name,
                "offset_in_container": blob_offset,
                "blob_start": blob_start,
                "blob_end": blob_end,
                "magic": blob_magic,
                "length": blob_length,
                "complete": blob_length >= 8 and blob_declared_end <= super_end,
            }
            signature_info["blobs"].append(blob_info)
            self._add_claim(
                blob_name,
                "signature-blob",
                "signature-container",
                slice_ledger=slice_ledger,
                role=_EVIDENCE,
                file_start=blob_start,
                file_end=blob_end,
                attributes={
                    "blob_index": index,
                    "slot_type": slot_type,
                    "slot_name": blob_name,
                    "magic": blob_magic,
                    "length": blob_length,
                    "parent_claim_id": signature.claim_id,
                },
            )
            if blob_magic == CSMAGIC_CODEDIRECTORY:
                key = (blob_start, blob_end)
                if key in seen_code_directories:
                    continue
                seen_code_directories.add(key)
                self._parse_code_directory(
                    slice_ledger,
                    signature,
                    signature_info,
                    blob_start,
                    blob_end,
                    slot_type,
                    index,
                )

    def _parse_code_directory(
        self,
        slice_ledger,
        signature,
        signature_info,
        blob_start,
        blob_end,
        slot_type,
        blob_index,
    ):
        available = blob_end - blob_start
        if available < 44:
            self._record_issue(
                "truncated-code-directory",
                "CodeDirectory is shorter than its fixed header",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                available_size=available,
            )
            return
        (
            magic,
            length,
            version,
            flags,
            hash_offset,
            ident_offset,
            special_slots,
            code_slots,
            code_limit,
            hash_size,
            hash_type,
            platform,
            page_size_log2,
            spare2,
        ) = struct.unpack_from(">IIIIIIIIIBBBBI", self.data, blob_start)
        del spare2
        cd_declared_end = blob_start + length
        cd_end = min(cd_declared_end, blob_end)
        if length < 44:
            self._record_issue(
                "invalid-code-directory-length",
                "CodeDirectory length is smaller than its fixed header",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                length=length,
            )
        if cd_declared_end > blob_end:
            self._record_issue(
                "truncated-code-directory",
                "CodeDirectory length extends outside its signature blob",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                length=length,
                available_size=available,
            )

        effective_code_limit = code_limit
        if version >= 0x20300 and code_limit == 0xFFFFFFFF:
            if cd_end >= blob_start + 64:
                effective_code_limit = struct.unpack_from(">Q", self.data, blob_start + 56)[0]
            else:
                self._record_issue(
                    "truncated-code-limit64",
                    "CodeDirectory declares codeLimit64 but the field is truncated",
                    slice_ledger=slice_ledger,
                    claim=signature,
                    blob_index=blob_index,
                )

        if page_size_log2 > 31:
            self._record_issue(
                "unsupported-code-directory-page-size",
                "CodeDirectory page-size exponent is too large",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                page_size_log2=page_size_log2,
            )
            page_size = None
            expected_slots = None
        elif page_size_log2 == 0:
            page_size = max(1, effective_code_limit)
            expected_slots = 1 if effective_code_limit else 0
        else:
            page_size = 1 << page_size_log2
            expected_slots = (
                (effective_code_limit + page_size - 1) // page_size
                if effective_code_limit
                else 0
            )

        if effective_code_limit > slice_ledger.actual_size:
            self._record_issue(
                "code-limit-outside-slice",
                "CodeDirectory codeLimit extends outside the slice",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                code_limit=effective_code_limit,
                slice_size=slice_ledger.actual_size,
            )
        if effective_code_limit > (signature.slice_start or 0):
            self._record_issue(
                "code-limit-overlaps-signature",
                "CodeDirectory codeLimit reaches into the signature container",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                code_limit=effective_code_limit,
                signature_slice_start=signature.slice_start,
            )
        if expected_slots is not None and code_slots != expected_slots:
            self._record_issue(
                "code-slot-count-mismatch",
                "CodeDirectory code slot count does not match codeLimit",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                code_slots=code_slots,
                expected_slots=expected_slots,
                code_limit=effective_code_limit,
                page_size=page_size,
            )

        hash_table_start = blob_start + hash_offset
        declared_hash_end = hash_table_start + code_slots * hash_size
        if hash_size == 0 and code_slots:
            self._record_issue(
                "zero-code-hash-size",
                "CodeDirectory has code slots but a zero hash size",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
            )
        if declared_hash_end > cd_end:
            self._record_issue(
                "code-page-hash-table-truncated",
                "CodeDirectory code hash table extends outside the blob",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                declared_hash_end=declared_hash_end,
                code_directory_end=cd_end,
            )
        if special_slots and hash_offset < special_slots * hash_size:
            self._record_issue(
                "special-hash-table-overlap",
                "CodeDirectory special hash slots overlap the code slots",
                slice_ledger=slice_ledger,
                claim=signature,
                blob_index=blob_index,
                hash_offset=hash_offset,
                special_slots=special_slots,
                hash_size=hash_size,
            )

        page_claims = []
        if page_size and self.include_code_pages:
            pageable_slots = (
                (
                    min(effective_code_limit, slice_ledger.actual_size)
                    + page_size
                    - 1
                )
                // page_size
                if effective_code_limit
                else 0
            )
            candidate_slots = min(code_slots, expected_slots or 0, pageable_slots)
            if candidate_slots > MAX_CODE_PAGE_CLAIMS:
                self._record_issue(
                    "code-page-claim-limit",
                    "number of CodeDirectory page claims exceeds safety limit",
                    slice_ledger=slice_ledger,
                    claim=signature,
                    blob_index=blob_index,
                    requested_slots=candidate_slots,
                    emitted_slots=MAX_CODE_PAGE_CLAIMS,
                )
                candidate_slots = MAX_CODE_PAGE_CLAIMS
            for page_index in range(candidate_slots):
                page_start = page_index * page_size
                page_end = min(page_start + page_size, effective_code_limit)
                if page_end <= page_start:
                    continue
                hash_start = hash_table_start + page_index * hash_size
                hash_end = hash_start + hash_size
                hash_complete = (
                    hash_size > 0
                    and hash_start >= blob_start
                    and hash_end <= cd_end
                )
                page_claim = self._add_claim(
                    "CodeDirectory[%d] page %d" % (blob_index, page_index),
                    "code-page-candidate",
                    "code-page-candidate",
                    slice_ledger=slice_ledger,
                    role=_COVERAGE,
                    priority=0,
                    reported_slice_start=page_start,
                    reported_slice_size=page_end - page_start,
                    out_of_bounds_code="code-page-range-outside-slice",
                    out_of_bounds_message="code page extends outside the slice",
                    attributes={
                        "page_index": page_index,
                        "page_size": page_size,
                        "page_size_log2": page_size_log2,
                        "code_limit": effective_code_limit,
                        "code_directory_blob_index": blob_index,
                        "code_directory_slot_type": slot_type,
                        "hash_type": hash_type,
                        "hash_type_name": CS_HASH_TYPE_NAMES.get(hash_type),
                        "hash_size": hash_size,
                        "hash_slice_start": hash_start - signature.slice_start,
                        "hash_slice_end": hash_end - signature.slice_start,
                        "hash_complete": hash_complete,
                    },
                )
                if not hash_complete:
                    self._record_issue(
                        "code-page-hash-missing",
                        "CodeDirectory code page has no complete hash slot",
                        slice_ledger=slice_ledger,
                        claim=page_claim,
                        page_index=page_index,
                        code_directory_blob_index=blob_index,
                    )
                page_claims.append(page_claim.claim_id)

        code_directory_info = {
            "blob_index": blob_index,
            "slot_type": slot_type,
            "magic": magic,
            "length": length,
            "version": version,
            "flags": flags,
            "hash_offset": hash_offset,
            "ident_offset": ident_offset,
            "special_slots": special_slots,
            "code_slots": code_slots,
            "expected_code_slots": expected_slots,
            "code_limit32": code_limit,
            "code_limit": effective_code_limit,
            "uses_code_limit64": effective_code_limit != code_limit,
            "hash_size": hash_size,
            "hash_type": hash_type,
            "hash_type_name": CS_HASH_TYPE_NAMES.get(hash_type),
            "platform": platform,
            "page_size_log2": page_size_log2,
            "page_size": page_size,
            "code_page_claim_ids": page_claims,
            "complete": signature.complete,
            "incomplete": not signature.complete,
            "is_system_trust_authentication": False,
        }
        signature_info["code_directories"].append(code_directory_info)

    def _finalize(self):
        self.intervals = self._build_intervals()
        self.overlaps = self._build_overlaps()
        self.coverage = self._build_coverage()
        self.accounting = self._build_accounting()

    def _build_intervals(self):
        if self.file_size == 0:
            return []
        boundaries = {0, self.file_size}
        for slice_ledger in self.slices:
            if slice_ledger.actual_size:
                boundaries.add(slice_ledger.file_offset)
                boundaries.add(slice_ledger.file_end)
        events = {}
        for claim in self.claims:
            if not claim.participates or claim.size <= 0:
                continue
            boundaries.add(claim.file_start)
            boundaries.add(claim.file_end)
            events.setdefault(claim.file_start, [[], []])[0].append(claim)
            events.setdefault(claim.file_end, [[], []])[1].append(claim)
        points = sorted(boundaries)
        ordered_slices = sorted(self.slices, key=lambda item: item.file_offset)
        slice_starts = [item.file_offset for item in ordered_slices]
        active = set()
        intervals = []
        previous = points[0]
        for claim in events.get(previous, [[], []])[0]:
            active.add(claim.claim_id)
        for point in points[1:]:
            if previous < point:
                interval = self._interval_for(
                    previous, point, active, slice_starts, ordered_slices
                )
                if interval is not None:
                    if intervals and self._mergeable(intervals[-1], interval):
                        intervals[-1]["file_end"] = interval["file_end"]
                        intervals[-1]["file_size"] = (
                            intervals[-1]["file_end"]
                            - intervals[-1]["file_start"]
                        )
                        if interval["slice_end"] is not None:
                            intervals[-1]["slice_end"] = interval["slice_end"]
                            intervals[-1]["slice_size"] = (
                                intervals[-1]["slice_end"]
                                - intervals[-1]["slice_start"]
                            )
                    else:
                        intervals.append(interval)
            for claim in events.get(point, [[], []])[1]:
                active.discard(claim.claim_id)
            for claim in events.get(point, [[], []])[0]:
                active.add(claim.claim_id)
            previous = point
        return intervals

    def _interval_for(
        self, start, end, active_ids, slice_starts, ordered_slices
    ):
        active = [
            self._claim_by_id[claim_id]
            for claim_id in active_ids
            if claim_id in self._claim_by_id
        ]
        active.sort(key=lambda item: (item.priority, -item.size, item.sequence))
        owner = None
        for claim in reversed(active):
            if claim.role == _OWNER:
                owner = claim
                break
        slice_index = None
        slice_start = None
        slice_end = None
        position = bisect.bisect_right(slice_starts, start) - 1
        if position >= 0:
            candidate = ordered_slices[position]
            if start < candidate.file_end and end <= candidate.file_end:
                slice_index = candidate.index
                slice_start = start - candidate.file_offset
                slice_end = end - candidate.file_offset
        code_page_claims = [
            claim for claim in active if claim.kind == "code-page-candidate"
        ]
        code_page_candidate = bool(code_page_claims)
        covered = any(
            claim.complete
            and claim.attributes.get("hash_complete", False)
            for claim in code_page_claims
        )
        signature = any(
            claim.kind == "code-signature" and claim.role == _OWNER
            for claim in active
        )
        return {
            "file_start": start,
            "file_end": end,
            "file_size": end - start,
            "slice_index": slice_index,
            "slice_start": slice_start,
            "slice_end": slice_end,
            "slice_size": (
                None if slice_start is None else slice_end - slice_start
            ),
            "category": owner.category if owner is not None else "unclassified",
            "owner_claim_id": owner.claim_id if owner is not None else None,
            "contributor_claim_ids": sorted(
                claim.claim_id for claim in active
            ),
            "contributor_kinds": sorted(set(claim.kind for claim in active)),
            "code_page_candidate": code_page_candidate,
            "covered_by_code_pages": covered,
            "inside_signature_container": signature,
        }

    @staticmethod
    def _mergeable(left, right):
        return (
            left["category"] == right["category"]
            and left["owner_claim_id"] == right["owner_claim_id"]
            and left["slice_index"] == right["slice_index"]
            and left["code_page_candidate"] == right["code_page_candidate"]
            and left["covered_by_code_pages"] == right["covered_by_code_pages"]
            and left["inside_signature_container"]
            == right["inside_signature_container"]
            and left["contributor_claim_ids"] == right["contributor_claim_ids"]
            and left["file_end"] == right["file_start"]
        )

    @property
    def _claim_by_id(self):
        if not hasattr(self, "__claim_by_id"):
            self.__claim_by_id = {claim.claim_id: claim for claim in self.claims}
        return self.__claim_by_id

    def _build_overlaps(self):
        claims = [
            claim
            for claim in self.claims
            if claim.role == _OWNER and claim.size > 0
        ]
        if len(claims) < 2:
            return []
        events = {}
        for claim in claims:
            events.setdefault(claim.file_start, [[], []])[0].append(claim)
            events.setdefault(claim.file_end, [[], []])[1].append(claim)
        points = sorted(events)
        active = set()
        overlaps = []
        previous = points[0]
        for claim in events.get(previous, [[], []])[0]:
            active.add(claim.claim_id)
        for point in points[1:]:
            if previous < point and len(active) > 1:
                active_claims = sorted(
                    (self._claim_by_id[claim_id] for claim_id in active),
                    key=lambda item: (item.priority, -item.size, item.sequence),
                )
                owner = active_claims[-1]
                record = {
                    "file_start": previous,
                    "file_end": point,
                    "file_size": point - previous,
                    "claim_ids": [claim.claim_id for claim in active_claims],
                    "claim_kinds": [claim.kind for claim in active_claims],
                    "owner_claim_id": owner.claim_id,
                    "owner_category": owner.category,
                    "accounting": "overlap evidence only; not added to byte totals",
                }
                slice_ledger = self._slice_for_interval(previous, point)
                if slice_ledger is not None:
                    record["slice_index"] = slice_ledger.index
                    record["slice_start"] = previous - slice_ledger.file_offset
                    record["slice_end"] = point - slice_ledger.file_offset
                else:
                    record["slice_index"] = None
                    record["slice_start"] = None
                    record["slice_end"] = None
                if overlaps and self._overlap_mergeable(overlaps[-1], record):
                    overlaps[-1]["file_end"] = record["file_end"]
                    overlaps[-1]["file_size"] = (
                        overlaps[-1]["file_end"] - overlaps[-1]["file_start"]
                    )
                    if record["slice_end"] is not None:
                        overlaps[-1]["slice_end"] = record["slice_end"]
                else:
                    overlaps.append(record)
            for claim in events.get(point, [[], []])[1]:
                active.discard(claim.claim_id)
            for claim in events.get(point, [[], []])[0]:
                active.add(claim.claim_id)
            previous = point
        return overlaps

    @staticmethod
    def _overlap_mergeable(left, right):
        return (
            left["claim_ids"] == right["claim_ids"]
            and left["owner_claim_id"] == right["owner_claim_id"]
            and left["slice_index"] == right["slice_index"]
            and left["file_end"] == right["file_start"]
        )

    def _slice_for_interval(self, start, end):
        for slice_ledger in self.slices:
            if slice_ledger.file_offset <= start and end <= slice_ledger.file_end:
                return slice_ledger
        return None

    def _build_coverage(self):
        candidate_ranges = _merge_ranges(
            (claim.file_start, claim.file_end)
            for claim in self.claims
            if claim.kind == "code-page-candidate" and claim.size > 0
        )
        covered_ranges = _merge_ranges(
            (claim.file_start, claim.file_end)
            for claim in self.claims
            if claim.kind == "code-page-candidate"
            and claim.size > 0
            and claim.complete
            and claim.attributes.get("hash_complete", False)
        )
        signature_ranges = _merge_ranges(
            (claim.file_start, claim.file_end)
            for claim in self.claims
            if claim.kind == "code-signature" and claim.size > 0
        )
        candidate_bytes = sum(end - start for start, end in candidate_ranges)
        covered_bytes = sum(end - start for start, end in covered_ranges)
        signature_bytes = sum(end - start for start, end in signature_ranges)
        covered_by_both = _intersect_ranges(covered_ranges, signature_ranges)
        not_covered = self._complement_ranges(covered_ranges)
        candidate_not_covered = self._complement_ranges(candidate_ranges)
        return {
            "is_system_trust_authentication": False,
            "code_page_candidate_ranges": self._range_records(candidate_ranges),
            "code_page_candidate_bytes": candidate_bytes,
            "code_page_hash_covered_ranges": self._range_records(covered_ranges),
            "code_page_hash_covered_bytes": covered_bytes,
            "not_code_page_covered_ranges": self._range_records(not_covered),
            "not_code_page_covered_bytes": self.file_size - covered_bytes,
            "code_page_candidate_not_covered_ranges": self._range_records(
                candidate_not_covered
            ),
            "code_page_candidate_not_covered_bytes": (
                self.file_size - candidate_bytes
            ),
            "signature_container_ranges": self._range_records(signature_ranges),
            "signature_container_bytes": signature_bytes,
            "code_page_and_signature_overlap_bytes": sum(
                end - start for start, end in covered_by_both
            ),
        }

    def _complement_ranges(self, covered):
        result = []
        cursor = 0
        for start, end in covered:
            if cursor < start:
                result.append((cursor, start))
            cursor = max(cursor, end)
        if cursor < self.file_size:
            result.append((cursor, self.file_size))
        return result

    def _range_records(self, ranges):
        records = []
        for start, end in ranges:
            record = _range(start, end)
            record["slice_parts"] = []
            for slice_ledger in self.slices:
                part_start = max(start, slice_ledger.file_offset)
                part_end = min(end, slice_ledger.file_end)
                if part_start < part_end:
                    record["slice_parts"].append(
                        {
                            "slice_index": slice_ledger.index,
                            "file_start": part_start,
                            "file_end": part_end,
                            "slice_start": part_start - slice_ledger.file_offset,
                            "slice_end": part_end - slice_ledger.file_offset,
                        }
                    )
            records.append(record)
        return records

    def _build_accounting(self):
        by_category = {}
        by_slice = {}
        covered_by_code_pages = 0
        code_page_candidates = 0
        inside_signature = 0
        total = 0
        for interval in self.intervals:
            size = interval["file_size"]
            total += size
            by_category[interval["category"]] = (
                by_category.get(interval["category"], 0) + size
            )
            if interval["covered_by_code_pages"]:
                covered_by_code_pages += size
            if interval["code_page_candidate"]:
                code_page_candidates += size
            if interval["inside_signature_container"]:
                inside_signature += size
            slice_index = interval["slice_index"]
            key = "outside-slices" if slice_index is None else "slice-%d" % slice_index
            by_slice[key] = by_slice.get(key, 0) + size
        return {
            "scope": "complete input file",
            "file_size": self.file_size,
            "partition_bytes": total,
            "partition_is_complete": total == self.file_size,
            "each_byte_counted_once": total == self.file_size,
            "by_category": by_category,
            "by_slice": by_slice,
            "covered_by_code_pages_bytes_from_partition": covered_by_code_pages,
            "code_page_candidate_bytes_from_partition": code_page_candidates,
            "inside_signature_container_bytes_from_partition": inside_signature,
            "interval_count": len(self.intervals),
            "overlap_evidence_bytes_are_not_in_totals": True,
        }

    def ranges_not_covered_by_code_pages(self):
        """Return merged complete-file ranges outside CodeDirectory pages."""
        code_page_ranges = _merge_ranges(
            (claim.file_start, claim.file_end)
            for claim in self.claims
            if claim.kind == "code-page-candidate" and claim.size > 0
            and claim.complete
            and claim.attributes.get("hash_complete", False)
        )
        return self._range_records(self._complement_ranges(code_page_ranges))

    def ranges_by_category(self, category):
        """Return merged complete-file ranges with an exclusive owner category."""
        ranges = _merge_ranges(
            (interval["file_start"], interval["file_end"])
            for interval in self.intervals
            if interval["category"] == category
        )
        return self._range_records(ranges)

    def unclassified_ranges(self):
        return self.ranges_by_category("unclassified")

    def to_dict(self):
        return {
            "filename": self.filename,
            "format": self.format,
            "endian": self.endian,
            "file_size": self.file_size,
            "is_system_trust_authentication": False,
            "complete": self.complete,
            "incomplete": not self.complete,
            "fat": self.fat,
            "slices": [slice_ledger.to_dict() for slice_ledger in self.slices],
            "claims": [claim.to_dict() for claim in self.claims],
            "intervals": list(self.intervals),
            "overlaps": list(self.overlaps),
            "coverage": self.coverage,
            "unclassified_ranges": self.unclassified_ranges(),
            "accounting": self.accounting,
            "issues": list(self.issues),
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)


def analyze(source, filename=None, include_code_pages=True):
    """Analyze a path, bytes object, or readable binary file object."""
    if hasattr(source, "read"):
        data = source.read()
        inferred_name = getattr(source, "name", filename or "<stream>")
    elif isinstance(source, (bytes, bytearray)):
        data = source
        inferred_name = filename or "<bytes>"
    else:
        if hasattr(os, "fspath"):
            inferred_name = filename or os.fspath(source)
        else:
            inferred_name = filename or source
        with open(source, "rb") as stream:
            data = stream.read()
    return MachOLedger(
        data,
        filename=filename or str(inferred_name),
        include_code_pages=include_code_pages,
    )


def build_ledger(source, filename=None, include_code_pages=True):
    return analyze(
        source, filename=filename, include_code_pages=include_code_pages
    )


def build_interval_ledger(source, filename=None, include_code_pages=True):
    return analyze(
        source, filename=filename, include_code_pages=include_code_pages
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Emit a structural Mach-O interval ledger as JSON"
    )
    parser.add_argument("filename")
    parser.add_argument(
        "--without-code-pages",
        action="store_true",
        help="do not create per-page CodeDirectory coverage claims",
    )
    args = parser.parse_args(argv)
    ledger = analyze(
        args.filename, include_code_pages=not args.without_code_pages
    )
    print(ledger.to_json())
    return 0


if __name__ == "__main__":
    sys.exit(main())
