"""
Static file/virtual-address mapping for Mach-O images.

The dump produced by this module deliberately keeps the two coordinate
systems apart.  A file offset is always shown with its slice, both in
slice-local form and as an absolute offset in the containing file.  A
virtual address is always shown in the address space of one slice.

This is a header-only view: no dyld, process, or executable memory is
used.  Section contents are not read while the table is built.
"""

from __future__ import absolute_import, print_function

import json
import os
import sys

from .mach_o import (
    CPU_TYPE_NAMES,
    LC_SEGMENT,
    LC_SEGMENT_64,
    S_GB_ZEROFILL,
    S_THREAD_LOCAL_ZEROFILL,
    S_ZEROFILL,
    SECTION_TYPE,
    get_cpu_subtype,
)

try:
    string_types = (basestring,)  # noqa: F821
except NameError:
    string_types = (str,)

try:
    from os import PathLike
except ImportError:  # pragma: no cover - Python 2 compatibility
    PathLike = ()


DEFAULT_PAGE_SIZE = 0x1000

ZERO_FILL_SECTION_TYPES = frozenset(
    (S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL)
)

PAGE_UNIQUE = "unique"
PAGE_ALIAS = "alias"
PAGE_AMBIGUOUS = "ambiguous"
PAGE_SPLIT = "split"

PAGE_CONFLICT = PAGE_AMBIGUOUS
PAGE_SAME_BYTES = PAGE_ALIAS
PAGE_TWO_CANDIDATES = PAGE_AMBIGUOUS


def _is_path(value):
    return isinstance(value, string_types) or isinstance(value, bytes) or (
        PathLike and isinstance(value, PathLike)
    )


def _decode_name(value):
    if isinstance(value, bytes):
        return value.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return str(value).split("\x00", 1)[0]


def _int(value, default=0):
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _header_list(source):
    if _is_path(source):
        from .MachO import MachO

        source = MachO(
            source, allow_unknown_load_commands=True, read_section_data=False
        )

    if hasattr(source, "commands") and hasattr(source, "offset"):
        return [source]

    if hasattr(source, "headers"):
        return list(source.headers)

    return list(source)


def _entry_dict(entry):
    return {
        "kind": entry.kind,
        "segment": entry.segment,
        "sections": list(entry.sections),
        "vmaddr": entry.vmaddr,
        "size": entry.size,
        "file_offset": entry.file_offset,
        "local_offset": entry.local_offset,
    }


class MappingEntry(object):
    """One contiguous range in one slice's virtual address space.

    ``file_offset`` is absolute in the containing file.  ``local_offset``
    is relative to the beginning of the slice.  Zero-fill entries have no
    file coordinate and both offsets are ``None``.
    """

    def __init__(
        self,
        slice_index,
        segment,
        vmaddr,
        size,
        file_offset=None,
        local_offset=None,
        zerofill=False,
        sections=(),
        segment_index=None,
        segment_vmaddr=None,
        segment_vmsize=None,
    ):
        self.slice_index = int(slice_index)
        self.segment = segment
        self.vmaddr = int(vmaddr)
        self.size = int(size)
        self.file_offset = None if file_offset is None else int(file_offset)
        self.local_offset = None if local_offset is None else int(local_offset)
        self.zerofill = bool(zerofill)
        self.sections = tuple(sections or ())
        self.segment_index = segment_index
        self.segment_vmaddr = (
            None if segment_vmaddr is None else int(segment_vmaddr)
        )
        self.segment_vmsize = (
            None if segment_vmsize is None else int(segment_vmsize)
        )

    @property
    def vm_end(self):
        return self.vmaddr + self.size

    @property
    def file_end(self):
        if self.file_offset is None:
            return None
        return self.file_offset + self.size

    @property
    def local_end(self):
        if self.local_offset is None:
            return None
        return self.local_offset + self.size

    @property
    def is_zero(self):
        return self.zerofill

    @property
    def is_zerofill(self):
        return self.zerofill

    @property
    def zero_fill(self):
        return self.zerofill

    @property
    def vm_address(self):
        return self.vmaddr

    @property
    def vm_size(self):
        return self.size

    @property
    def file_size(self):
        return 0 if self.zerofill else self.size

    @property
    def slice_local_offset(self):
        return self.local_offset

    @property
    def absolute_offset(self):
        return self.file_offset

    @property
    def kind(self):
        return "zero" if self.zerofill else "file"

    @property
    def content_kind(self):
        return "zero-fill" if self.zerofill else "file"

    @property
    def section(self):
        if not self.sections:
            return None
        if len(self.sections) == 1:
            return self.sections[0]
        return ",".join(self.sections)

    def source_identity(self):
        """Identity of the bytes supplied by this clipped entry."""
        if self.zerofill:
            return ("zero", self.slice_index)
        return ("file", self.slice_index, self.file_offset)

    @property
    def source(self):
        return self.source_identity()

    def clipped(self, start, end):
        if start < self.vmaddr or end > self.vm_end or end <= start:
            raise ValueError("range is not contained in mapping entry")
        delta = start - self.vmaddr
        return MappingEntry(
            slice_index=self.slice_index,
            segment=self.segment,
            vmaddr=start,
            size=end - start,
            file_offset=(
                None if self.file_offset is None else self.file_offset + delta
            ),
            local_offset=(
                None if self.local_offset is None else self.local_offset + delta
            ),
            zerofill=self.zerofill,
            sections=self.sections,
            segment_index=self.segment_index,
            segment_vmaddr=self.segment_vmaddr,
            segment_vmsize=self.segment_vmsize,
        )

    def __repr__(self):
        return (
            "<MappingEntry slice=%r vm=0x%x+0x%x %s%s>"
            % (
                self.slice_index,
                self.vmaddr,
                self.size,
                self.segment,
                " zero-fill" if self.zerofill else "",
            )
        )


class MappingSpan(object):
    """An atomic VM interval covered by two or more mapping entries."""

    def __init__(self, vmaddr, size, candidates, status):
        self.vmaddr = int(vmaddr)
        self.size = int(size)
        self.candidates = list(candidates)
        self.status = status

    @property
    def vm_end(self):
        return self.vmaddr + self.size

    @property
    def has_alias(self):
        return self.status == PAGE_ALIAS

    is_alias = has_alias

    @property
    def has_conflict(self):
        return self.status == PAGE_AMBIGUOUS

    is_conflict = has_conflict

    def clipped(self, start, end):
        candidates = [candidate.clipped(start, end) for candidate in self.candidates]
        return MappingSpan(start, end - start, candidates, self.status)


class PageRecord(object):
    """A VM page that has more than one static mapping candidate."""

    def __init__(self, slice_index, page_start, page_size):
        self.slice_index = int(slice_index)
        self.page_start = int(page_start)
        self.page_size = int(page_size)
        self.spans = []
        self.entries = []

    @property
    def vmaddr(self):
        return self.page_start

    @property
    def page_end(self):
        return self.page_start + self.page_size

    @property
    def has_alias(self):
        return any(span.has_alias for span in self.spans)

    is_alias = has_alias

    @property
    def has_conflict(self):
        return any(span.has_conflict for span in self.spans)

    is_ambiguous = has_conflict
    is_conflict = has_conflict

    @property
    def is_split(self):
        return self.status == PAGE_SPLIT

    @property
    def status(self):
        if self.has_conflict:
            return PAGE_AMBIGUOUS
        if self.has_alias:
            return PAGE_ALIAS
        return PAGE_SPLIT

    @property
    def conflict(self):
        return self.has_conflict

    @property
    def same_bytes(self):
        return self.status == PAGE_ALIAS

    @property
    def candidates(self):
        result = []
        seen = set()
        candidates = list(self.entries)
        represented = set(entry.segment_index for entry in candidates)
        for span in self.spans:
            for candidate in span.candidates:
                if candidate.segment_index not in represented:
                    candidates.append(candidate)
        for candidate in candidates:
            key = (
                candidate.segment_index,
                candidate.vmaddr,
                candidate.size,
                candidate.file_offset,
                candidate.zerofill,
            )
            if key not in seen:
                seen.add(key)
                result.append(candidate)
        result.sort(key=lambda item: (item.vmaddr, item.segment_index or 0))
        return result

    @property
    def candidate_count(self):
        return len(self.candidates)

    @property
    def contents(self):
        if self.spans:
            candidates = [
                candidate for span in self.spans for candidate in span.candidates
            ]
        else:
            candidates = self.candidates
        return sorted(set(c.source_identity() for c in candidates))

    def __repr__(self):
        return "<PageRecord slice=%r vm=0x%x status=%s>" % (
            self.slice_index,
            self.page_start,
            self.status,
        )

    def to_dict(self):
        return {
            "slice": self.slice_index,
            "vmaddr": self.page_start,
            "size": self.page_size,
            "status": self.status,
            "has_alias": self.has_alias,
            "has_conflict": self.has_conflict,
            "candidates": [_entry_dict(candidate) for candidate in self.candidates],
        }


class SliceMapping(object):
    """Static mapping table for one Mach-O slice."""

    def __init__(self, index, header, page_size):
        self.index = int(index)
        self.header = header
        self.page_size = int(page_size)
        self.offset = _int(getattr(header, "offset", 0))
        self.size = _int(getattr(header, "size", 0))
        self.slice_offset = self.offset
        self.file_size = self.size

        mach_header = getattr(header, "header", None)
        self.cputype = _int(getattr(mach_header, "cputype", 0))
        self.cpusubtype = _int(getattr(mach_header, "cpusubtype", 0))
        self.arch = CPU_TYPE_NAMES.get(self.cputype, str(self.cputype))
        self.subarch = get_cpu_subtype(self.cputype, self.cpusubtype)
        self.endian = getattr(header, "endian", None)

        self.entries = []
        self.pages = []
        self._build_entries()
        self._build_pages()

    @property
    def file_entries(self):
        return [entry for entry in self.entries if not entry.zerofill]

    @property
    def zero_entries(self):
        return [entry for entry in self.entries if entry.zerofill]

    @property
    def file_map(self):
        return sorted(
            self.file_entries, key=lambda entry: (entry.local_offset, entry.vmaddr)
        )

    @property
    def vm_map(self):
        return sorted(
            self.entries, key=lambda entry: (entry.vmaddr, entry.segment_index or 0)
        )

    @property
    def file_index(self):
        result = {}
        for entry in self.file_entries:
            result.setdefault(entry.local_offset, []).append(entry)
        return result

    @property
    def vm_index(self):
        result = {}
        for entry in self.entries:
            result.setdefault(entry.vmaddr, []).append(entry)
        return result

    @property
    def aliases(self):
        return [page for page in self.pages if page.status == PAGE_ALIAS]

    @property
    def ambiguities(self):
        return [page for page in self.pages if page.status == PAGE_AMBIGUOUS]

    alias_pages = aliases
    ambiguous_pages = ambiguities

    @property
    def conflicts(self):
        return self.ambiguities

    @property
    def splits(self):
        return [page for page in self.pages if page.status == PAGE_SPLIT]

    def _segment_sections(self, command, data):
        sections = data if isinstance(data, list) else []
        result = []
        for section in sections:
            size = _int(getattr(section, "size", 0))
            addr = _int(getattr(section, "addr", 0))
            if size <= 0:
                continue
            flags = _int(getattr(section, "flags", 0))
            section_type = flags & SECTION_TYPE
            result.append(
                {
                    "name": _decode_name(getattr(section, "sectname", b"")),
                    "segname": _decode_name(getattr(section, "segname", b"")),
                    "addr": addr,
                    "end": addr + size,
                    "size": size,
                    "offset": _int(getattr(section, "offset", 0)),
                    "zerofill": section_type in ZERO_FILL_SECTION_TYPES,
                    "type": section_type,
                }
            )
        return result

    def _build_entries(self):
        commands = getattr(self.header, "commands", None) or []
        for command_index, (load_command, command, data) in enumerate(commands):
            if load_command.cmd not in (LC_SEGMENT, LC_SEGMENT_64):
                continue

            vmaddr = _int(getattr(command, "vmaddr", 0))
            vmsize = _int(getattr(command, "vmsize", 0))
            fileoff = _int(getattr(command, "fileoff", 0))
            filesize = _int(getattr(command, "filesize", 0))
            if vmsize <= 0:
                continue

            segment_name = _decode_name(getattr(command, "segname", b""))
            sections = self._segment_sections(command, data)

            file_map_size = min(max(filesize, 0), vmsize)
            vm_end = vmaddr + vmsize
            file_end_vm = vmaddr + file_map_size

            points = {vmaddr, vm_end, file_end_vm}
            for section in sections:
                start = max(vmaddr, section["addr"])
                end = min(vm_end, section["end"])
                if start < end:
                    points.add(start)
                    points.add(end)

            points = sorted(points)
            for start, end in zip(points, points[1:]):
                if start >= end:
                    continue
                overlapping = [
                    section
                    for section in sections
                    if section["addr"] <= start and section["end"] >= end
                ]
                zero_section = any(
                    section["zerofill"] for section in overlapping
                )
                is_zero = start >= file_end_vm or zero_section
                if is_zero:
                    entry = MappingEntry(
                        slice_index=self.index,
                        segment=segment_name,
                        vmaddr=start,
                        size=end - start,
                        zerofill=True,
                        sections=[section["name"] for section in overlapping],
                        segment_index=command_index,
                        segment_vmaddr=vmaddr,
                        segment_vmsize=vmsize,
                    )
                else:
                    local_offset = fileoff + (start - vmaddr)
                    entry = MappingEntry(
                        slice_index=self.index,
                        segment=segment_name,
                        vmaddr=start,
                        size=end - start,
                        file_offset=self.offset + local_offset,
                        local_offset=local_offset,
                        sections=[section["name"] for section in overlapping],
                        segment_index=command_index,
                        segment_vmaddr=vmaddr,
                        segment_vmsize=vmsize,
                    )
                self.entries.append(entry)

        self.entries.sort(key=lambda entry: (entry.vmaddr, entry.segment_index or 0))

    def _build_spans(self):
        if len(self.entries) < 2:
            return []
        points = set()
        for entry in self.entries:
            points.add(entry.vmaddr)
            points.add(entry.vm_end)
        points = sorted(points)

        spans = []
        for start, end in zip(points, points[1:]):
            covering = [
                entry
                for entry in self.entries
                if entry.vmaddr <= start and entry.vm_end >= end
            ]
            if len(covering) < 2:
                continue
            candidates = [entry.clipped(start, end) for entry in covering]
            identities = set(candidate.source_identity() for candidate in candidates)
            status = PAGE_ALIAS if len(identities) == 1 else PAGE_AMBIGUOUS
            spans.append(MappingSpan(start, end - start, candidates, status))
        return spans

    def _build_pages(self, max_pages=100000):
        pages = {}
        truncated = False

        def get_page(page_number):
            record = pages.get(page_number)
            if record is None:
                record = PageRecord(
                    self.index, page_number * self.page_size, self.page_size
                )
                pages[page_number] = record
            return record

        # Index entries by page as well as overlaps.  This makes a page with
        # two disjoint candidates visible, while the span information below
        # tells the caller whether those candidates actually collide.
        for entry in self.entries:
            first = entry.vmaddr // self.page_size
            last = (entry.vm_end - 1) // self.page_size
            if last - first + 1 > max_pages:
                continue
            for page_number in range(first, last + 1):
                page_start = page_number * self.page_size
                start = max(page_start, entry.vmaddr)
                end = min(page_start + self.page_size, entry.vm_end)
                get_page(page_number).entries.append(entry.clipped(start, end))

        for span in self._build_spans():
            first = span.vmaddr // self.page_size
            last = (span.vm_end - 1) // self.page_size
            if last - first + 1 > max_pages:
                truncated = True
                continue
            for page_number in range(first, last + 1):
                page_start = page_number * self.page_size
                start = max(page_start, span.vmaddr)
                end = min(page_start + self.page_size, span.vm_end)
                get_page(page_number).spans.append(span.clipped(start, end))

        result = []
        for page in pages.values():
            source_keys = set(
                (entry.segment_index, entry.zerofill) for entry in page.entries
            )
            if len(source_keys) < 2 and not page.spans:
                continue
            result.append(page)

        self.pages = sorted(result, key=lambda page: page.page_start)
        self.pages_truncated = truncated

    def file_lookup(self, local_offset, length=1):
        """Return mappings whose slice-local file range overlaps the range."""
        start = int(local_offset)
        end = start + int(length)
        return [
            entry
            for entry in self.file_entries
            if entry.local_offset < end and entry.local_end > start
        ]

    def vm_lookup(self, vmaddr, length=1):
        """Return mappings whose VM range overlaps the range."""
        start = int(vmaddr)
        end = start + int(length)
        return [
            entry
            for entry in self.entries
            if entry.vmaddr < end and entry.vm_end > start
        ]

    def local_to_absolute(self, offset):
        return self.offset + int(offset)

    def absolute_to_local(self, offset):
        local = int(offset) - self.offset
        if local < 0 or local > self.size:
            raise ValueError("offset is outside this slice")
        return local

    def page_lookup(self, vmaddr):
        page_start = (int(vmaddr) // self.page_size) * self.page_size
        for page in self.pages:
            if page.page_start == page_start:
                return page
        return None

    def segment_entries(self, segment):
        return [entry for entry in self.entries if entry.segment == segment]

    def to_dict(self):
        def candidate_dict(candidate):
            result = _entry_dict(candidate)
            result["source"] = candidate.source_identity()[0]
            return result

        return {
            "index": self.index,
            "offset": self.offset,
            "size": self.size,
            "arch": self.arch,
            "subarch": self.subarch,
            "endian": self.endian,
            "file_map": [
                _entry_dict(entry)
                for entry in sorted(
                    self.file_entries, key=lambda item: item.local_offset
                )
            ],
            "vm_map": [
                _entry_dict(entry)
                for entry in sorted(
                    self.entries,
                    key=lambda item: (item.vmaddr, item.segment_index or 0),
                )
            ],
            "pages": [
                {
                    "vmaddr": page.page_start,
                    "size": page.page_size,
                    "status": page.status,
                    "has_alias": page.has_alias,
                    "has_conflict": page.has_conflict,
                    "candidates": [
                        candidate_dict(candidate) for candidate in page.candidates
                    ],
                }
                for page in self.pages
            ],
            "pages_truncated": getattr(self, "pages_truncated", False),
        }


class MappingTable(object):
    """A collection of per-slice static Mach-O mappings."""

    @classmethod
    def from_file(cls, path, page_size=DEFAULT_PAGE_SIZE):
        return build_mapping_table(path, page_size=page_size)

    @classmethod
    def from_macho(cls, macho, page_size=DEFAULT_PAGE_SIZE):
        return build_mapping_table(macho, page_size=page_size)

    def __init__(self, slices, page_size=DEFAULT_PAGE_SIZE, filename=None):
        self.page_size = int(page_size)
        source = slices
        slices = _header_list(source)
        if filename is None and _is_path(source):
            filename = getattr(os, "fspath", lambda value: value)(source)
        self.filename = filename
        self.slices = [
            SliceMapping(index, header, self.page_size)
            for index, header in enumerate(slices)
        ]

    def __iter__(self):
        return iter(self.slices)

    def __len__(self):
        return len(self.slices)

    def __getitem__(self, index):
        return self.slices[index]

    @property
    def entries(self):
        return [entry for item in self.slices for entry in item.entries]

    @property
    def file_entries(self):
        return [entry for item in self.slices for entry in item.file_entries]

    @property
    def zero_entries(self):
        return [entry for item in self.slices for entry in item.zero_entries]

    @property
    def file_map(self):
        return [entry for item in self.slices for entry in item.file_map]

    @property
    def vm_map(self):
        return [entry for item in self.slices for entry in item.vm_map]

    @property
    def pages(self):
        return [page for item in self.slices for page in item.pages]

    @property
    def aliases(self):
        return [page for page in self.pages if page.status == PAGE_ALIAS]

    @property
    def ambiguities(self):
        return [page for page in self.pages if page.status == PAGE_AMBIGUOUS]

    alias_pages = aliases
    ambiguous_pages = ambiguities

    @property
    def conflicts(self):
        return self.ambiguities

    @property
    def splits(self):
        return [page for page in self.pages if page.status == PAGE_SPLIT]

    def slice_lookup(self, slice_index):
        return self.slices[int(slice_index)]

    def slice_for_absolute_offset(self, offset):
        offset = int(offset)
        for item in self.slices:
            if item.offset <= offset <= item.offset + item.size:
                return item
        return None

    def absolute_to_local(self, offset):
        item = self.slice_for_absolute_offset(offset)
        if item is None:
            raise ValueError("offset is outside all slices")
        return item.index, item.absolute_to_local(offset)

    def lookup_slice_local_file(self, slice_index, offset, length=1):
        return self.slice_lookup(slice_index).file_lookup(offset, length)

    def lookup_absolute_file(self, offset, length=1):
        start = int(offset)
        end = start + int(length)
        return [
            entry
            for entry in self.file_entries
            if entry.file_offset < end and entry.file_end > start
        ]

    def file_to_vm(self, offset, slice_index=None, length=1):
        """Look up a file range.

        With ``slice_index`` the offset is slice-local; without it the
        offset is absolute in the containing file.  Use the explicit
        ``lookup_*`` methods when the distinction matters.
        """
        if slice_index is None:
            return self.lookup_absolute_file(offset, length)
        return self.lookup_slice_local_file(slice_index, offset, length)

    def vm_to_file(self, vmaddr, slice_index=0, length=1):
        return self.slice_lookup(slice_index).vm_lookup(vmaddr, length)

    lookup_vm = vm_to_file
    find_vm = vm_to_file
    find_file = file_to_vm

    def page_at(self, vmaddr, slice_index=0):
        return self.slice_lookup(slice_index).page_lookup(vmaddr)

    find_page = page_at

    def page_status(self, vmaddr, slice_index=0):
        page = self.page_at(vmaddr, slice_index=slice_index)
        if page is None:
            return PAGE_UNIQUE
        return page.status

    def segment_entries(self, segment, slice_index=None):
        if slice_index is not None:
            return self.slice_lookup(slice_index).segment_entries(segment)
        return [
            entry
            for item in self.slices
            for entry in item.segment_entries(segment)
        ]

    def to_dict(self):
        return {
            "filename": self.filename,
            "page_size": self.page_size,
            "slices": [item.to_dict() for item in self.slices],
            "summary": {
                "slices": len(self.slices),
                "entries": len(self.entries),
                "file_entries": len(self.file_entries),
                "zero_entries": len(self.zero_entries),
                "alias_pages": len(self.aliases),
                "ambiguous_pages": len(self.ambiguities),
                "split_pages": len(self.splits),
            },
        }


def _parse_page_size(value):
    if isinstance(value, string_types):
        return int(value, 0)
    return int(value)


def build_mapping_table(source, page_size=DEFAULT_PAGE_SIZE):
    """Build a static mapping table for a path, MachO, or header list.

    ``source`` may be a filename, a :class:`macholib.MachO.MachO` instance,
    one :class:`macholib.MachO.MachOHeader`, or an iterable of headers.
    """
    page_size = _parse_page_size(page_size)
    if page_size <= 0:
        raise ValueError("page_size must be positive")

    if _is_path(source):
        filename = getattr(os, "fspath", lambda value: value)(source)
    else:
        filename = getattr(source, "filename", None)
    return MappingTable(
        _header_list(source), page_size=page_size, filename=filename
    )


# Names used by different callers for the same, side-effect-free operation.
static_mapping_table = build_mapping_table
static_mapping = build_mapping_table
static_map = build_mapping_table
build_static_mapping_table = build_mapping_table
map_macho = build_mapping_table
generate_mapping_table = build_mapping_table
mapping_table = build_mapping_table
load_mapping_table = build_mapping_table
mapping_for_file = build_mapping_table
get_mapping_table = build_mapping_table

MachOMap = MappingTable
MachOMapping = MappingTable
Mapping = MappingEntry
Page = PageRecord
Slice = SliceMapping
Table = MappingTable


def _format_addr(value):
    if value is None:
        return "-"
    return "0x%016x" % value


def _format_range(start, size):
    return "[%s:%s]" % (_format_addr(start), _format_addr(start + size))


def _format_entry(entry, direction):
    suffix = " " + entry.segment
    if entry.sections:
        suffix += " [%s]" % (",".join(entry.sections),)
    if entry.zerofill:
        suffix += " ZERO-FILL"

    if direction == "file":
        if entry.zerofill:
            return "FILE none -> VM %s%s" % (
                _format_range(entry.vmaddr, entry.size),
                suffix,
            )
        return "FILE local=%s absolute=%s size=%s -> VM %s%s" % (
            _format_addr(entry.local_offset),
            _format_addr(entry.file_offset),
            _format_addr(entry.size),
            _format_range(entry.vmaddr, entry.size),
            suffix,
        )

    if entry.zerofill:
        return "VM %s -> ZERO-FILL%s" % (
            _format_range(entry.vmaddr, entry.size),
            suffix,
        )
    return "VM %s -> FILE local=%s absolute=%s%s" % (
        _format_range(entry.vmaddr, entry.size),
        _format_addr(entry.local_offset),
        _format_addr(entry.file_offset),
        suffix,
    )


def _format_page(page):
    if page.status == PAGE_ALIAS:
        reason = "same-byte alias"
    elif page.status == PAGE_AMBIGUOUS:
        reason = "two-candidate-contents"
    else:
        reason = "split-page"
    lines = [
        "  VM page %s: status=%s reason=%s candidates=%d"
        % (
            _format_addr(page.page_start),
            page.status,
            reason,
            page.candidate_count,
        )
    ]
    for candidate in page.candidates:
        lines.append("    " + _format_entry(candidate, "vm"))
    return lines


def format_mapping_table(table, include_pages=True):
    """Return a human-readable, coordinate-separated mapping table."""
    if not isinstance(table, MappingTable):
        table = build_mapping_table(table)

    lines = []
    if table.filename:
        lines.append("Mach-O static mapping: %s" % (table.filename,))
    else:
        lines.append("Mach-O static mapping")
    lines.append("page size: %s" % _format_addr(table.page_size))
    lines.append(
        "coordinates: FILE local=<slice offset> absolute=<file_offset>; "
        "VM=<vmaddr>"
    )

    for slice_map in table.slices:
        lines.append("")
        lines.append(
            "Slice %d: offset=%s size=%s arch=%s subarch=%s"
            % (
                slice_map.index,
                _format_addr(slice_map.offset),
                _format_addr(slice_map.size),
                slice_map.arch,
                slice_map.subarch,
            )
        )
        lines.append("  File coordinate map (slice-local and absolute):")
        file_entries = sorted(
            slice_map.file_entries,
            key=lambda entry: (entry.local_offset, entry.vmaddr),
        )
        if not file_entries:
            lines.append("    (no file-backed ranges)")
        for entry in file_entries:
            lines.append("    " + _format_entry(entry, "file"))

        lines.append("  VM coordinate map:")
        if not slice_map.entries:
            lines.append("    (no mapped ranges)")
        for entry in slice_map.entries:
            lines.append("    " + _format_entry(entry, "vm"))

        if include_pages:
            lines.append("  Page candidates (only pages with multiple mappings):")
            if not slice_map.pages:
                lines.append("    (none)")
            for page in slice_map.pages:
                lines.extend(_format_page(page))
            if getattr(slice_map, "pages_truncated", False):
                lines.append("    (page output truncated for very large ranges)")

    lines.append("")
    lines.append(
        "Summary: slices=%d file_ranges=%d zero_fill_ranges=%d "
        "alias_pages=%d ambiguous_pages=%d split_pages=%d"
        % (
            len(table.slices),
            len(table.file_entries),
            len(table.zero_entries),
            len(table.aliases),
            len(table.ambiguities),
            len(table.splits),
        )
    )
    return "\n".join(lines)


def print_mapping_table(fp, source, page_size=DEFAULT_PAGE_SIZE, include_pages=True):
    table = build_mapping_table(source, page_size=page_size)
    print(format_mapping_table(table, include_pages=include_pages), file=fp)
    return table


def print_file(fp, path, page_size=DEFAULT_PAGE_SIZE, include_pages=True):
    return print_mapping_table(
        fp, path, page_size=page_size, include_pages=include_pages
    )


render_mapping_table = format_mapping_table
format_table = format_mapping_table
dump_mapping_table = print_mapping_table
print_mapping = print_mapping_table


def _print_query(fp, table, slice_index, vmaddr, file_offset, as_json=False):
    if as_json:
        result = table.to_dict()
        result["query"] = {
            "slice": slice_index,
            "vmaddr": vmaddr,
            "file_offset": file_offset,
        }
        if file_offset is not None:
            if slice_index is None:
                matches = table.lookup_absolute_file(file_offset)
            else:
                matches = table.lookup_slice_local_file(slice_index, file_offset)
            result["file_matches"] = [_entry_dict(entry) for entry in matches]
        if vmaddr is not None:
            target_slice = 0 if slice_index is None else slice_index
            matches = table.vm_to_file(vmaddr, slice_index=target_slice)
            result["vm_matches"] = [_entry_dict(entry) for entry in matches]
            page = table.page_at(vmaddr, slice_index=target_slice)
            if page is not None:
                result["page"] = {
                    "vmaddr": page.page_start,
                    "status": page.status,
                    "candidates": [
                        _entry_dict(candidate) for candidate in page.candidates
                    ],
                }
        print(json.dumps(result, indent=2, sort_keys=True), file=fp)
        return

    if file_offset is not None:
        if slice_index is None:
            matches = table.lookup_absolute_file(file_offset)
            print("absolute file offset %s" % _format_addr(file_offset), file=fp)
        else:
            matches = table.lookup_slice_local_file(slice_index, file_offset)
            print(
                "slice %d local file offset %s"
                % (slice_index, _format_addr(file_offset)),
                file=fp,
            )
        if not matches:
            print("  (unmapped)", file=fp)
        for entry in matches:
            print("  " + _format_entry(entry, "file"), file=fp)

    if vmaddr is not None:
        if slice_index is None:
            slice_index = 0
        matches = table.vm_to_file(vmaddr, slice_index=slice_index)
        print(
            "slice %d VM address %s" % (slice_index, _format_addr(vmaddr)),
            file=fp,
        )
        if not matches:
            print("  (unmapped)", file=fp)
        for entry in matches:
            print("  " + _format_entry(entry, "vm"), file=fp)
        page = table.page_at(vmaddr, slice_index=slice_index)
        if page is not None:
            for line in _format_page(page):
                print(line, file=fp)


USAGE = """Usage:
  python -m macholib map [options] FILE ...
  macho_map [options] FILE ...

Options:
  --page-size SIZE   page size for alias/conflict analysis (default 0x1000)
  --slice INDEX      restrict lookups to one slice
  --vm ADDRESS       look up a virtual address
  --file OFFSET      look up an absolute file offset (or slice-local with --slice)
  --json             emit JSON (same as --format json)
  --format FORMAT    text (default) or json
  --no-pages         omit page candidate section
  -h, --help         show this help
"""


def _iter_paths(paths):
    from .util import is_platform_file

    for base in paths:
        if os.path.isdir(base):
            for root, _dirs, files in os.walk(base):
                for filename in files:
                    path = os.path.join(root, filename)
                    try:
                        if is_platform_file(path):
                            yield path
                    except (IOError, OSError):
                        continue
        else:
            yield base


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    page_size = DEFAULT_PAGE_SIZE
    slice_index = None
    vmaddr = None
    file_offset = None
    as_json = False
    include_pages = True
    paths = []

    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in ("-h", "--help"):
            print(USAGE, end="")
            return 0
        elif arg == "--page-size":
            index += 1
            if index >= len(argv):
                print("macho_map: --page-size needs a value", file=sys.stderr)
                return 1
            page_size = _parse_page_size(argv[index])
        elif arg.startswith("--page-size="):
            page_size = _parse_page_size(arg.split("=", 1)[1])
        elif arg == "--slice":
            index += 1
            if index >= len(argv):
                print("macho_map: --slice needs a value", file=sys.stderr)
                return 1
            slice_index = int(argv[index], 0)
        elif arg.startswith("--slice="):
            slice_index = int(arg.split("=", 1)[1], 0)
        elif arg == "--vm":
            index += 1
            if index >= len(argv):
                print("macho_map: --vm needs a value", file=sys.stderr)
                return 1
            vmaddr = int(argv[index], 0)
        elif arg.startswith("--vm="):
            vmaddr = int(arg.split("=", 1)[1], 0)
        elif arg == "--file":
            index += 1
            if index >= len(argv):
                print("macho_map: --file needs a value", file=sys.stderr)
                return 1
            file_offset = int(argv[index], 0)
        elif arg.startswith("--file="):
            file_offset = int(arg.split("=", 1)[1], 0)
        elif arg == "--json":
            as_json = True
        elif arg == "--format":
            index += 1
            if index >= len(argv):
                print("macho_map: --format needs a value", file=sys.stderr)
                return 1
            as_json = argv[index].lower() == "json"
        elif arg.startswith("--format="):
            as_json = arg.split("=", 1)[1].lower() == "json"
        elif arg == "--no-pages":
            include_pages = False
        elif arg == "--":
            paths.extend(argv[index + 1 :])
            break
        elif arg.startswith("-"):
            print("macho_map: unknown option %s" % (arg,), file=sys.stderr)
            return 1
        else:
            paths.append(arg)
        index += 1

    if not paths:
        print(USAGE, end="", file=sys.stderr)
        return 1

    status = 0
    for path in _iter_paths(paths):
        try:
            table = build_mapping_table(path, page_size=page_size)
        except (IOError, OSError, ValueError) as error:
            print("macho_map: %s: %s" % (path, error), file=sys.stderr)
            status = 1
            continue

        if vmaddr is not None or file_offset is not None:
            _print_query(
                sys.stdout,
                table,
                slice_index,
                vmaddr,
                file_offset,
                as_json=as_json,
            )
        elif as_json:
            print(json.dumps(table.to_dict(), indent=2, sort_keys=True))
        else:
            print(format_mapping_table(table, include_pages=include_pages))
    return status


if __name__ == "__main__":
    sys.exit(main())
