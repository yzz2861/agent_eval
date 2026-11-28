"""Range accounting for Mach-O segment and section declarations.

The Mach-O loader does not need to agree with every byte range declared by a
segment or a section.  Some ranges are backed by real bytes in the file, some
are zero-filled by the loader, and some declarations simply contradict each
other.  This module turns those declarations into an auditable ledger of
half-open intervals.

Every interval keeps the declarations that produced it (slice, load command,
segment, section and the raw declared fields).  A reviewer can therefore ask
for the evidence at an arbitrary file or virtual-memory offset and get back the
declarations around that offset instead of only a final verdict.

The three public interval kinds are:

``readable``
    Bytes that are backed by the file image and that the declarations agree
    are readable.

``zero-fill``
    Bytes that are mapped but intentionally not stored in the file.  These are
    supplied by the loader as zeroes.  File-space lazily projected zero-fill
    ranges are marked as synthetic.

``contradictory``
    Bytes whose declarations disagree, for example a file-backed section that
    points into a zero-filled segment tail or a section that extends outside
    its parent segment.

All file offsets in a :class:`Range` are absolute offsets in the containing
file.  For a fat (universal) Mach-O this means an interval in slice 1 does not
silently share its identity with an identical relative offset in slice 0; the
slice information is part of the interval's provenance.
"""

from __future__ import absolute_import, print_function

import argparse
import json
import sys

from macholib import mach_o

__all__ = [
    "CONTRADICTION",
    "FILE_SPACE",
    "KINDS",
    "READABLE",
    "SPACES",
    "VM_SPACE",
    "ZERO_FILL",
    "Evidence",
    "Range",
    "RangeAccount",
    "RangeLedger",
    "SliceInfo",
    "account_file",
    "account_header",
    "account_macho",
    "main",
]


FILE_SPACE = "file"
VM_SPACE = "vm"
SPACES = (FILE_SPACE, VM_SPACE)

READABLE = "readable"
ZERO_FILL = "zero-fill"
CONTRADICTION = "contradictory"
KINDS = (READABLE, ZERO_FILL, CONTRADICTION)

_MAX_U64 = (1 << 64) - 1


def _text(value):
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            value = value.decode("latin-1")
    return str(value).rstrip("\x00")


class SliceInfo(object):
    """Identity and file coordinates of one Mach-O header (slice)."""

    def __init__(
        self,
        index,
        offset,
        size,
        cputype=None,
        cpusubtype=None,
        filetype=None,
        magic=None,
        endian=None,
        file_size=None,
    ):
        self.index = int(index)
        self.offset = int(offset)
        self.size = int(size)
        self.cputype = None if cputype is None else int(cputype)
        self.cpusubtype = None if cpusubtype is None else int(cpusubtype)
        self.filetype = None if filetype is None else int(filetype)
        self.magic = None if magic is None else int(magic)
        self.endian = endian
        self.file_size = None if file_size is None else int(file_size)

    @property
    def end(self):
        return self.offset + self.size

    @classmethod
    def from_header(cls, header, index=0):
        mach_header = getattr(header, "header", None)
        if mach_header is None:
            mach_header = getattr(header, "mach_header", None)
        return cls(
            index=index,
            offset=int(header.offset),
            size=int(header.size),
            cputype=getattr(mach_header, "cputype", None),
            cpusubtype=getattr(mach_header, "cpusubtype", None),
            filetype=getattr(mach_header, "filetype", None),
            magic=getattr(mach_header, "magic", None),
            endian=getattr(header, "endian", None),
            file_size=getattr(header, "file_size", None),
        )

    def to_dict(self):
        result = {
            "index": self.index,
            "offset": self.offset,
            "size": self.size,
            "end": self.end,
        }
        for name in (
            "cputype",
            "cpusubtype",
            "filetype",
            "magic",
            "endian",
            "file_size",
        ):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        return result

    def __repr__(self):
        return "<SliceInfo index=%d offset=%d size=%d>" % (
            self.index,
            self.offset,
            self.size,
        )


class Evidence(object):
    """One declaration that contributed to a range conclusion.

    *role* names the kind of declaration (for example ``segment.file``,
    ``section.zero_fill`` or ``conflict``).  *fields* keeps the raw values that
    were used, so a report does not depend on the current state of a parser
    object.
    """

    def __init__(
        self,
        role,
        slice_info,
        command_index=None,
        segname=None,
        sectname=None,
        fields=None,
        detail=None,
    ):
        self.role = role
        self.slice = slice_info
        self.command_index = command_index
        self.segname = segname
        self.sectname = sectname
        self.fields = dict(fields or {})
        self.detail = detail

    def to_dict(self):
        result = {
            "role": self.role,
            "slice_index": self.slice.index,
            "slice_offset": self.slice.offset,
            "slice_size": self.slice.size,
        }
        if self.command_index is not None:
            result["command_index"] = self.command_index
        if self.segname is not None:
            result["segname"] = self.segname
        if self.sectname is not None:
            result["sectname"] = self.sectname
        if self.fields:
            result["declared"] = dict(self.fields)
        if self.detail:
            result["detail"] = self.detail
        return result

    def compact(self):
        result = {
            "role": self.role,
            "slice_index": self.slice.index,
            "slice_offset": self.slice.offset,
        }
        if self.command_index is not None:
            result["command_index"] = self.command_index
        if self.segname is not None:
            result["segname"] = self.segname
        if self.sectname is not None:
            result["sectname"] = self.sectname
        if self.fields:
            result["declared"] = dict(self.fields)
        return result

    def key(self):
        return (
            self.role,
            self.slice.index,
            self.slice.offset,
            self.command_index,
            self.segname,
            self.sectname,
            tuple(sorted((k, repr(v)) for k, v in self.fields.items())),
            self.detail,
        )

    def __repr__(self):
        return "<Evidence %s slice=%d seg=%r sect=%r>" % (
            self.role,
            self.slice.index,
            self.segname,
            self.sectname,
        )


class Range(object):
    """A half-open interval with a conclusion and its source declarations."""

    def __init__(
        self,
        start,
        end,
        kind,
        space,
        evidence=None,
        reasons=None,
        synthetic=False,
    ):
        start = int(start)
        end = int(end)
        if end < start:
            raise ValueError("Range end %d is before start %d" % (end, start))
        if kind not in KINDS:
            raise ValueError("Unknown range kind %r" % (kind,))
        if space not in SPACES:
            raise ValueError("Unknown range space %r" % (space,))
        self.start = start
        self.end = end
        self.kind = kind
        self.space = space
        self.evidence = list(evidence or [])
        self.reasons = list(dict.fromkeys(reasons or []))
        self.synthetic = bool(synthetic)

    @property
    def length(self):
        return self.end - self.start

    @property
    def slice_indices(self):
        return sorted(set(item.slice.index for item in self.evidence))

    def contains(self, offset):
        return self.start <= offset < self.end

    def distance_to(self, offset):
        if offset < self.start:
            return self.start - offset
        if offset >= self.end:
            return offset - self.end + 1
        return 0

    def to_dict(self):
        return {
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "kind": self.kind,
            "space": self.space,
            "synthetic": self.synthetic,
            "slice_indices": self.slice_indices,
            "reasons": list(self.reasons),
            "evidence": [item.to_dict() for item in self.evidence],
        }

    def __repr__(self):
        return "<Range %s %s [0x%x, 0x%x) len=%d>" % (
            self.space,
            self.kind,
            self.start,
            self.end,
            self.length,
        )


class RangeLedger(object):
    """An offset-queryable account of the ranges in one or more slices."""

    def __init__(self, filename=None, slices=None, ranges=None):
        self.filename = filename
        self.slices = list(slices or [])
        self.ranges = sorted(list(ranges or []), key=self._sort_key)

    @staticmethod
    def _sort_key(item):
        return (item.space, item.start, item.end, item.synthetic, item.kind)

    def add(self, item):
        if not isinstance(item, Range):
            raise TypeError("RangeLedger.add expects a Range")
        self.ranges.append(item)
        self.ranges.sort(key=self._sort_key)

    def by_kind(self):
        """Return the ledger grouped into the three public interval kinds."""
        result = dict((kind, []) for kind in KINDS)
        for item in self.ranges:
            result[item.kind].append(item)
        return result

    @classmethod
    def combine(cls, ledgers, filename=None):
        """Aggregate ledgers without dropping any slice provenance.

        The ranges and :class:`SliceInfo` objects are copied by reference; no
        range or evidence record is rewritten, so the source slice of every
        conclusion remains intact.
        """
        ledgers = list(ledgers)
        slices = []
        ranges = []
        for ledger in ledgers:
            slices.extend(ledger.slices)
            ranges.extend(ledger.ranges)
        if filename is None and ledgers:
            filename = ledgers[0].filename
        return cls(filename=filename, slices=slices, ranges=ranges)

    def lookup(
        self, offset, space=FILE_SPACE, include_synthetic=True, slice_index=None
    ):
        """Return every interval that contains *offset*."""
        offset = int(offset)
        if space not in SPACES:
            raise ValueError("Unknown range space %r" % (space,))
        return [
            item
            for item in self.ranges
            if item.space == space
            and item.contains(offset)
            and (include_synthetic or not item.synthetic)
            and (slice_index is None or slice_index in item.slice_indices)
        ]

    def nearest(
        self,
        offset,
        space=FILE_SPACE,
        limit=5,
        include_synthetic=True,
        max_distance=None,
        slice_index=None,
    ):
        """Return ``(distance, Range)`` pairs ordered by distance."""
        offset = int(offset)
        if space not in SPACES:
            raise ValueError("Unknown range space %r" % (space,))
        result = []
        for item in self.ranges:
            if item.space != space:
                continue
            if item.synthetic and not include_synthetic:
                continue
            if slice_index is not None and slice_index not in item.slice_indices:
                continue
            distance = item.distance_to(offset)
            if max_distance is not None and distance > max_distance:
                continue
            result.append((distance, item))
        result.sort(
            key=lambda pair: (
                pair[0],
                pair[1].start,
                pair[1].end,
                pair[1].synthetic,
                pair[1].kind,
            )
        )
        if limit is not None:
            result = result[: int(limit)]
        return result

    def report(
        self,
        offset,
        space=FILE_SPACE,
        limit=5,
        include_synthetic=True,
        slice_index=None,
    ):
        """Return the evidence a reviewer needs for *offset*.

        ``matches`` are the intervals that actually contain the offset.  When
        there are none, ``nearby`` still contains the closest declarations and
        the conclusion is ``unclaimed``.  The same structure is used by the
        command line JSON report.
        """
        offset = int(offset)
        matches = self.lookup(
            offset,
            space=space,
            include_synthetic=include_synthetic,
            slice_index=slice_index,
        )
        nearest = self.nearest(
            offset,
            space=space,
            limit=limit,
            include_synthetic=include_synthetic,
            slice_index=slice_index,
        )
        if matches:
            conclusion = _conclusion(matches)
            evidence_ranges = matches
        else:
            conclusion = "unclaimed"
            evidence_ranges = [item for _distance, item in nearest]

        nearby = []
        for distance, item in nearest:
            data = item.to_dict()
            data["distance"] = distance
            nearby.append(data)

        evidence_items = _unique_evidence(
            evidence for item in evidence_ranges for evidence in item.evidence
        )

        result = {
            "filename": self.filename,
            "offset": offset,
            "space": space,
            "conclusion": conclusion,
            "matches": [item.to_dict() for item in matches],
            "nearby": nearby,
            "evidence": [item.to_dict() for item in evidence_items],
        }
        if slice_index is not None:
            result["slice_index"] = slice_index
        return result

    def to_dict(self, offset=None, space=FILE_SPACE, slice_index=None):
        if offset is not None:
            return self.report(offset, space=space, slice_index=slice_index)
        return {
            "filename": self.filename,
            "slices": [item.to_dict() for item in self.slices],
            "ranges": [item.to_dict() for item in self.ranges],
        }

    def __iter__(self):
        return iter(self.ranges)

    def __len__(self):
        return len(self.ranges)

    def __repr__(self):
        return "<RangeLedger filename=%r slices=%d ranges=%d>" % (
            self.filename,
            len(self.slices),
            len(self.ranges),
        )


RangeAccount = RangeLedger


def _conclusion(matches):
    kinds = set(item.kind for item in matches)
    if CONTRADICTION in kinds:
        return CONTRADICTION
    if len(kinds) == 1:
        return next(iter(kinds))
    return "mixed"


class _Claim(object):
    __slots__ = (
        "start",
        "end",
        "kind",
        "evidence",
        "reason",
        "synthetic",
        "override",
    )

    def __init__(
        self,
        start,
        end,
        kind,
        evidence,
        reason=None,
        synthetic=False,
        override=False,
    ):
        self.start = int(start)
        self.end = int(end)
        self.kind = kind
        self.evidence = evidence
        self.reason = reason
        self.synthetic = bool(synthetic)
        self.override = bool(override)


def _outside(start, end, keep_start, keep_end):
    """Return the portions of ``[start, end)`` outside the kept interval."""
    if end <= start:
        return []
    if keep_end <= keep_start:
        return [(start, end)]
    result = []
    if start < keep_start:
        result.append((start, min(end, keep_start)))
    if end > keep_end:
        result.append((max(start, keep_end), end))
    return [(a, b) for a, b in result if b > a]


def _intersection(start_a, end_a, start_b, end_b):
    start = max(start_a, start_b)
    end = min(end_a, end_b)
    if end <= start:
        return None
    return (start, end)


def _section_is_zerofill(section):
    method = getattr(section, "is_zerofill", None)
    if method is not None:
        return bool(method())
    flags = int(getattr(section, "flags", 0))
    return (flags & mach_o.SECTION_TYPE) in mach_o.ZERO_FILL_SECTION_TYPES


class _SliceBuilder(object):
    def __init__(self, header, slice_info):
        self.header = header
        self.slice = slice_info
        self.file_claims = []
        self.vm_claims = []
        self._segment_file_ranges = []
        self._segment_vm_ranges = []
        self._section_file_ranges = []
        self._section_vm_ranges = []
        self._record_end = self._physical_end()

    def _physical_end(self):
        end = self.slice.end
        file_size = self.slice.file_size
        if file_size is not None:
            end = min(end, file_size)
        return end

    def _add_file(self, start, end, kind, evidence, reason=None, synthetic=False):
        if end > start:
            self.file_claims.append(
                _Claim(start, end, kind, evidence, reason, synthetic)
            )

    def _add_vm(
        self, start, end, kind, evidence, reason=None, synthetic=False, override=False
    ):
        if end > start:
            self.vm_claims.append(
                _Claim(start, end, kind, evidence, reason, synthetic, override)
            )

    def _conflict(
        self,
        space,
        start,
        end,
        reason,
        sources,
        command_index=None,
        segname=None,
        sectname=None,
        fields=None,
    ):
        if end <= start:
            return
        declared = {
            "reason": reason,
            "sources": [source.compact() for source in sources if source is not None],
        }
        if fields:
            declared.update(fields)
        evidence = Evidence(
            "conflict",
            self.slice,
            command_index=command_index,
            segname=segname,
            sectname=sectname,
            fields=declared,
            detail=reason,
        )
        if space == FILE_SPACE:
            self._add_file(start, end, CONTRADICTION, evidence, reason=reason)
        else:
            self._add_vm(start, end, CONTRADICTION, evidence, reason=reason)

    def _add_readable_file(self, start, end, evidence, conflict_fields=None):
        read_start = max(start, self.slice.offset)
        read_end = min(end, self._record_end)
        if read_end > read_start:
            self._add_file(read_start, read_end, READABLE, evidence)
        for a, b in _outside(start, end, read_start, read_end):
            self._conflict(
                FILE_SPACE,
                a,
                b,
                "file range extends past the record or slice",
                [evidence],
                command_index=evidence.command_index,
                segname=evidence.segname,
                sectname=evidence.sectname,
                fields=conflict_fields,
            )

    def build(self):
        self._account_header()
        for command_index, (load_command, command, data) in enumerate(
            self.header.commands or []
        ):
            if load_command.cmd not in (mach_o.LC_SEGMENT, mach_o.LC_SEGMENT_64):
                continue
            sections = data if isinstance(data, (list, tuple)) else []
            self._account_segment(command_index, load_command, command, sections)

        self._mark_overlaps()
        ranges = self._build_space(FILE_SPACE, self.file_claims)
        ranges.extend(self._build_space(VM_SPACE, self.vm_claims))
        return ranges

    def _account_header(self):
        total_size = int(getattr(self.header, "total_size", 0) or 0)
        if total_size <= 0:
            return
        header = getattr(self.header, "header", None)
        fields = {
            "total_size": total_size,
            "ncmds": int(getattr(header, "ncmds", 0) or 0),
            "sizeofcmds": int(getattr(header, "sizeofcmds", 0) or 0),
        }
        evidence = Evidence(
            "macho-header",
            self.slice,
            fields=fields,
            detail="Mach-O header and load commands",
        )
        start = self.slice.offset
        end = start + total_size
        self._add_readable_file(start, end, evidence)

        if self.slice.end > self._record_end:
            self._conflict(
                FILE_SPACE,
                max(self.slice.offset, self._record_end),
                self.slice.end,
                "slice extends past the end of the file",
                [evidence],
            )

    def _account_segment(self, command_index, load_command, command, sections):
        segname = _text(getattr(command, "segname", ""))
        vmaddr = int(getattr(command, "vmaddr", 0))
        vmsize = int(getattr(command, "vmsize", 0))
        fileoff = int(getattr(command, "fileoff", 0))
        filesize = int(getattr(command, "filesize", 0))
        maxprot = int(getattr(command, "maxprot", 0))
        initprot = int(getattr(command, "initprot", 0))
        flags = int(getattr(command, "flags", 0))
        nsects = int(getattr(command, "nsects", 0))

        seg_start = self.slice.offset + fileoff
        seg_end = seg_start + filesize
        vm_start = vmaddr
        vm_end = vmaddr + vmsize
        file_size = min(filesize, vmsize)
        vm_file_end = vm_start + file_size

        common = {
            "segname": segname,
            "vmaddr": vmaddr,
            "vmsize": vmsize,
            "fileoff": fileoff,
            "filesize": filesize,
            "maxprot": maxprot,
            "initprot": initprot,
            "nsects": nsects,
            "flags": flags,
            "command": int(load_command.cmd),
        }
        file_evidence = Evidence(
            "segment.file",
            self.slice,
            command_index=command_index,
            segname=segname,
            fields=common,
            detail="segment declares a file-backed range",
        )
        vm_evidence = Evidence(
            "segment.vm",
            self.slice,
            command_index=command_index,
            segname=segname,
            fields=common,
            detail="segment declares a virtual-memory range",
        )
        file_zero_evidence = Evidence(
            "segment.zero_fill",
            self.slice,
            command_index=command_index,
            segname=segname,
            fields=dict(common, projection="file-tail"),
            detail="segment tail is supplied by the loader as zeroes",
        )
        vm_zero_evidence = Evidence(
            "segment.zero_fill",
            self.slice,
            command_index=command_index,
            segname=segname,
            fields=dict(common, projection="vm-tail"),
            detail="segment tail is supplied by the loader as zeroes",
        )

        if filesize > 0:
            self._add_readable_file(seg_start, seg_start + file_size, file_evidence)
            self._segment_file_ranges.append(
                (seg_start, seg_start + file_size, file_evidence)
            )

        if filesize > vmsize:
            self._conflict(
                FILE_SPACE,
                seg_start + vmsize,
                seg_end,
                "segment filesize exceeds its vmsize",
                [file_evidence, vm_evidence],
                command_index=command_index,
                segname=segname,
                fields=common,
            )

        if seg_end > _MAX_U64 or vm_end > _MAX_U64:
            self._conflict(
                FILE_SPACE if seg_end > _MAX_U64 else VM_SPACE,
                seg_start if seg_end > _MAX_U64 else vm_start,
                seg_end if seg_end > _MAX_U64 else vm_end,
                "segment range overflows a 64-bit address",
                [file_evidence, vm_evidence],
                command_index=command_index,
                segname=segname,
                fields=common,
            )

        if vmsize > 0:
            if vm_file_end > vm_start:
                self._add_vm(vm_start, vm_file_end, READABLE, vm_evidence)
            if vm_end > vm_file_end:
                self._add_vm(vm_file_end, vm_end, ZERO_FILL, vm_zero_evidence)
                if filesize > 0:
                    self._add_file(
                        seg_start + filesize,
                        seg_start + filesize + (vmsize - filesize),
                        ZERO_FILL,
                        file_zero_evidence,
                        synthetic=True,
                    )
            self._segment_vm_ranges.append((vm_start, vm_end, vm_evidence))

        for section_index, section in enumerate(sections):
            self._account_section(
                command_index,
                command,
                common,
                section_index,
                section,
                seg_start,
                seg_end,
                vm_start,
                vm_end,
                vm_file_end,
                filesize,
            )

    def _account_section(
        self,
        command_index,
        command,
        segment_fields,
        section_index,
        section,
        seg_start,
        seg_end,
        vm_start,
        vm_end,
        vm_file_end,
        filesize,
    ):
        segname = segment_fields["segname"]
        sectname = _text(getattr(section, "sectname", ""))
        section_segname = _text(getattr(section, "segname", ""))
        addr = int(getattr(section, "addr", 0))
        size = int(getattr(section, "size", 0))
        offset = int(getattr(section, "offset", 0))
        flags = int(getattr(section, "flags", 0))
        align = int(getattr(section, "align", 0))
        reloff = int(getattr(section, "reloff", 0))
        nreloc = int(getattr(section, "nreloc", 0))
        section_type = flags & mach_o.SECTION_TYPE
        is_zerofill = _section_is_zerofill(section)

        fields = {
            "sectname": sectname,
            "segname": section_segname,
            "addr": addr,
            "size": size,
            "offset": offset,
            "align": align,
            "reloff": reloff,
            "nreloc": nreloc,
            "flags": flags,
            "section_type": section_type,
            "section_type_name": mach_o.FLAG_SECTION_TYPES.get(
                section_type, str(section_type)
            ),
            "zerofill": is_zerofill,
            "section_index": section_index,
        }
        loaded = getattr(section, "section_data_loaded", None)
        truncated = getattr(section, "section_data_truncated", None)
        if loaded is not None:
            fields["loaded_bytes"] = int(loaded)
        if truncated is not None:
            fields["truncated"] = bool(truncated)

        section_vm_evidence = Evidence(
            "section.zero_fill" if is_zerofill else "section.vm",
            self.slice,
            command_index=command_index,
            segname=segname,
            sectname=sectname,
            fields=fields,
            detail=(
                "section is supplied by the loader as zeroes"
                if is_zerofill
                else "section declares readable virtual memory"
            ),
        )
        section_file_evidence = Evidence(
            "section.file",
            self.slice,
            command_index=command_index,
            segname=segname,
            sectname=sectname,
            fields=fields,
            detail="section declares file-backed bytes",
        )

        if size <= 0:
            return

        section_vm_end = addr + size
        if section_vm_end > _MAX_U64:
            self._conflict(
                VM_SPACE,
                addr,
                section_vm_end,
                "section virtual-memory range overflows a 64-bit address",
                [section_vm_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

        vm_kind = ZERO_FILL if is_zerofill else READABLE
        self._add_vm(
            addr,
            section_vm_end,
            vm_kind,
            section_vm_evidence,
            override=bool(is_zerofill and offset == 0),
        )
        self._section_vm_ranges.append((addr, section_vm_end, section_vm_evidence))

        if section_segname and segname and section_segname != segname:
            self._conflict(
                VM_SPACE,
                addr,
                section_vm_end,
                "section segname does not match its parent segment",
                [section_vm_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )
            if not is_zerofill:
                self._conflict(
                    FILE_SPACE,
                    self.slice.offset + offset,
                    self.slice.offset + offset + size,
                    "section segname does not match its parent segment",
                    [section_file_evidence],
                    command_index=command_index,
                    segname=segname,
                    sectname=sectname,
                    fields=fields,
                )

        for outside_start, outside_end in _outside(
            addr, section_vm_end, vm_start, vm_end
        ):
            self._conflict(
                VM_SPACE,
                outside_start,
                outside_end,
                "section virtual-memory range is outside its parent segment",
                [section_vm_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

        file_start = self.slice.offset + offset
        file_end = file_start + size

        if is_zerofill:
            if offset != 0 and filesize > 0:
                overlap = _intersection(file_start, file_end, seg_start, seg_end)
                if overlap is not None:
                    self._conflict(
                        FILE_SPACE,
                        overlap[0],
                        overlap[1],
                        "zero-fill section declares file bytes stored by its segment",
                        [section_file_evidence],
                        command_index=command_index,
                        segname=segname,
                        sectname=sectname,
                        fields=fields,
                    )

                if vm_start <= addr <= vm_end:
                    projection_start = seg_start + (addr - vm_start)
                    self._conflict(
                        FILE_SPACE,
                        projection_start,
                        projection_start + size,
                        "zero-fill section declares a nonzero file offset",
                        [section_file_evidence],
                        command_index=command_index,
                        segname=segname,
                        sectname=sectname,
                        fields=fields,
                    )

            if filesize > 0 and vm_start <= addr <= vm_end:
                projection_start = seg_start + (addr - vm_start)
                self._add_file(
                    projection_start,
                    projection_start + size,
                    ZERO_FILL,
                    section_vm_evidence,
                    synthetic=True,
                )
            return

        self._add_readable_file(file_start, file_end, section_file_evidence)
        self._section_file_ranges.append((file_start, file_end, section_file_evidence))

        if offset == 0:
            self._conflict(
                FILE_SPACE,
                file_start,
                file_end,
                "file-backed section points at the file header",
                [section_file_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

        for outside_start, outside_end in _outside(
            file_start, file_end, seg_start, seg_end
        ):
            self._conflict(
                FILE_SPACE,
                outside_start,
                outside_end,
                "section file range is outside its parent segment",
                [section_file_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

        tail = _intersection(addr, section_vm_end, vm_file_end, vm_end)
        if tail is not None and filesize > 0:
            self._conflict(
                VM_SPACE,
                tail[0],
                tail[1],
                "file-backed section overlaps zero-filled segment memory",
                [section_vm_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )
            tail_file_start = file_start + (tail[0] - addr)
            tail_file_end = file_start + (tail[1] - addr)
            self._conflict(
                FILE_SPACE,
                tail_file_start,
                tail_file_end,
                "section file bytes map to zero-filled segment memory",
                [section_file_evidence, section_vm_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

        if truncated and loaded is not None and int(loaded) < size:
            missing_start = file_start + int(loaded)
            self._conflict(
                FILE_SPACE,
                missing_start,
                file_end,
                "loader could not read all declared section bytes",
                [section_file_evidence],
                command_index=command_index,
                segname=segname,
                sectname=sectname,
                fields=fields,
            )

    def _mark_overlaps(self):
        self._mark_range_overlaps(
            FILE_SPACE,
            self._segment_file_ranges,
            "segment file ranges overlap",
        )
        self._mark_range_overlaps(
            VM_SPACE, self._segment_vm_ranges, "segment virtual-memory ranges overlap"
        )
        self._mark_range_overlaps(
            VM_SPACE, self._section_vm_ranges, "section virtual-memory ranges overlap"
        )
        self._mark_range_overlaps(
            FILE_SPACE, self._section_file_ranges, "section file ranges overlap"
        )

    def _mark_range_overlaps(self, space, ranges, reason):
        for index, (start_a, end_a, evidence_a) in enumerate(ranges):
            for start_b, end_b, evidence_b in ranges[index + 1 :]:
                overlap = _intersection(start_a, end_a, start_b, end_b)
                if overlap is None:
                    continue
                self._conflict(
                    space,
                    overlap[0],
                    overlap[1],
                    reason,
                    [evidence_a, evidence_b],
                    command_index=evidence_a.command_index,
                    segname=evidence_a.segname,
                    sectname=evidence_a.sectname,
                )

    def _build_space(self, space, claims):
        if not claims:
            return []
        points = set()
        for claim in claims:
            points.add(claim.start)
            points.add(claim.end)
        points = sorted(points)
        result = []
        for start, end in zip(points, points[1:]):
            active = [
                claim for claim in claims if claim.start < end and claim.end > start
            ]
            if not active:
                continue

            conflicts = [claim for claim in active if claim.kind == CONTRADICTION]
            readable = [
                claim
                for claim in active
                if claim.kind == READABLE and not claim.synthetic
            ]
            zero = [
                claim
                for claim in active
                if claim.kind == ZERO_FILL and not claim.synthetic
            ]
            synthetic_zero = [
                claim for claim in active if claim.kind == ZERO_FILL and claim.synthetic
            ]
            overrides = [claim for claim in active if claim.override]
            readable_sections = [
                claim
                for claim in readable
                if claim.evidence.role.startswith("section.")
            ]

            reasons = []
            synthetic = False
            if conflicts:
                kind = CONTRADICTION
                winning = active
                reasons.extend(
                    claim.reason for claim in conflicts if claim.reason is not None
                )
                if readable and zero:
                    reasons.append("readable and zero-fill declarations overlap")
            elif space == VM_SPACE and overrides:
                if readable_sections:
                    kind = CONTRADICTION
                    winning = active
                    reasons.append(
                        "zero-fill section overrides a readable section "
                        "in the same virtual range"
                    )
                else:
                    kind = ZERO_FILL
                    winning = zero
            elif readable and zero:
                kind = CONTRADICTION
                winning = active
                reasons.append("readable and zero-fill declarations overlap")
            elif readable:
                kind = READABLE
                winning = readable
            elif zero:
                kind = ZERO_FILL
                winning = zero
            elif synthetic_zero:
                kind = ZERO_FILL
                winning = synthetic_zero
                synthetic = True
            else:
                continue

            evidence = _unique_evidence(claim.evidence for claim in winning)
            item = Range(
                start,
                end,
                kind,
                space,
                evidence=evidence,
                reasons=reasons,
                synthetic=synthetic,
            )
            if result and _can_merge(result[-1], item):
                result[-1].end = item.end
            else:
                result.append(item)
        return result


def _unique_evidence(items):
    seen = set()
    result = []
    for item in items:
        key = item.key()
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    result.sort(key=lambda evidence: evidence.key())
    return result


def _can_merge(left, right):
    if left.end != right.start:
        return False
    if left.kind != right.kind or left.space != right.space:
        return False
    if left.synthetic != right.synthetic:
        return False
    if left.reasons != right.reasons:
        return False
    return [item.key() for item in left.evidence] == [
        item.key() for item in right.evidence
    ]


def account_header(header, index=0):
    """Build a ledger for a single :class:`macholib.MachO.MachOHeader`."""
    slice_info = SliceInfo.from_header(header, index=index)
    builder = _SliceBuilder(header, slice_info)
    filename = getattr(getattr(header, "parent", None), "filename", None)
    return RangeLedger(
        filename=filename,
        slices=[slice_info],
        ranges=builder.build(),
    )


def account_macho(macho):
    """Build one ledger covering every slice of a :class:`MachO` object."""
    slices = []
    ranges = []
    for index, header in enumerate(macho.headers):
        slice_info = SliceInfo.from_header(header, index=index)
        builder = _SliceBuilder(header, slice_info)
        slices.append(slice_info)
        ranges.extend(builder.build())

    for left_index, left in enumerate(slices):
        for right in slices[left_index + 1 :]:
            overlap = _intersection(left.offset, left.end, right.offset, right.end)
            if overlap is None:
                continue
            left_evidence = Evidence(
                "slice",
                left,
                fields={"offset": left.offset, "size": left.size},
                detail="slice file range",
            )
            right_evidence = Evidence(
                "slice",
                right,
                fields={"offset": right.offset, "size": right.size},
                detail="slice file range",
            )
            conflict = Evidence(
                "conflict",
                left,
                fields={
                    "reason": "slice file ranges overlap",
                    "sources": [
                        left_evidence.compact(),
                        right_evidence.compact(),
                    ],
                },
                detail="slice file ranges overlap",
            )
            ranges.append(
                Range(
                    overlap[0],
                    overlap[1],
                    CONTRADICTION,
                    FILE_SPACE,
                    evidence=[conflict, left_evidence, right_evidence],
                    reasons=["slice file ranges overlap"],
                )
            )

    return RangeLedger(
        filename=getattr(macho, "filename", None),
        slices=slices,
        ranges=ranges,
    )


def account_file(path, allow_unknown_load_commands=False):
    """Read *path* and return its :class:`RangeLedger`."""
    from macholib.MachO import MachO

    macho = MachO(path, allow_unknown_load_commands=allow_unknown_load_commands)
    return account_macho(macho)


def _format_range(item):
    marker = " synthetic" if item.synthetic else ""
    return "0x%x-0x%x %s (%s%s)" % (
        item.start,
        item.end,
        item.kind,
        item.space,
        marker,
    )


def _print_report(report):
    print(
        "offset 0x%x (%s): %s"
        % (report["offset"], report["space"], report["conclusion"])
    )
    for item in report["matches"]:
        print("  match %s" % _format_range_dict(item))
        for evidence in item["evidence"]:
            print("    %s" % _format_evidence(evidence))
    if not report["matches"]:
        for item in report["nearby"][:3]:
            print(
                "  nearby +%d %s" % (item.get("distance", 0), _format_range_dict(item))
            )
            for evidence in item["evidence"]:
                print("    %s" % _format_evidence(evidence))


def _format_range_dict(item):
    marker = " synthetic" if item.get("synthetic") else ""
    return "0x%x-0x%x %s (%s%s)" % (
        item["start"],
        item["end"],
        item["kind"],
        item["space"],
        marker,
    )


def _format_evidence(evidence):
    parts = [evidence["role"], "slice=%d" % evidence["slice_index"]]
    if "command_index" in evidence:
        parts.append("cmd=%d" % evidence["command_index"])
    if "segname" in evidence:
        parts.append("seg=%s" % evidence["segname"])
    if "sectname" in evidence:
        parts.append("sect=%s" % evidence["sectname"])
    if evidence.get("detail"):
        parts.append(evidence["detail"])
    return " ".join(parts)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m macholib.ranges",
        description="Account for Mach-O segment and section byte ranges",
    )
    parser.add_argument("filename", help="Mach-O or fat Mach-O file")
    parser.add_argument(
        "--offset",
        type=lambda value: int(value, 0),
        default=None,
        help="File or virtual-memory offset to explain",
    )
    parser.add_argument(
        "--space", choices=SPACES, default=FILE_SPACE, help="Offset space"
    )
    parser.add_argument(
        "--slice",
        dest="slice_index",
        type=int,
        default=None,
        help="Only report on this slice index",
    )
    parser.add_argument("--limit", type=int, default=5, help="Nearby ranges to show")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument(
        "--allow-unknown-load-commands",
        action="store_true",
        help="Do not fail on unknown load commands",
    )
    args = parser.parse_args(argv)

    try:
        ledger = account_file(
            args.filename,
            allow_unknown_load_commands=args.allow_unknown_load_commands,
        )
    except (IOError, OSError, ValueError) as exc:
        print("%s: %s" % (args.filename, exc), file=sys.stderr)
        return 1

    if args.offset is None:
        data = ledger.to_dict()
        if args.json:
            print(json.dumps(data, indent=2, sort_keys=True))
        else:
            print("slices: %d, ranges: %d" % (len(ledger.slices), len(ledger)))
            for item in ledger:
                print("  %s" % _format_range(item))
        return 0

    report = ledger.report(
        args.offset,
        space=args.space,
        limit=args.limit,
        slice_index=args.slice_index,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
