#-------------------------------------------------------------------------------
# elftools: elf/loadmap.py
#
# Load provenance map: for every virtual address of a static ELF image,
# record *all* loading interpretations (file-backed bytes, mandated zero
# fill, conflicting mappings) derived from PT_LOAD segments (p_filesz,
# p_memsz, p_align) cross-checked against SHF_ALLOC section types.
#
# Motivation: firmware forensic reports sometimes treat the runtime
# zero-filled region (.bss, p_memsz > p_filesz) as if those zero bytes
# were physically stored in the file, which can make two different
# artifacts look identical.  This module keeps the provenance of every
# loaded byte explicit so comparisons can distinguish "bytes with the
# same file origin" from "bytes that merely load to the same value".
#
# Only static files (ET_EXEC) are supported: shared objects, PIE
# binaries and core dumps need a runtime relocation base that a static
# analysis cannot provide.
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from bisect import bisect_right
from enum import Enum
from typing import TYPE_CHECKING, NamedTuple

from ..common.exceptions import ELFError
from ..common.utils import stream_read
from .constants import SH_FLAGS

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .elffile import ELFFile


class LoadKind(Enum):
    """ How a loaded byte comes into existence at runtime.
    """
    #: The byte is physically stored in the file.
    FILE = 'file'
    #: The byte is mandated to be zero by the loader (p_memsz > p_filesz
    #: or an SHT_NOBITS section); it is not stored anywhere in the file.
    ZEROFILL = 'zerofill'


class ProvenanceSource(NamedTuple):
    """ Where a loading interpretation comes from.
    """
    #: 'segment' or 'section'
    origin: str
    #: Index of the segment/section in its header table.
    index: int
    #: Human readable name ('PT_LOAD' or the section name).
    name: str


class LoadInterpretation(NamedTuple):
    """ One possible explanation of a loaded byte.

        A single address may carry several interpretations (e.g. a
        PT_LOAD segment and a section agreeing on it, or two overlapping
        segments disagreeing).  All of them are kept; none is picked
        arbitrarily.
    """
    kind: LoadKind
    source: ProvenanceSource
    #: For FILE interpretations: file_offset == vaddr + delta, constant
    #: over the whole segment/section.  None for ZEROFILL.
    delta: int | None


class LoadInterval(NamedTuple):
    """ A maximal address range with a uniform set of interpretations.
    """
    start: int
    end: int
    interpretations: frozenset[LoadInterpretation]
    #: True when the interpretations disagree about the provenance of
    #: these addresses (different file offsets, or file bytes vs. zero
    #: fill).  Such addresses have no single load story.
    conflict: bool
    #: True when a covering PT_LOAD is malformed (p_vaddr/p_offset not
    #: congruent modulo p_align, or p_filesz > p_memsz), so loader
    #: behavior here is implementation defined.
    anomalous: bool


class ByteVerdict(Enum):
    """ Outcome of comparing one loaded byte against another.
    """
    #: Both bytes are backed by real file content and the stored bytes
    #: are equal.
    SAME_ORIGIN = 'same_origin'
    #: The loaded values are equal, but at least one side is mandated
    #: zero fill rather than file content.
    LOAD_VALUE_EQUAL = 'load_value_equal'
    #: The loaded values differ.
    DIFFERENT = 'different'
    #: Provenance is ambiguous on at least one side (conflicting
    #: mappings or a malformed segment); no verdict can be given without
    #: arbitrarily picking one interpretation.
    DISPUTED = 'disputed'
    #: At least one of the addresses is not loaded at all.
    UNMAPPED = 'unmapped'


class CompareInterval(NamedTuple):
    """ A maximal address range with a uniform comparison verdict.
    """
    start: int
    end: int
    verdict: ByteVerdict


def _interpretations_compatible(interps):
    """ Do all interpretations agree on a single provenance story?
    """
    deltas = {i.delta for i in interps if i.kind is LoadKind.FILE}
    has_zerofill = any(i.kind is LoadKind.ZEROFILL for i in interps)
    return len(deltas) <= 1 and not (deltas and has_zerofill)


class LoadProvenanceMap:
    """ Provenance of every loadable byte of a static ELF file.

        Built from the PT_LOAD segments (p_filesz/p_memsz/p_align)
        cross-checked against the SHF_ALLOC sections (SHT_NOBITS implies
        zero fill, other allocated sections imply file bytes).  Only
        static (ET_EXEC) files are supported.
    """
    def __init__(self, elffile):
        if elffile['e_type'] != 'ET_EXEC':
            raise ELFError(
                'LoadProvenanceMap only handles static (ET_EXEC) files, '
                "got %r" % (elffile['e_type'],))
        self.elffile = elffile
        #: Human readable descriptions of malformed segment geometry.
        self.anomalies = []
        self._intervals = self._build()

    #------------------------- public API -------------------------

    def iter_intervals(self):
        """ Iterate over all mapped intervals in address order.
        """
        return iter(self._intervals)

    def interpretations_at(self, addr):
        """ All loading interpretations for addr (empty if not loaded).
        """
        interval = self._interval_at(addr)
        return interval.interpretations if interval else frozenset()

    def is_conflicted_at(self, addr):
        interval = self._interval_at(addr)
        return bool(interval and interval.conflict)

    def is_anomalous_at(self, addr):
        interval = self._interval_at(addr)
        return bool(interval and interval.anomalous)

    def file_offset_at(self, addr):
        """ The file offset backing addr, if unambiguously file-backed.
        """
        interps = self.interpretations_at(addr)
        if not interps or not _interpretations_compatible(interps):
            return None
        for interp in interps:
            if interp.kind is LoadKind.FILE:
                return addr + interp.delta
        return None

    def loaded_value_at(self, addr):
        """ The loaded byte value at addr, or None when unmapped or when
            the provenance is disputed (conflicting/anomalous), in which
            case no single value can be stated honestly.
        """
        interps = self.interpretations_at(addr)
        if (not interps or not _interpretations_compatible(interps)
                or self.is_anomalous_at(addr)):
            return None
        for interp in interps:
            if interp.kind is LoadKind.FILE:
                return stream_read(self.elffile.stream, addr + interp.delta, 1)[0]
        return 0  # pure zero fill

    def compare_at(self, addr, other, other_addr):
        """ Compare the loaded byte at addr in this image with the byte
            at other_addr in another image.
        """
        interps_self = self.interpretations_at(addr)
        interps_other = other.interpretations_at(other_addr)
        if not interps_self or not interps_other:
            return ByteVerdict.UNMAPPED
        if (not _interpretations_compatible(interps_self)
                or not _interpretations_compatible(interps_other)
                or self.is_anomalous_at(addr)
                or other.is_anomalous_at(other_addr)):
            return ByteVerdict.DISPUTED
        file_self = self.file_offset_at(addr)
        file_other = other.file_offset_at(other_addr)
        if file_self is not None and file_other is not None:
            byte_self = stream_read(self.elffile.stream, file_self, 1)[0]
            byte_other = stream_read(other.elffile.stream, file_other, 1)[0]
            return (ByteVerdict.SAME_ORIGIN if byte_self == byte_other
                    else ByteVerdict.DIFFERENT)
        value_self = (0 if file_self is None
                      else stream_read(self.elffile.stream, file_self, 1)[0])
        value_other = (0 if file_other is None
                       else stream_read(other.elffile.stream, file_other, 1)[0])
        return (ByteVerdict.LOAD_VALUE_EQUAL if value_self == value_other
                else ByteVerdict.DIFFERENT)

    def compare_intervals(self, other):
        """ Compare this image against another over the union of their
            loaded addresses, yielding maximal ranges with a uniform
            verdict.  Addresses are taken from each map's own virtual
            address space (identity mapping).
        """
        boundaries = set()
        for interval in self._intervals:
            boundaries.update((interval.start, interval.end))
        for interval in other._intervals:
            boundaries.update((interval.start, interval.end))
        ordered = sorted(boundaries)
        pending = None
        for start, end in zip(ordered, ordered[1:]):
            if start == end:
                continue
            for run in self._compare_elementary(other, start, end):
                if (pending is not None
                        and pending.verdict == run.verdict
                        and pending.end == run.start):
                    pending = CompareInterval(pending.start, run.end,
                                              pending.verdict)
                else:
                    if pending is not None:
                        yield pending
                    pending = run
        if pending is not None:
            yield pending

    #------------------------- internals -------------------------

    def _interval_at(self, addr):
        starts = [iv.start for iv in self._intervals]
        pos = bisect_right(starts, addr) - 1
        if 0 <= pos < len(self._intervals):
            interval = self._intervals[pos]
            if interval.start <= addr < interval.end:
                return interval
        return None

    def _build(self):
        # (start, end, interpretation, anomalous)
        events = []

        for index, segment in enumerate(self.elffile.iter_segments()):
            if segment['p_type'] != 'PT_LOAD':
                continue
            vaddr = segment['p_vaddr']
            offset = segment['p_offset']
            filesz = segment['p_filesz']
            memsz = segment['p_memsz']
            align = segment['p_align']
            if memsz == 0:
                continue
            anomalous = False
            if align > 1 and vaddr % align != offset % align:
                anomalous = True
                self.anomalies.append(
                    'PT_LOAD #%d: p_vaddr %#x and p_offset %#x are not '
                    'congruent modulo p_align %#x'
                    % (index, vaddr, offset, align))
            if filesz > memsz:
                anomalous = True
                self.anomalies.append(
                    'PT_LOAD #%d: p_filesz %#x exceeds p_memsz %#x; '
                    'clamping file-backed range' % (index, filesz, memsz))
                filesz = memsz
            source = ProvenanceSource('segment', index, 'PT_LOAD')
            if filesz:
                events.append((vaddr, vaddr + filesz, LoadInterpretation(
                    LoadKind.FILE, source, offset - vaddr), anomalous))
            if memsz > filesz:
                events.append((vaddr + filesz, vaddr + memsz,
                               LoadInterpretation(LoadKind.ZEROFILL, source,
                                                  None), anomalous))

        for index, section in enumerate(self.elffile.iter_sections()):
            if not section['sh_flags'] & SH_FLAGS.SHF_ALLOC:
                continue
            size = section['sh_size']
            if size == 0:
                continue
            addr = section['sh_addr']
            source = ProvenanceSource('section', index, section.name)
            if section['sh_type'] == 'SHT_NOBITS':
                events.append((addr, addr + size, LoadInterpretation(
                    LoadKind.ZEROFILL, source, None), False))
            elif section['sh_type'] != 'SHT_NULL':
                events.append((addr, addr + size, LoadInterpretation(
                    LoadKind.FILE, source, section['sh_offset'] - addr),
                               False))

        boundaries = sorted({b for ev in events for b in (ev[0], ev[1])})
        intervals = []
        for start, end in zip(boundaries, boundaries[1:]):
            if start == end:
                continue
            covering = [ev for ev in events
                        if ev[0] <= start and end <= ev[1]]
            if not covering:
                continue
            interps = frozenset(ev[2] for ev in covering)
            anomalous = any(ev[3] for ev in covering)
            intervals.append(LoadInterval(
                start, end, interps,
                not _interpretations_compatible(interps), anomalous))
        return intervals

    def _compare_elementary(self, other, start, end):
        """ Verdict runs inside [start, end), where both maps have
            uniform interpretation sets.
        """
        interps_self = self.interpretations_at(start)
        interps_other = other.interpretations_at(start)
        if not interps_self or not interps_other:
            yield CompareInterval(start, end, ByteVerdict.UNMAPPED)
            return
        if (not _interpretations_compatible(interps_self)
                or not _interpretations_compatible(interps_other)
                or self.is_anomalous_at(start)
                or other.is_anomalous_at(start)):
            yield CompareInterval(start, end, ByteVerdict.DISPUTED)
            return
        file_self = self.file_offset_at(start)
        file_other = other.file_offset_at(start)
        length = end - start
        if file_self is not None and file_other is not None:
            data_self = stream_read(self.elffile.stream, file_self, length)
            data_other = stream_read(other.elffile.stream, file_other, length)
            for run in self._split_runs(start, data_self, data_other,
                                        ByteVerdict.SAME_ORIGIN,
                                        ByteVerdict.DIFFERENT):
                yield run
        elif file_self is None and file_other is None:
            yield CompareInterval(start, end, ByteVerdict.LOAD_VALUE_EQUAL)
        else:
            if file_self is not None:
                data_self = stream_read(self.elffile.stream, file_self, length)
                data_other = bytes(length)
            else:
                data_self = bytes(length)
                data_other = stream_read(other.elffile.stream, file_other,
                                         length)
            for run in self._split_runs(start, data_self, data_other,
                                        ByteVerdict.LOAD_VALUE_EQUAL,
                                        ByteVerdict.DIFFERENT):
                yield run

    @staticmethod
    def _split_runs(start, data_a, data_b, equal_verdict, differ_verdict):
        """ Split the byte-wise comparison of two equally long buffers
            into maximal runs of equal/differing bytes.
        """
        run_start = 0
        run_equal = data_a[0] == data_b[0]
        for pos in range(1, len(data_a)):
            equal = data_a[pos] == data_b[pos]
            if equal != run_equal:
                yield CompareInterval(
                    start + run_start, start + pos,
                    equal_verdict if run_equal else differ_verdict)
                run_start = pos
                run_equal = equal
        yield CompareInterval(
            start + run_start, start + len(data_a),
            equal_verdict if run_equal else differ_verdict)
