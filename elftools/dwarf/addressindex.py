#-------------------------------------------------------------------------------
# elftools: dwarf/addressindex.py
#
# Address-to-compilation-unit lookup
#
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator
from enum import Enum
from typing import TYPE_CHECKING, NamedTuple

from ..common.exceptions import DWARFError, ELFError
from ..construct import ConstructError
from .descriptions import describe_form_class
from .ranges import BaseAddressEntry

if TYPE_CHECKING:
    from .aranges import ARangeEntry
    from .compileunit import CompileUnit
    from .die import DIE
    from .dwarfinfo import DWARFInfo


class AddressLookupStatus(str, Enum):
    """Result of looking up a runtime code address."""

    INDEXED = "indexed"
    FOUND = "found"
    NOT_INDEXED = "not_indexed"
    NOT_FOUND = "not_found"
    INCOMPLETE = "incomplete"


class AddressRange(NamedTuple):
    """A half-open code address range owned by a compilation unit."""

    begin_address: int
    end_address: int
    cu_offset: int
    source: str


class AddressCandidate(NamedTuple):
    """A compilation unit that covers the queried address."""

    cu_offset: int
    ranges: tuple[AddressRange, ...]


class AddressLookupResult(NamedTuple):
    """Lookup state and independently checkable candidate boundaries."""

    address: int
    status: AddressLookupStatus
    candidates: tuple[AddressCandidate, ...]
    indexed: bool
    complete: bool

    @property
    def cu_offsets(self) -> tuple[int, ...]:
        return tuple(candidate.cu_offset for candidate in self.candidates)


class AddressIndex:
    """Cached lookup from code addresses to compilation unit ranges.

    .debug_aranges is consulted first. A miss does not by itself mean that
    the address is a hole: producers may omit a complete compilation unit from
    that accelerator section. On the first such miss, top-level compilation
    unit ranges are parsed once and cached. Later queries use binary searches
    and do not reread debug sections.
    """

    def __init__(self, dwarfinfo: DWARFInfo) -> None:
        self.dwarfinfo = dwarfinfo
        aranges = dwarfinfo.get_aranges()
        self._aranges_entries = tuple(aranges.entries) if aranges is not None else ()
        self._aranges_keys = [entry.begin_addr for entry in self._aranges_entries]

        self._cu_ranges: tuple[AddressRange, ...] = ()
        self._cu_keys: list[int] = []
        self._cu_index_built = False
        self._cu_index_complete = True
        self._cu_parse_errors: tuple[Exception, ...] = ()

    @property
    def complete(self) -> bool:
        """Whether all compilation unit ranges were parsed successfully."""
        return self._cu_index_complete

    @property
    def parse_errors(self) -> tuple[Exception, ...]:
        """Errors from independent compilation units omitted from the index."""
        return self._cu_parse_errors

    def lookup(self, address: int) -> AddressLookupResult:
        """Return explicit lookup state and every matching CU candidate."""
        aranges_ranges = tuple(
            AddressRange(
                begin_address=entry.begin_addr,
                end_address=entry.begin_addr + entry.length,
                cu_offset=entry.info_offset,
                source="aranges")
            for entry in self._aranges_entries_at(address))

        if aranges_ranges:
            return AddressLookupResult(
                address=address,
                status=AddressLookupStatus.INDEXED,
                candidates=self._group_candidates(aranges_ranges),
                indexed=True,
                complete=True)

        self._build_cu_index()
        cu_ranges = tuple(
            address_range
            for address_range in self._cu_ranges_at(address)
            if address_range.begin_address <= address < address_range.end_address)

        if cu_ranges:
            status = (
                AddressLookupStatus.NOT_INDEXED
                if self._aranges_entries
                else AddressLookupStatus.FOUND)
            return AddressLookupResult(
                address=address,
                status=status,
                candidates=self._group_candidates(cu_ranges),
                indexed=False,
                complete=self._cu_index_complete)

        if not self._cu_index_complete:
            status = AddressLookupStatus.INCOMPLETE
        else:
            status = AddressLookupStatus.NOT_FOUND

        return AddressLookupResult(
            address=address,
            status=status,
            candidates=(),
            indexed=False,
            complete=self._cu_index_complete)

    def _build_cu_index(self) -> None:
        if self._cu_index_built:
            return

        if self.dwarfinfo.debug_info_sec is None:
            self._cu_index_built = True
            return

        ranges: list[AddressRange] = []
        errors: list[Exception] = []

        for cu in self._iter_parseable_CUs(errors):
            try:
                top_die = cu.get_top_DIE()
                ranges.extend(self._top_die_ranges(cu, top_die))
            except (ELFError, DWARFError, ConstructError) as error:
                errors.append(error)

        ranges.sort(key=lambda address_range: address_range.begin_address)
        self._cu_ranges = tuple(ranges)
        self._cu_keys = [address_range.begin_address for address_range in self._cu_ranges]
        self._cu_parse_errors = tuple(errors)
        self._cu_index_complete = not errors
        self._cu_index_built = True

    def _iter_parseable_CUs(
        self,
        errors: list[Exception],
    ) -> Iterator[CompileUnit]:
        debug_info_sec = self.dwarfinfo.debug_info_sec
        assert debug_info_sec is not None
        offset = 0
        while offset < debug_info_sec.size:
            try:
                cu = self.dwarfinfo._cached_CU_at_offset(offset)
            except (ELFError, DWARFError, ConstructError) as error:
                errors.append(error)
                return

            yield cu
            offset = cu.cu_offset + cu.size

    def _top_die_ranges(
        self,
        cu: CompileUnit,
        top_die: DIE,
    ) -> Iterator[AddressRange]:
        attributes = top_die.attributes
        ranges_attr = attributes.get("DW_AT_ranges")

        if ranges_attr is not None:
            yield from self._range_list_ranges(cu, top_die, ranges_attr.value)
            return

        low_pc_attr = attributes.get("DW_AT_low_pc")
        high_pc_attr = attributes.get("DW_AT_high_pc")
        if low_pc_attr is None or high_pc_attr is None:
            return

        begin_address = low_pc_attr.value
        if describe_form_class(high_pc_attr.form) == "address":
            end_address = high_pc_attr.value
        else:
            end_address = begin_address + high_pc_attr.value

        if begin_address < end_address:
            yield AddressRange(
                begin_address=begin_address,
                end_address=end_address,
                cu_offset=cu.cu_offset,
                source="debug_info")

    def _range_list_ranges(
        self,
        cu: CompileUnit,
        top_die: DIE,
        range_offset: int,
    ) -> Iterator[AddressRange]:
        range_lists = self.dwarfinfo.range_lists()
        if range_lists is None:
            raise DWARFError(
                f"CU at 0x{cu.cu_offset:x} has DW_AT_ranges but no range section")

        low_pc_attr = top_die.attributes.get("DW_AT_low_pc")
        base_address = low_pc_attr.value if low_pc_attr is not None else None

        for entry in range_lists.get_range_list_at_offset(range_offset, cu):
            if isinstance(entry, BaseAddressEntry):
                base_address = entry.base_address
            elif entry.is_absolute:
                begin_address = entry.begin_offset
                end_address = entry.end_offset
            elif base_address is not None:
                begin_address = base_address + entry.begin_offset
                end_address = base_address + entry.end_offset
            else:
                continue

            if begin_address < end_address:
                yield AddressRange(
                    begin_address=begin_address,
                    end_address=end_address,
                    cu_offset=cu.cu_offset,
                    source="debug_ranges")

    def _aranges_entries_at(self, address: int) -> Iterator[ARangeEntry]:
        index = bisect_right(self._aranges_keys, address) - 1
        entries = []
        while index >= 0 and self._aranges_keys[index] <= address:
            entry = self._aranges_entries[index]
            if entry.begin_addr <= address < entry.begin_addr + entry.length:
                entries.append(entry)
            index -= 1
        yield from reversed(entries)

    def _cu_ranges_at(self, address: int) -> tuple[AddressRange, ...]:
        index = bisect_right(self._cu_keys, address) - 1
        matches: list[AddressRange] = []
        while index >= 0 and self._cu_keys[index] <= address:
            address_range = self._cu_ranges[index]
            if address_range.begin_address <= address < address_range.end_address:
                matches.append(address_range)
            index -= 1
        return tuple(reversed(matches))

    @staticmethod
    def _group_candidates(
        ranges: tuple[AddressRange, ...],
    ) -> tuple[AddressCandidate, ...]:
        grouped: dict[int, list[AddressRange]] = {}
        order: list[int] = []
        for address_range in ranges:
            if address_range.cu_offset not in grouped:
                grouped[address_range.cu_offset] = []
                order.append(address_range.cu_offset)
            grouped[address_range.cu_offset].append(address_range)

        return tuple(
            AddressCandidate(
                cu_offset=cu_offset,
                ranges=tuple(grouped[cu_offset]))
            for cu_offset in order)
