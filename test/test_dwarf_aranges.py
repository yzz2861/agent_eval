import copy
import math
import os
from io import BytesIO
from types import SimpleNamespace
import unittest

from elftools.dwarf.addressindex import AddressIndex, AddressLookupStatus
from elftools.dwarf.aranges import ARangeEntry
from elftools.dwarf.dwarfinfo import DebugSectionDescriptor
from elftools.elf.elffile import ELFFile

address_a = 0x1120
address_b = 0x1150
address_hole = 0x1160


class CountingStream:
    def __init__(self, stream):
        self.stream = stream
        self.bytes_read = 0

    def read(self, size=-1):
        data = self.stream.read(size)
        self.bytes_read += len(data)
        return data

    def seek(self, offset, whence=0):
        return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()

    def seekable(self):
        return self.stream.seekable()

    def readable(self):
        return self.stream.readable()


def dwarf_info_with_counting_streams(dwarf_info):
    result = copy.copy(dwarf_info)
    for section_name in (
            'debug_info_sec', 'debug_aranges_sec', 'debug_abbrev_sec',
            'debug_str_sec', 'debug_ranges_sec', 'debug_rnglists_sec',
            'debug_addr_sec'):
        section = getattr(result, section_name)
        if section is not None:
            stream = CountingStream(BytesIO(section.stream.getvalue()))
            setattr(result, section_name, section._replace(stream=stream))
    return result

class TestRangeLists(unittest.TestCase):
    def test_arange_absent(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_absent.so.elf'), 'rb') as f:
            elffile = ELFFile(f)
            self.assertTrue(elffile.has_dwarf_info())
            aranges = elffile.get_dwarf_info().get_aranges()
            self.assertIsNone(aranges)

    def test_arange_partial(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_partial.so.elf'), 'rb') as f:
            elffile = ELFFile(f)
            self.assertTrue(elffile.has_dwarf_info())
            aranges = elffile.get_dwarf_info().get_aranges()
            self.assertIsNotNone(aranges)
            self.assertIsNone(aranges.cu_offset_at_addr(address_a))
            self.assertIsNotNone(aranges.cu_offset_at_addr(address_b))

    def test_partial_index_distinguishes_miss_from_hole(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_partial.so.elf'), 'rb') as f:
            dwarf_info = ELFFile(f).get_dwarf_info()

            fallback = dwarf_info.lookup_address(address_a)
            self.assertEqual(fallback.status, AddressLookupStatus.NOT_INDEXED)
            self.assertEqual(fallback.cu_offsets, (0,))
            self.assertEqual(fallback.candidates[0].ranges[0].begin_address, address_a)
            self.assertEqual(fallback.candidates[0].ranges[0].end_address, 0x1142)
            self.assertFalse(fallback.indexed)
            self.assertTrue(fallback.complete)

            indexed = dwarf_info.lookup_address(address_b)
            self.assertEqual(indexed.status, AddressLookupStatus.INDEXED)
            self.assertEqual(indexed.cu_offsets, (90,))
            self.assertEqual(indexed.candidates[0].ranges[0].begin_address, address_b)
            self.assertEqual(indexed.candidates[0].ranges[0].end_address, address_hole)
            self.assertTrue(indexed.indexed)

            hole = dwarf_info.lookup_address(address_hole)
            self.assertEqual(hole.status, AddressLookupStatus.NOT_FOUND)
            self.assertEqual(hole.candidates, ())
            self.assertTrue(hole.complete)

            self.assertEqual(
                dwarf_info.lookup_address(0x1142).status,
                AddressLookupStatus.NOT_FOUND)
            self.assertEqual(
                dwarf_info.lookup_address(0x115f).cu_offsets,
                (90,))

    def test_arange_complete(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_complete.so.elf'), 'rb') as f:
            elffile = ELFFile(f)
            self.assertTrue(elffile.has_dwarf_info())
            aranges = elffile.get_dwarf_info().get_aranges()
            self.assertIsNotNone(aranges)
            self.assertIsNotNone(aranges.cu_offset_at_addr(address_a))
            self.assertIsNotNone(aranges.cu_offset_at_addr(address_b))

            dwarf_info = elffile.get_dwarf_info()
            self.assertEqual(
                dwarf_info.lookup_address(address_a).status,
                AddressLookupStatus.INDEXED)

    def test_absent_aranges_uses_cu_ranges(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_absent.so.elf'), 'rb') as f:
            dwarf_info = ELFFile(f).get_dwarf_info()

            result = dwarf_info.lookup_address(address_a)
            self.assertEqual(result.status, AddressLookupStatus.FOUND)
            self.assertEqual(result.cu_offsets, (0,))
            self.assertFalse(result.indexed)
            self.assertTrue(result.complete)

            hole = dwarf_info.lookup_address(address_hole)
            self.assertEqual(hole.status, AddressLookupStatus.NOT_FOUND)

    def test_missing_debug_info_reports_hole(self):
        dwarf_info = SimpleNamespace(
            get_aranges=lambda: None,
            debug_info_sec=None)
        result = AddressIndex(dwarf_info).lookup(address_a)
        self.assertEqual(result.status, AddressLookupStatus.NOT_FOUND)
        self.assertEqual(result.candidates, ())
        self.assertTrue(result.complete)

    def test_overlapping_ranges_return_all_candidates(self):
        entries = [
            ARangeEntry(0x1000, 0x20, 0x30, 0, 5, 8, 0),
            ARangeEntry(0x1010, 0x20, 0x60, 0, 5, 8, 0),
        ]
        dwarf_info = SimpleNamespace(
            get_aranges=lambda: SimpleNamespace(entries=entries))
        result = AddressIndex(dwarf_info).lookup(0x1010)
        self.assertEqual(result.status, AddressLookupStatus.INDEXED)
        self.assertEqual(result.cu_offsets, (0x30, 0x60))
        self.assertEqual(
            result.candidates[0].ranges[0],
            result.candidates[0].ranges[0]._replace(
                begin_address=0x1000,
                end_address=0x1020,
                cu_offset=0x30))
        self.assertEqual(
            result.candidates[1].ranges[0],
            result.candidates[1].ranges[0]._replace(
                begin_address=0x1010,
                end_address=0x1030,
                cu_offset=0x60))

    def test_truncated_independent_cu_keeps_confirmed_ranges(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_partial.so.elf'), 'rb') as f:
            dwarf_info = ELFFile(f).get_dwarf_info()
            section = dwarf_info.debug_info_sec
            data = section.stream.getvalue()
            truncated_info = copy.copy(dwarf_info)
            truncated_info.debug_info_sec = DebugSectionDescriptor(
                BytesIO(data[:94]),
                section.name,
                section.global_offset,
                section.size,
                section.address)

            fallback = truncated_info.lookup_address(address_a)
            self.assertEqual(fallback.status, AddressLookupStatus.NOT_INDEXED)
            self.assertEqual(fallback.cu_offsets, (0,))
            self.assertFalse(fallback.complete)
            self.assertTrue(truncated_info.address_index.parse_errors)

            indexed = truncated_info.lookup_address(address_b)
            self.assertEqual(indexed.status, AddressLookupStatus.INDEXED)
            self.assertEqual(indexed.cu_offsets, (90,))

            unknown = truncated_info.lookup_address(address_hole)
            self.assertEqual(unknown.status, AddressLookupStatus.INCOMPLETE)
            self.assertEqual(unknown.candidates, ())

    def test_repeated_queries_do_not_rescan_cus(self):
        with open(os.path.join('test', 'testfiles_for_unittests', 'aranges_partial.so.elf'), 'rb') as f:
            dwarf_info = dwarf_info_with_counting_streams(ELFFile(f).get_dwarf_info())
            info_stream = dwarf_info.debug_info_sec.stream
            aranges_stream = dwarf_info.debug_aranges_sec.stream

            dwarf_info.lookup_address(address_a)
            build_reads = info_stream.bytes_read
            self.assertGreater(build_reads, 0)
            self.assertGreater(aranges_stream.bytes_read, 0)

            query_reads = []
            addresses = range(0x1120, 0x1161)
            for address in list(addresses) * 25:
                previous_reads = info_stream.bytes_read
                dwarf_info.lookup_address(address)
                query_reads.append(info_stream.bytes_read - previous_reads)

            p95_reads = sorted(query_reads)[math.ceil(0.95 * len(query_reads)) - 1]
            self.assertLess(p95_reads, build_reads * 0.05)

            indexed_reads = info_stream.bytes_read
            for _ in range(1000):
                dwarf_info.lookup_address(address_b)
            self.assertEqual(info_stream.bytes_read, indexed_reads)

if __name__ == '__main__':
    unittest.main()
