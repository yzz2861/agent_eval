import contextlib
import os
import struct
import tempfile

from macholib import mach_o, macho_map
from macholib.MachO import MachO

try:
    import unittest
except ImportError:  # pragma: no cover
    import unittest2 as unittest


MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_X86_64_ALL = 3
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19


def _name(value, size=16):
    value = value.encode("ascii")
    return value + (b"\x00" * (size - len(value)))


def _section(name, segment, addr, size, offset, flags=0):
    return struct.pack(
        ">16s16sQQIIIIIIII",
        _name(name),
        _name(segment),
        addr,
        size,
        offset,
        0,
        0,
        0,
        flags,
        0,
        0,
        0,
    )


def _segment(name, vmaddr, vmsize, fileoff, filesize, sections=()):
    section_data = b"".join(sections)
    cmdsize = 72 + len(section_data)
    return (
        struct.pack(
            ">II16sQQQQiiII",
            LC_SEGMENT_64,
            cmdsize,
            _name(name),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            7,
            7,
            len(sections),
            0,
        )
        + section_data
    )


def _macho(load_commands):
    commands = b"".join(load_commands)
    header = struct.pack(
        ">IIIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        MH_EXECUTE,
        len(load_commands),
        len(commands),
        0,
        0,
    )
    payload = header + commands
    return payload + (b"\x90" * (0x8000 - len(payload)))


def _fat(slices, offset=0x1000):
    arch_size = 20
    cursor = max(offset, 8 + arch_size * len(slices))
    entries = []
    blobs = []
    for index, data in enumerate(slices):
        if index:
            cursor = (cursor + 0xFFF) & ~0xFFF
        entries.append(
            struct.pack(
                ">iiIII",
                CPU_TYPE_X86_64,
                CPU_SUBTYPE_X86_64_ALL,
                cursor,
                len(data),
                12,
            )
        )
        blobs.append((cursor, data))
        cursor += len(data)
    result = bytearray(cursor)
    result[:8] = struct.pack(">II", 0xCAFEBABE, len(slices))
    for index, entry in enumerate(entries):
        start = 8 + arch_size * index
        result[start : start + arch_size] = entry
    for start, data in blobs:
        result[start : start + len(data)] = data
    return bytes(result)


@contextlib.contextmanager
def _temporary(data):
    handle, path = tempfile.mkstemp()
    try:
        os.write(handle, data)
        os.close(handle)
        yield path
    finally:
        if os.path.exists(path):
            os.unlink(path)


class TestMachOMap(unittest.TestCase):
    def test_fat_slice_keeps_local_and_absolute_file_offsets(self):
        data = _fat(
            [
                _macho(
                    [
                        _segment(
                            "__TEXT",
                            0x100000000,
                            0x1000,
                            0,
                            0x1000,
                            [_section("__text", "__TEXT", 0x100000200, 0x100, 0x200)],
                        )
                    ]
                )
            ]
        )
        with _temporary(data) as path:
            table = macho_map.build_mapping_table(path)
            entry = table.slices[0].vm_lookup(0x100000000)[0]
            self.assertEqual(entry.local_offset, 0)
            self.assertEqual(entry.file_offset, 0x1000)
            local = table.lookup_slice_local_file(0, 0x200)
            self.assertEqual(len(local), 1)
            self.assertEqual(local[0].file_offset, 0x1200)
            self.assertEqual(table.lookup_absolute_file(0x1200), local)

    def test_zero_fill_section_does_not_use_file_offset_zero(self):
        text = _segment("__TEXT", 0x1000, 0x2000, 0x1000, 0x2000)
        data_segment = _segment(
            "__DATA",
            0x3000,
            0x2000,
            0x3000,
            0x2000,
            [_section("__bss", "__DATA", 0x4000, 0x1000, 0, mach_o.S_ZEROFILL)],
        )
        with _temporary(_macho([text, data_segment])) as path:
            table = macho_map.build_mapping_table(path)
            zero = [e for e in table.entries if e.zerofill]
            self.assertEqual(len(zero), 1)
            self.assertEqual(zero[0].vmaddr, 0x4000)
            self.assertEqual(zero[0].sections, ("__bss",))
            self.assertIsNone(zero[0].file_offset)
            self.assertEqual(table.lookup_absolute_file(0), [])

    def test_segment_tail_is_zero_fill(self):
        segment = _segment("__DATA", 0x2000, 0x1000, 0x1000, 0x800)
        with _temporary(_macho([segment])) as path:
            table = macho_map.build_mapping_table(path)
            file_entries = table.file_entries
            zero_entries = table.zero_entries
            self.assertEqual(len(file_entries), 1)
            self.assertEqual(file_entries[0].vmaddr, 0x2000)
            self.assertEqual(file_entries[0].size, 0x800)
            self.assertEqual(len(zero_entries), 1)
            self.assertEqual(zero_entries[0].vmaddr, 0x2800)
            self.assertEqual(zero_entries[0].size, 0x800)

    def test_partial_overlap_is_an_ambiguous_page(self):
        left = _segment("__A", 0x1000, 0x1000, 0x1000, 0x1000)
        right = _segment("__B", 0x1800, 0x1000, 0x3000, 0x1000)
        with _temporary(_macho([left, right])) as path:
            table = macho_map.build_mapping_table(path, page_size=0x1000)
            page = table.page_at(0x1800)
            self.assertIsNotNone(page)
            self.assertEqual(page.status, macho_map.PAGE_AMBIGUOUS)
            self.assertTrue(page.has_conflict)
            self.assertGreaterEqual(page.candidate_count, 2)
            self.assertIn(
                "two-candidate-contents", macho_map.format_mapping_table(table)
            )

    def test_same_file_bytes_are_an_alias_not_a_conflict(self):
        left = _segment("__A", 0x1000, 0x1000, 0x1000, 0x1000)
        right = _segment("__B", 0x1800, 0x800, 0x1800, 0x800)
        with _temporary(_macho([left, right])) as path:
            table = macho_map.build_mapping_table(path, page_size=0x1000)
            page = table.page_at(0x1800)
            self.assertIsNotNone(page)
            self.assertEqual(page.status, macho_map.PAGE_ALIAS)
            self.assertTrue(page.has_alias)
            self.assertFalse(page.has_conflict)
            self.assertEqual(len(set(page.contents)), 1)
            self.assertIn("same-byte alias", macho_map.format_mapping_table(table))

    def test_zero_fill_overlapping_file_data_is_ambiguous(self):
        file_backed = _segment("__A", 0x1000, 0x1000, 0x1000, 0x1000)
        zero = _segment("__Z", 0x1800, 0x800, 0, 0)
        with _temporary(_macho([file_backed, zero])) as path:
            table = macho_map.build_mapping_table(path, page_size=0x1000)
            page = table.page_at(0x1800)
            self.assertIsNotNone(page)
            self.assertEqual(page.status, macho_map.PAGE_AMBIGUOUS)
            self.assertEqual(len(set(page.contents)), 2)

    def test_disjoint_candidates_in_one_page_are_split(self):
        left = _segment("__A", 0x1000, 0x800, 0x1000, 0x800)
        right = _segment("__B", 0x1800, 0x800, 0x2000, 0x800)
        with _temporary(_macho([left, right])) as path:
            table = macho_map.build_mapping_table(path, page_size=0x1000)
            page = table.page_at(0x1000)
            self.assertIsNotNone(page)
            self.assertEqual(page.status, macho_map.PAGE_SPLIT)
            self.assertFalse(page.has_alias)
            self.assertFalse(page.has_conflict)
            self.assertEqual(page.candidate_count, 2)

    def test_fat_slices_are_not_false_aliases(self):
        slice_one = _macho([_segment("__TEXT", 0x100000000, 0x1000, 0, 0x1000)])
        slice_two = _macho([_segment("__TEXT", 0x100000000, 0x1000, 0, 0x1000)])
        with _temporary(_fat([slice_one, slice_two])) as path:
            table = macho_map.build_mapping_table(path, page_size=0x1000)
            self.assertEqual(len(table.slices), 2)
            self.assertEqual(table.aliases, [])
            self.assertEqual(table.ambiguities, [])
            for item in table.slices:
                entry = item.vm_lookup(0x100000000)[0]
                self.assertEqual(entry.local_offset, 0)
                self.assertEqual(entry.file_offset, item.offset)

    def test_json_and_lookup_cli_shapes(self):
        segment = _segment("__TEXT", 0x1000, 0x1000, 0x1000, 0x1000)
        with _temporary(_macho([segment])) as path:
            table = macho_map.build_mapping_table(path)
            payload = table.to_dict()
            self.assertEqual(payload["summary"]["slices"], 1)
            self.assertEqual(
                payload["slices"][0]["file_map"][0]["local_offset"], 0x1000
            )
            self.assertEqual(payload["slices"][0]["file_map"][0]["file_offset"], 0x1000)

    def test_mapping_does_not_read_section_contents(self):
        segment = _segment(
            "__TEXT",
            0x1000,
            0x1000,
            0x1000,
            0x1000,
            [_section("__text", "__TEXT", 0x1000, 0x100, 0x100)],
        )
        with _temporary(_macho([segment])) as path:
            binary = MachO(path, read_section_data=False)
            section = binary.headers[0].commands[0][2][0]
            self.assertFalse(hasattr(section, "section_data"))
            table = macho_map.build_mapping_table(binary.headers[0])
            self.assertEqual(len(table.slices), 1)
            self.assertEqual(table.slices[0].file_map[0].local_offset, 0x1000)


if __name__ == "__main__":
    unittest.main()
