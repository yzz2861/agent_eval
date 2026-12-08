#-------------------------------------------------------------------------------
# elftools tests
#
# This code is in the public domain
#-------------------------------------------------------------------------------

import io
import os
import random
import struct
import tempfile
import unittest

from elftools.elf.elffile import ELFFile, MemoryRange


class MockELF(ELFFile):
    __init__ = object.__init__

    SEGMENTS = (
        # file-backed [0x1000, 0x1100) at file offset 0x400,
        # zero-fill   [0x1100, 0x1200)
        {'p_type': 'PT_LOAD', 'p_vaddr': 0x1000, 'p_filesz': 0x100,
         'p_memsz': 0x200, 'p_offset': 0x400},
    )

    def iter_segments(self, type=None):
        return iter(s for s in self.SEGMENTS
                    if type is None or s['p_type'] == type)


class TestAddressRanges(unittest.TestCase):
    def test_pure_file_range_keeps_offset(self):
        elf = MockELF()
        self.assertEqual(tuple(elf.address_ranges(0x1000, 4)),
                         (MemoryRange(0x1000, 4, 'file', 0x400),))
        self.assertEqual(tuple(elf.address_ranges(0x10FC, 4)),
                         (MemoryRange(0x10FC, 4, 'file', 0x4FC),))
        # Same offsets address_offsets yields for these ranges.
        self.assertEqual(tuple(elf.address_offsets(0x1000, 4)), (0x400,))
        self.assertEqual(tuple(elf.address_offsets(0x10FC, 4)), (0x4FC,))

    def test_range_straddling_filesz_end_splits(self):
        # A 4-byte variable crossing the end of the load segment's
        # file-backed part: 2 real file bytes, then 2 zero-fill bytes.
        elf = MockELF()
        self.assertEqual(tuple(elf.address_ranges(0x10FE, 4)), (
            MemoryRange(0x10FE, 2, 'file', 0x4FE),
            MemoryRange(0x1100, 2, 'zero', None),
        ))

    def test_pure_zero_fill_range(self):
        elf = MockELF()
        self.assertEqual(tuple(elf.address_ranges(0x1100, 0x100)),
                         (MemoryRange(0x1100, 0x100, 'zero', None),))

    def test_unmapped_address_is_unknown(self):
        elf = MockELF()
        self.assertEqual(tuple(elf.address_ranges(0x1200, 4)),
                         (MemoryRange(0x1200, 4, 'unknown', None),))
        self.assertEqual(tuple(elf.address_ranges(0x800, 4)),
                         (MemoryRange(0x800, 4, 'unknown', None),))

    def test_gap_before_segment_is_unknown(self):
        elf = MockELF()
        self.assertEqual(tuple(elf.address_ranges(0xFFC, 8)), (
            MemoryRange(0xFFC, 4, 'unknown', None),
            MemoryRange(0x1000, 4, 'file', 0x400),
        ))

    def test_pieces_tile_the_query_exactly(self):
        elf = MockELF()
        for start in (0x800, 0xFFC, 0x1000, 0x10FE, 0x1100, 0x11FE, 0x1200):
            for size in (1, 2, 4, 0x40, 0x400):
                pieces = tuple(elf.address_ranges(start, size))
                self.assertEqual(sum(p.size for p in pieces), size)
                pos = start
                for p in pieces:
                    self.assertEqual(p.start, pos)
                    pos += p.size

    def test_truncated_stream_marks_missing_bytes_unknown(self):
        # The segment declares file bytes at [0x400, 0x500) but the stream
        # ends at 0x480 (incomplete upload): the tail is unknown.
        elf = MockELF()
        elf.stream = io.BytesIO(b'\x00' * 0x480)
        self.assertEqual(tuple(elf.address_ranges(0x1000, 0x100)), (
            MemoryRange(0x1000, 0x80, 'file', 0x400),
            MemoryRange(0x1080, 0x80, 'unknown', None),
        ))

    def test_stream_past_segment_end_is_unknown(self):
        elf = MockELF()
        elf.stream = io.BytesIO(b'\x00' * 0x300)
        self.assertEqual(tuple(elf.address_ranges(0x1000, 0x100)),
                         (MemoryRange(0x1000, 0x100, 'unknown', None),))


def _build_elf(phdrs):
    """ Assemble a minimal 64-bit little-endian ELF (ET_CORE, x86-64)
        from (offset, vaddr, filesz, memsz) PT_LOAD tuples.
    """
    e_ident = b'\x7fELF' + bytes((2, 1, 1, 0)) + bytes(8)
    ehdr = struct.pack(
        '<16sHHIQQQIHHHHHH',
        e_ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    data = bytearray(ehdr)
    for offset, vaddr, filesz, memsz in phdrs:
        data += struct.pack(
            '<IIQQQQQQ', 1, 5, offset, vaddr, vaddr, filesz, memsz, 0x1000)
    return bytes(data)


class TestReadMemory(unittest.TestCase):
    def test_read_across_filesz_boundary(self):
        phdrs = [(0x100, 0x1000, 0x100, 0x200)]
        blob = bytearray(_build_elf(phdrs))
        blob += b'\x00' * (0x200 - len(blob))
        blob[0x100:0x200] = bytes(range(0x100))
        elf = ELFFile(io.BytesIO(bytes(blob)))

        chunks = elf.read_memory(0x10FE, 4)
        self.assertEqual([r for r, _ in chunks], [
            MemoryRange(0x10FE, 2, 'file', 0x1FE),
            MemoryRange(0x1100, 2, 'zero', None),
        ])
        self.assertEqual(chunks[0][1], bytes((0xFE, 0xFF)))
        self.assertEqual(chunks[1][1], b'\x00\x00')

        # The whole zero-fill tail reads as zeros without touching the file.
        chunks = elf.read_memory(0x1100, 0x100)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0][1], b'\x00' * 0x100)

        # Unknown bytes come back as None.
        chunks = elf.read_memory(0x1200, 4)
        self.assertEqual(chunks, [(MemoryRange(0x1200, 4, 'unknown', None), None)])

    def test_read_truncated_file(self):
        phdrs = [(0x100, 0x1000, 0x100, 0x100)]
        blob = _build_elf(phdrs)
        # Only half of the segment's file-backed bytes made it into the
        # stream (incomplete upload): [0x100, 0x180) of 0x100..0x200.
        blob += b'\xAA' * (0x180 - len(blob))
        elf = ELFFile(io.BytesIO(blob))
        chunks = elf.read_memory(0x1000, 0x100)
        self.assertEqual([r for r, _ in chunks], [
            MemoryRange(0x1000, 0x80, 'file', 0x100),
            MemoryRange(0x1080, 0x80, 'unknown', None),
        ])
        self.assertEqual(chunks[0][1], b'\xAA' * 0x80)
        self.assertIsNone(chunks[1][1])


class _CountingStream:
    """ Stream wrapper that measures how much data is actually read. """

    def __init__(self, raw):
        self._raw = raw
        self.bytes_read = 0
        self.max_single_read = 0

    def read(self, size=-1):
        data = self._raw.read(size)
        self.bytes_read += len(data)
        self.max_single_read = max(self.max_single_read, len(data))
        return data

    def seek(self, *args):
        return self._raw.seek(*args)

    def tell(self):
        return self._raw.tell()

    def close(self):
        return self._raw.close()


class TestSparseDumpReadBudget(unittest.TestCase):
    # A 64 MiB sparse crash dump: two PT_LOAD segments, the second one
    # followed by zero-fill (filesz < memsz).
    VADDR1, FILESZ1 = 0x400000, 0x2000000                       # 32 MiB
    VADDR2, FILESZ2, MEMSZ2 = 0x2400000, 0x1FFF000, 0x2100000
    FILE_SIZE = 0x4000000                                       # 64 MiB

    def _make_dump(self, dirpath):
        path = os.path.join(dirpath, 'sparse.core')
        phdrs = [(0x1000, self.VADDR1, self.FILESZ1, self.FILESZ1),
                 (0x1000 + self.FILESZ1, self.VADDR2, self.FILESZ2, self.MEMSZ2)]
        with open(path, 'wb') as f:
            f.write(_build_elf(phdrs))
            # Extend to 64 MiB; the hole stays sparse on disk.
            f.seek(self.FILE_SIZE - 1)
            f.write(b'\x00')
            # Known 2-byte pattern at the very end of the file-backed part
            # of the second segment.
            f.seek(0x1000 + self.FILESZ1 + self.FILESZ2 - 2)
            f.write(b'\xBE\xEF')
        return path

    def _expected_source(self, addr):
        if self.VADDR1 <= addr < self.VADDR1 + self.FILESZ1:
            return 'file'
        if self.VADDR2 <= addr < self.VADDR2 + self.FILESZ2:
            return 'file'
        if self.VADDR2 + self.FILESZ2 <= addr < self.VADDR2 + self.MEMSZ2:
            return 'zero'
        return 'unknown'

    def test_scattered_queries_stay_within_read_budget(self):
        with tempfile.TemporaryDirectory() as dirpath:
            path = self._make_dump(dirpath)
            raw = open(path, 'rb')
            self.addCleanup(raw.close)
            counter = _CountingStream(raw)
            elf = ELFFile(counter)

            # The 4-byte variable crossing the end of the second segment's
            # file-backed part: 2 file bytes, 2 zero-fill bytes.
            boundary = self.VADDR2 + self.FILESZ2
            chunks = elf.read_memory(boundary - 2, 4)
            self.assertEqual([(r.source, r.size) for r, _ in chunks],
                             [('file', 2), ('zero', 2)])
            self.assertEqual(chunks[0][1], b'\xBE\xEF')
            self.assertEqual(chunks[1][1], b'\x00\x00')

            rng = random.Random(20261209)
            file_bytes_requested = 0
            for _ in range(256):
                addr = rng.randrange(self.VADDR1 - 0x100,
                                     self.VADDR2 + self.MEMSZ2 + 0x100)
                size = rng.randrange(1, 65)
                chunks = elf.read_memory(addr, size)
                # The chunks tile the query range exactly, in order.
                self.assertEqual(sum(r.size for r, _ in chunks), size)
                pos = addr
                for r, data in chunks:
                    self.assertEqual(r.start, pos)
                    pos += r.size
                    # Per-byte provenance matches the segment layout.
                    for i in range(r.size):
                        self.assertEqual(self._expected_source(r.start + i),
                                         r.source)
                    if r.source == 'file':
                        file_bytes_requested += r.size
                        raw.seek(r.offset)
                        self.assertEqual(data, raw.read(r.size))
                    elif r.source == 'zero':
                        self.assertEqual(data, b'\x00' * r.size)
                    else:
                        self.assertIsNone(data)

            # Extra reads beyond the requested coverage are bounded by
            # structural information (ELF header + program headers); the
            # dump is never bulk-copied to tell the sources apart.
            self.assertLessEqual(counter.bytes_read,
                                 file_bytes_requested + 128 * 1024)
            self.assertLessEqual(counter.max_single_read, 4096)


if __name__ == '__main__':
    unittest.main()
