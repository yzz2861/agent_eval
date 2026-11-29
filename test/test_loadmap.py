#-------------------------------------------------------------------------------
# elftools tests
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
import io
import struct
import unittest

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.loadmap import (
    ByteVerdict,
    LoadKind,
    LoadProvenanceMap,
)

PT_LOAD = 1
SHT_PROGBITS = 1
SHT_NOBITS = 8
SHT_STRTAB = 3
SHF_ALLOC = 0x2

ET_EXEC = 2
ET_DYN = 3


def build_elf(segments=(), sections=(), e_type=ET_EXEC):
    """ Build a minimal 64-bit little-endian ELF file in memory.

        segments: dicts with keys vaddr, memsz, align, data (bytes whose
            length is p_filesz) and optional offset / filesz overrides.
        sections: dicts with keys name, type, flags, addr; PROGBITS-like
            sections take data, NOBITS sections take size.  sh_offset
            defaults to the covering segment's file mapping when one
            exists.
    """
    phnum = len(segments)
    phoff = 0x40
    cursor = phoff + 56 * phnum
    blobs = []

    def alloc(data, vaddr=None, align=1):
        nonlocal cursor
        if vaddr is not None and align > 1:
            # Keep p_offset congruent to p_vaddr modulo p_align, like a
            # real linker would.
            cursor += (vaddr - cursor) % align
        offset = cursor
        blobs.append((offset, data))
        cursor += len(data)
        return offset

    phdrs = []
    file_ranges = []
    for seg in segments:
        data = seg['data']
        filesz = seg.get('filesz', len(data))
        if len(data) < filesz:
            data = data + bytes(filesz - len(data))
        offset = seg.get('offset')
        if offset is None:
            offset = alloc(data, seg['vaddr'], seg.get('align', 1))
        else:
            blobs.append((offset, data))
            cursor = max(cursor, offset + len(data))
        phdrs.append((PT_LOAD, 5, offset, seg['vaddr'], seg['vaddr'],
                      filesz, seg['memsz'], seg.get('align', 1)))
        file_ranges.append((seg['vaddr'], offset, filesz))

    shstrtab = b'\x00'
    name_offsets = {}
    sec_list = list(sections)
    for sec in sec_list:
        name_offsets[sec['name']] = len(shstrtab)
        shstrtab += sec['name'].encode() + b'\x00'
    name_offsets['.shstrtab'] = len(shstrtab)
    shstrtab += b'.shstrtab\x00'

    shdrs = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]  # SHT_NULL entry
    for sec in sec_list:
        if sec['type'] == SHT_NOBITS:
            size = sec['size']
            offset = sec.get('offset', 0)
        else:
            data = sec['data']
            size = len(data)
            offset = sec.get('offset')
            if offset is None:
                offset = None
                for vaddr, foff, filesz in file_ranges:
                    if vaddr <= sec['addr'] and sec['addr'] + size <= vaddr + filesz:
                        offset = foff + (sec['addr'] - vaddr)
                        break
                if offset is None:
                    offset = alloc(data)
        shdrs.append((name_offsets[sec['name']], sec['type'],
                      sec.get('flags', 0), sec['addr'], offset, size,
                      0, 0, 1, 0))
    shstrtab_offset = alloc(shstrtab)
    shdrs.append((name_offsets['.shstrtab'], SHT_STRTAB, 0, 0,
                  shstrtab_offset, len(shstrtab), 0, 0, 1, 0))

    cursor += (-cursor) % 8
    shoff = cursor
    shnum = len(shdrs)
    shstrndx = shnum - 1
    total = shoff + 64 * shnum
    image = bytearray(total)
    for offset, data in blobs:
        image[offset:offset + len(data)] = data

    e_ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    image[0:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', e_ident, e_type, 0x3E, 1, 0, phoff, shoff,
        0, 64, 56, phnum, 64, shnum, shstrndx)
    for i, phdr in enumerate(phdrs):
        image[phoff + 56 * i:phoff + 56 * (i + 1)] = struct.pack(
            '<IIQQQQQQ', *phdr)
    for i, shdr in enumerate(shdrs):
        image[shoff + 64 * i:shoff + 64 * (i + 1)] = struct.pack(
            '<IIQQQQIIQQ', *shdr)
    return bytes(image)


def make_map(image):
    return LoadProvenanceMap(ELFFile(io.BytesIO(image)))


def kinds_at(loadmap, addr):
    return sorted((i.kind for i in loadmap.interpretations_at(addr)),
                  key=str)


class TestLoadProvenanceMap(unittest.TestCase):
    def test_rejects_non_static_files(self):
        image = build_elf(e_type=ET_DYN)
        with self.assertRaises(ELFError):
            make_map(image)

    def test_segment_file_and_zerofill_boundary(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x1000, memsz=0x18, align=0x1000,
                     data=bytes(range(0x10))),
                dict(vaddr=0x1018, memsz=0x8, align=0x1000,
                     data=b'\xaa' * 8),
            ],
            sections=[
                dict(name='.text', type=SHT_PROGBITS, flags=SHF_ALLOC,
                     addr=0x1000, data=bytes(range(0x10))),
                dict(name='.bss', type=SHT_NOBITS, flags=SHF_ALLOC,
                     addr=0x1010, size=8),
            ])
        loadmap = make_map(image)

        # filesz -> zerofill boundary inside the first segment
        self.assertEqual(kinds_at(loadmap, 0x100F),
                         [LoadKind.FILE, LoadKind.FILE])
        self.assertEqual(kinds_at(loadmap, 0x1010),
                         [LoadKind.ZEROFILL, LoadKind.ZEROFILL])
        # cross-segment boundary: 0x1017 is zero fill of segment 0,
        # 0x1018 is a file byte of segment 1
        self.assertEqual(loadmap.loaded_value_at(0x1017), 0)
        self.assertEqual(loadmap.loaded_value_at(0x1018), 0xAA)
        self.assertIsNone(loadmap.file_offset_at(0x1010))
        self.assertEqual(loadmap.interpretations_at(0x1020), frozenset())

        intervals = [(iv.start, iv.end) for iv in loadmap.iter_intervals()]
        self.assertEqual(intervals,
                         [(0x1000, 0x1010), (0x1010, 0x1018), (0x1018, 0x1020)])
        self.assertFalse(any(iv.conflict for iv in loadmap.iter_intervals()))

        # segment and section agree on the file offset of .text
        offset = loadmap.file_offset_at(0x1000)
        self.assertIsNotNone(offset)
        self.assertEqual(image[offset], 0)
        self.assertEqual(loadmap.loaded_value_at(0x1005), 5)

    def test_overlapping_segments_keep_all_interpretations(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x2000, memsz=0x10, align=0x1000,
                     data=b'\x01' * 0x10),
                dict(vaddr=0x2008, memsz=0x10, align=0x1000,
                     data=b'\x02' * 0x10),
            ])
        loadmap = make_map(image)

        self.assertFalse(loadmap.is_conflicted_at(0x2000))
        self.assertTrue(loadmap.is_conflicted_at(0x2008))
        self.assertTrue(loadmap.is_conflicted_at(0x200F))
        self.assertFalse(loadmap.is_conflicted_at(0x2010))
        # two different file origins for the same address: both kept
        interps = loadmap.interpretations_at(0x2008)
        self.assertEqual(len(interps), 2)
        self.assertEqual(len({i.delta for i in interps}), 2)
        # no arbitrary choice is made
        self.assertIsNone(loadmap.file_offset_at(0x2008))
        self.assertIsNone(loadmap.loaded_value_at(0x2008))

    def test_file_bytes_overlapping_zerofill_conflict(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x3000, memsz=0x18, align=0x1000,
                     data=b'\x03' * 0x10),
                dict(vaddr=0x3010, memsz=0x8, align=0x1000,
                     data=b'\x04' * 0x8),
            ])
        loadmap = make_map(image)
        self.assertTrue(loadmap.is_conflicted_at(0x3010))
        self.assertIsNone(loadmap.loaded_value_at(0x3010))

    def test_section_disagreeing_with_segment_conflict(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x4000, memsz=0x10, align=0x1000,
                     data=b'\x05' * 0x10),
            ],
            sections=[
                dict(name='.alien', type=SHT_PROGBITS, flags=SHF_ALLOC,
                     addr=0x4000, data=b'\x06' * 0x10, offset=0x40),
            ])
        loadmap = make_map(image)
        self.assertTrue(loadmap.is_conflicted_at(0x4000))
        self.assertIsNone(loadmap.file_offset_at(0x4000))

    def test_misaligned_segment_is_anomalous(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x5000, memsz=0x10, align=0x1000,
                     data=b'\x07' * 0x10, offset=0x248),
            ])
        loadmap = make_map(image)
        self.assertTrue(loadmap.anomalies)
        self.assertTrue(loadmap.is_anomalous_at(0x5000))
        self.assertIsNone(loadmap.loaded_value_at(0x5000))

    def test_filesz_exceeding_memsz_is_anomalous_and_clamped(self):
        image = build_elf(
            segments=[
                dict(vaddr=0x6000, memsz=0x8, align=0x1000,
                     data=b'\x08' * 0x10),
            ])
        loadmap = make_map(image)
        self.assertTrue(loadmap.anomalies)
        intervals = [(iv.start, iv.end) for iv in loadmap.iter_intervals()]
        self.assertEqual(intervals, [(0x6000, 0x6008)])


class TestLoadProvenanceCompare(unittest.TestCase):
    def _artifact_pair(self):
        # Artifact A stores its zero bytes physically in the file;
        # artifact B gets the same zeros from mandated zero fill.  A
        # naive runtime-image comparison would call them identical.
        image_a = build_elf(
            segments=[
                dict(vaddr=0x1000, memsz=0x10, align=0x1000,
                     data=b'\x00' * 0x10),
            ],
            sections=[
                dict(name='.data', type=SHT_PROGBITS, flags=SHF_ALLOC,
                     addr=0x1000, data=b'\x00' * 0x10),
            ])
        image_b = build_elf(
            segments=[
                dict(vaddr=0x1000, memsz=0x10, align=0x1000,
                     data=b'\x00' * 0x8),
            ],
            sections=[
                dict(name='.data', type=SHT_PROGBITS, flags=SHF_ALLOC,
                     addr=0x1000, data=b'\x00' * 0x8),
                dict(name='.bss', type=SHT_NOBITS, flags=SHF_ALLOC,
                     addr=0x1008, size=8),
            ])
        return make_map(image_a), make_map(image_b)

    def test_same_origin_vs_load_value_equal(self):
        map_a, map_b = self._artifact_pair()
        self.assertEqual(map_a.compare_at(0x1000, map_b, 0x1000),
                         ByteVerdict.SAME_ORIGIN)
        self.assertEqual(map_a.compare_at(0x1008, map_b, 0x1008),
                         ByteVerdict.LOAD_VALUE_EQUAL)

        intervals = list(map_a.compare_intervals(map_b))
        self.assertEqual(intervals[0].verdict, ByteVerdict.SAME_ORIGIN)
        self.assertEqual((intervals[0].start, intervals[0].end),
                         (0x1000, 0x1008))
        self.assertEqual(intervals[1].verdict, ByteVerdict.LOAD_VALUE_EQUAL)
        self.assertEqual((intervals[1].start, intervals[1].end),
                         (0x1008, 0x1010))

    def test_different_file_bytes(self):
        map_a, map_b = self._artifact_pair()
        image_c = build_elf(
            segments=[
                dict(vaddr=0x1000, memsz=0x10, align=0x1000,
                     data=b'\x00' * 0xF + b'\xFF'),
            ])
        map_c = make_map(image_c)
        self.assertEqual(map_a.compare_at(0x100F, map_c, 0x100F),
                         ByteVerdict.DIFFERENT)
        intervals = list(map_a.compare_intervals(map_c))
        self.assertEqual(
            [(iv.start, iv.end, iv.verdict) for iv in intervals],
            [(0x1000, 0x100F, ByteVerdict.SAME_ORIGIN),
             (0x100F, 0x1010, ByteVerdict.DIFFERENT)])

    def test_disputed_and_unmapped(self):
        map_a, _ = self._artifact_pair()
        conflicted = make_map(build_elf(
            segments=[
                dict(vaddr=0x1000, memsz=0x10, align=0x1000,
                     data=b'\x00' * 0x10),
                dict(vaddr=0x1008, memsz=0x8, align=0x1000,
                     data=b'\x00' * 0x8),
            ]))
        self.assertEqual(map_a.compare_at(0x1008, conflicted, 0x1008),
                         ByteVerdict.DISPUTED)
        self.assertEqual(map_a.compare_at(0x9000, conflicted, 0x1000),
                         ByteVerdict.UNMAPPED)

        intervals = list(map_a.compare_intervals(conflicted))
        self.assertEqual(
            [(iv.start, iv.end, iv.verdict) for iv in intervals],
            [(0x1000, 0x1008, ByteVerdict.SAME_ORIGIN),
             (0x1008, 0x1010, ByteVerdict.DISPUTED)])


if __name__ == '__main__':
    unittest.main()
