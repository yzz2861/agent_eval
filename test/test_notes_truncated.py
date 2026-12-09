import struct
import tracemalloc
import unittest
from io import BytesIO

from elftools.elf.notes import iter_notes
from elftools.elf.structs import ELFStructs


def make_note(desc, n_type=1, name=b'CORE', pad_desc=True):
    name_field = name + b'\0'
    data = struct.pack('<III', len(name_field), len(desc), n_type)
    data += name_field + b'\0' * (-len(name_field) % 4)
    data += desc
    if pad_desc:
        data += b'\0' * (-len(desc) % 4)
    return data


class CoreELF:
    def __init__(self, stream):
        self.stream = stream
        self.elfclass = 64
        self.structs = ELFStructs(elfclass=64, little_endian=True)
        self.structs.create_basic_structs()
        self.structs.create_advanced_structs()

    def __getitem__(self, key):
        if key == 'e_type':
            return 'ET_CORE'
        raise KeyError(key)


class CountingStream(BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.seek_calls = []
        self.read_total = 0
        self.read_requested_total = 0

    def seek(self, *args):
        self.seek_calls.append(args)
        return super().seek(*args)

    def read(self, n=-1):
        data = super().read(n)
        self.read_total += len(data)
        self.read_requested_total += n
        return data


class TestTruncatedNotes(unittest.TestCase):
    def setUp(self):
        self.complete = make_note(b'01234567')
        self.tail = make_note(b'0' * 20)

    def make_segment(self, count=8192, truncate=13, declared_size=None):
        data = self.complete * count + self.tail
        if truncate:
            data = data[:-truncate]
        region_size = len(data) + (declared_size or 0)
        return data, region_size

    def test_complete_prefix_and_truncated_tail(self):
        data, region_size = self.make_segment()
        elf = CoreELF(BytesIO(data))
        notes = iter_notes(elf, 0, region_size)

        for _ in range(5):
            note = next(notes)
            self.assertEqual(note['n_type'], 'NT_PRSTATUS')
            self.assertTrue(note['n_is_complete'])
            self.assertEqual(note['n_descdata'], b'01234567')
            self.assertEqual(note['n_size'], 28)

        for _ in range(5, 8192):
            note = next(notes)
            self.assertTrue(note['n_is_complete'])

        note = next(notes)
        self.assertEqual(note['n_type'], 'NT_PRSTATUS')
        self.assertEqual(note['n_descsz'], 20)
        self.assertEqual(note['n_size'], note['n_declared_size'])
        self.assertEqual(note['n_declared_size'], 40)
        self.assertEqual(note['n_actual_size'], 27)
        self.assertEqual(note['n_read_end'], len(data))
        self.assertFalse(note['n_is_complete'])
        self.assertTrue(note['n_incomplete'])
        self.assertEqual(note['n_missing_offset'], len(data))
        self.assertEqual(note['n_missing_size'], 13)
        self.assertEqual(note['n_descdata'], b'0' * 7)
        with self.assertRaises(StopIteration):
            next(notes)

    def test_stale_declared_segment_size(self):
        data, region_size = self.make_segment(declared_size=13)
        elf = CoreELF(BytesIO(data))
        notes = iter_notes(elf, 0, region_size)
        tail = None
        for tail in notes:
            pass
        assert tail is not None
        self.assertFalse(tail['n_is_complete'])
        self.assertEqual(tail['n_declared_end'], len(data) + 13)
        self.assertEqual(tail['n_missing_offset'], len(data))
        self.assertEqual(tail['n_missing_size'], 13)

    def test_missing_padding_is_not_a_fault(self):
        note_data = make_note(b'X', pad_desc=False)
        elf = CoreELF(BytesIO(note_data))
        notes = iter_notes(elf, 0, len(note_data))
        note = next(notes)
        self.assertEqual(note['n_descdata'], b'X')
        self.assertEqual(note['n_size'], 24)
        self.assertEqual(note['n_actual_size'], 21)
        self.assertTrue(note['n_is_complete'])
        self.assertFalse(note['n_incomplete'])
        self.assertEqual(note['n_missing_size'], 0)
        self.assertEqual(note['n_padding_size'], 6)
        self.assertEqual(note['n_missing_padding_size'], 3)
        with self.assertRaises(StopIteration):
            next(notes)

    def test_zero_segment_padding_is_not_a_note(self):
        note_data = make_note(b'X') + b'\0' * 16
        elf = CoreELF(BytesIO(note_data))
        notes = iter_notes(elf, 0, len(note_data))
        note = next(notes)
        self.assertEqual(note['n_descdata'], b'X')
        with self.assertRaises(StopIteration):
            next(notes)

    def test_streaming_is_lazy_and_sequential(self):
        data = self.complete * 8192 + self.tail[:-13]
        stream = CountingStream(data)
        elf = CoreELF(stream)
        notes = iter_notes(elf, 0, len(data))

        note = next(notes)
        self.assertEqual(note['n_descdata'], b'01234567')
        self.assertEqual(stream.seek_calls, [(0,)])
        self.assertLessEqual(stream.read_total, 28)
        self.assertLessEqual(stream.read_requested_total, 28)

        tracemalloc.start()
        for note in notes:
            pass
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 1 << 20)
        self.assertEqual(stream.seek_calls, [(0,)])
        self.assertEqual(stream.read_total, len(data))


if __name__ == '__main__':
    unittest.main()
