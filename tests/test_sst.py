import gc
import struct
import unittest

from xlrd.book import unpack_SST_table


def _sst_record(strings, compressed, cuts=()):
    """Build SST payload records, optionally continued at byte offsets."""
    parts = [struct.pack('<ii', len(strings), len(strings))]
    char_ranges = []
    pos = 8
    for string, is_compressed in zip(strings, compressed):
        if is_compressed:
            raw = string.encode('latin_1')
        else:
            raw = string.encode('utf-16_le')
        header = struct.pack('<HB', len(raw) // (1 if is_compressed else 2),
                             0 if is_compressed else 1)
        start = pos + len(header)
        end = start + len(raw)
        char_ranges.append((start, end, 0 if is_compressed else 1))
        parts.append(header)
        parts.append(raw)
        pos = end
    stream = b''.join(parts)
    if not cuts:
        return [stream]

    records = []
    previous = 0
    prefix = b''
    for cut in sorted(set(c for c in cuts if 8 < c < len(stream))):
        records.append(prefix + stream[previous:cut])
        options = None
        for start, end, flags in char_ranges:
            if start <= cut < end:
                options = flags
                break
        prefix = bytes((options,)) if options is not None else b''
        previous = cut
    records.append(prefix + stream[previous:])
    return records


class TestSSTContinuation(unittest.TestCase):
    def test_split_supplementary_character_at_every_byte(self):
        strings = ['AB', 'a\U0001F600b', 'cd']
        compressed = [False, False, False]
        whole = _sst_record(strings, compressed)
        expected, runs = unpack_SST_table(whole, len(strings))
        self.assertEqual(expected, strings)

        for cut in range(9, len(whole[0])):
            parts = _sst_record(strings, compressed, [cut])
            got, got_runs = unpack_SST_table(parts, len(strings))
            self.assertEqual(got, expected, 'split at byte %d' % cut)
            self.assertEqual(got_runs, runs)

    def test_continuation_can_switch_to_compressed_tail(self):
        first = struct.pack('<ii', 2, 2)
        first += struct.pack('<HB', 5, 1)
        first += u'\U0001F600'.encode('utf-16_le')
        second = b'\x00' + b'abc'
        second += struct.pack('<HB', 4, 0) + b'tail'

        got, _ = unpack_SST_table([first, second], 2)
        self.assertEqual(got, [u'\U0001F600abc', 'tail'])

    def test_shared_labels_keep_indexes_after_split(self):
        strings = ['SHELF-1', u'\U0001F600-1', 'SHELF-1',
                   u'\U0001F601-2', 'SHELF-2', u'\U0001F602-3']
        compressed = [True, False, True, False, True, False]
        whole = _sst_record(strings, compressed)
        expected, _ = unpack_SST_table(whole, len(strings))
        self.assertEqual(expected, strings)

        cuts = [20, 24, 31, 39, 47, 55, 63]
        split = _sst_record(strings, compressed, cuts)
        got, _ = unpack_SST_table(split, len(strings))
        self.assertEqual(got, expected)
        self.assertEqual(got[0], got[2])
        self.assertEqual(got.index('SHELF-2'), 4)

    def test_truncated_high_surrogate_reports_string_index(self):
        data = struct.pack('<ii', 2, 2)
        data += struct.pack('<HB', 1, 1) + b'\x3d\xd8'
        data += struct.pack('<HB', 2, 0) + b'ok'

        with self.assertRaises(UnicodeDecodeError) as caught:
            unpack_SST_table([data], 2)
        self.assertEqual(caught.exception.sst_index, 0)
        self.assertEqual(caught.exception.string_index, 0)
        self.assertIn('SST string index 0', str(caught.exception))

        truncated = struct.pack('<ii', 1, 1)
        truncated += struct.pack('<HB', 2, 1) + b'\x3d\xd8'
        with self.assertRaises(UnicodeDecodeError) as caught:
            unpack_SST_table([truncated], 1)
        self.assertEqual(caught.exception.sst_index, 0)
        self.assertIn('unfinished surrogate pair', str(caught.exception))

    def test_large_generated_continuations(self):
        strings = ['L%05d' % i for i in range(10000)]
        compressed = [True] * len(strings)
        for i in range(8):
            index = 1234 * (i + 1)
            strings.insert(index, u'\u8d27\u4f4d%02d\U0001F600\u5c3e' % i)
            compressed.insert(index, False)
        strings.extend(['L00000', 'L09999'])
        compressed.extend([True, True])

        whole = _sst_record(strings, compressed)
        expected, _ = unpack_SST_table(whole, len(strings))
        self.assertEqual(expected, strings)

        cuts = range(7008, len(whole[0]), 7008)
        split = _sst_record(strings, compressed, cuts)

        try:
            import tracemalloc
        except ImportError:
            tracemalloc = None
        if tracemalloc is None:
            return

        gc.collect()
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[0]
        try:
            got, _ = unpack_SST_table(split, len(strings))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(got, expected)
        self.assertLessEqual(peak - base, 6 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main()
