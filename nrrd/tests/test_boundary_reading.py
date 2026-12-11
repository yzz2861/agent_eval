import io
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np

import nrrd

TARGET_SIZE = 64 * 1024 * 1024
HEADER = (
    b'NRRD0005\n'
    b'type: short\n'
    b'dimension: 2\n'
    b'sizes: 3 2\n'
    b'endian: little\n'
    b'encoding: raw\n\n'
)
VALUES = np.arange(6, dtype='<i2')
PAYLOAD = VALUES.tobytes()
MARKER = b'OK'
SUCCESSOR_MAGIC = b'NEXT-OBJECT'
DATA_END = len(HEADER) + len(PAYLOAD)
EXPECTED_F = np.array([[0, 3], [1, 4], [2, 5]], dtype='<i2')
EXPECTED_C = np.array([[0, 1, 2], [3, 4, 5]], dtype='<i2')


class CountingBinaryReader:
    """Binary file wrapper that counts every payload byte actually read."""

    def __init__(self, path):
        self._fh = open(path, 'rb')
        self.bytes_read = 0

    def __iter__(self):
        return self

    def __next__(self):
        line = self._fh.readline()
        if not line:
            raise StopIteration
        self.bytes_read += len(line)
        return line

    def read(self, size=-1):
        chunk = self._fh.read(size)
        self.bytes_read += len(chunk)
        return chunk

    def readline(self, size=-1):
        line = self._fh.readline(size)
        self.bytes_read += len(line)
        return line

    def seek(self, offset, whence=os.SEEK_SET):
        return self._fh.seek(offset, whence)

    def tell(self):
        return self._fh.tell()

    def close(self):
        self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()


def write_volume(path, suffix=MARKER, successor=b''):
    Path(path).write_bytes(HEADER + PAYLOAD + suffix + successor)


def write_large_package(path):
    with open(path, 'wb') as fh:
        fh.write(HEADER + PAYLOAD + MARKER + SUCCESSOR_MAGIC)
    os.truncate(path, TARGET_SIZE)


class TestBoundaryReading(unittest.TestCase):
    def test_path_and_memory_have_same_six_values(self):
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            path = Path(directory) / 'control.nrrd'
            write_volume(path)

            file_f, header_f = nrrd.read(path, index_order='F')
            np.testing.assert_array_equal(file_f, EXPECTED_F)
            self.assertEqual(file_f.dtype, np.dtype('<i2'))
            self.assertTrue(file_f.flags['WRITEABLE'])
            self.assertEqual(header_f['sizes'].tolist(), [3, 2])

            stream = io.BytesIO(path.read_bytes())
            header = nrrd.read_header(stream)
            memory_f = nrrd.read_data(header, stream, index_order='F')
            np.testing.assert_array_equal(memory_f, EXPECTED_F)
            self.assertEqual(stream.tell(), DATA_END)
            self.assertEqual(stream.read(), MARKER)

            file_c, _ = nrrd.read(path, index_order='C')
            np.testing.assert_array_equal(file_c, EXPECTED_C)

            memory_stream = io.BytesIO(path.read_bytes())
            memory_header = nrrd.read_header(memory_stream)
            memory_c = nrrd.read_data(memory_header, memory_stream, index_order='C')
            np.testing.assert_array_equal(memory_c, EXPECTED_C)

            for x in range(EXPECTED_F.shape[0]):
                for y in range(EXPECTED_F.shape[1]):
                    self.assertEqual(file_f[x, y], file_c[y, x])
                    self.assertEqual(memory_f[x, y], memory_c[y, x])

    def test_boundary_result_matches_for_file_and_memory(self):
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            path = Path(directory) / 'control.nrrd'
            write_volume(path)
            blob = path.read_bytes()

            for source in (path, blob):
                with self.subTest(source=type(source).__name__):
                    result = nrrd.read_embedded(source, index_order='F', read_suffix=True)
                    np.testing.assert_array_equal(result.data, EXPECTED_F)
                    self.assertEqual(result.data_offset, len(HEADER))
                    self.assertEqual(result.end_offset, DATA_END)
                    self.assertEqual(result.suffix_offset, DATA_END)
                    self.assertEqual(result.suffix_size, len(MARKER))
                    self.assertEqual(result.suffix, MARKER)
                    self.assertTrue(result.value_boundary.is_complete)
                    self.assertEqual(result.mode, 'embedded')

                    data, header = result
                    self.assertIs(data, result.data)
                    self.assertIs(header, result.header)
                    self.assertIs(result['data'], result.data)
                    self.assertEqual(result['end_offset'], DATA_END)
                    self.assertEqual(result.get('missing_field', 'default'), 'default')

            data, header, legacy_boundary = nrrd.read(
                path, index_order='F', return_boundary=True
            )
            np.testing.assert_array_equal(data, EXPECTED_F)
            self.assertIs(header, legacy_boundary.header)
            self.assertEqual(legacy_boundary.end_offset, DATA_END)
            self.assertEqual(legacy_boundary.suffix_size, len(MARKER))

            result = nrrd.read_embedded(path)
            self.assertIsNone(result.suffix)
            self.assertEqual(result.suffix_size, len(MARKER))
            self.assertEqual(result.remaining_size, len(MARKER))
            self.assertEqual(result.confirmed_end, DATA_END)

            with open(path, 'rb') as fh:
                result = nrrd.read_embedded(fh)
                self.assertEqual(fh.tell(), DATA_END)
                self.assertEqual(fh.read(), MARKER)
                self.assertIs(result.stream, fh)

    def test_embedded_entry_does_not_read_successor_object(self):
        successor = SUCCESSOR_MAGIC + b'\0' * 128
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            path = Path(directory) / 'concatenated.nrrd'
            write_volume(path, successor=successor)

            with CountingBinaryReader(path) as reader:
                result = nrrd.read_embedded(reader)
                self.assertEqual(result.end_offset, DATA_END)
                self.assertEqual(result.suffix_size, len(MARKER + successor))
                self.assertEqual(reader.bytes_read, len(HEADER) + len(PAYLOAD))
                self.assertEqual(reader.tell(), DATA_END)
                self.assertEqual(reader.read(len(MARKER)), MARKER)
                self.assertEqual(reader.read(len(SUCCESSOR_MAGIC)), SUCCESSOR_MAGIC)

    def test_strict_entry_reports_suffix_range_and_preview(self):
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            clean_path = Path(directory) / 'clean.nrrd'
            clean_path.write_bytes(HEADER + PAYLOAD)
            clean_result = nrrd.read_strict(clean_path)
            self.assertEqual(clean_result.suffix_size, 0)
            self.assertEqual(clean_result.status, 'complete')

            suffix_path = Path(directory) / 'suffix.nrrd'
            write_volume(suffix_path)

            with self.assertRaises(nrrd.NRRDTrailingSuffixError) as context:
                nrrd.read_strict(suffix_path, preview_bytes=64)
            error = context.exception
            self.assertIsInstance(error, nrrd.NRRDBoundaryError)
            self.assertEqual(error.result.end_offset, DATA_END)
            self.assertEqual(error.result.suffix_offset, DATA_END)
            self.assertEqual(error.result.suffix_size, len(MARKER))
            self.assertEqual(error.result.suffix_preview, MARKER)
            np.testing.assert_array_equal(error.result.data, EXPECTED_F)

            with self.assertRaises(nrrd.NRRDTrailingSuffixError):
                nrrd.read(suffix_path, strict=True)

            report = nrrd.read_strict(suffix_path, on_trailing='report')
            self.assertEqual(report.status, 'trailing')
            self.assertEqual(report.suffix_size, len(MARKER))
            np.testing.assert_array_equal(report.data, EXPECTED_F)

    def test_64_mib_package_uses_bounded_reads(self):
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            path = Path(directory) / 'package-64mib.nrrd'
            write_large_package(path)
            self.assertEqual(path.stat().st_size, TARGET_SIZE)

            with CountingBinaryReader(path) as reader:
                embedded = nrrd.read_embedded(reader, read_suffix=len(MARKER))
                np.testing.assert_array_equal(embedded.data, EXPECTED_F)
                self.assertEqual(embedded.data_offset, len(HEADER))
                self.assertEqual(embedded.end_offset, DATA_END)
                self.assertEqual(embedded.suffix_offset, DATA_END)
                self.assertEqual(embedded.suffix_size, TARGET_SIZE - DATA_END)
                self.assertEqual(embedded.suffix, MARKER)
                self.assertLess(reader.bytes_read, 4096)
                self.assertEqual(reader.tell(), DATA_END + len(MARKER))

            with CountingBinaryReader(path) as reader:
                with self.assertRaises(nrrd.NRRDTrailingSuffixError) as context:
                    nrrd.read_strict(reader, preview_bytes=64)
                error = context.exception
                self.assertEqual(error.result.suffix_size, TARGET_SIZE - DATA_END)
                self.assertEqual(len(error.result.suffix_preview), 64)
                self.assertTrue(error.result.suffix_preview.startswith(MARKER + SUCCESSOR_MAGIC))
                self.assertLess(reader.bytes_read, 4096)
                self.assertEqual(reader.tell(), DATA_END)

    def test_truncated_value_boundary(self):
        cases = [
            (len(PAYLOAD) - 1, 5, 1, 1),
            (len(PAYLOAD) - 2, 5, 0, 2),
            (len(PAYLOAD) // 2, 3, 0, 6),
        ]
        with TemporaryDirectory(dir=os.environ.get('TMPDIR')) as directory:
            for available_bytes, complete_count, partial_bytes, missing_bytes in cases:
                with self.subTest(available_bytes=available_bytes):
                    path = Path(directory) / f'truncated-{available_bytes}.nrrd'
                    path.write_bytes(HEADER + PAYLOAD[:available_bytes])

                    with self.assertRaises(nrrd.NRRDTruncatedDataError) as context:
                        nrrd.read(path)

                    boundary = context.exception.value_boundary
                    self.assertEqual(boundary.expected_count, 6)
                    self.assertEqual(boundary.complete_count, complete_count)
                    self.assertEqual(boundary.partial_bytes, partial_bytes)
                    self.assertEqual(boundary.missing_bytes, missing_bytes)
                    self.assertIsInstance(context.exception, nrrd.NRRDError)

    def test_public_aliases_share_entries(self):
        self.assertIs(nrrd.read_segment, nrrd.read_boundary)
        self.assertIs(nrrd.read_embedded_segment, nrrd.read_embedded)
        self.assertIs(nrrd.read_single, nrrd.read_strict)
        self.assertIs(nrrd.read_single_file, nrrd.read_strict)


if __name__ == '__main__':
    unittest.main()
