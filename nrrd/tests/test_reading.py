import bz2
import gzip
import io
import unittest
from tempfile import TemporaryDirectory
from typing import ClassVar

import numpy as np
from typing_extensions import Literal

import nrrd
from nrrd.tests.util import *


class Abstract:
    class TestReadingFunctions(unittest.TestCase):
        index_order: ClassVar[Literal['F', 'C']]

        def setUp(self):
            self.expected_header = {'dimension': 3,
                                    'encoding': 'raw',
                                    'endian': 'little',
                                    'kinds': ['domain', 'domain', 'domain'],
                                    'sizes': np.array([30, 30, 30]),
                                    'space': 'left-posterior-superior',
                                    'space directions': np.array([[1, 0, 0], [0, 1, 0], [0, 0, 1]]),
                                    'space origin': np.array([0, 0, 0]),
                                    'type': 'short'}

            self.expected_data = np.fromfile(RAW_DATA_FILE_PATH, np.int16).reshape((30, 30, 30))
            if self.index_order == 'F':
                self.expected_data = self.expected_data.T

        def test_read_header_only(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)

            # np.testing.assert_equal is used to compare the headers because it will appropriately handle each
            # value in the structure. Since some values can be Numpy arrays inside the headers, this must be used to
            # compare the two values.
            np.testing.assert_equal(self.expected_header, header)

        def test_read_header_only_with_filename(self):
            header = nrrd.read_header(RAW_NRRD_FILE_PATH)

            # np.testing.assert_equal is used to compare the headers because it will appropriately handle each
            # value in the structure. Since some values can be Numpy arrays inside the headers, this must be used to
            # compare the two values.
            np.testing.assert_equal(self.expected_header, header)

        def test_read_detached_header_only(self):
            expected_header = self.expected_header
            expected_header['data file'] = os.path.basename(RAW_DATA_FILE_PATH)

            with open(RAW_NHDR_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)

            np.testing.assert_equal(self.expected_header, header)

        def test_read_header_and_data_filename(self):
            data, header = nrrd.read(RAW_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_detached_header_and_data(self):
            expected_header = self.expected_header
            expected_header['data file'] = os.path.basename(RAW_DATA_FILE_PATH)

            data, header = nrrd.read(RAW_NHDR_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_detached_header_and_data_with_byteskip_minus1(self):
            expected_header = self.expected_header
            expected_header['data file'] = os.path.basename(RAW_DATA_FILE_PATH)
            expected_header['byte skip'] = -1

            data, header = nrrd.read(RAW_BYTESKIP_NHDR_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_detached_header_and_nifti_data_with_byteskip_minus1(self):
            expected_header = self.expected_header
            expected_header['data file'] = os.path.basename(RAW_DATA_FILE_PATH)
            expected_header['byte skip'] = -1
            expected_header['encoding'] = 'gzip'
            expected_header['data file'] = 'BallBinary30x30x30.nii.gz'

            data, header = nrrd.read(GZ_BYTESKIP_NIFTI_NHDR_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_detached_header_and_nifti_data(self):
            with self.assertRaisesRegex(
                    nrrd.NRRDError,
                    'Size of the data does not equal the product of all the dimensions: 27000-27176=-176'):
                nrrd.read(GZ_NIFTI_NHDR_FILE_PATH, index_order=self.index_order)

        def test_read_detached_header_and_data_with_byteskip_minus5(self):
            with self.assertRaisesRegex(nrrd.NRRDError,
                                        'Invalid byteskip, allowed values are greater than or equal to -1'):
                nrrd.read(RAW_INVALID_BYTESKIP_NHDR_FILE_PATH, index_order=self.index_order)

        def test_read_header_and_gz_compressed_data(self):
            expected_header = self.expected_header
            expected_header['encoding'] = 'gzip'

            data, header = nrrd.read(GZ_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_header_and_gz_compressed_data_with_byteskip_minus1(self):
            expected_header = self.expected_header
            expected_header['encoding'] = 'gzip'
            expected_header['type'] = 'int16'
            expected_header['byte skip'] = -1

            data, header = nrrd.read(GZ_BYTESKIP_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_header_and_bz2_compressed_data(self):
            expected_header = self.expected_header
            expected_header['encoding'] = 'bzip2'

            data, header = nrrd.read(BZ2_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_header_and_gz_compressed_data_with_lineskip3(self):
            expected_header = self.expected_header
            expected_header['encoding'] = 'gzip'
            expected_header['line skip'] = 3

            data, header = nrrd.read(GZ_LINESKIP_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(self.expected_header, header)
            np.testing.assert_equal(data, self.expected_data)

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_raw_header(self):
            expected_header = {'type': 'float', 'dimension': 3, 'min': 0, 'max': 35.4}
            header = nrrd.read_header(('NRRD0005', 'type: float', 'dimension: 3', 'min: 0', 'max: 35.4'))
            self.assertEqual(expected_header, header)

            expected_header = {'my extra info': 'my : colon-separated : values'}
            header = nrrd.read_header(('NRRD0005', 'my extra info:=my : colon-separated : values'))
            np.testing.assert_equal(expected_header, header)

        def test_read_dup_field_error_and_warn(self):
            expected_header = {'type': 'float', 'dimension': 3}
            header_txt_tuple = ('NRRD0005', 'type: float', 'dimension: 3', 'type: float')

            with self.assertRaisesRegex(nrrd.NRRDError, 'Duplicate header field: type'):
                header = nrrd.read_header(header_txt_tuple)

            import warnings
            with warnings.catch_warnings(record=True) as w:
                nrrd.reader.ALLOW_DUPLICATE_FIELD = True
                header = nrrd.read_header(header_txt_tuple)

                self.assertTrue('Duplicate header field: type' in str(w[0].message))

                self.assertEqual(expected_header, header)
                nrrd.reader.ALLOW_DUPLICATE_FIELD = False

        def test_read_header_and_ascii_1d_data(self):
            expected_header = {'dimension': 1,
                               'encoding': 'ASCII',
                               'kinds': ['domain'],
                               'sizes': [27],
                               'spacings': [1.0458000000000001],
                               'type': 'unsigned char'}

            data, header = nrrd.read(ASCII_1D_NRRD_FILE_PATH, index_order=self.index_order)

            self.assertEqual(header, expected_header)
            np.testing.assert_equal(data.dtype, np.uint8)
            np.testing.assert_equal(data, np.arange(1, 28))

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_header_and_ascii_2d_data(self):
            expected_header = {'dimension': 2,
                               'encoding': 'ASCII',
                               'kinds': ['domain', 'domain'],
                               'sizes': [3, 9],
                               'spacings': [1.0458000000000001, 2],
                               'type': 'unsigned short'}

            data, header = nrrd.read(ASCII_2D_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(header, expected_header)
            np.testing.assert_equal(data.dtype, np.uint16)

            expected_shape = (3, 9) if self.index_order == 'F' else (9, 3)
            np.testing.assert_equal(data, np.arange(1, 28).reshape(expected_shape, order=self.index_order))

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_read_simple_4d_nrrd(self):
            expected_header = {'type': 'double',
                               'dimension': 4,
                               'space': 'right-anterior-superior',
                               'sizes': np.array([1, 1, 1, 1]),
                               'space directions': np.array([[1.5, 0., 0.],
                                                             [0., 1.5, 0.],
                                                             [0., 0., 1.],
                                                             [np.nan, np.nan, np.nan]]),
                               'endian': 'little',
                               'encoding': 'raw',
                               'measurement frame': np.array([[1.0001, 0., 0.],
                                                              [0., 1.0000000006, 0.],
                                                              [0., 0., 1.000000000000009]])}

            data, header = nrrd.read(RAW_4D_NRRD_FILE_PATH, index_order=self.index_order)

            np.testing.assert_equal(header, expected_header)
            np.testing.assert_equal(data.dtype, np.float64)
            np.testing.assert_equal(header['measurement frame'].dtype, np.float64)
            np.testing.assert_equal(data, np.array([[[[0.76903426]]]]))

            # Test that the data read is able to be edited
            self.assertTrue(data.flags['WRITEABLE'])

        def test_custom_fields_without_field_map(self):
            expected_header = {'dimension': 1,
                               'encoding': 'ASCII',
                               'kinds': ['domain'],
                               'sizes': [27],
                               'spacings': [1.0458000000000001],
                               'int': '24',
                               'double': '25.5566',
                               'string': 'This is a long string of information that is important.',
                               'int list': '1 2 3 4 5 100',
                               'double list': '0.2 0.502 0.8',
                               'string list': 'words are split by space in list',
                               'int vector': '(100, 200, -300)',
                               'double vector': '(100.5,200.3,-300.99)',
                               'int matrix': '(1,0,0) (0,1,0) (0,0,1)',
                               'double matrix': '(1.2,0.3,0) (0,1.5,0) (0,-0.55,1.6)',
                               'type': 'unsigned char'}

            header = nrrd.read_header(ASCII_1D_CUSTOM_FIELDS_FILE_PATH)

            self.assertEqual(header, expected_header)

        def test_custom_fields_with_field_map(self):
            expected_header = {'dimension': 1,
                               'encoding': 'ASCII',
                               'kinds': ['domain'],
                               'sizes': [27],
                               'spacings': [1.0458000000000001],
                               'int': 24,
                               'double': 25.5566,
                               'string': 'This is a long string of information that is important.',
                               'int list': np.array([1, 2, 3, 4, 5, 100]),
                               'double list': np.array([0.2, 0.502, 0.8]),
                               'string list': ['words', 'are', 'split', 'by', 'space', 'in', 'list'],
                               'int vector': np.array([100, 200, -300]),
                               'double vector': np.array([100.5, 200.3, -300.99]),
                               'int matrix': np.array([[1, 0, 0], [0, 1, 0], [0, 0, 1]]),
                               'double matrix': np.array([[1.2, 0.3, 0.0], [0.0, 1.5, 0.0], [0.0, -0.55, 1.6]]),
                               'type': 'unsigned char'}

            custom_field_map = {'int': 'int',
                                'double': 'double',
                                'string': 'string',
                                'int list': 'int list',
                                'double list': 'double list',
                                'string list': 'string list',
                                'int vector': 'int vector',
                                'double vector': 'double vector',
                                'int matrix': 'int matrix',
                                'double matrix': 'double matrix'}
            header = nrrd.read_header(ASCII_1D_CUSTOM_FIELDS_FILE_PATH, custom_field_map)

            np.testing.assert_equal(header, expected_header)

        def test_invalid_custom_field(self):
            custom_field_map = {'int': 'fake'}

            with self.assertRaisesRegex(nrrd.NRRDError, 'Invalid field type given: fake'):
                nrrd.read_header(ASCII_1D_CUSTOM_FIELDS_FILE_PATH, custom_field_map)

        def test_invalid_magic_line(self):
            with self.assertRaisesRegex(nrrd.NRRDError, 'Invalid NRRD magic line. Is this an NRRD file?'):
                nrrd.read_header(('invalid magic line', 'my extra info:=my : colon-separated : values'))

        def test_invalid_magic_line2(self):
            with self.assertRaisesRegex(nrrd.NRRDError,
                                        'Unsupported NRRD file version \\(version: 2000\\). This library '
                                        'only supports v5 and below.'):
                nrrd.read_header(('NRRD2000', 'my extra info:=my : colon-separated : values'))

        def test_invalid_magic_line3(self):
            with self.assertRaisesRegex(nrrd.NRRDError, 'Invalid NRRD magic line: NRRDnono'):
                nrrd.read_header(('NRRDnono', 'my extra info:=my : colon-separated : values'))

        def test_missing_required_field(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Delete required field
                del header['type']

                with self.assertRaisesRegex(nrrd.NRRDError, 'Header is missing required field: type'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_wrong_sizes(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Make the number of dimensions wrong
                header['dimension'] = 2

                with self.assertRaisesRegex(nrrd.NRRDError, 'Number of elements in sizes does not match dimension. '
                                                            'Dimension: 2, len\\(sizes\\): 3'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_nonpositive_dimensions(self):
            cases = [(0, []), (-1, []), (1, [0]), (1, [-1]),
                     (2, [2, 0]), (2, [2, -1]), (2, [-2, -3])]
            for dimension, sizes in cases:
                with self.subTest(dimension=dimension, sizes=sizes):
                    header = {'type': 'uint8', 'encoding': 'raw',
                              'dimension': dimension, 'sizes': np.array(sizes, dtype=int)}
                    with io.BytesIO(b'\x01\x02\x03\x04\x05\x06') as fh:
                        with self.assertRaises(nrrd.NRRDError):
                            nrrd.read_data(header, fh, index_order=self.index_order)
                        self.assertEqual(fh.tell(), 0)

        def test_nonpositive_dimensions_before_datatype_lookup(self):
            for dimension, sizes in [(0, []), (1, [0]), (1, [-1])]:
                with self.subTest(dimension=dimension, sizes=sizes):
                    header = {'type': 'invalid', 'encoding': 'raw',
                              'dimension': dimension, 'sizes': np.array(sizes, dtype=int)}
                    with io.BytesIO(b'\x01') as fh:
                        with self.assertRaisesRegex(nrrd.NRRDError, 'must be positive'):
                            nrrd.read_data(header, fh, index_order=self.index_order)

        def test_nonpositive_dimensions_before_detached_file_access(self):
            with TemporaryDirectory() as directory:
                filename = os.path.join(directory, 'header.nhdr')
                for dimension, sizes in [(0, []), (1, [0]), (1, [-1])]:
                    with self.subTest(dimension=dimension, sizes=sizes):
                        header = {'type': 'uint8', 'encoding': 'raw', 'data file': 'missing.raw',
                                  'dimension': dimension, 'sizes': np.array(sizes, dtype=int)}
                        with self.assertRaisesRegex(nrrd.NRRDError, 'must be positive'):
                            nrrd.read_data(header, filename=filename, index_order=self.index_order)

        def test_positive_dimensions(self):
            expected_2d = [[1, 3, 5], [2, 4, 6]] if self.index_order == 'F' else [[1, 2], [3, 4], [5, 6]]
            cases = [([1], b'\x07', [7]), ([2, 3], b'\x01\x02\x03\x04\x05\x06', expected_2d)]
            for sizes, payload, expected in cases:
                with self.subTest(sizes=sizes):
                    header = {'type': 'uint8', 'encoding': 'raw',
                              'dimension': len(sizes), 'sizes': np.array(sizes)}
                    with io.BytesIO(payload) as fh:
                        data = nrrd.read_data(header, fh, index_order=self.index_order)
                    np.testing.assert_equal(data, expected)
                    np.testing.assert_equal(data.dtype, np.uint8)

        def test_invalid_encoding(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Set the encoding to be incorrect
                header['encoding'] = 'fake'

                with self.assertRaisesRegex(nrrd.NRRDError, 'Unsupported encoding: fake'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_detached_header_no_filename(self):
            self.expected_header['data file'] = os.path.basename(RAW_DATA_FILE_PATH)

            with open(RAW_NHDR_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # No filename is specified for read_data
                with self.assertRaisesRegex(nrrd.NRRDError,
                                            'Filename parameter must be specified when a relative data file'
                                            ' path is given'):
                    nrrd.read_data(header, fh)

        def test_invalid_lineskip(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Set the line skip to be incorrect
                header['line skip'] = -1

                with self.assertRaisesRegex(nrrd.NRRDError,
                                            'Invalid lineskip, allowed values are greater than or equal to'
                                            ' 0'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_missing_endianness(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Delete the endian field from header
                # Since our data is short (itemsize = 2), we should receive an error
                del header['endian']

                with self.assertRaisesRegex(nrrd.NRRDError, 'Header is missing required field: endian'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_big_endian(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Set endianness to big to verify it is doing correctly
                header['endian'] = 'big'

                data = nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)
                np.testing.assert_equal(data, self.expected_data.byteswap())

        def test_invalid_endian(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                np.testing.assert_equal(self.expected_header, header)

                # Set endianness to fake value
                header['endian'] = 'fake'

                with self.assertRaisesRegex(nrrd.NRRDError, 'Invalid endian value in header: fake'):
                    nrrd.read_data(header, fh, RAW_NRRD_FILE_PATH)

        def test_invalid_index_order(self):
            with self.assertRaisesRegex(nrrd.NRRDError, 'Invalid index order'):
                nrrd.read(RAW_NRRD_FILE_PATH, index_order=None)

        def test_read_quoted_string_header(self):
            header = nrrd.read_header([
                'NRRD0004',
                '# Complete NRRD file format specification at:',
                '# http://teem.sourceforge.net/nrrd/format.html',
                'type: double',
                'dimension: 3',
                'space dimension: 3',
                'sizes: 32 40 16',
                'encoding: raw',
                'units: "mm" "cm" "in"',
                'space units: "mm" "cm" "in"',
                'labels: "X" "Y" "f(log(X, 10), Y)"',
                'space origin: (-0.79487200000000002,-1,-0.38461499999999998)'
            ])

            # Check that the quoted values were appropriately parsed
            self.assertEqual(['mm', 'cm', 'in'], header['units'])
            self.assertEqual(['mm', 'cm', 'in'], header['space units'])
            self.assertEqual(['X', 'Y', 'f(log(X, 10), Y)'], header['labels'])

        def test_read_quoted_string_header_no_quotes(self):
            header = nrrd.read_header([
                'NRRD0004',
                '# Complete NRRD file format specification at:',
                '# http://teem.sourceforge.net/nrrd/format.html',
                'type: double',
                'dimension: 3',
                'space dimension: 3',
                'sizes: 32 40 16',
                'encoding: raw',
                'units: mm cm in',
                'space units: mm cm in',
                'labels: X Y f(log(X,10),Y)',
                'space origin: (-0.79487200000000002,-1,-0.38461499999999998)'
            ])

            # Check that the quoted values were appropriately parsed
            self.assertEqual(['mm', 'cm', 'in'], header['units'])
            self.assertEqual(['mm', 'cm', 'in'], header['space units'])
            self.assertEqual(['X', 'Y', 'f(log(X,10),Y)'], header['labels'])

        def test_read_memory(self):
            def test(filename: str):
                with open(filename, 'rb') as fh:
                    # Read into BytesIO and test that
                    x = fh.read()
                    memory_file = io.BytesIO(x)
                    memory_header = nrrd.read_header(memory_file)
                    memory_data = nrrd.read_data(memory_header, memory_file)

                    # Read normally via file handle
                    fh.seek(0)
                    expected_header = nrrd.read_header(fh)
                    expected_data = nrrd.read_data(expected_header, fh)

                    np.testing.assert_equal(expected_header, memory_header)
                    np.testing.assert_equal(expected_data, memory_data)

                    # Test that the data read is able to be edited
                    self.assertTrue(memory_data.flags['WRITEABLE'])

            paths = [
                RAW_NRRD_FILE_PATH,
                GZ_NRRD_FILE_PATH,
                GZ_BYTESKIP_NRRD_FILE_PATH,
                GZ_LINESKIP_NRRD_FILE_PATH,
                BZ2_NRRD_FILE_PATH,
                ASCII_1D_NRRD_FILE_PATH,
                ASCII_2D_NRRD_FILE_PATH,
                RAW_4D_NRRD_FILE_PATH,
            ]

            for filename in paths:
                with self.subTest(filename):
                    test(filename)

        def test_read_space_directions_list(self):
            try:
                nrrd.SPACE_DIRECTIONS_TYPE = 'double vector list'

                _, header = nrrd.read(RAW_4D_NRRD_FILE_PATH, index_order=self.index_order)
                self.assertIsInstance(header['space directions'], list)
                self.assertTrue(
                    all(vector is None or isinstance(vector, np.ndarray) for vector in header['space directions']))
                np.testing.assert_equal(header['space directions'][0].dtype, np.float64)
                np.testing.assert_equal(header['space directions'], [np.array([1.5, 0., 0.]),
                                        np.array([0., 1.5, 0.]),
                                        np.array([0., 0., 1.]),
                                        None])
            finally:
                nrrd.SPACE_DIRECTIONS_TYPE = 'double matrix'

        def test_file_parameter_not_closed(self):
            with open(RAW_NRRD_FILE_PATH, 'rb') as fh:
                header = nrrd.read_header(fh)
                nrrd.read_data(header, fh)
                self.assertFalse(fh.closed)


class TestPositiveByteSkip(unittest.TestCase):
    def test_compressed_positive_byte_skip(self):
        expected = np.arange(8, dtype=np.uint8)
        for encoding, compress in [('gzip', gzip.compress), ('bzip2', bz2.compress)]:
            for field in ['byte skip', 'byteskip']:
                with self.subTest(encoding=encoding, field=field):
                    header = {'type': 'uint8', 'dimension': 1, 'sizes': np.array([8]),
                              'encoding': encoding, field: 4}
                    stream = io.BytesIO(compress(b'junk' + expected.tobytes()))
                    np.testing.assert_array_equal(nrrd.read_data(header, stream), expected)

    def test_uncompressed_positive_byte_skip(self):
        expected = np.arange(8, dtype=np.uint8)
        for encoding, payload in [('raw', expected.tobytes()), ('ascii', b'0 1 2 3 4 5 6 7')]:
            with self.subTest(encoding=encoding):
                header = {'type': 'uint8', 'dimension': 1, 'sizes': np.array([8]),
                          'encoding': encoding, 'byte skip': 4}
                np.testing.assert_array_equal(nrrd.read_data(header, io.BytesIO(b'junk' + payload)), expected)


class TestCompressedDataIntegrity(unittest.TestCase):
    def test_truncated_compressed_data(self):
        expected = np.arange(8, dtype=np.uint8)
        for encoding, compress in [('gzip', gzip.compress), ('bzip2', bz2.compress)]:
            with self.subTest(encoding=encoding):
                header = {'type': 'uint8', 'dimension': 1, 'sizes': np.array([8]),
                          'encoding': encoding}
                # Removing the stream trailer can leave every decoded voxel intact.
                stream = io.BytesIO(compress(expected.tobytes())[:-1])
                with self.assertRaisesRegex(nrrd.NRRDError, 'end of the compressed stream'):
                    nrrd.read_data(header, stream)

    def test_complete_compressed_data(self):
        expected = np.arange(8, dtype=np.uint8)
        for encoding, compress in [('gzip', gzip.compress), ('bzip2', bz2.compress)]:
            with self.subTest(encoding=encoding):
                header = {'type': 'uint8', 'dimension': 1, 'sizes': np.array([8]),
                          'encoding': encoding}
                stream = io.BytesIO(compress(expected.tobytes()))
                np.testing.assert_array_equal(nrrd.read_data(header, stream), expected)


class TestReadingFunctionsFortran(Abstract.TestReadingFunctions):
    index_order = 'F'


class TestReadingFunctionsC(Abstract.TestReadingFunctions):
    index_order = 'C'


class TestDataSegmentBoundaries(unittest.TestCase):
    @staticmethod
    def _header(sizes, dtype='short', encoding='raw'):
        endian = '\nendian: little' if encoding == 'raw' and dtype != 'uint8' else ''
        return (f'NRRD0005\ntype: {dtype}\ndimension: {len(sizes)}\nsizes: {" ".join(map(str, sizes))}\n'
                f'encoding: {encoding}{endian}\n\n').encode('ascii')

    def _read_from_memory(self, payload):
        fh = io.BytesIO(payload)
        header = nrrd.read_header(fh)
        data = nrrd.read_data(header, fh)
        return data, fh.tell(), fh.read()

    def _read_from_file(self, payload):
        with TemporaryDirectory() as directory:
            path = os.path.join(directory, 'data.nrrd')
            with open(path, 'wb') as fh:
                fh.write(payload)
            with open(path, 'rb') as fh:
                header = nrrd.read_header(fh)
                data = nrrd.read_data(header, fh)
                return data, fh.tell(), fh.read(), path

    def test_raw_file_and_memory_read_the_same_segment(self):
        header = self._header([6])
        values = np.arange(6, dtype='<i2')
        payload = header + values.tobytes() + b'\xde\xad'
        expected_position = len(header) + values.nbytes

        for source, read in [('memory', self._read_from_memory), ('file', self._read_from_file)]:
            with self.subTest(source=source):
                data, position, suffix = read(payload)[:3]
                np.testing.assert_array_equal(data, values)
                self.assertEqual(position, expected_position)
                self.assertEqual(suffix, b'\xde\xad')

    def test_read_path_does_not_count_trailing_bytes_as_values(self):
        with TemporaryDirectory() as directory:
            path = os.path.join(directory, 'data.nrrd')
            values = np.arange(6, dtype='<i2')
            with open(path, 'wb') as fh:
                fh.write(self._header([6]) + values.tobytes() + b'\xde\xad')

            data, _ = nrrd.read(path)
            np.testing.assert_array_equal(data, values)

    def test_strict_reports_trailing_suffix_without_consuming_it(self):
        payload = self._header([6]) + np.arange(6, dtype='<i2').tobytes() + b'\xde\xad'
        fh = io.BytesIO(payload)
        header = nrrd.read_header(fh)
        position = fh.tell() + 12

        with self.assertRaisesRegex(nrrd.NRRDError, 'trailing bytes.*2 suffix'):
            nrrd.read_data(header, fh, strict=True)

        self.assertEqual(fh.tell(), position)
        self.assertEqual(fh.read(), b'\xde\xad')

    def test_truncated_data_raises_for_file_and_memory(self):
        payload = self._header([6]) + np.arange(5, dtype='<i2').tobytes()
        for source, read in [('memory', self._read_from_memory), ('file', self._read_from_file)]:
            with self.subTest(source=source):
                with self.assertRaisesRegex(nrrd.NRRDError, '6-5=1'):
                    read(payload)

    def test_compressed_stream_leaves_following_object(self):
        values = np.arange(8, dtype=np.uint8)
        for encoding, compress in [('gzip', gzip.compress), ('bzip2', bz2.compress)]:
            with self.subTest(encoding=encoding):
                payload = self._header([8], dtype='uint8', encoding=encoding) + compress(values.tobytes()) + b'NEXT'
                for source, read in [('memory', self._read_from_memory), ('file', self._read_from_file)]:
                    with self.subTest(source=source):
                        data, _, suffix = read(payload)[:3]
                        np.testing.assert_array_equal(data, values)
                        self.assertEqual(suffix, b'NEXT')

    def test_large_file_suffix_is_not_read(self):
        with TemporaryDirectory() as directory:
            path = os.path.join(directory, 'large.nrrd')
            header = self._header([6])
            values = np.arange(6, dtype='<i2')

            with open(path, 'wb') as fh:
                fh.write(header + values.tobytes() + b'ZZ')
                fh.truncate(64 * 1024 * 1024)

            with open(path, 'rb') as fh:
                header = nrrd.read_header(fh)
                data_start = fh.tell()
                data_end = data_start + values.nbytes
                data = nrrd.read_data(header, fh)
                np.testing.assert_array_equal(data, values)
                self.assertEqual(fh.tell(), data_end)
                self.assertEqual(fh.read(2), b'ZZ')

                fh.seek(data_start)
                with self.assertRaisesRegex(nrrd.NRRDError, 'suffix'):
                    nrrd.read_data(header, fh, strict=True)
                self.assertEqual(fh.tell(), data_end)

    def test_index_orders_are_consistent(self):
        values = np.arange(1, 7, dtype='<i2').reshape((2, 3), order='F')
        payload = self._header([2, 3]) + values.tobytes(order='F')
        results = {}
        for index_order in ['F', 'C']:
            fh = io.BytesIO(payload)
            header = nrrd.read_header(fh)
            results[index_order] = nrrd.read_data(header, fh, index_order=index_order)

        self.assertEqual(results['F'].shape, (2, 3))
        np.testing.assert_array_equal(results['F'], values)
        self.assertEqual(results['C'].shape, (3, 2))
        np.testing.assert_array_equal(results['C'], values.T)


if __name__ == '__main__':
    unittest.main()
