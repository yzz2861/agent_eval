from __future__ import print_function

import doctest
from io import (BytesIO, StringIO, TextIOWrapper)
import gzip

import pytest

import numpy

import plyfile
from plyfile import (
    PlyData, PlyElement, PlyProperty,
    PlyHeaderParseError, PlyElementParseError, PlyTruncated,
    PlyStream, iter_ply,
)


class Raises(object):
    """
    Context manager for code excpected to raise an exception.

    Exception information is only available after the context has been
    exited due to a raised exception.

    Attributes
    ----------
    exc_type : type
        The exception type that was raised.
    exc_val : Exception
        The raised exception.
    traceback : traceback
    """

    def __init__(self, *exc_types):
        """
        Parameters
        ----------
        *exc_types : list of type
        """
        self._exc_types = set(exc_types)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, traceback):
        assert exc_type in self._exc_types
        self.exc_type = exc_type
        self.exc_val = exc_val
        self.traceback = traceback
        return True

    def __str__(self):
        return str(self.exc_val)


def normalize_property(prop):
    if prop.ndim == 1:
        return prop

    n = len(prop)

    arr = numpy.empty(n, dtype='O')
    for k in range(n):
        arr[k] = prop[k]

    return arr


def verify(ply0, ply1):
    """
    Verify that two PlyData instances describe the same data.

    Parameters
    ----------
    ply0 : PlyData
    ply1 : PlyData

    Raises
    ------
    AssertionError
    """
    el0 = ply0.elements
    el1 = ply1.elements

    num_elements = len(el0)
    assert len(el1) == num_elements

    for k in range(num_elements):
        assert el0[k].name == el1[k].name

        data0 = el0[k].data
        data1 = el1[k].data

        dtype0 = el0[k].dtype().descr
        dtype1 = el1[k].dtype().descr

        num_properties = len(dtype0)
        assert len(dtype1) == num_properties

        for j in range(num_properties):
            prop_name = dtype0[j][0]
            assert dtype1[j][0] == prop_name

            prop0 = normalize_property(data0[prop_name])
            prop1 = normalize_property(data1[prop_name])

            verify_1d(prop0, prop1)

        verify_comments(el0[k].comments, el1[k].comments)

    verify_comments(ply0.comments, ply1.comments)
    verify_comments(ply0.obj_info, ply1.obj_info)


def verify_1d(prop0, prop1):
    """
    Verify that two 1-dimensional arrays (possibly of type object)
    describe the same data.
    """
    n = len(prop0)
    assert len(prop1) == n

    s0 = prop0.dtype.descr[0][1][1:]
    s1 = prop1.dtype.descr[0][1][1:]

    assert s0 == s1
    s = s0[0]

    if s == 'O':
        for k in range(n):
            assert len(prop0[k]) == len(prop1[k])
            assert (prop0[k] == prop1[k]).all()
    else:
        assert (prop0 == prop1).all()


def verify_comments(comments0, comments1):
    """
    Verify that comment lists are identical.
    """
    assert len(comments0) == len(comments1)
    for (comment0, comment1) in zip(comments0, comments1):
        assert comment0 == comment1


def write_read(ply, tmpdir, name='test.ply'):
    """
    Utility: serialize/deserialize a PlyData instance through a
    temporary file.
    """
    filename = tmpdir.join(name)
    ply.write(str(filename))
    return PlyData.read(str(filename))


def read_str(string, tmpdir, name='test.ply'):
    """
    Utility: create a PlyData instance from a string.
    """
    filename = tmpdir.join(name)
    with filename.open('wb') as f:
        f.write(string)
    return PlyData.read(str(filename))


def tet_ply(text, byte_order):
    vertex = numpy.array([(0, 0, 0),
                          (0, 1, 1),
                          (1, 0, 1),
                          (1, 1, 0)],
                         dtype=[('x', 'f4'), ('y', 'f4'), ('z', 'f4')])

    face = numpy.array([([0, 1, 2], 255, 255, 255),
                        ([0, 2, 3], 255,   0,   0),
                        ([0, 1, 3],   0, 255,   0),
                        ([1, 2, 3],   0,   0, 255)],
                       dtype=[('vertex_indices', 'i4', (3,)),
                              ('red', 'u1'), ('green', 'u1'),
                              ('blue', 'u1')])

    return PlyData(
        [
            PlyElement.describe(
                vertex, 'vertex',
                comments=['tetrahedron vertices']
            ),
            PlyElement.describe(face, 'face')
        ],
        text=text, byte_order=byte_order,
        comments=['single tetrahedron with colored faces']
    )


@pytest.fixture(scope='function')
def tet_ply_txt():
    return tet_ply(True, '=')


tet_ply_ascii = '''\
ply\n\
format ascii 1.0\n\
comment single tetrahedron with colored faces\n\
element vertex 4\n\
comment tetrahedron vertices\n\
property float x\n\
property float y\n\
property float z\n\
element face 4\n\
property list uchar int vertex_indices\n\
property uchar red\n\
property uchar green\n\
property uchar blue\n\
end_header\n\
0 0 0\n\
0 1 1\n\
1 0 1\n\
1 1 0\n\
3 0 1 2 255 255 255\n\
3 0 2 3 255 0 0\n\
3 0 1 3 0 255 0\n\
3 1 2 3 0 0 255\n\
'''.encode('ascii')

np_types = ['i1', 'u1', 'i2', 'u2', 'i4', 'u4', 'f4', 'f8']


@pytest.fixture(scope='function')
def doctest_fixture(tmpdir):
    with tmpdir.as_cwd():
        with open('tet.ply', 'wb') as f:
            f.write(tet_ply_ascii)
        yield


def test_doctest_usage(doctest_fixture):
    doctest.testfile('doc/usage.md', package=plyfile,
                     verbose=True,
                     raise_on_error=True)


def test_doctest_faq(doctest_fixture):
    doctest.testfile('doc/faq.md', package=plyfile,
                     verbose=True,
                     raise_on_error=True)


def test_str(tet_ply_txt):
    # Nothing to assert; just make sure the call succeeds
    str(tet_ply_txt)


def test_repr(tet_ply_txt):
    # Nothing to assert; just make sure the call succeeds
    repr(tet_ply_txt)


def test_element_len(tet_ply_txt):
    assert len(tet_ply_txt['vertex']) == 4
    assert len(tet_ply_txt['face']) == 4


def test_element_contains(tet_ply_txt):
    assert 'x' in tet_ply_txt['vertex']
    assert 'w' not in tet_ply_txt['vertex']


@pytest.mark.parametrize('np_type', np_types)
def test_property_type(tmpdir, np_type):
    dtype = [('x', np_type), ('y', np_type), ('z', np_type)]
    a = numpy.array([(1, 2, 3), (4, 5, 6)], dtype=dtype)

    ply0 = PlyData([PlyElement.describe(a, 'test')])

    assert ply0.elements[0].name == 'test'
    assert ply0.elements[0].properties[0].name == 'x'
    assert ply0.elements[0].properties[0].val_dtype == np_type
    assert ply0.elements[0].properties[1].name == 'y'
    assert ply0.elements[0].properties[1].val_dtype == np_type
    assert ply0.elements[0].properties[2].name == 'z'
    assert ply0.elements[0].properties[2].val_dtype == np_type

    ply1 = write_read(ply0, tmpdir)

    assert ply1.elements[0].name == 'test'
    assert ply1.elements[0].data.dtype == dtype
    verify(ply0, ply1)


@pytest.mark.parametrize('np_type', np_types)
def test_list_property_type(tmpdir, np_type):
    a = numpy.array([([0],), ([1, 2, 3],)], dtype=[('x', object)])

    ply0 = PlyData([PlyElement.describe(a, 'test',
                                        val_types={'x': np_type})])

    assert ply0.elements[0].name == 'test'
    assert ply0.elements[0].properties[0].name == 'x'
    assert ply0.elements[0].properties[0].val_dtype == np_type

    ply1 = write_read(ply0, tmpdir)

    assert ply1.elements[0].name == 'test'
    assert ply1.elements[0].data[0]['x'].dtype == numpy.dtype(np_type)
    verify(ply0, ply1)


@pytest.mark.parametrize('len_type',
                         ['i1', 'u1', 'i2', 'u2', 'i4', 'u4'])
def test_list_property_len_type(tmpdir, len_type):
    a = numpy.array([([0],), ([1, 2, 3],)], dtype=[('x', object)])

    ply0 = PlyData([PlyElement.describe(a, 'test',
                                        len_types={'x': len_type})])

    assert ply0.elements[0].name == 'test'
    assert ply0.elements[0].properties[0].name == 'x'
    assert ply0.elements[0].properties[0].val_dtype == 'i4'
    assert ply0.elements[0].properties[0].len_dtype == len_type

    ply1 = write_read(ply0, tmpdir)

    assert ply1.elements[0].name == 'test'
    assert ply1.elements[0].data[0]['x'].dtype == numpy.dtype('i4')
    verify(ply0, ply1)


def test_write_stream(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    test_file = tmpdir.join('test.ply')

    with test_file.open('wb') as f:
        tet_ply_txt.write(f)

    ply1 = PlyData.read(str(test_file))
    verify(ply0, ply1)


def test_read_stream(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    test_file = tmpdir.join('test.ply')

    tet_ply_txt.write(str(test_file))

    with test_file.open('rb') as f:
        ply1 = PlyData.read(f)

    verify(ply0, ply1)


def test_write_read_str_filename(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    test_file = tmpdir.join('test.ply')
    filename = str(test_file)

    tet_ply_txt.write(filename)
    ply1 = PlyData.read(filename)

    verify(ply0, ply1)


def test_memmap(tmpdir, tet_ply_txt):
    vertex = tet_ply_txt['vertex']
    face0 = PlyElement.describe(tet_ply_txt['face'].data, 'face0')
    face1 = PlyElement.describe(tet_ply_txt['face'].data, 'face1')

    # Since the memory mapping requires some manual offset calculation,
    # check that it's done correctly when there are elements before
    # and after the one that can be memory-mapped.
    ply0 = PlyData([face0, vertex, face1])
    ply1 = write_read(ply0, tmpdir)

    assert isinstance(ply1['vertex'].data, numpy.memmap)

    verify(ply0, ply1)


def test_copy_on_write(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    ply0.text = False
    filename = str(tmpdir.join('test.ply'))
    ply0.write(filename)
    ply1 = PlyData.read(filename)
    assert isinstance(ply1['vertex'].data, numpy.memmap)
    ply1['vertex']['x'] += 1
    ply2 = PlyData.read(filename)

    verify(ply0, ply2)


def test_memmap_rw(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    ply0.text = False
    filename = str(tmpdir.join('test.ply'))
    ply0.write(filename)
    with open(filename, 'r+b') as f:
        ply1 = PlyData.read(f, mmap='r+')
    assert isinstance(ply1['vertex'].data, numpy.memmap)
    ply1['vertex']['x'][:] = 100
    ply1['vertex'].data.flush()
    ply2 = PlyData.read(filename)

    assert (ply2['vertex']['x'] == 100).all()


def test_write_invalid_filename(tet_ply_txt):
    with Raises(TypeError) as e:
        tet_ply_txt.write(None)

    assert str(e) == "expected open file or filename"


def test_ascii(tet_ply_txt, tmpdir):
    test_file = tmpdir.join('test.ply')

    tet_ply_txt.write(str(test_file))
    assert test_file.read('rb') == tet_ply_ascii


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
def test_write_read(tet_ply_txt, tmpdir, text, byte_order):
    ply0 = PlyData(tet_ply_txt.elements, text, byte_order,
                   tet_ply_txt.comments)
    ply1 = write_read(ply0, tmpdir)
    verify(ply0, ply1)


def test_switch_format(tet_ply_txt, tmpdir):
    ply0 = tet_ply_txt
    ply1 = write_read(ply0, tmpdir, 'test0.ply')
    verify(ply0, ply1)
    ply1.text = False
    ply1.byte_order = '<'
    ply2 = write_read(ply1, tmpdir, 'test1.ply')
    assert ply2.byte_order == '<'
    verify(ply0, ply2)
    ply2.byte_order = '>'
    ply3 = write_read(ply2, tmpdir, 'test2.ply')
    assert ply3.byte_order == '>'
    verify(ply0, ply3)


def test_invalid_byte_order(tet_ply_txt):
    with Raises(ValueError):
        tet_ply_txt.byte_order = 'xx'


def test_element_lookup(tet_ply_txt):
    assert tet_ply_txt['vertex'].name == 'vertex'
    assert tet_ply_txt['face'].name == 'face'


def test_property_lookup(tet_ply_txt):
    vertex = tet_ply_txt['vertex'].data
    assert (tet_ply_txt.elements[0]['x'] == vertex['x']).all()
    assert (tet_ply_txt.elements[0]['y'] == vertex['y']).all()
    assert (tet_ply_txt.elements[0]['z'] == vertex['z']).all()

    face = tet_ply_txt['face'].data
    assert (tet_ply_txt.elements[1]['vertex_indices'] ==
            face['vertex_indices']).all()
    assert (tet_ply_txt.elements[1]['red'] == face['red']).all()
    assert (tet_ply_txt.elements[1]['green'] == face['green']).all()
    assert (tet_ply_txt.elements[1]['blue'] == face['blue']).all()


def test_obj_info(tmpdir):
    ply0 = PlyData([], text=True, obj_info=['test obj_info'])
    test_file = tmpdir.join('test.ply')
    ply0.write(str(test_file))

    ply0_str = test_file.read('rb').decode('ascii')
    assert ply0_str.startswith('ply\nformat ascii 1.0\n'
                               'obj_info test obj_info\n')

    ply1 = PlyData.read(str(test_file))
    assert len(ply1.obj_info) == 1
    assert ply1.obj_info[0] == 'test obj_info'


def test_comment_spaces(tmpdir):
    ply0 = PlyData([], text=True, comments=['  test comment'])
    test_file = tmpdir.join('test.ply')
    ply0.write(str(test_file))

    ply0_str = test_file.read('rb').decode('ascii')
    assert ply0_str.startswith('ply\nformat ascii 1.0\n'
                               'comment   test comment\n')

    ply1 = PlyData.read(str(test_file))
    assert len(ply1.comments) == 1
    assert ply1.comments[0] == '  test comment'


def test_assign_comments(tet_ply_txt):
    ply0 = tet_ply_txt

    ply0.comments = ['comment1', 'comment2']
    ply0.obj_info = ['obj_info1', 'obj_info2']
    verify_comments(ply0.comments, ['comment1', 'comment2'])
    verify_comments(ply0.obj_info, ['obj_info1', 'obj_info2'])

    ply0['face'].comments = ['comment1']
    verify_comments(ply0['face'].comments, ['comment1'])


def test_assign_comments_newline(tet_ply_txt):
    ply0 = tet_ply_txt

    with Raises(ValueError):
        ply0.comments = ['comment1\ncomment2']

    with Raises(ValueError):
        ply0.obj_info = ['comment1\ncomment2']

    with Raises(ValueError):
        ply0['face'].comments = ['comment1\ncomment2']


def test_assign_comments_non_ascii(tet_ply_txt):
    ply0 = tet_ply_txt

    with Raises(ValueError):
        ply0.comments = ['\xb0']

    with Raises(ValueError):
        ply0.obj_info = ['\xb0']

    with Raises(ValueError):
        ply0['face'].comments = ['\xb0']


def test_reorder_elements(tet_ply_txt, tmpdir):
    ply0 = tet_ply_txt
    (vertex, face) = ply0.elements
    ply0.elements = [face, vertex]

    ply1 = write_read(ply0, tmpdir)

    assert ply1.elements[0].name == 'face'
    assert ply1.elements[1].name == 'vertex'


def test_assign_elements_duplicate(tet_ply_txt):
    with Raises(ValueError) as e:
        tet_ply_txt.elements = [tet_ply_txt['vertex'],
                                tet_ply_txt['vertex']]
    assert str(e) == "two elements with same name"


def test_reorder_properties(tet_ply_txt, tmpdir):
    ply0 = tet_ply_txt
    vertex = ply0.elements[0]
    (x, y, z) = vertex.properties
    vertex.properties = [y, z, x]

    ply1 = write_read(ply0, tmpdir)

    assert ply1.elements[0].properties[0].name == 'y'
    assert ply1.elements[0].properties[1].name == 'z'
    assert ply1.elements[0].properties[2].name == 'x'

    verify_1d(ply0['vertex']['x'], ply1['vertex']['x'])
    verify_1d(ply0['vertex']['y'], ply1['vertex']['y'])
    verify_1d(ply0['vertex']['z'], ply1['vertex']['z'])


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
def test_remove_property(tet_ply_txt, tmpdir, text, byte_order):
    ply0 = tet_ply_txt
    face = ply0.elements[1]
    (vertex_indices, r, g, b) = face.properties
    face.properties = [vertex_indices]

    ply0.text = text
    ply0.byte_order = byte_order

    ply1 = write_read(ply0, tmpdir)

    assert ply1.text == text
    assert ply1.byte_order == byte_order

    assert len(ply1.elements[1].properties) == 1
    assert ply1.elements[1].properties[0].name == 'vertex_indices'

    verify_1d(normalize_property(ply1['face']['vertex_indices']),
              normalize_property(face['vertex_indices']))


def test_assign_properties_error(tet_ply_txt):
    vertex = tet_ply_txt['vertex']
    with Raises(ValueError) as e:
        vertex.properties = (vertex.properties +
                             (PlyProperty('xx', 'i4'),))
    assert str(e) == "dangling property 'xx'"


def test_assign_properties_duplicate(tet_ply_txt):
    vertex = tet_ply_txt['vertex']
    with Raises(ValueError) as e:
        vertex.properties = (vertex.ply_property('x'),
                             vertex.ply_property('x'))
    assert str(e) == "two properties with same name"


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
def test_cast_property(tet_ply_txt, tmpdir, text, byte_order):
    ply0 = tet_ply_txt
    (vertex, face) = ply0.elements
    vertex.properties[0].val_dtype = 'f8'
    vertex.properties[2].val_dtype = 'u1'

    assert face.properties[0].len_dtype == 'u1'
    face.properties[0].len_dtype = 'i4'

    ply0.text = text
    ply0.byte_order = byte_order

    ply1 = write_read(ply0, tmpdir)

    assert ply1.text == text
    assert ply1.byte_order == byte_order

    assert ply1['vertex']['x'].dtype.descr[0][1][1:] == 'f8'
    assert ply1['vertex']['y'].dtype.descr[0][1][1:] == 'f4'
    assert ply1['vertex']['z'].dtype.descr[0][1][1:] == 'u1'

    assert (ply1['vertex']['x'] == vertex['x']).all()
    assert (ply1['vertex']['y'] == vertex['y']).all()
    assert (ply1['vertex']['z'] == vertex['z']).all()

    assert ply1['face'].properties[0].len_dtype == 'i4'

    verify_1d(normalize_property(ply1['face']['vertex_indices']),
              normalize_property(face['vertex_indices']))


def test_cast_val_error(tet_ply_txt):
    with Raises(ValueError) as e:
        tet_ply_txt['vertex'].properties[0].val_dtype = 'xx'
    assert str(e).startswith("field type 'xx' not in")


def test_cast_len_error(tet_ply_txt):
    with Raises(ValueError) as e:
        tet_ply_txt['face'].properties[0].len_dtype = 'xx'
    assert str(e).startswith("field type 'xx' not in")


def ply_abc(fmt, n, data):
    string = (b"ply\nformat " + fmt.encode() + b" 1.0\nelement test " +
              str(n).encode() + b"\n"
              b"property uchar a\nproperty uchar b\n property uchar c\n"
              b"end_header\n")
    if fmt == 'ascii':
        return string + data + b'\n'
    else:
        return string + data


def ply_list_a(fmt, n, data):
    string = (b"ply\nformat " + fmt.encode() + b" 1.0\nelement test " +
              str(n).encode() + b"\n"
              b"property list uchar int a\n"
              b"end_header\n")
    if fmt == 'ascii':
        return string + data + b'\n'
    else:
        return string + data


invalid_cases = [
    (ply_abc('ascii', 1, b'1 2 3.3'),
     "row 0: property 'c': malformed input"),

    (ply_list_a('ascii', 1, b''),
     "row 0: property 'a': early end-of-line"),

    (ply_list_a('ascii', 1, b'3 2 3'),
     "row 0: property 'a': early end-of-line"),

    (ply_abc('ascii', 1, b'1 2 3 4'),
     "row 0: expected end-of-line"),

    (ply_abc('ascii', 1, b'1'),
     "row 0: property 'b': early end-of-line"),

    (ply_abc('ascii', 2, b'1 2 3'),
     "row 1: early end-of-file"),

    (ply_abc('binary_little_endian', 1, b'\x01\x02'),
     "row 0: early end-of-file"),

    (ply_list_a('binary_little_endian', 1, b''),
     "row 0: property 'a': early end-of-file"),

    (ply_list_a('binary_little_endian', 1,
                b'\x03\x01\x00\x00\x00\x02\x00\x00\x00'),
     "row 0: property 'a': early end-of-file"),

    (ply_list_a('binary_little_endian', 1, b'\x01\x02'),
     "row 0: property 'a': early end-of-file"),

    (ply_abc('binary_little_endian', 2, b'\x01\x02\x03'),
     "row 1: early end-of-file")
]


@pytest.mark.parametrize('s,error_string', invalid_cases,
                         ids=list(map(str, range(len(invalid_cases)))))
def test_invalid(tmpdir, s, error_string):
    with Raises(PlyElementParseError) as e:
        read_str(s, tmpdir)
    assert str(e) == "element 'test': " + error_string


def test_assign_elements(tet_ply_txt):
    test = PlyElement.describe(numpy.zeros(1, dtype=[('a', 'i4')]),
                               'test')
    tet_ply_txt.elements = [test]
    assert len(tet_ply_txt.elements) == 1
    assert len(tet_ply_txt) == 1
    assert 'vertex' not in tet_ply_txt
    assert 'face' not in tet_ply_txt
    assert 'test' in tet_ply_txt

    for (k, elt) in enumerate(tet_ply_txt):
        assert elt.name == 'test'
        assert k == 0


def test_assign_data(tet_ply_txt):
    face = tet_ply_txt['face']
    face.data = face.data[:1]

    assert face.count == 1


def test_assign_data_error(tet_ply_txt):
    vertex = tet_ply_txt['vertex']

    with Raises(ValueError) as e:
        vertex.data = vertex[['x', 'z']]
    assert str(e) == "dangling property 'y'"


def test_invalid_element_names():
    with Raises(ValueError):
        PlyElement.describe(numpy.zeros(1, dtype=[('a', 'i4')]),
                            '\xb0')

    with Raises(ValueError):
        PlyElement.describe(numpy.zeros(1, dtype=[('a', 'i4')]),
                            'test test')


def test_invalid_property_names():
    with Raises(ValueError):
        PlyElement.describe(numpy.zeros(1, dtype=[('\xb0', 'i4')]),
                            'test')

    with Raises(ValueError):
        PlyElement.describe(numpy.zeros(1, dtype=[('a b', 'i4')]),
                            'test')


invalid_header_cases = [
    (b'plyy\n', 1),
    (b'ply xxx\n', 1),
    (b'ply\n\n', 2),
    (b'ply\nformat\n', 2),
    (b'ply\nelement vertex 0\n', 2),
    (b'ply\nformat asciii 1.0\n', 2),
    (b'ply\nformat ascii 2.0\n', 2),
    (b'ply\nformat ascii 1.0\n', 3),
    (b'ply\nformat ascii 1.0\nelement vertex\n', 3),
    (b'ply\nformat ascii 1.0\nelement vertex x\n', 3),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property float\n', 4),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property list float\n', 4),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property floatt x\n', 4),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property float x y\n', 4),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property list ucharr int extra\n', 4),
    (b'ply\nformat ascii 1.0\nelement vertex 0\n'
     b'property float x\nend_header xxx\n', 5)
]


@pytest.mark.parametrize(
    's,line', invalid_header_cases,
    ids=list(map(str, range(len(invalid_header_cases))))
)
def test_header_parse_error(s, line):
    with Raises(PlyHeaderParseError) as e:
        PlyData.read(BytesIO(s))
    assert e.exc_val.line == line


def test_header_non_ascii_bytes():
    # a non-PLY binary file (e.g. a PNG) should raise PlyHeaderParseError,
    # not a raw UnicodeDecodeError from the non-ASCII header bytes
    with Raises(PlyHeaderParseError):
        PlyData.read(BytesIO(b'\x89PNG\r\n\x1a\n' + b'\x00' * 40))


invalid_arrays = [
    numpy.zeros((2, 2)),
    numpy.array([(0, (0, 0))],
                dtype=[('x', 'f4'), ('y', [('y0', 'f4'), ('y1', 'f4')])]),
    numpy.array([(0, (0, 0))],
                dtype=[('x', 'f4'), ('y', 'O', (2,))])
]


@pytest.mark.parametrize(
    'a', invalid_arrays,
    ids=list(map(str, range(len(invalid_arrays))))
)
def test_invalid_array(a):
    with Raises(ValueError):
        PlyElement.describe(a, 'test')


def test_invalid_array_type():
    with Raises(TypeError):
        PlyElement.describe([0, 1, 2], 'test')


def test_header_parse_error_repr():
    e = PlyHeaderParseError('text', 11)
    assert repr(e) == 'PlyHeaderParseError(\'text\', line=11)'


def test_element_parse_error_repr():
    prop = PlyProperty('x', 'f4')
    elt = PlyElement('test', [prop], 0)
    e = PlyElementParseError('text', elt, 0, prop)
    assert repr(e)


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
def test_gzip_file(tmpdir, tet_ply_txt, text, byte_order):
    ply0 = tet_ply_txt
    ply0.text = text
    ply0.byte_order = byte_order
    test_file = tmpdir.join('test.ply.gz')

    with gzip.open(str(test_file), 'wb') as f:
        tet_ply_txt.write(f)

    with gzip.open(str(test_file), 'rb') as f:
        ply1 = PlyData.read(f)

    verify(ply0, ply1)


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
def test_bytesio(tet_ply_txt, text, byte_order):
    ply0 = tet_ply_txt
    ply0.text = text
    ply0.byte_order = byte_order
    fw = BytesIO()
    ply0.write(fw)
    fr = BytesIO(fw.getvalue())
    ply1 = PlyData.read(fr)
    verify(ply0, ply1)


def test_mmap_option(tmpdir, tet_ply_txt):
    tet_ply_txt.text = False
    tet_ply_txt.byte_order = '<'
    filename = tmpdir.join('tet.ply')
    with filename.open('wb') as f:
        tet_ply_txt.write(f)
    tet_ply1 = PlyData.read(str(filename))
    assert isinstance(tet_ply1['vertex'].data, numpy.memmap)
    tet_ply2 = PlyData.read(str(filename), mmap=False)
    assert not isinstance(tet_ply2['vertex'].data, numpy.memmap)


def test_read_known_list_len_default(tmpdir, tet_ply_txt):
    ply0 = tet_ply_txt
    ply0.text = False
    ply0.byte_order = '<'
    test_file = tmpdir.join('test.ply')

    with test_file.open('wb') as f:
        ply0.write(f)

    list_len = {'face': {'vertex_indices': 3}}
    ply1 = PlyData.read(str(test_file))
    verify(ply0, ply1)
    ply2 = PlyData.read(str(test_file), known_list_len=list_len)
    verify(ply0, ply2)

    # test the results of specifying an incorrect length
    list_len['face']['vertex_indices'] = 4
    with Raises(PlyElementParseError) as e:
        PlyData.read(str(test_file), known_list_len=list_len)
    assert e.exc_val.message == "early end-of-file"
    assert e.exc_val.element.name == 'face'
    assert e.exc_val.row == 3

    list_len['face']['vertex_indices'] = 2
    with Raises(PlyElementParseError) as e:
        PlyData.read(str(test_file), known_list_len=list_len)
    assert e.exc_val.message == "unexpected list length"
    assert e.exc_val.element.name == 'face'
    assert e.exc_val.row == 0
    assert e.exc_val.prop.name == 'vertex_indices'


def test_read_known_list_len_two_lists_same(tmpdir, tet_ply_txt):
    # add another face element to the test data
    # so there is a second, identical list "vertex_indices"
    ply0 = tet_ply_txt
    face2 = numpy.array([([0, 1, 2, 3], 255, 255, 255),
                         ([0, 2, 3, 1], 255,   0,   0),
                         ([0, 1, 3, 2],   0, 255,   0)],
                        dtype=[('vertex_indices2', 'i4', (4,)),
                               ('red', 'u1'), ('green', 'u1'),
                               ('blue', 'u1')])
    ply0 = PlyData([ply0['vertex'], ply0['face'],
                    PlyElement.describe(face2, 'face2')])
    ply0.text = False
    ply0.byte_order = '<'
    test_file = tmpdir.join('test.ply')

    with test_file.open('wb') as f:
        ply0.write(f)

    list_len = {'face': {'vertex_indices': 3},
                'face2': {'vertex_indices2': 4}}
    ply1 = PlyData.read(str(test_file))
    verify(ply0, ply1)
    ply2 = PlyData.read(str(test_file), known_list_len=list_len)
    verify(ply0, ply2)

    # test the results of specifying an incorrect length
    list_len['face']['vertex_indices'] = 4
    with Raises(PlyElementParseError) as e:
        PlyData.read(str(test_file), known_list_len=list_len)
    assert e.exc_val.message == "unexpected list length"
    assert e.exc_val.element.name == 'face'
    assert e.exc_val.row == 0
    assert e.exc_val.prop.name == 'vertex_indices'

    list_len['face']['vertex_indices'] = 2
    with Raises(PlyElementParseError) as e:
        PlyData.read(str(test_file), known_list_len=list_len)
    assert e.exc_val.message == "unexpected list length"
    assert e.exc_val.element.name == 'face'
    assert e.exc_val.row == 0
    assert e.exc_val.prop.name == 'vertex_indices'


@pytest.mark.parametrize('text,byte_order',
                         [(True, '='), (False, '<'), (False, '>')])
@pytest.mark.parametrize('newline', ['\n', '\r', '\r\n'])
def test_newlines_binary(text, byte_order, newline):
    ply0 = tet_ply(text, byte_order)
    header = ply0.header + '\n'
    header_len = len(header)

    stream0 = BytesIO()
    ply0.write(stream0)
    ply_str = stream0.getvalue()
    data = ply_str[header_len:]

    stream1 = BytesIO()
    txt = TextIOWrapper(stream1, 'ascii', newline=newline,
                        write_through=True)
    txt.write(header)
    stream1.write(data)

    ply1 = PlyData.read(BytesIO(stream1.getvalue()))
    verify(ply0, ply1)


def test_text_io(tet_ply_txt):
    ply0 = tet_ply_txt
    stream0 = StringIO()
    ply0.write(stream0)
    stream1 = StringIO(stream0.getvalue())
    ply1 = PlyData.read(stream1)
    verify(ply0, ply1)


def test_text_io_bad_write(tet_ply_txt):
    ply0 = tet_ply_txt
    ply0.text = False
    stream0 = StringIO()
    with Raises(ValueError) as e:
        ply0.write(stream0)
    assert str(e) == "can't write binary-format PLY to text stream"


def test_text_io_bad_read(tet_ply_txt):
    # Use valid ASCII bytes
    vertex_data = numpy.array(
        [(64, 64, 64), (64, 64, 64)],
        dtype=[('x', 'u1'), ('y', 'u1'), ('z', 'u1')])
    elt = PlyElement.describe(vertex_data, 'vertex')
    ply0 = PlyData([elt], text=False)
    stream0 = BytesIO()
    ply0.write(stream0)
    stream1 = TextIOWrapper(BytesIO(stream0.getvalue()), 'ascii')
    with Raises(ValueError) as e:
        PlyData.read(stream1)
    assert str(e) == "can't read binary-format PLY from text stream"


# ---------------------------------------------------------------------------
# Concatenated, resumable PLY streams (PlyStream / iter_ply)
# ---------------------------------------------------------------------------


class AppendableStream(object):
    """
    Binary in-memory stream that supports appending at the end while a
    reader seeks around inside it, and counts the bytes handed out by
    `read` so the amount of parsing work can be asserted.
    """

    def __init__(self, initial=b''):
        self._buf = bytearray(initial)
        self._pos = 0
        self.bytes_read = 0

    def append(self, data):
        self._buf.extend(data)

    def read(self, size=-1):
        if size is None or size < 0:
            chunk = bytes(self._buf[self._pos:])
        else:
            chunk = bytes(self._buf[self._pos:self._pos + size])
        self._pos += len(chunk)
        self.bytes_read += len(chunk)
        return chunk

    def readline(self):
        end = self._buf.find(b'\n', self._pos)
        if end == -1:
            line = bytes(self._buf[self._pos:])
            self._pos = len(self._buf)
        else:
            line = bytes(self._buf[self._pos:end + 1])
            self._pos = end + 1
        self.bytes_read += len(line)
        return line

    def seek(self, offset, whence=0):
        if whence == 0:
            self._pos = offset
        elif whence == 1:
            self._pos += offset
        else:
            self._pos = len(self._buf) + offset
        return self._pos

    def tell(self):
        return self._pos

    def __len__(self):
        return len(self._buf)


def _small_ply(index, text=False, byte_order='<'):
    vertex = numpy.array(
        [(index, index + 1, index + 2)],
        dtype=[('x', 'i4'), ('y', 'i4'), ('z', 'i4')])
    face = numpy.array(
        [([0, 1, 2], index % 255)],
        dtype=[('vertex_indices', object), ('quality', 'u1')])
    return PlyData(
        [PlyElement.describe(vertex, 'vertex'),
         PlyElement.describe(face, 'face')],
        text=text, byte_order=byte_order)


def _serialize(objects):
    stream = BytesIO()
    for obj in objects:
        obj.write(stream)
    return stream.getvalue()


def test_ply_stream_delivers_each_object_once():
    objects = [_small_ply(k) for k in range(10)]
    raw = _serialize(objects)

    delivered = list(PlyStream(BytesIO(raw)))

    assert len(delivered) == len(objects)
    for (expected, got) in zip(objects, delivered):
        verify(expected, got)

    # The reported physical extents are contiguous and cover the whole
    # stream without gaps or overlaps.
    offsets = [d.byte_offset for d in delivered]
    assert offsets == sorted(offsets)
    assert offsets[0] == 0
    boundaries = [d.byte_offset + d.byte_length for d in delivered]
    assert offsets[1:] == boundaries[:-1]
    assert boundaries[-1] == len(raw)
    for data in delivered:
        for element in data:
            assert element.byte_offset == data.byte_offset


def test_ply_stream_read_returns_none_at_clean_end():
    obj = _small_ply(0)
    stream = BytesIO()
    obj.write(stream)
    ply_stream = PlyStream(BytesIO(stream.getvalue()))

    assert ply_stream.read() is not None
    assert ply_stream.read() is None
    # Still None on repeated calls.
    assert ply_stream.read() is None


def test_ply_stream_empty_stream():
    assert PlyStream(BytesIO()).read() is None


def test_iter_ply_stops_at_end():
    objects = [_small_ply(k) for k in range(4)]
    delivered = list(iter_ply(BytesIO(_serialize(objects))))
    assert [d['vertex']['x'][0] for d in delivered] == list(range(4))


def test_ply_stream_physical_bytes_roundtrip(tmpdir):
    # Each delivered object must be independently re-readable from its
    # reported physical location on disk.
    objects = [_small_ply(k) for k in range(5)]
    path = tmpdir.join('concat.ply')
    with open(str(path), 'wb') as f:
        f.write(_serialize(objects))

    with PlyStream(str(path)) as ply_stream:
        delivered = []
        while True:
            data = ply_stream.read()
            if data is None:
                break
            delivered.append(data)

    with open(str(path), 'rb') as f:
        disk = f.read()
    for (expected, data) in zip(objects, delivered):
        chunk = disk[data.byte_offset:
                      data.byte_offset + data.byte_length]
        reread = PlyData.read(BytesIO(chunk))
        verify(expected, reread)
        verify(reread, data)


def test_truncated_header_resumes_after_append():
    objects = [_small_ply(k) for k in range(2)]
    raw = _serialize(objects)
    first_end = PlyStream(BytesIO(raw)).read().byte_length

    # Cut inside the second object's header.
    cut = first_end + 7
    stream = AppendableStream(raw[:cut])
    ply_stream = PlyStream(stream)

    first = ply_stream.read()
    verify(objects[0], first)

    with Raises(PlyTruncated) as e:
        ply_stream.read()
    assert e.exc_val.header_complete is False
    assert e.exc_val.object_offset == first_end
    assert e.exc_val.resume_offset == first_end
    assert e.exc_val.partial_elements == ()

    stream.append(raw[cut:])
    second = ply_stream.read()
    verify(objects[1], second)
    assert ply_stream.read() is None


@pytest.mark.parametrize('text,byte_order',
                         [(False, '<'), (False, '>'), (True, '=')])
def test_truncated_data_resumes_with_partial_rows(text, byte_order):
    obj = _small_ply(0, text=text, byte_order=byte_order)
    raw = _serialize([obj])
    header_end = raw.find(b'end_header') + len(b'end_header') + 1

    # Cut a few bytes into the data section.
    cut = header_end + 3
    stream = AppendableStream(raw[:cut])
    ply_stream = PlyStream(stream)

    with Raises(PlyTruncated) as e:
        ply_stream.read()
    assert e.exc_val.header_complete is True
    assert e.exc_val.object_offset == 0
    assert e.exc_val.resume_offset >= header_end
    # Nothing beyond confirmed rows is reported.
    for element in e.exc_val.partial_elements:
        assert element.count <= obj[element.name].count

    stream.append(raw[cut:])
    completed = ply_stream.read()
    verify(obj, completed)
    assert ply_stream.read() is None


def test_chunked_tail_object_matches_one_shot_read():
    # Two complete objects followed by a tail object delivered in many
    # small append chunks; the assembled result must equal a single
    # full read of the same bytes.
    objects = [_small_ply(k) for k in range(3)]
    raw = _serialize(objects)
    second_end = [d.byte_offset + d.byte_length
                  for d in iter_ply(BytesIO(raw))][1]

    stream = AppendableStream(raw[:second_end])
    ply_stream = PlyStream(stream)
    delivered = [ply_stream.read(), ply_stream.read()]
    verify(objects[0], delivered[0])
    verify(objects[1], delivered[1])

    # Feed the tail object a few bytes at a time and keep retrying.
    pos = second_end
    chunk_size = 5
    truncations = 0
    while pos < len(raw):
        nxt = min(len(raw), pos + chunk_size)
        stream.append(raw[pos:nxt])
        pos = nxt
        try:
            tail = ply_stream.read()
        except PlyTruncated as exc:
            truncations += 1
            # The resume point always stays within the tail object;
            # completed objects are never revisited.
            assert exc.resume_offset >= second_end
            assert exc.object_offset == second_end
            continue
        break

    assert truncations > 0
    verify(objects[2], tail)

    one_shot = list(PlyStream(BytesIO(raw)))
    verify(one_shot[2], tail)
    assert ply_stream.read() is None


def test_confirmed_partial_grows_with_each_append():
    objects = [_small_ply(k) for k in range(3)]
    raw = _serialize(objects)
    full = list(PlyStream(BytesIO(raw)))
    second_end = full[1].byte_offset + full[1].byte_length

    stream = AppendableStream(raw[:second_end])
    ply_stream = PlyStream(stream)
    ply_stream.read()
    ply_stream.read()

    snapshots = []
    pos = second_end
    while pos < len(raw):
        stream.append(raw[pos:pos + 4])
        pos += 4
        try:
            tail = ply_stream.read()
            break
        except PlyTruncated as exc:
            snapshots.append(
                tuple((element.name, element.count)
                      for element in exc.partial_elements))

    # Confirmed row counts never go backwards within an element.
    element_rows = {}
    for snapshot in snapshots:
        for (name, count) in snapshot:
            assert count >= element_rows.get(name, -1)
            element_rows[name] = count
    assert snapshots[0] == ()
    verify(full[2], tail)
    # The tail object is delivered exactly once, never again.
    assert ply_stream.read() is None


def test_resume_work_is_limited_to_unfinished_object():
    # 512 small complete objects plus a tail object.  After an
    # interruption, resuming must not re-read any delivered object; the
    # observed read work stays confined to the tail object and at most
    # one adjacent segment.
    count = 512
    objects = [_small_ply(k) for k in range(count + 1)]
    raw = _serialize(objects)
    tail_offset = sum(len(_serialize([o])) for o in objects[:-1])
    assert tail_offset < len(raw)

    cut = tail_offset + 11
    stream = AppendableStream(raw[:cut])
    ply_stream = PlyStream(stream)

    delivered = []
    while True:
        try:
            data = ply_stream.read()
        except PlyTruncated:
            break
        assert data is not None
        delivered.append(data)
    assert len(delivered) == count

    # Every delivered object is unique and matches its source.
    seen = set()
    for (expected, got) in zip(objects[:count], delivered):
        assert got.byte_offset not in seen
        seen.add(got.byte_offset)
        verify(expected, got)

    bytes_before_append = stream.bytes_read
    stream.append(raw[cut:])
    tail = ply_stream.read()
    bytes_during_resume = stream.bytes_read - bytes_before_append

    verify(objects[count], tail)
    assert tail.byte_offset == tail_offset

    # Resume work is confined to the single unfinished object (the one
    # adjacent segment), allowing only for its partially read row to be
    # re-read once.  No byte from a delivered object is read again.
    tail_size = len(raw) - tail_offset
    max_row_size = max(
        element.dtype(objects[count].byte_order).itemsize
        for element in objects[count].elements
        if not element._have_list)
    assert bytes_during_resume <= tail_size + max_row_size
    assert ply_stream.offset == len(raw)
    assert stream.tell() == len(raw)


def test_ply_stream_rejects_text_stream():
    obj = _small_ply(0)
    binary = BytesIO()
    obj.write(binary)
    text_stream = TextIOWrapper(BytesIO(binary.getvalue()), 'ascii')
    with Raises(ValueError):
        PlyStream(text_stream)


def test_ply_stream_distinguishes_garbage_from_truncation():
    # Random bytes ending at the stream boundary are malformed input,
    # not a recoverable truncated header.
    with Raises(PlyHeaderParseError):
        PlyStream(BytesIO(b'\x00\x01\x02garbage')).read()

    complete_bad_header = (b'ply\nformat weird 1.0\n'
                           b'end_header\n')
    with Raises(PlyHeaderParseError):
        PlyStream(BytesIO(complete_bad_header)).read()

    # A cut-off magic prefix is still recoverable.
    with Raises(PlyTruncated) as e:
        PlyStream(BytesIO(b'ply\nformat binary_litt')).read()
    assert e.exc_val.header_complete is False


def test_iter_ply_propagates_truncation_with_stream():
    objects = [_small_ply(k) for k in range(2)]
    raw = _serialize(objects)
    first_end = PlyStream(BytesIO(raw)).read().byte_length
    stream = AppendableStream(raw[:first_end + 4])

    iterator = iter_ply(stream)
    first = next(iterator)
    verify(objects[0], first)
    with Raises(PlyTruncated) as e:
        next(iterator)
    # The live reader is exposed so the caller can append and resume.
    assert isinstance(e.exc_val.stream, PlyStream)
    stream.append(raw[first_end + 4:])
    second = e.exc_val.stream.read()
    verify(objects[1], second)
