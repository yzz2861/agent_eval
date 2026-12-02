import io

import pytest

from falcon.stream import BoundedStream
from falcon.util.deprecation import DeprecatedWarning


@pytest.fixture
def bounded_stream():
    return BoundedStream(io.BytesIO(), 1024)


def test_not_writable(bounded_stream):
    assert not bounded_stream.writable()

    with pytest.raises(OSError):
        bounded_stream.write(b'something something')


def test_exhausted():
    bs = BoundedStream(io.BytesIO(b'foobar'), 6)
    assert not bs.eof
    with pytest.warns(DeprecatedWarning, match='Use `eof` instead'):
        assert not bs.is_exhausted
    assert bs.read() == b'foobar'
    assert bs.eof
    with pytest.warns(DeprecatedWarning, match='Use `eof` instead'):
        assert bs.is_exhausted


def test_tell_tracks_actual_bytes_read():
    bs = BoundedStream(io.BytesIO(b'first\nsecond'), 12)

    assert bs.tell() == 0
    assert bs.bytes_consumed == 0
    assert bs.bytes_read == 0

    assert bs.readline() == b'first\n'
    assert bs.tell() == 6
    assert not bs.eof

    assert bs.read(2) == b'se'
    assert bs.tell() == 8

    assert bs.read() == b'cond'
    assert bs.tell() == 12
    assert bs.bytes_consumed == 12
    assert bs.bytes_read == 12
    assert bs.eof


def test_tell_short_stream_marks_eof():
    bs = BoundedStream(io.BytesIO(b'abc'), 10)

    assert bs.read(5) == b'abc'
    assert bs.tell() == 3
    assert not bs.eof

    assert bs.read(5) == b''
    assert bs.eof


def test_tell_iteration():
    bs = BoundedStream(io.BytesIO(b'one\ntwo\n'), 8)

    assert next(bs) == b'one\n'
    assert bs.tell() == 4
    assert list(bs) == [b'two\n']
    assert bs.tell() == 8
    assert bs.eof


def test_tell_without_native_position():
    class Stream:
        def read(self, size):
            return b''

        def readline(self, size):
            return b''

        def readlines(self, hint):
            return []

    bs = BoundedStream(Stream(), 4)

    assert bs.tell() == 0
    assert bs.read() == b''
    assert bs.tell() == 0


def test_tell_with_broken_native_position():
    class Stream(io.BytesIO):
        def tell(self):
            raise OSError('position unavailable')

    bs = BoundedStream(Stream(b'abcd'), 4)

    assert bs.tell() == 0
    assert bs.read(2) == b'ab'
    assert bs.tell() == 2
