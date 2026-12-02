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


def test_readline_advances_position():
    body = b'first\nsecond\n'
    stream = BoundedStream(io.BytesIO(body), len(body))

    assert stream.readline() == b'first\n'
    assert stream.tell() == len(b'first\n')

    assert stream.readline(0) == b''
    assert stream.tell() == len(b'first\n')

    assert stream.readline(3) == b'sec'
    assert stream.tell() == len(b'first\n') + 3

    assert stream.readline() == b'ond\n'
    assert stream.tell() == len(body)
    assert stream.eof


def test_readline_does_not_read_past_bounded_length():
    stream = BoundedStream(io.BytesIO(b'first line\nsecond\n'), 15)

    assert stream.readline() == b'first line\n'
    assert stream.readline() == b'irst'
    assert stream.tell() == 15
    assert stream.eof


def test_readlines_and_iteration_advance_position():
    body = b'first\nsecond\n'

    stream = BoundedStream(io.BytesIO(body), len(body))
    assert stream.readlines(3) == [b'first\n']
    assert stream.tell() == len(b'first\n')
    assert stream.readlines() == [b'second\n']
    assert stream.tell() == len(body)

    stream = BoundedStream(io.BytesIO(body), len(body))
    assert list(stream) == [b'first\n', b'second\n']
    assert stream.tell() == len(body)
    assert stream.eof
