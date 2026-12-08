from contextlib import closing
import hashlib
from io import BytesIO
import tracemalloc

import pytest

from warcio.archiveiterator import ArchiveIterator
from warcio.bufferedreaders import ChunkedDataReader, ChunkedFrameDecoder
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import BufferWARCWriter


MAX_READ_SIZE = 29
LARGE_BODY_SIZE = 3 * 1024 * 1024


class SlowReader(object):
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.max_read = 0
        self.read_count = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.data) - self.pos

        size = max(0, min(int(size), MAX_READ_SIZE, len(self.data) - self.pos))
        chunk = self.data[self.pos:self.pos + size]
        self.pos += len(chunk)
        self.read_count += 1
        self.max_read = max(self.max_read, len(chunk))
        return chunk

    def tell(self):
        return self.pos


def chunk_frame(payload, extension=None):
    header = format(len(payload), 'x').encode('ascii')
    if extension is not None:
        header += b';' + extension
    return header + b'\r\n' + payload + b'\r\n'


def chunked_archive_payload(truncation=None):
    framed = (
        chunk_frame(b'part', b'name=part-extension') +
        chunk_frame(b'second', b'name=second-extension') +
        b'0\r\n' +
        b'X-Test-Trailer: trailer-value\r\n' +
        b'X-Other-Trailer: other-value\r\n' +
        b'\r\n'
    )

    if truncation == 'end-of-trailer-field':
        # The last trailer field's CRLF is present, but the empty line
        # terminating the trailer section is missing.
        return framed[:-2]
    if truncation == 'middle-of-trailer-field':
        return framed[:-10]
    return framed


def write_two_record_archive(first_payload):
    writer = BufferWARCWriter(gzip=False)

    http_headers = StatusAndHeaders('200 OK', [
        ('Content-Type', 'text/plain'),
        ('Transfer-Encoding', 'chunked'),
        ('Trailer', 'X-Test-Trailer, X-Other-Trailer'),
    ], protocol='HTTP/1.1')

    first_record = writer.create_warc_record(
        'http://example.com/chunked-response',
        'response',
        payload=BytesIO(first_payload),
        length=len(first_payload),
        http_headers=http_headers)
    writer.write_record(first_record)

    next_body = b'next-normal-warc-record'
    next_headers = StatusAndHeaders('200 OK', [
        ('Content-Type', 'text/plain'),
    ], protocol='HTTP/1.1')
    next_record = writer.create_warc_record(
        'http://example.com/next-response',
        'response',
        payload=BytesIO(next_body),
        length=len(next_body),
        http_headers=next_headers)
    writer.write_record(next_record)

    return writer.get_contents(), next_body


@pytest.mark.parametrize('truncation', [
    None,
    'end-of-trailer-field',
    'middle-of-trailer-field',
])
def test_chunk_extensions_and_trailers_never_enter_body(truncation):
    framed = chunked_archive_payload(truncation)
    slow_reader = SlowReader(framed)
    reader = ChunkedDataReader(slow_reader)

    assert reader.read(4) == b'part'
    assert reader.read() == b'second'
    assert reader.read() == b''

    decoder = reader._frame_decoder
    assert decoder.state == ChunkedFrameDecoder.STATE_DONE
    assert slow_reader.max_read <= MAX_READ_SIZE

    if truncation is None:
        assert decoder.trailer_terminated is True
        assert decoder.trailer_truncated is False
    else:
        assert decoder.trailer_truncated is True


@pytest.mark.parametrize('truncation', [
    None,
    'end-of-trailer-field',
])
def test_next_warc_record_offset_and_digest_remain_checkable(truncation):
    archive, next_body = write_two_record_archive(
        chunked_archive_payload(truncation))
    slow_reader = SlowReader(archive)

    with closing(ArchiveIterator(slow_reader, check_digests=True)) as iterator:
        first_record = next(iterator)
        first_stream = first_record.content_stream()

        assert first_stream.read(4) == b'part'
        assert first_stream.read() == b'second'

        first_offset = iterator.get_record_offset()
        first_length = iterator.get_record_length()
        assert first_record.digest_checker.passed is True
        assert first_record.digest_checker.problems == []

        second_record = next(iterator)
        assert second_record.rec_headers.get_header('WARC-Type') == 'response'
        assert second_record.content_stream().read() == next_body

        second_offset = iterator.get_record_offset()
        assert second_record.digest_checker.passed is True
        assert second_record.digest_checker.problems == []

        assert second_offset == first_offset + first_length + 4
        assert slow_reader.max_read <= MAX_READ_SIZE


def test_large_body_is_streamed_with_bounded_reads_and_memory():
    first_body = b'part' + b'A' * (1024 * 1024 - 4)
    second_body = b'second' + b'B' * (2 * 1024 * 1024 - 6)
    expected_body = first_body + second_body
    assert len(expected_body) == LARGE_BODY_SIZE

    framed = (
        chunk_frame(first_body, b'large-first-extension') +
        chunk_frame(second_body, b'large-second-extension') +
        b'0\r\nX-Large-Trailer: value\r\n\r\n'
    )
    slow_reader = SlowReader(framed)
    reader = ChunkedDataReader(slow_reader)

    assert reader.read(4) == b'part'
    assert slow_reader.pos < len(framed)

    hasher = hashlib.sha256(b'part')
    tracemalloc.start()
    try:
        while True:
            piece = reader.read(MAX_READ_SIZE)
            if not piece:
                break
            assert len(piece) <= MAX_READ_SIZE
            hasher.update(piece)

        _, peak_memory = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert hasher.hexdigest() == hashlib.sha256(expected_body).hexdigest()
    assert peak_memory <= 512 * 1024
    assert slow_reader.max_read <= MAX_READ_SIZE
    assert slow_reader.pos == len(framed)
