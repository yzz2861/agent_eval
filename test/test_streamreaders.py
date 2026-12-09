import gzip
from io import BytesIO

from warcio.streamreaders import StreamingGzipReader


def test_streaming_gzip_reader_handles_concatenated_members():
    data = gzip.compress(b'first\n') + gzip.compress(b'second\n')

    reader = StreamingGzipReader(BytesIO(data), block_size=4)

    assert reader.readline() == b'first\n'
    assert reader.gzip_members_seen == 1
    assert reader.readline() == b'second\n'
    assert reader.gzip_members_seen == 2
    assert reader.readline() == b''


def test_streaming_gzip_reader_passes_plain_data_through():
    reader = StreamingGzipReader(BytesIO(b'plain\ntext\n'), block_size=4)

    assert reader.readline() == b'plain\n'
    assert reader.readline() == b'text\n'
    assert reader.gzip_members_seen == 0
