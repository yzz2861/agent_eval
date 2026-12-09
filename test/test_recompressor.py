import contextlib
import gzip
import hashlib
import io
import tracemalloc
from io import BytesIO

from warcio.archiveiterator import ArchiveIterator
from warcio.recompressor import Recompressor
from warcio.statusandheaders import StatusAndHeaders
from warcio.warcwriter import BufferWARCWriter


class TrackingStream(BytesIO):
    def __init__(self, data):
        super(TrackingStream, self).__init__(data)
        self.reads = 0
        self.peak = 0
        self.seeks = 0

    def read(self, size=-1):
        self.reads += 1
        result = super(TrackingStream, self).read(size)
        self.peak = max(self.peak, len(result))
        return result

    def seek(self, *args):
        self.seeks += 1
        return super(TrackingStream, self).seek(*args)


def make_records(writer, count, payload_size):
    records = []
    payloads = []

    for index in range(count):
        payload = ('record-{0}\n'.format(index)).encode('ascii')
        payload = payload + b'a' * (payload_size - len(payload))
        http_headers = StatusAndHeaders(
            '200 OK',
            [('Content-Type', 'text/plain'),
             ('Content-Length', str(len(payload)))],
            protocol='HTTP/1.0')
        record = writer.create_warc_record(
            'http://example.com/{0}'.format(index),
            'response',
            payload=BytesIO(payload),
            length=len(payload),
            http_headers=http_headers)
        writer.write_record(record)
        records.append(record)
        payloads.append(payload)

    return records, payloads


def single_gzip_member(records):
    raw = b''.join(gzip.decompress(member) for member in split_gzip_members(records))
    return gzip.compress(raw)


def split_gzip_members(data):
    offsets = []
    offset = 0

    while True:
        offset = data.find(b'\x1f\x8b\x08', offset)
        if offset < 0:
            break
        offsets.append(offset)
        offset += 3

    offsets.append(len(data))
    return [data[start:end] for start, end in zip(offsets, offsets[1:])]


def summaries(path):
    summaries = []

    with open(path, 'rb') as stream:
        for record in ArchiveIterator(stream):
            payload = record.content_stream().read()
            summaries.append({
                'type': record.rec_type,
                'uri': record.rec_headers.get_header('WARC-Target-URI'),
                'digest': hashlib.sha256(payload).hexdigest(),
            })

    return summaries


def test_recompresses_single_gzip_member_into_independent_records(tmp_path):
    writer = BufferWARCWriter(gzip=True)
    records, payloads = make_records(writer, 9, 128)
    source = tmp_path / 'source.warc.gz'
    target = tmp_path / 'target.warc.gz'
    source.write_bytes(single_gzip_member(writer.get_contents()))

    Recompressor(str(source), str(target)).recompress()

    output = target.read_bytes()
    assert output.count(b'\x1f\x8b\x08') == 9
    assert len(split_gzip_members(output)) == 9

    expected = []
    for record, payload in zip(records, payloads):
        expected.append({
            'type': record.rec_type,
            'uri': record.rec_headers.get_header('WARC-Target-URI'),
            'digest': hashlib.sha256(payload).hexdigest(),
        })

    assert summaries(str(target)) == expected


def test_keeps_verified_records_when_source_is_truncated(tmp_path):
    writer = BufferWARCWriter(gzip=True)
    make_records(writer, 9, 128)
    source = tmp_path / 'source.warc.gz'
    target = tmp_path / 'target.warc.gz'
    source.write_bytes(single_gzip_member(writer.get_contents())[:-12])

    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        Recompressor(str(source), str(target)).recompress()

    assert '8 records read' in output.getvalue()
    assert 'Truncated source record ignored' in output.getvalue()

    output = target.read_bytes()
    assert output.count(b'\x1f\x8b\x08') == 8
    assert [item['uri'] for item in summaries(str(target))] == [
        'http://example.com/{0}'.format(index) for index in range(8)]


def test_reads_large_single_gzip_member_once_with_small_reads(tmp_path, monkeypatch):
    writer = BufferWARCWriter(gzip=True)
    make_records(writer, 500, 16 * 1024)
    source = TrackingStream(single_gzip_member(writer.get_contents()))
    target = tmp_path / 'target.warc.gz'
    opened = []

    class RecordingOutput(object):
        def __init__(self):
            self.handle = open(str(target), 'wb')
            opened.append(self.handle)
            self.flushes = 0

        def write(self, data):
            return self.handle.write(data)

        def flush(self):
            self.handle.flush()
            self.flushes += 1
            if self.flushes == 1:
                visible = target.read_bytes()
                assert visible.count(b'\x1f\x8b\x08') == 1
                assert list(ArchiveIterator(BytesIO(visible)))

        def close(self):
            self.handle.close()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.close()

    output = RecordingOutput()
    monkeypatch.setattr('warcio.recompressor.fsspec_open',
                        lambda path, mode, default_fh=None: default_fh or path)
    tracemalloc.start()
    count = Recompressor('-', '-').recompress_stream(source, output)
    _, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert count == 500
    assert source.seeks == 0
    opened[0].close()
    assert source.peak <= 16 * 1024
    assert peak_memory < 1024 * 1024
    assert target.read_bytes().count(b'\x1f\x8b\x08') == 500
